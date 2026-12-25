"""Bounded startup recovery admission and fail-closed checkpoint classification."""

from __future__ import annotations

import asyncio
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, replace
from datetime import datetime
from itertools import pairwise
from typing import Final, Protocol, runtime_checkable

from phoenix_os.agent.durable_approval import (
    DurableApprovalRevalidation,
    DurableApprovalRevalidator,
    DurableApprovalState,
)
from phoenix_os.agent.durable_attempts import (
    DurableExecutionAttemptRecorder,
    StoreBackedDurableExecutionAttemptRecorder,
)
from phoenix_os.agent.durable_authorization import DurableResumeAuthorizer
from phoenix_os.agent.durable_compatibility import (
    DurableCompatibilityAssessment,
    DurableCompatibilityValidator,
)
from phoenix_os.agent.durable_contracts import (
    CheckpointDigest,
    CheckpointEnvelope,
    CheckpointId,
    CheckpointNextOperation,
    CheckpointSequence,
    DurableAgentRunId,
    DurableLease,
    DurableRunStatus,
    DurableRunStore,
    DurableRunVersion,
    ExecutionAttemptKind,
    ExecutionAttemptStatus,
    FencingGeneration,
    IndeterminateReason,
    RecoveryDisposition,
    RecoveryPoint,
    ResumeReason,
    ResumeRequest,
)
from phoenix_os.agent.durable_lease import DurableLeaseManager
from phoenix_os.agent.durable_metadata import (
    DurableCheckpointHistoryValidator,
    DurableCheckpointMetadataProjector,
    project_durable_checkpoint_metadata,
    validate_durable_checkpoint_history,
)
from phoenix_os.agent.durable_reliability import (
    NOOP_RELIABILITY_FAULT_INJECTOR,
    DurableRecoveryAttemptStore,
    ReliabilityFaultInjector,
    ReliabilityFaultPoint,
)
from phoenix_os.agent.errors import (
    AgentAuthorizationRejectedError,
    AgentCodecError,
    AgentServiceUnavailableError,
    AgentStateConflictError,
)
from phoenix_os.policy import SecurityContext
from phoenix_os.runtime.errors import ShutdownUnconfirmedError

_OWNER_ID_PATTERN = re.compile(r"^[a-z0-9](?:[a-z0-9._-]{0,127})$")

_RESUMABLE_NEXT_OPERATIONS: Final[frozenset[CheckpointNextOperation]] = frozenset(
    {
        CheckpointNextOperation.MODEL_TURN,
        CheckpointNextOperation.VALIDATE_PROPOSAL,
        CheckpointNextOperation.AUTHORIZE_TOOL,
        CheckpointNextOperation.TOOL_INVOCATION,
        CheckpointNextOperation.VALIDATE_RESULT,
        CheckpointNextOperation.COMPLETE,
    }
)


def _require_timezone_aware(value: datetime, *, label: str) -> None:
    if not isinstance(value, datetime):
        raise TypeError(f"{label} must be a datetime")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{label} must be timezone-aware")


def _require_owner_id(owner_id: str) -> None:
    if not isinstance(owner_id, str):
        raise TypeError("owner_id must be a string")
    if not _OWNER_ID_PATTERN.fullmatch(owner_id.strip()):
        raise ValueError("owner_id is invalid")


@dataclass(frozen=True, slots=True)
class DurableRecoveryAssessment:
    """Content-free startup assessment that grants no continuing lease authority."""

    run_id: DurableAgentRunId
    checkpoint_id: CheckpointId
    checkpoint_digest: CheckpointDigest
    sequence: CheckpointSequence
    run_version: DurableRunVersion
    status: DurableRunStatus
    point: RecoveryPoint
    disposition: RecoveryDisposition
    compatibility: DurableCompatibilityAssessment
    generation: FencingGeneration
    assessed_at: datetime
    approval_revalidation: DurableApprovalRevalidation | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.run_id, DurableAgentRunId):
            raise TypeError("run_id must be DurableAgentRunId")
        if not isinstance(self.checkpoint_id, CheckpointId):
            raise TypeError("checkpoint_id must be CheckpointId")
        if not isinstance(self.checkpoint_digest, CheckpointDigest):
            raise TypeError("checkpoint_digest must be CheckpointDigest")
        if not isinstance(self.sequence, CheckpointSequence):
            raise TypeError("sequence must be CheckpointSequence")
        if not isinstance(self.run_version, DurableRunVersion):
            raise TypeError("run_version must be DurableRunVersion")
        if not isinstance(self.status, DurableRunStatus):
            raise TypeError("status must be DurableRunStatus")
        if not isinstance(self.point, RecoveryPoint):
            raise TypeError("point must be RecoveryPoint")
        if not isinstance(self.disposition, RecoveryDisposition):
            raise TypeError("disposition must be RecoveryDisposition")
        if not isinstance(self.compatibility, DurableCompatibilityAssessment):
            raise TypeError("compatibility must be DurableCompatibilityAssessment")
        if not isinstance(self.generation, FencingGeneration):
            raise TypeError("generation must be FencingGeneration")
        _require_timezone_aware(self.assessed_at, label="assessed_at")
        if self.approval_revalidation is not None:
            if not isinstance(
                self.approval_revalidation,
                DurableApprovalRevalidation,
            ):
                raise TypeError("approval_revalidation must be DurableApprovalRevalidation or None")
            if self.status is not DurableRunStatus.PAUSED_APPROVAL:
                raise ValueError("approval revalidation requires an approval-paused checkpoint")
            if self.approval_revalidation.run_id != self.run_id:
                raise ValueError("approval revalidation changed durable run identity")
            if self.approval_revalidation.checkpoint_id != self.checkpoint_id:
                raise ValueError("approval revalidation changed checkpoint identity")
            if self.point not in {
                RecoveryPoint.AWAITING_APPROVAL,
                RecoveryPoint.UNSAFE_STATE,
            }:
                raise ValueError("approval revalidation requires an approval recovery point")

        if self.disposition is RecoveryDisposition.RESUME and not self.compatibility.compatible:
            raise ValueError("resume disposition requires compatible current configuration")

        if self.disposition is RecoveryDisposition.MARK_INDETERMINATE_MODEL:
            if self.point is not RecoveryPoint.ACTIVE_MODEL_ATTEMPT:
                raise ValueError("model indeterminate disposition requires a model attempt")
        elif self.disposition is RecoveryDisposition.MARK_INDETERMINATE_TOOL:
            if self.point is not RecoveryPoint.ACTIVE_TOOL_ATTEMPT:
                raise ValueError("tool indeterminate disposition requires a tool attempt")
        elif self.disposition is RecoveryDisposition.TERMINATE_EXPIRED:
            if self.point is not RecoveryPoint.EXPIRED:
                raise ValueError("expired disposition requires an expired recovery point")
        elif self.disposition is RecoveryDisposition.RESUME:
            if self.point not in {
                RecoveryPoint.SAFE_BOUNDARY,
                RecoveryPoint.SHUTDOWN_PAUSE,
            }:
                raise ValueError("resume disposition requires a reviewed resumable point")


@runtime_checkable
class DurableRecoveryCoordinator(Protocol):
    """Bounded startup assessment boundary for existing durable runs."""

    @property
    def closed(self) -> bool: ...

    def assess_candidate(
        self,
        run_id: DurableAgentRunId,
        *,
        owner_id: str,
        now: datetime,
    ) -> Awaitable[DurableRecoveryAssessment]: ...

    def assess_page(
        self,
        *,
        owner_id: str,
        now: datetime,
        limit: int,
        after: DurableAgentRunId | None = None,
    ) -> Awaitable[tuple[DurableRecoveryAssessment, ...]]: ...

    def close(self) -> Awaitable[None]: ...


@runtime_checkable
class DurableRecoveryResumeGate(Protocol):
    """Revalidate whether one structurally safe checkpoint may auto-resume."""

    def revalidate_resume(
        self,
        checkpoint: CheckpointEnvelope,
        *,
        now: datetime,
    ) -> Awaitable[bool]: ...


@runtime_checkable
class DurableIndeterminateRecoveryCoordinator(Protocol):
    """Persist fail-closed indeterminate recovery without resuming external work."""

    @property
    def closed(self) -> bool: ...

    def persist_indeterminate_candidate(
        self,
        run_id: DurableAgentRunId,
        *,
        owner_id: str,
        now: datetime,
        reason: IndeterminateReason = IndeterminateReason.PROCESS_LOSS,
    ) -> Awaitable[DurableRecoveryAssessment]: ...


_STARTED_ATTEMPTS = {
    ExecutionAttemptKind.MODEL_TURN: (
        (RecoveryPoint.ACTIVE_MODEL_ATTEMPT, RecoveryDisposition.MARK_INDETERMINATE_MODEL),
        CheckpointNextOperation.MODEL_TURN,
    ),
    ExecutionAttemptKind.TOOL_INVOCATION: (
        (RecoveryPoint.ACTIVE_TOOL_ATTEMPT, RecoveryDisposition.MARK_INDETERMINATE_TOOL),
        CheckpointNextOperation.TOOL_INVOCATION,
    ),
}


@runtime_checkable
class DurableSameLeaseIndeterminateRecoveryCoordinator(Protocol):
    """Persist STARTED as indeterminate using one caller-owned current lease."""

    def persist_indeterminate_candidate_with_lease(
        self,
        run_id: DurableAgentRunId,
        *,
        lease: DurableLease,
        now: datetime,
        clock: Callable[[], datetime],
        reason: IndeterminateReason = IndeterminateReason.PROVIDER_STATUS_UNKNOWN,
        kind: ExecutionAttemptKind = ExecutionAttemptKind.MODEL_TURN,
    ) -> Awaitable[DurableRecoveryAssessment]: ...


class StartupDurableRecoveryCoordinator(DurableRecoveryCoordinator):
    """Acquire, re-read, validate, classify, and release bounded startup candidates."""

    def __init__(
        self,
        *,
        store: DurableRunStore,
        lease_manager: DurableLeaseManager,
        compatibility_validator: DurableCompatibilityValidator,
        approval_revalidator: DurableApprovalRevalidator | None = None,
        attempt_recorder: DurableExecutionAttemptRecorder | None = None,
        metadata_projector: DurableCheckpointMetadataProjector | None = None,
        history_validator: DurableCheckpointHistoryValidator | None = None,
        resume_gate: DurableRecoveryResumeGate | None = None,
        resume_authorizer: DurableResumeAuthorizer | None = None,
        resume_context: SecurityContext | None = None,
        fault_injector: ReliabilityFaultInjector | None = None,
    ) -> None:
        if not isinstance(store, DurableRunStore):
            raise TypeError("store must be DurableRunStore")
        if not isinstance(lease_manager, DurableLeaseManager):
            raise TypeError("lease_manager must be DurableLeaseManager")
        if not isinstance(compatibility_validator, DurableCompatibilityValidator):
            raise TypeError("compatibility_validator must be DurableCompatibilityValidator")
        if approval_revalidator is not None and not isinstance(
            approval_revalidator,
            DurableApprovalRevalidator,
        ):
            raise TypeError("approval_revalidator must implement DurableApprovalRevalidator")
        if metadata_projector is not None and not isinstance(
            metadata_projector,
            DurableCheckpointMetadataProjector,
        ):
            raise TypeError("metadata_projector must implement DurableCheckpointMetadataProjector")
        if history_validator is not None and not isinstance(
            history_validator,
            DurableCheckpointHistoryValidator,
        ):
            raise TypeError("history_validator must implement DurableCheckpointHistoryValidator")
        if resume_gate is not None and not isinstance(
            resume_gate,
            DurableRecoveryResumeGate,
        ):
            raise TypeError("resume_gate must implement DurableRecoveryResumeGate")
        if resume_authorizer is not None and not isinstance(
            resume_authorizer,
            DurableResumeAuthorizer,
        ):
            raise TypeError("resume_authorizer must implement DurableResumeAuthorizer")
        if resume_context is not None and not isinstance(resume_context, SecurityContext):
            raise TypeError("resume_context must be SecurityContext")
        if (resume_authorizer is None) != (resume_context is None):
            raise ValueError("resume authorization requires authorizer and context")
        selected_fault_injector = (
            NOOP_RELIABILITY_FAULT_INJECTOR if fault_injector is None else fault_injector
        )
        if not isinstance(selected_fault_injector, ReliabilityFaultInjector):
            raise TypeError("fault_injector must implement ReliabilityFaultInjector")
        selected_attempt_recorder = (
            StoreBackedDurableExecutionAttemptRecorder(
                store=store,
                lease_manager=lease_manager,
                metadata_projector=metadata_projector,
            )
            if attempt_recorder is None
            else attempt_recorder
        )
        if not isinstance(selected_attempt_recorder, DurableExecutionAttemptRecorder):
            raise TypeError("attempt_recorder must implement DurableExecutionAttemptRecorder")
        self._store = store
        self._recovery_attempt_store = (
            store if isinstance(store, DurableRecoveryAttemptStore) else None
        )
        self._lease_manager = lease_manager
        self._compatibility_validator = compatibility_validator
        self._approval_revalidator = approval_revalidator
        self._attempt_recorder = selected_attempt_recorder
        self._metadata_projector = metadata_projector
        self._history_validator = history_validator
        self._resume_gate = resume_gate
        self._resume_authorizer = resume_authorizer
        self._resume_context = resume_context
        self._fault_injector = selected_fault_injector
        self._closed = False
        self._unconfirmed_release: DurableLease | None = None

    @property
    def closed(self) -> bool:
        return self._closed

    async def assess_candidate(
        self,
        run_id: DurableAgentRunId,
        *,
        owner_id: str,
        now: datetime,
    ) -> DurableRecoveryAssessment:
        """Assess one authoritative post-acquisition checkpoint and release its lease."""

        self._ensure_open()
        self._require_run_id(run_id)
        _require_owner_id(owner_id)
        _require_timezone_aware(now, label="now")

        lease = await self._lease_manager.acquire(
            run_id,
            owner_id=owner_id.strip(),
            now=now,
        )
        try:
            self._fault_injector.inject(ReliabilityFaultPoint.RECOVERY_AFTER_LEASE_ACQUIRE)
            self._ensure_open()
            checkpoint = await self._store.get_current(run_id)
            self._fault_injector.inject(ReliabilityFaultPoint.RECOVERY_AFTER_REREAD)
            if checkpoint is None or checkpoint.status.terminal:
                raise AgentStateConflictError()

            recovery_attempts = await _claim_recovery_attempt(
                self._recovery_attempt_store,
                checkpoint,
                lease=lease,
                now=now,
            )

            history = await self._store.list_history(
                run_id,
                limit=checkpoint.sequence.value,
            )
            validate_authoritative_checkpoint_history(checkpoint, history)
            validate_durable_checkpoint_history(
                self._history_validator,
                checkpoint,
                history,
            )
            compatibility = self._compatibility_validator.validate(checkpoint)
            _validate_compatibility_assessment(checkpoint, compatibility)
            point, disposition = classify_recovery_checkpoint(checkpoint, now=now)
            approval_revalidation: DurableApprovalRevalidation | None = None
            if point is RecoveryPoint.AWAITING_APPROVAL and self._approval_revalidator is not None:
                approval_revalidation = await self._approval_revalidator.revalidate(
                    checkpoint,
                    now=now,
                )
                _validate_approval_revalidation(
                    checkpoint,
                    approval_revalidation,
                )
                if approval_revalidation.state in {
                    DurableApprovalState.INVALID_CHECKPOINT,
                    DurableApprovalState.MISMATCHED,
                }:
                    point = RecoveryPoint.UNSAFE_STATE
                    disposition = RecoveryDisposition.TERMINATE_FAILED
            if not compatibility.compatible and disposition is RecoveryDisposition.RESUME:
                point = RecoveryPoint.UNSAFE_STATE
                disposition = RecoveryDisposition.PAUSE_OPERATOR
            disposition = await _revalidate_resume_disposition(
                self._resume_gate,
                checkpoint,
                disposition=disposition,
                now=now,
            )
            disposition = _bound_recovery_attempt_exhaustion(
                self._recovery_attempt_store,
                recovery_attempts,
                disposition=disposition,
            )
            disposition = await _authorize_resume_disposition(
                self._resume_authorizer,
                self._resume_context,
                checkpoint,
                lease,
                disposition=disposition,
                now=now,
            )
            self._fault_injector.inject(ReliabilityFaultPoint.RECOVERY_AFTER_LIVE_REVALIDATION)
            return _assessment(
                checkpoint=checkpoint,
                lease=lease,
                point=point,
                disposition=disposition,
                compatibility=compatibility,
                approval_revalidation=approval_revalidation,
                now=now,
            )
        finally:
            await self._release_owned(lease, now=now)

    async def persist_indeterminate_candidate(
        self,
        run_id: DurableAgentRunId,
        *,
        owner_id: str,
        now: datetime,
        reason: IndeterminateReason = IndeterminateReason.PROCESS_LOSS,
    ) -> DurableRecoveryAssessment:
        """Persist STARTED as INDETERMINATE and never repeat external work."""

        self._ensure_open()
        self._require_run_id(run_id)
        _require_owner_id(owner_id)
        _require_timezone_aware(now, label="now")
        if not isinstance(reason, IndeterminateReason):
            raise TypeError("reason must be IndeterminateReason")

        lease = await self._lease_manager.acquire(
            run_id,
            owner_id=owner_id.strip(),
            now=now,
        )
        try:
            self._fault_injector.inject(ReliabilityFaultPoint.RECOVERY_AFTER_LEASE_ACQUIRE)
            self._ensure_open()
            checkpoint = await self._store.get_current(run_id)
            self._fault_injector.inject(ReliabilityFaultPoint.RECOVERY_AFTER_REREAD)
            if checkpoint is None or checkpoint.status.terminal:
                raise AgentStateConflictError()

            await _claim_recovery_attempt(
                self._recovery_attempt_store,
                checkpoint,
                lease=lease,
                now=now,
            )

            history = await self._store.list_history(
                run_id,
                limit=checkpoint.sequence.value,
            )
            validate_authoritative_checkpoint_history(checkpoint, history)
            validate_durable_checkpoint_history(
                self._history_validator,
                checkpoint,
                history,
            )
            compatibility = self._compatibility_validator.validate(checkpoint)
            _validate_compatibility_assessment(checkpoint, compatibility)
            point, disposition = classify_recovery_checkpoint(checkpoint, now=now)
            approval_revalidation: DurableApprovalRevalidation | None = None
            if point is RecoveryPoint.AWAITING_APPROVAL and self._approval_revalidator is not None:
                approval_revalidation = await self._approval_revalidator.revalidate(
                    checkpoint,
                    now=now,
                )
                _validate_approval_revalidation(
                    checkpoint,
                    approval_revalidation,
                )
                if approval_revalidation.state in {
                    DurableApprovalState.INVALID_CHECKPOINT,
                    DurableApprovalState.MISMATCHED,
                }:
                    point = RecoveryPoint.UNSAFE_STATE
                    disposition = RecoveryDisposition.TERMINATE_FAILED
            if not compatibility.compatible and disposition is RecoveryDisposition.RESUME:
                point = RecoveryPoint.UNSAFE_STATE
                disposition = RecoveryDisposition.PAUSE_OPERATOR
            disposition = await _revalidate_resume_disposition(
                self._resume_gate,
                checkpoint,
                disposition=disposition,
                now=now,
            )
            disposition = await _authorize_resume_disposition(
                self._resume_authorizer,
                self._resume_context,
                checkpoint,
                lease,
                disposition=disposition,
                now=now,
            )
            self._fault_injector.inject(ReliabilityFaultPoint.RECOVERY_AFTER_LIVE_REVALIDATION)

            if disposition in {
                RecoveryDisposition.MARK_INDETERMINATE_MODEL,
                RecoveryDisposition.MARK_INDETERMINATE_TOOL,
            }:
                attempt = checkpoint.metadata.active_attempt
                if attempt is None or attempt.status is not ExecutionAttemptStatus.STARTED:
                    raise AgentStateConflictError()
                self._fault_injector.inject(ReliabilityFaultPoint.RECOVERY_BEFORE_TRANSITION)
                transitioned = await self._attempt_recorder.mark_indeterminate(
                    run_id,
                    attempt.attempt_id,
                    expected_version=checkpoint.run_version,
                    lease=lease,
                    reason=reason,
                    now=now,
                )
                self._fault_injector.inject(ReliabilityFaultPoint.RECOVERY_AFTER_TRANSITION_COMMIT)
                _validate_indeterminate_transition(
                    checkpoint,
                    transitioned,
                    reason=reason,
                    now=now,
                    metadata_projector=self._metadata_projector,
                )
                authoritative = await self._store.get_current(run_id)
                if authoritative != transitioned:
                    raise AgentStateConflictError()
                checkpoint = transitioned
                post_history = await self._store.list_history(
                    run_id,
                    limit=checkpoint.sequence.value,
                )
                validate_authoritative_checkpoint_history(checkpoint, post_history)
                validate_durable_checkpoint_history(
                    self._history_validator,
                    checkpoint,
                    post_history,
                )
                point, disposition = classify_recovery_checkpoint(checkpoint, now=now)
                if disposition is not RecoveryDisposition.PAUSE_OPERATOR:
                    raise AgentStateConflictError()
                approval_revalidation = None

            return _assessment(
                checkpoint=checkpoint,
                lease=lease,
                point=point,
                disposition=disposition,
                compatibility=compatibility,
                approval_revalidation=approval_revalidation,
                now=now,
            )
        finally:
            await self._release_owned(lease, now=now)

    async def persist_indeterminate_candidate_with_lease(
        self,
        run_id: DurableAgentRunId,
        *,
        lease: DurableLease,
        now: datetime,
        clock: Callable[[], datetime],
        reason: IndeterminateReason = IndeterminateReason.PROVIDER_STATUS_UNKNOWN,
        kind: ExecutionAttemptKind = ExecutionAttemptKind.MODEL_TURN,
    ) -> DurableRecoveryAssessment:
        """Persist one STARTED attempt as indeterminate without reacquiring its lease.

        Only a model attempt is accepted, unless the caller asks for a tool attempt.
        """

        self._ensure_open()
        self._require_run_id(run_id)
        if not isinstance(lease, DurableLease) or lease.run_id != run_id:
            raise AgentStateConflictError()
        _require_timezone_aware(now, label="now")
        if not callable(clock):
            raise TypeError("clock must be callable")
        if not isinstance(reason, IndeterminateReason):
            raise TypeError("reason must be IndeterminateReason")
        if not isinstance(kind, ExecutionAttemptKind):
            raise TypeError("kind must be ExecutionAttemptKind")
        classification, operation = _STARTED_ATTEMPTS[kind]

        authoritative_lease = await self._lease_manager.require_current(lease, now=now)
        if authoritative_lease != lease:
            raise AgentStateConflictError()
        checkpoint = await self._store.get_current(run_id)
        if checkpoint is None or checkpoint.status.terminal:
            raise AgentStateConflictError()
        history = await self._store.list_history(run_id, limit=checkpoint.sequence.value)
        validate_authoritative_checkpoint_history(checkpoint, history)
        validate_durable_checkpoint_history(self._history_validator, checkpoint, history)
        compatibility = self._compatibility_validator.validate(checkpoint)
        _validate_compatibility_assessment(checkpoint, compatibility)
        point, disposition = classify_recovery_checkpoint(checkpoint, now=now)
        attempt = checkpoint.metadata.active_attempt
        if (
            not compatibility.compatible
            or (point, disposition) != classification
            or checkpoint.metadata.next_operation is not operation
            or attempt is None
            or attempt.kind is not kind
            or attempt.status is not ExecutionAttemptStatus.STARTED
        ):
            raise AgentStateConflictError()

        mutation_now = clock()
        _require_timezone_aware(mutation_now, label="clock result")
        if mutation_now < now:
            raise AgentStateConflictError()
        authoritative_lease = await self._lease_manager.require_current(
            authoritative_lease,
            now=mutation_now,
        )
        if authoritative_lease != lease or await self._store.get_current(run_id) != checkpoint:
            raise AgentStateConflictError()
        if classify_recovery_checkpoint(checkpoint, now=mutation_now) != classification:
            raise AgentStateConflictError()

        transitioned = await self._attempt_recorder.mark_indeterminate(
            run_id,
            attempt.attempt_id,
            expected_version=checkpoint.run_version,
            lease=authoritative_lease,
            reason=reason,
            now=mutation_now,
        )
        _validate_indeterminate_transition(
            checkpoint,
            transitioned,
            reason=reason,
            now=mutation_now,
            metadata_projector=self._metadata_projector,
        )
        if await self._store.get_current(run_id) != transitioned:
            raise AgentStateConflictError()
        post_history = await self._store.list_history(run_id, limit=transitioned.sequence.value)
        validate_authoritative_checkpoint_history(transitioned, post_history)
        validate_durable_checkpoint_history(self._history_validator, transitioned, post_history)
        point, disposition = classify_recovery_checkpoint(transitioned, now=mutation_now)
        if disposition is not RecoveryDisposition.PAUSE_OPERATOR:
            raise AgentStateConflictError()
        return _assessment(
            checkpoint=transitioned,
            lease=authoritative_lease,
            point=point,
            disposition=disposition,
            compatibility=compatibility,
            approval_revalidation=None,
            now=mutation_now,
        )

    async def assess_page(
        self,
        *,
        owner_id: str,
        now: datetime,
        limit: int,
        after: DurableAgentRunId | None = None,
    ) -> tuple[DurableRecoveryAssessment, ...]:
        """Assess one bounded deterministic page without retaining lease authority."""

        self._ensure_open()
        _require_owner_id(owner_id)
        _require_timezone_aware(now, label="now")
        if after is not None:
            self._require_run_id(after)

        candidates = await self._store.list_recovery_candidates(
            limit=limit,
            after=after,
        )
        _validate_candidate_page(candidates, limit=limit, after=after)
        self._fault_injector.inject(ReliabilityFaultPoint.RECOVERY_AFTER_CANDIDATE_READ)

        assessments: list[DurableRecoveryAssessment] = []
        for run_id in candidates:
            self._ensure_open()
            assessments.append(
                await self.assess_candidate(
                    run_id,
                    owner_id=owner_id,
                    now=now,
                )
            )
        return tuple(assessments)

    async def close(self) -> None:
        """Stop admission; unresolved ownership must not imply a safe shutdown."""
        self._closed = True
        if self._unconfirmed_release is not None:
            raise ShutdownUnconfirmedError("startup recovery lease release unconfirmed")

    async def _release_owned(self, lease: DurableLease, *, now: datetime) -> None:
        try:
            await self._lease_manager.release(lease, now=now)
        except asyncio.CancelledError:
            if self._unconfirmed_release is None:
                self._unconfirmed_release = lease
            raise
        except AgentStateConflictError:
            # A conflict may mean a replacement owner, not a failed service.
            # Preserve the public conflict contract, but never treat it as
            # confirmation that this lease was released.
            if self._unconfirmed_release is None:
                self._unconfirmed_release = lease
            raise
        except Exception as exception:
            if self._unconfirmed_release is None:
                self._unconfirmed_release = lease
            raise AgentServiceUnavailableError() from exception

    @staticmethod
    def _require_run_id(run_id: DurableAgentRunId) -> None:
        if not isinstance(run_id, DurableAgentRunId):
            raise TypeError("run_id must be DurableAgentRunId")

    def _ensure_open(self) -> None:
        if self._unconfirmed_release is not None:
            raise AgentServiceUnavailableError()
        if self._closed:
            raise RuntimeError("durable recovery coordinator is closed")


async def _claim_recovery_attempt(
    store: DurableRecoveryAttemptStore | None,
    checkpoint: CheckpointEnvelope,
    *,
    lease: DurableLease,
    now: datetime,
) -> int | None:
    if store is None:
        return None
    attempts = await store.claim_recovery_attempt(
        checkpoint.durable_run_id,
        lease=lease,
        now=now,
    )
    if (
        isinstance(attempts, bool)
        or not isinstance(attempts, int)
        or attempts <= 0
        or attempts > store.limits.max_recovery_attempts
    ):
        raise AgentStateConflictError()
    return attempts


def _bound_recovery_attempt_exhaustion(
    store: DurableRecoveryAttemptStore | None,
    attempts: int | None,
    *,
    disposition: RecoveryDisposition,
) -> RecoveryDisposition:
    """Never grant automatic RESUME on the final permitted recovery attempt."""

    if store is None:
        if attempts is not None:
            raise AgentStateConflictError()
        return disposition
    if attempts is None:
        raise AgentStateConflictError()
    if attempts == store.limits.max_recovery_attempts and disposition is RecoveryDisposition.RESUME:
        return RecoveryDisposition.PAUSE_OPERATOR
    return disposition


async def _revalidate_resume_disposition(
    gate: DurableRecoveryResumeGate | None,
    checkpoint: CheckpointEnvelope,
    *,
    disposition: RecoveryDisposition,
    now: datetime,
) -> RecoveryDisposition:
    if disposition is not RecoveryDisposition.RESUME or gate is None:
        return disposition
    allowed = await gate.revalidate_resume(checkpoint, now=now)
    if type(allowed) is not bool:
        raise TypeError("resume gate must return a boolean")
    if allowed:
        return RecoveryDisposition.RESUME
    return RecoveryDisposition.PAUSE_OPERATOR


async def _authorize_resume_disposition(
    authorizer: DurableResumeAuthorizer | None,
    context: SecurityContext | None,
    checkpoint: CheckpointEnvelope,
    lease: DurableLease,
    *,
    disposition: RecoveryDisposition,
    now: datetime,
) -> RecoveryDisposition:
    if disposition is not RecoveryDisposition.RESUME:
        return disposition
    if authorizer is None or context is None:
        return RecoveryDisposition.PAUSE_OPERATOR

    request = ResumeRequest(
        run_id=checkpoint.durable_run_id,
        actor_id=lease.owner_id,
        reason=ResumeReason.STARTUP_RECOVERY,
        expected_version=checkpoint.run_version,
        generation=lease.generation,
        requested_at=now,
    )
    try:
        await authorizer.authorize(request, checkpoint, lease, context)
    except AgentAuthorizationRejectedError:
        return RecoveryDisposition.PAUSE_OPERATOR
    return RecoveryDisposition.RESUME


def classify_recovery_checkpoint(
    checkpoint: CheckpointEnvelope,
    *,
    now: datetime,
) -> tuple[RecoveryPoint, RecoveryDisposition]:
    """Classify one validated checkpoint without granting execution authority."""

    if not isinstance(checkpoint, CheckpointEnvelope):
        raise TypeError("checkpoint must be CheckpointEnvelope")
    _require_timezone_aware(now, label="now")
    if checkpoint.status.terminal:
        raise AgentStateConflictError()
    if now < checkpoint.created_at:
        raise AgentStateConflictError()

    if now >= checkpoint.metadata.retention_deadline:
        return RecoveryPoint.EXPIRED, RecoveryDisposition.TERMINATE_EXPIRED

    attempt = checkpoint.metadata.active_attempt
    if attempt is not None and attempt.status is ExecutionAttemptStatus.STARTED:
        if attempt.kind is ExecutionAttemptKind.MODEL_TURN:
            return (
                RecoveryPoint.ACTIVE_MODEL_ATTEMPT,
                RecoveryDisposition.MARK_INDETERMINATE_MODEL,
            )
        return (
            RecoveryPoint.ACTIVE_TOOL_ATTEMPT,
            RecoveryDisposition.MARK_INDETERMINATE_TOOL,
        )

    if attempt is not None and attempt.status is ExecutionAttemptStatus.INDETERMINATE:
        if (
            checkpoint.status is DurableRunStatus.INDETERMINATE_MODEL
            and attempt.kind is ExecutionAttemptKind.MODEL_TURN
        ):
            return (
                RecoveryPoint.ACTIVE_MODEL_ATTEMPT,
                RecoveryDisposition.PAUSE_OPERATOR,
            )
        if (
            checkpoint.status is DurableRunStatus.INDETERMINATE_TOOL
            and attempt.kind is ExecutionAttemptKind.TOOL_INVOCATION
        ):
            return (
                RecoveryPoint.ACTIVE_TOOL_ATTEMPT,
                RecoveryDisposition.PAUSE_OPERATOR,
            )
        return RecoveryPoint.UNSAFE_STATE, RecoveryDisposition.TERMINATE_FAILED

    if now >= checkpoint.metadata.budget.deadline:
        return RecoveryPoint.EXPIRED, RecoveryDisposition.TERMINATE_EXPIRED

    if checkpoint.status.indeterminate:
        return RecoveryPoint.UNSAFE_STATE, RecoveryDisposition.TERMINATE_FAILED

    next_operation = checkpoint.metadata.next_operation
    if checkpoint.status is DurableRunStatus.PAUSED_APPROVAL:
        if next_operation is not CheckpointNextOperation.WAIT_APPROVAL:
            return RecoveryPoint.UNSAFE_STATE, RecoveryDisposition.TERMINATE_FAILED
        return RecoveryPoint.AWAITING_APPROVAL, RecoveryDisposition.PAUSE_OPERATOR

    if checkpoint.status is DurableRunStatus.PAUSED_OPERATOR:
        if (
            next_operation is not CheckpointNextOperation.OPERATOR_REVIEW
            and next_operation not in _RESUMABLE_NEXT_OPERATIONS
        ):
            return RecoveryPoint.UNSAFE_STATE, RecoveryDisposition.TERMINATE_FAILED
        return RecoveryPoint.OPERATOR_PAUSE, RecoveryDisposition.PAUSE_OPERATOR

    if checkpoint.status is DurableRunStatus.PAUSED_SHUTDOWN:
        if next_operation is CheckpointNextOperation.NONE:
            return RecoveryPoint.UNSAFE_STATE, RecoveryDisposition.TERMINATE_FAILED
        return RecoveryPoint.SHUTDOWN_PAUSE, RecoveryDisposition.RESUME

    if checkpoint.status in {
        DurableRunStatus.CHECKPOINTING,
        DurableRunStatus.RECOVERING,
        DurableRunStatus.RECONCILING,
    }:
        return RecoveryPoint.UNSAFE_STATE, RecoveryDisposition.PAUSE_OPERATOR

    if checkpoint.status is DurableRunStatus.CREATED and attempt is not None:
        return RecoveryPoint.UNSAFE_STATE, RecoveryDisposition.TERMINATE_FAILED

    if checkpoint.status in {
        DurableRunStatus.CREATED,
        DurableRunStatus.ACTIVE,
    }:
        if next_operation in _RESUMABLE_NEXT_OPERATIONS:
            return RecoveryPoint.SAFE_BOUNDARY, RecoveryDisposition.RESUME
        return RecoveryPoint.UNSAFE_STATE, RecoveryDisposition.TERMINATE_FAILED

    return RecoveryPoint.UNSAFE_STATE, RecoveryDisposition.TERMINATE_FAILED


def _validate_compatibility_assessment(
    checkpoint: CheckpointEnvelope,
    assessment: DurableCompatibilityAssessment,
) -> None:
    if not isinstance(assessment, DurableCompatibilityAssessment):
        raise TypeError("compatibility validator must return DurableCompatibilityAssessment")
    if assessment.agent_id != checkpoint.metadata.agent_id:
        raise AgentStateConflictError()


def _validate_approval_revalidation(
    checkpoint: CheckpointEnvelope,
    assessment: DurableApprovalRevalidation,
) -> None:
    if not isinstance(assessment, DurableApprovalRevalidation):
        raise TypeError("approval revalidator must return DurableApprovalRevalidation")
    if assessment.run_id != checkpoint.durable_run_id:
        raise AgentStateConflictError()
    if assessment.checkpoint_id != checkpoint.checkpoint_id:
        raise AgentStateConflictError()


def _assessment(
    *,
    checkpoint: CheckpointEnvelope,
    lease: DurableLease,
    point: RecoveryPoint,
    disposition: RecoveryDisposition,
    compatibility: DurableCompatibilityAssessment,
    approval_revalidation: DurableApprovalRevalidation | None,
    now: datetime,
) -> DurableRecoveryAssessment:
    if lease.run_id != checkpoint.durable_run_id:
        raise AgentStateConflictError()
    return DurableRecoveryAssessment(
        run_id=checkpoint.durable_run_id,
        checkpoint_id=checkpoint.checkpoint_id,
        checkpoint_digest=checkpoint.digest,
        sequence=checkpoint.sequence,
        run_version=checkpoint.run_version,
        status=checkpoint.status,
        point=point,
        disposition=disposition,
        compatibility=compatibility,
        generation=lease.generation,
        assessed_at=now,
        approval_revalidation=approval_revalidation,
    )


def _validate_indeterminate_transition(
    before: CheckpointEnvelope,
    after: CheckpointEnvelope,
    *,
    reason: IndeterminateReason,
    now: datetime,
    metadata_projector: DurableCheckpointMetadataProjector | None = None,
) -> None:
    before_attempt = before.metadata.active_attempt
    after_attempt = after.metadata.active_attempt
    if before_attempt is None or before_attempt.status is not ExecutionAttemptStatus.STARTED:
        raise AgentStateConflictError()
    if after_attempt is None:
        raise AgentStateConflictError()

    expected_status = (
        DurableRunStatus.INDETERMINATE_MODEL
        if before_attempt.kind is ExecutionAttemptKind.MODEL_TURN
        else DurableRunStatus.INDETERMINATE_TOOL
    )
    try:
        expected_attempt = replace(
            before_attempt,
            status=ExecutionAttemptStatus.INDETERMINATE,
            completed_at=now,
            indeterminate_reason=reason,
        )
        expected_metadata_values = project_durable_checkpoint_metadata(
            metadata_projector,
            before,
            checkpoint_id=after.checkpoint_id,
            status=expected_status,
            step_id=before.step_id,
            next_operation=CheckpointNextOperation.OPERATOR_REVIEW,
            active_attempt=expected_attempt,
            metadata=before.metadata.metadata,
        )
        expected_metadata = replace(
            before.metadata,
            next_operation=CheckpointNextOperation.OPERATOR_REVIEW,
            active_attempt=expected_attempt,
            metadata=expected_metadata_values,
        )
    except (TypeError, ValueError) as exception:
        raise AgentStateConflictError() from exception

    if (
        after.durable_run_id != before.durable_run_id
        or after.agent_run_id != before.agent_run_id
        or after.schema_version != before.schema_version
        or after.step_id != before.step_id
        or after.sequence != before.sequence.next()
        or after.run_version != before.run_version.next()
        or after.previous_digest != before.digest
        or after.checkpoint_id == before.checkpoint_id
        or after.created_at != now
        or after.status is not expected_status
        or after.metadata != expected_metadata
        or after_attempt != expected_attempt
    ):
        raise AgentStateConflictError()


def _validate_candidate_page(
    candidates: tuple[DurableAgentRunId, ...],
    *,
    limit: int,
    after: DurableAgentRunId | None,
) -> None:
    if not isinstance(candidates, tuple):
        raise TypeError("recovery candidate page must be a tuple")
    if len(candidates) > limit:
        raise AgentCodecError("recovery candidate page exceeds its requested limit")

    previous = after
    seen: set[DurableAgentRunId] = set()
    for run_id in candidates:
        if not isinstance(run_id, DurableAgentRunId):
            raise AgentCodecError("recovery candidate page contains an invalid run id")
        if run_id in seen:
            raise AgentCodecError("recovery candidate page contains a duplicate run id")
        if previous is not None and run_id <= previous:
            raise AgentCodecError("recovery candidate page is not strictly ordered")
        seen.add(run_id)
        previous = run_id


def validate_authoritative_checkpoint_history(
    current: CheckpointEnvelope,
    history: tuple[CheckpointEnvelope, ...],
) -> None:
    if not isinstance(history, tuple):
        raise TypeError("checkpoint history must be a tuple")
    if not history:
        raise AgentCodecError("authoritative checkpoint history is empty")
    if len(history) != current.sequence.value:
        raise AgentCodecError("authoritative checkpoint history is incomplete")
    if history[-1] != current:
        raise AgentCodecError("authoritative checkpoint changed during validation")

    first = history[0]
    if (
        first.sequence.value != 1
        or first.run_version.value != 1
        or first.previous_digest is not None
    ):
        raise AgentCodecError("authoritative checkpoint history has an invalid root")

    checkpoint_ids: set[CheckpointId] = set()
    for expected_sequence, checkpoint in enumerate(history, start=1):
        if not isinstance(checkpoint, CheckpointEnvelope):
            raise AgentCodecError("authoritative history contains an invalid checkpoint")
        if checkpoint.durable_run_id != current.durable_run_id:
            raise AgentCodecError("authoritative history changed durable run identity")
        if checkpoint.agent_run_id != current.agent_run_id:
            raise AgentCodecError("authoritative history changed agent run identity")
        if checkpoint.schema_version != current.schema_version:
            raise AgentCodecError("authoritative history changed checkpoint schema")
        if checkpoint.sequence.value != expected_sequence:
            raise AgentCodecError("authoritative history has a sequence gap")
        if checkpoint.run_version.value != expected_sequence:
            raise AgentCodecError("authoritative history has a version gap")
        if checkpoint.checkpoint_id in checkpoint_ids:
            raise AgentCodecError("authoritative history reused a checkpoint id")
        checkpoint_ids.add(checkpoint.checkpoint_id)

        metadata = checkpoint.metadata
        first_metadata = first.metadata
        if (
            metadata.agent_id != first_metadata.agent_id
            or metadata.actor_id != first_metadata.actor_id
            or metadata.payload_profile is not first_metadata.payload_profile
        ):
            raise AgentCodecError("authoritative history changed immutable run identity")
        if (
            metadata.budget.started_at != first_metadata.budget.started_at
            or metadata.budget.deadline != first_metadata.budget.deadline
        ):
            raise AgentCodecError("authoritative history changed the original budget window")
        if metadata.retention_deadline != first_metadata.retention_deadline:
            raise AgentCodecError("authoritative history changed the retention deadline")

    for previous, checkpoint in pairwise(history):
        if checkpoint.previous_digest != previous.digest:
            raise AgentCodecError("authoritative history has a broken digest chain")
        if checkpoint.created_at < previous.created_at:
            raise AgentCodecError("authoritative history moved checkpoint time backwards")
        if previous.status.terminal:
            raise AgentCodecError("authoritative history continued after a terminal checkpoint")
        if _budget_counters_decreased(previous, checkpoint):
            raise AgentCodecError("authoritative history decreased accumulated budget counters")


def _budget_counters_decreased(
    previous: CheckpointEnvelope,
    checkpoint: CheckpointEnvelope,
) -> bool:
    previous_budget = previous.metadata.budget
    current_budget = checkpoint.metadata.budget
    previous_counters = (
        previous_budget.steps,
        previous_budget.model_turns,
        previous_budget.tool_calls,
        previous_budget.model_output_bytes,
        previous_budget.tool_result_bytes,
        previous_budget.input_tokens,
        previous_budget.output_tokens,
    )
    current_counters = (
        current_budget.steps,
        current_budget.model_turns,
        current_budget.tool_calls,
        current_budget.model_output_bytes,
        current_budget.tool_result_bytes,
        current_budget.input_tokens,
        current_budget.output_tokens,
    )
    return any(
        current_value < previous_value
        for previous_value, current_value in zip(
            previous_counters,
            current_counters,
            strict=True,
        )
    )
