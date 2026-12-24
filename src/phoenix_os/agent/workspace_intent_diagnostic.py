"""Offline, non-settling observation of a pending workspace write intent."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from phoenix_os.agent.errors import (
    AgentCodecError,
    AgentServiceUnavailableError,
    AgentStateConflictError,
)
from phoenix_os.agent.workspace_backing import WorkspaceBackingAdapter, WorkspaceBackingKey
from phoenix_os.agent.workspace_contracts import (
    ArtifactId,
    ArtifactRecord,
    ArtifactStatus,
    WorkspaceLimits,
    WorkspaceScope,
    artifact_content_digest,
)
from phoenix_os.agent.workspace_intent_journal import (
    LocalWorkspaceWriteJournal,
    WorkspaceWriteIntent,
)
from phoenix_os.agent.workspace_journal_binding import (
    BindingObservation,
    observe_journal_binding,
)
from phoenix_os.agent.workspace_store import (
    _decode_ledger,
    _decode_record,
    _ledger_key,
    _record_key,
    _require_aware,
    _require_state_identity,
    _safe_failure,
    _scope_digest,
    _validate_backing_bytes,
)
from phoenix_os.state.contracts import (
    StateKey,
    StateRecord,
    StateStore,
    StateTransaction,
    TransactionState,
)


class IntentObservation(StrEnum):
    CANDIDATE_REFERENCED = "candidate_referenced"
    PREVIOUS_REFERENCED = "previous_referenced"
    ID_NOT_ALLOCATED = "id_not_allocated"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True, slots=True)
class IntentDiagnostic:
    observation: IntentObservation
    candidate_present: bool
    candidate_digest_verified: bool
    referenced_bytes_verified: bool
    binding: BindingObservation


async def _rollback_confirmed(tx: StateTransaction) -> None:
    await tx.rollback()
    if tx.state is not TransactionState.ROLLED_BACK:
        raise AgentServiceUnavailableError()


async def _exact_row[T](tx: StateTransaction, key: StateKey[T]) -> StateRecord[T] | None:
    row = await tx.get(key)
    if row is not None and row.key.canonical != key.canonical:
        raise AgentCodecError("workspace intent metadata identity is invalid")
    return row


def _check_identity(
    intent: WorkspaceWriteIntent, scope: WorkspaceScope, artifact_id: ArtifactId
) -> int:
    prefix = (_scope_digest(scope), artifact_id.value.hex)
    candidate = intent.candidate.segments
    version = int(candidate[2][1:])
    if candidate[:2] != prefix:
        raise AgentStateConflictError()
    if intent.previous is None:
        if version != 1:
            raise AgentCodecError("workspace intent version is invalid")
    else:
        previous = intent.previous.segments
        if previous[:2] != prefix or int(previous[2][1:]) + 1 != version:
            raise AgentCodecError("workspace intent version is invalid")
    return version


async def _candidate_status(
    backing: WorkspaceBackingAdapter, intent: WorkspaceWriteIntent, limits: WorkspaceLimits
) -> tuple[bool, bool]:
    present = await backing.exists(intent.candidate)
    if type(present) is not bool:
        raise AgentCodecError("workspace intent backing status is invalid")
    if not present:
        return False, False
    try:
        content = await backing.read(intent.candidate, expected_digest=intent.digest)
    except AgentCodecError:
        return True, False
    return True, (
        isinstance(content, bytes)
        and len(content) <= limits.max_artifact_bytes
        and artifact_content_digest(content) == intent.digest
    )


async def diagnose_pending_write(
    *,
    journal: LocalWorkspaceWriteJournal,
    state: StateStore,
    backing: WorkspaceBackingAdapter,
    scope: WorkspaceScope,
    artifact_id: ArtifactId,
    limits: WorkspaceLimits,
    now: datetime,
) -> IntentDiagnostic:
    """Observe exact identities offline; never settle, delete or publish bytes.

    Caller must arrange exclusive offline access and correct deployment binding.
    Exact-key reads are rolled back, including provider expiry maintenance.
    A result describes current visible records, not historical commit proof.
    """
    return await _observe_pending_write(
        journal=journal,
        state=state,
        backing=backing,
        scope=scope,
        artifact_id=artifact_id,
        limits=limits,
        now=now,
        while_fenced=None,
    )


async def _observe_pending_write(
    *,
    journal: LocalWorkspaceWriteJournal,
    state: StateStore,
    backing: WorkspaceBackingAdapter,
    scope: WorkspaceScope,
    artifact_id: ArtifactId,
    limits: WorkspaceLimits,
    now: datetime,
    while_fenced: Callable[[WorkspaceWriteIntent, IntentDiagnostic], None] | None,
) -> IntentDiagnostic:
    """Share one observation; optionally act before the read transaction ends.

    ``while_fenced`` is synchronous and runs only after the intent is re-read
    unchanged. The metadata transaction itself is always rolled back.
    """
    if not isinstance(artifact_id, ArtifactId) or not isinstance(limits, WorkspaceLimits):
        raise TypeError("workspace intent diagnostic arguments are invalid")
    _require_aware(now, label="diagnostic time")
    if state.closed or backing.closed:
        raise AgentServiceUnavailableError()
    intent = journal.pending()
    if intent is None:
        raise AgentStateConflictError()
    version = _check_identity(intent, scope, artifact_id)
    tx = state.transaction()
    try:
        await tx.__aenter__()
        if journal.pending() != intent:
            raise AgentStateConflictError()
        row = await _exact_row(tx, _record_key(scope, artifact_id))
        ledger = await _exact_row(tx, _ledger_key(scope))
        allocated = ledger is not None and artifact_id in _decode_ledger(
            ledger.value, expected_scope=scope, limits=limits
        )
        present, verified = await _candidate_status(backing, intent, limits)
        observation = IntentObservation.INCONCLUSIVE
        referenced = False
        if row is None:
            if not allocated and intent.previous is None and (not present or verified):
                observation = IntentObservation.ID_NOT_ALLOCATED
        else:
            record, key = _decode_record(
                row.value,
                limits=limits,
                now=now,
                expected_scope=scope,
                expected_artifact_id=artifact_id,
            )
            _require_state_identity(record, state_key=row.key)
            if allocated and record.status is ArtifactStatus.ACTIVE and key is not None:
                if key == intent.candidate and record.version.value == version:
                    if record.content_digest == intent.digest and verified:
                        referenced = await _verify_record(backing, key, record)
                        if referenced:
                            observation = IntentObservation.CANDIDATE_REFERENCED
                elif key == intent.previous and record.version.value == version - 1:
                    referenced = await _verify_record(backing, key, record)
                    if referenced and (not present or verified):
                        observation = IntentObservation.PREVIOUS_REFERENCED
        binding = await observe_journal_binding(tx, journal, intent)
        diagnostic = IntentDiagnostic(observation, present, verified, referenced, binding)
        if while_fenced is not None:
            if journal.pending() != intent:
                raise AgentStateConflictError()
            while_fenced(intent, diagnostic)
        await tx.rollback()
        if tx.state is not TransactionState.ROLLED_BACK:
            raise AgentCodecError("workspace diagnostic transaction is unconfirmed")
        if while_fenced is None and journal.pending() != intent:
            raise AgentStateConflictError()
        return diagnostic
    except asyncio.CancelledError:
        if tx.state is TransactionState.OPEN:
            # Rollback must stay on the task that owns the transaction.
            try:
                await tx.rollback()
            except Exception:
                pass
        raise
    except Exception as exception:
        if tx.state is TransactionState.OPEN:
            try:
                await _rollback_confirmed(tx)
            except Exception:
                raise AgentServiceUnavailableError() from None
        raise _safe_failure(exception) from None


async def _verify_record(
    backing: WorkspaceBackingAdapter, key: WorkspaceBackingKey, record: ArtifactRecord
) -> bool:
    try:
        data = await backing.read(key, expected_digest=record.content_digest)
        _validate_backing_bytes(data, record=record)
        return True
    except AgentCodecError:
        return False
