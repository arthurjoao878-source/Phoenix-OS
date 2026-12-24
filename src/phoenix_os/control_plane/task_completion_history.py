"""Strict RFC-0039 completion-intent history invariants for opt-in runs only.

NOT globally enabled: legacy task histories without an explicit versioned
requirement must continue through their existing original validators until
a reviewed migration decision. This module neither acquires a lease, grants
a read permission, verifies read success, nor writes terminal checkpoints.
A durable owner must first authenticate the original checkpoint history.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from uuid import UUID

from phoenix_os.agent.contracts import AgentRunId, AgentStepId
from phoenix_os.agent.durable_contracts import (
    CheckpointEnvelope,
    CheckpointId,
    CheckpointNextOperation,
    DurableRunStatus,
    ExecutionAttempt,
)
from phoenix_os.agent.durable_recovery import validate_authoritative_checkpoint_history
from phoenix_os.agent.errors import AgentCodecError, AgentStateConflictError
from phoenix_os.control_plane.task_completion_requirement import (
    COMPLETION_METADATA_PREFIX,
    COMPLETION_SCHEMA_VERSION,
    CompletionRequirementMode,
    CompletionRequirementRejected,
)
from phoenix_os.integrated_agent.contracts import (
    IntegratedExecutionProfileGeneration,
    IntegratedExecutionProfileId,
    IntegratedTaskDigest,
    IntegratedTaskId,
)
from phoenix_os.integrated_agent.durable_projection import (
    decode_integrated_durable_projection,
)

_NAMES = (
    "version",
    "task_id",
    "task_digest",
    "run_id",
    "profile_id",
    "profile_generation",
    "mode",
    "path_sha256",
    "workspace_id",
    "workspace_generation",
    "checkout_root_identity",
)
_KEYS = frozenset(COMPLETION_METADATA_PREFIX + name for name in _NAMES)
_SHA = re.compile(r"sha256:[0-9a-f]{64}\Z")
_DECIMAL = re.compile(r"[1-9][0-9]*\Z")
_UNBOUND = "-"


@dataclass(frozen=True, slots=True)
class PersistedServerCompletionBinding:
    task_id: IntegratedTaskId
    task_digest: IntegratedTaskDigest
    run_id: AgentRunId
    profile_id: IntegratedExecutionProfileId
    profile_generation: IntegratedExecutionProfileGeneration
    mode: CompletionRequirementMode
    path_sha256: str | None
    workspace_id: UUID | None
    workspace_generation: int | None
    checkout_root_identity: str | None


def _fields(metadata: Mapping[str, str]) -> dict[str, str]:
    if not isinstance(metadata, Mapping):
        raise CompletionRequirementRejected("completion metadata is not a mapping")
    selected = {
        key: value
        for key, value in metadata.items()
        if isinstance(key, str) and key.startswith(COMPLETION_METADATA_PREFIX)
    }
    if frozenset(selected) != _KEYS or any(
        not isinstance(value, str) for value in selected.values()
    ):
        raise CompletionRequirementRejected("incomplete or unknown completion metadata")
    return selected


def _positive_int(value: str) -> int:
    if _DECIMAL.fullmatch(value) is None:
        raise CompletionRequirementRejected("noncanonical positive integer")
    parsed = int(value)
    if parsed > 2**63 - 1:
        raise CompletionRequirementRejected("integer outside supported bounds")
    return parsed


def _canonical_uuid(value: str) -> UUID:
    try:
        parsed = UUID(value)
    except (ValueError, TypeError, AttributeError) as exc:
        raise CompletionRequirementRejected("invalid persisted UUID") from exc
    if str(parsed) != value:
        raise CompletionRequirementRejected("noncanonical persisted UUID")
    return parsed


def require_server_completion_binding(
    history: tuple[CheckpointEnvelope, ...],
) -> PersistedServerCompletionBinding:
    """Decode immutable requirement from a fully authoritative history.

    A missing legacy root fails closed here. Do not install this strict
    extension on existing legacy coordinator paths without an approved
    version-gated migration policy.
    """
    if (
        not isinstance(history, tuple)
        or not history
        or any(not isinstance(item, CheckpointEnvelope) for item in history)
    ):
        raise CompletionRequirementRejected("invalid completion history")
    try:
        validate_authoritative_checkpoint_history(history[-1], history)
    except (AgentCodecError, AgentStateConflictError, TypeError, ValueError) as exc:
        raise CompletionRequirementRejected("invalid official durable history") from exc

    root = history[0]
    first = _fields(root.metadata.metadata)
    if first[COMPLETION_METADATA_PREFIX + "version"] != COMPLETION_SCHEMA_VERSION:
        raise CompletionRequirementRejected("unsupported completion version")

    root_projection = decode_integrated_durable_projection(root)
    if root_projection is None:
        raise CompletionRequirementRejected("missing official integrated root identity")

    for checkpoint in history:
        if _fields(checkpoint.metadata.metadata) != first:
            raise CompletionRequirementRejected("completion obligation changed in history")
        projection = decode_integrated_durable_projection(checkpoint)
        if projection is None or (
            projection.task_id != root_projection.task_id
            or projection.task_digest != root_projection.task_digest
            or projection.execution_profile_id != root_projection.execution_profile_id
            or projection.execution_profile_generation
            != root_projection.execution_profile_generation
        ):
            raise CompletionRequirementRejected("integrated task binding changed")

    try:
        task_id = IntegratedTaskId(_canonical_uuid(first[COMPLETION_METADATA_PREFIX + "task_id"]))
        run_id = AgentRunId(_canonical_uuid(first[COMPLETION_METADATA_PREFIX + "run_id"]))
        task_digest = IntegratedTaskDigest(first[COMPLETION_METADATA_PREFIX + "task_digest"])
        profile_id = IntegratedExecutionProfileId(first[COMPLETION_METADATA_PREFIX + "profile_id"])
        generation = IntegratedExecutionProfileGeneration(
            _positive_int(first[COMPLETION_METADATA_PREFIX + "profile_generation"])
        )
        mode = CompletionRequirementMode(first[COMPLETION_METADATA_PREFIX + "mode"])
    except (TypeError, ValueError) as exc:
        raise CompletionRequirementRejected("invalid typed completion fields") from exc
    if (
        task_id != root_projection.task_id
        or task_digest != root_projection.task_digest
        or run_id != root.agent_run_id
        or profile_id != root_projection.execution_profile_id
        or generation != root_projection.execution_profile_generation
    ):
        raise CompletionRequirementRejected("completion metadata contradicts official run")

    path = first[COMPLETION_METADATA_PREFIX + "path_sha256"]
    workspace = first[COMPLETION_METADATA_PREFIX + "workspace_id"]
    workspace_generation = first[COMPLETION_METADATA_PREFIX + "workspace_generation"]
    checkout_root = first[COMPLETION_METADATA_PREFIX + "checkout_root_identity"]
    if mode is CompletionRequirementMode.TOOL_FREE:
        if any(item != _UNBOUND for item in (path, workspace, workspace_generation, checkout_root)):
            raise CompletionRequirementRejected("tool-free mode contains read identifiers")
        return PersistedServerCompletionBinding(
            task_id,
            task_digest,
            run_id,
            profile_id,
            generation,
            mode,
            None,
            None,
            None,
            None,
        )
    if _SHA.fullmatch(path) is None or _SHA.fullmatch(checkout_root) is None:
        raise CompletionRequirementRejected("required read digest invalid")
    return PersistedServerCompletionBinding(
        task_id,
        task_digest,
        run_id,
        profile_id,
        generation,
        mode,
        path,
        _canonical_uuid(workspace),
        _positive_int(workspace_generation),
        checkout_root,
    )


class StrictServerCompletionHistoryValidator:
    """Opt-in auxiliary validator; never replaces official two validators."""

    def validate_history(
        self, current: CheckpointEnvelope, history: tuple[CheckpointEnvelope, ...]
    ) -> None:
        if not isinstance(current, CheckpointEnvelope) or not history or history[-1] != current:
            raise AgentCodecError("non-authoritative completion history")
        try:
            require_server_completion_binding(history)
        except (CompletionRequirementRejected, ValueError, TypeError) as exc:
            raise AgentCodecError("invalid versioned completion obligation") from exc


class StrictServerCompletionMetadataProjector:
    """Preserve existing explicit fields during one official durable append."""

    def project_metadata(
        self,
        current: CheckpointEnvelope,
        *,
        checkpoint_id: CheckpointId,
        status: DurableRunStatus,
        step_id: AgentStepId | None,
        next_operation: CheckpointNextOperation,
        active_attempt: ExecutionAttempt | None,
        metadata: Mapping[str, str],
    ) -> Mapping[str, str]:
        del checkpoint_id, status, step_id, next_operation, active_attempt
        if not isinstance(current, CheckpointEnvelope) or not isinstance(metadata, Mapping):
            raise AgentStateConflictError()
        try:
            if _fields(metadata) != _fields(current.metadata.metadata):
                raise AgentStateConflictError()
        except CompletionRequirementRejected as exc:
            raise AgentStateConflictError() from exc
        return dict(metadata)
