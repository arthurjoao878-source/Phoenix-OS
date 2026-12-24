"""New strict versioned completion-history tests, no terminal execution."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from datetime import timedelta

import pytest

from phoenix_os.agent.durable_codec import seal_checkpoint_envelope
from phoenix_os.agent.durable_contracts import (
    CheckpointEnvelope,
    CheckpointId,
    CheckpointNextOperation,
    CheckpointSequence,
    DurableRunStatus,
    DurableRunVersion,
)
from phoenix_os.agent.durable_metadata import (
    DurableCheckpointHistoryValidator,
    DurableCheckpointMetadataProjector,
)
from phoenix_os.agent.errors import AgentCodecError, AgentStateConflictError
from phoenix_os.control_plane.task_completion_history import (
    StrictServerCompletionHistoryValidator,
    StrictServerCompletionMetadataProjector,
    require_server_completion_binding,
)
from phoenix_os.control_plane.task_completion_requirement import (
    COMPLETION_METADATA_PREFIX,
    CompletionRequirementMode,
    CompletionRequirementRejected,
)
from phoenix_os.control_plane.task_completion_root import (
    seal_server_owned_completion_root,
)
from test_control_plane_task_completion_root import prepared


def _change_fields(
    root: CheckpointEnvelope, updates: Mapping[str, str | None]
) -> CheckpointEnvelope:
    values = dict(root.metadata.metadata)
    for key, value in updates.items():
        if value is None:
            values.pop(key, None)
        else:
            values[key] = value
    return seal_checkpoint_envelope(replace(root, metadata=replace(root.metadata, metadata=values)))


def _next(
    root: CheckpointEnvelope, updates: Mapping[str, str | None] | None = None
) -> CheckpointEnvelope:
    candidate = seal_checkpoint_envelope(
        replace(
            root,
            checkpoint_id=CheckpointId(),
            sequence=CheckpointSequence(2),
            run_version=DurableRunVersion(2),
            previous_digest=root.digest,
            created_at=root.created_at + timedelta(seconds=1),
        )
    )
    return candidate if updates is None else _change_fields(candidate, updates)


def _project(
    root: CheckpointEnvelope, metadata: Mapping[str, str] | None = None
) -> Mapping[str, str]:
    return StrictServerCompletionMetadataProjector().project_metadata(
        root,
        checkpoint_id=CheckpointId(),
        status=DurableRunStatus.ACTIVE,
        step_id=root.step_id,
        next_operation=CheckpointNextOperation.MODEL_TURN,
        active_attempt=None,
        metadata=root.metadata.metadata if metadata is None else metadata,
    )


@pytest.mark.asyncio
async def test_01_versioned_required_read_root_parses_strictly() -> None:
    async with prepared() as (root, binding, requirement, _lease):
        sealed = seal_server_owned_completion_root(root, binding, requirement)
        result = require_server_completion_binding((sealed,))
        assert result.mode is CompletionRequirementMode.HISTORICAL_READ
        assert result.task_id == binding.task_id
        assert result.run_id == binding.run_id
        assert result.workspace_generation == 1
        assert result.path_sha256 is not None
        assert result.checkout_root_identity is not None


@pytest.mark.asyncio
async def test_02_root_and_nonterminal_successor_accepted() -> None:
    async with prepared() as (root, binding, requirement, _lease):
        sealed = seal_server_owned_completion_root(root, binding, requirement)
        history = (sealed, _next(sealed))
        result = require_server_completion_binding(history)
        assert result.task_digest == binding.task_digest
        StrictServerCompletionHistoryValidator().validate_history(history[-1], history)


@pytest.mark.asyncio
async def test_03_explicit_tool_free_is_distinct_from_legacy() -> None:
    async with prepared(mode=CompletionRequirementMode.TOOL_FREE) as (
        root,
        binding,
        requirement,
        _lease,
    ):
        sealed = seal_server_owned_completion_root(root, binding, requirement)
        result = require_server_completion_binding((sealed,))
        assert result.mode is CompletionRequirementMode.TOOL_FREE
        assert result.workspace_id is None
        assert result.path_sha256 is None


@pytest.mark.asyncio
async def test_04_legacy_without_version_denied_by_strict_optin() -> None:
    async with prepared() as (root, _binding, _requirement, _lease):
        with pytest.raises(CompletionRequirementRejected):
            require_server_completion_binding((root,))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "updates",
    [
        {COMPLETION_METADATA_PREFIX + "version": "2"},
        {COMPLETION_METADATA_PREFIX + "mode": "unknown"},
        {COMPLETION_METADATA_PREFIX + "mode": None},
        {COMPLETION_METADATA_PREFIX + "surprise": "yes"},
        {COMPLETION_METADATA_PREFIX + "workspace_generation": "0"},
        {COMPLETION_METADATA_PREFIX + "workspace_id": "not-a-uuid"},
        {COMPLETION_METADATA_PREFIX + "path_sha256": "sha256:broken"},
        {COMPLETION_METADATA_PREFIX + "task_id": "00000000-0000-0000-0000-000000000000"},
    ],
)
async def test_05_corrupt_root_metadata_rejected(updates: Mapping[str, str | None]) -> None:
    async with prepared() as (root, binding, requirement, _lease):
        sealed = seal_server_owned_completion_root(root, binding, requirement)
        with pytest.raises(CompletionRequirementRejected):
            require_server_completion_binding((_change_fields(sealed, updates),))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "updates",
    [
        {COMPLETION_METADATA_PREFIX + "version": "33"},
        {COMPLETION_METADATA_PREFIX + "mode": "tool_free"},
        {COMPLETION_METADATA_PREFIX + "mode": None},
        {COMPLETION_METADATA_PREFIX + "extra": "x"},
    ],
)
async def test_06_later_metadata_mutation_rejected(updates: Mapping[str, str | None]) -> None:
    async with prepared() as (root, binding, requirement, _lease):
        sealed = seal_server_owned_completion_root(root, binding, requirement)
        with pytest.raises(CompletionRequirementRejected):
            require_server_completion_binding((sealed, _next(sealed, updates)))


@pytest.mark.asyncio
async def test_07_truncated_root_history_rejected() -> None:
    async with prepared() as (root, binding, requirement, _lease):
        sealed = seal_server_owned_completion_root(root, binding, requirement)
        with pytest.raises(CompletionRequirementRejected):
            require_server_completion_binding((_next(sealed),))


@pytest.mark.asyncio
async def test_08_non_authoritative_current_history_rejected() -> None:
    async with prepared() as (root, binding, requirement, _lease):
        sealed = seal_server_owned_completion_root(root, binding, requirement)
        later = _next(sealed)
        with pytest.raises(AgentCodecError):
            StrictServerCompletionHistoryValidator().validate_history(sealed, (sealed, later))


@pytest.mark.asyncio
async def test_09_projector_preserves_fields_on_nonterminal_proposal() -> None:
    async with prepared() as (root, binding, requirement, _lease):
        sealed = seal_server_owned_completion_root(root, binding, requirement)
        projected = _project(sealed)
        assert dict(projected) == dict(sealed.metadata.metadata)


@pytest.mark.asyncio
async def test_10_projector_rejects_changed_mode() -> None:
    async with prepared() as (root, binding, requirement, _lease):
        sealed = seal_server_owned_completion_root(root, binding, requirement)
        values = dict(sealed.metadata.metadata)
        values[COMPLETION_METADATA_PREFIX + "mode"] = "tool_free"
        with pytest.raises(AgentStateConflictError):
            _project(sealed, values)


@pytest.mark.asyncio
async def test_11_projector_rejects_late_unknown_field() -> None:
    async with prepared() as (root, binding, requirement, _lease):
        sealed = seal_server_owned_completion_root(root, binding, requirement)
        values = dict(sealed.metadata.metadata)
        values[COMPLETION_METADATA_PREFIX + "unknown"] = "bad"
        with pytest.raises(AgentStateConflictError):
            _project(sealed, values)


@pytest.mark.asyncio
async def test_12_projector_rejects_legacy_absence() -> None:
    async with prepared() as (root, _binding, _requirement, _lease):
        with pytest.raises(AgentStateConflictError):
            _project(root)


def test_13_validators_implement_official_protocols() -> None:
    assert isinstance(StrictServerCompletionHistoryValidator(), DurableCheckpointHistoryValidator)
    assert isinstance(StrictServerCompletionMetadataProjector(), DurableCheckpointMetadataProjector)


@pytest.mark.asyncio
async def test_14_read_metadata_fields_are_immutable_snapshot() -> None:
    async with prepared() as (root, binding, requirement, _lease):
        sealed = seal_server_owned_completion_root(root, binding, requirement)
        binding1 = require_server_completion_binding((sealed,))
        binding2 = require_server_completion_binding((sealed, _next(sealed)))
        assert binding1 == binding2
        assert not sealed.status.terminal
