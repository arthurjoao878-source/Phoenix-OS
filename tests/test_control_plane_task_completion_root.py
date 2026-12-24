"""Pure, opt-in sequence-one root sealing; no runtime activation."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import replace
from typing import cast
from uuid import UUID

import pytest

from phoenix_os.agent.checkout_workspace import RegisteredDevelopmentCheckout
from phoenix_os.agent.contracts import AgentRunId
from phoenix_os.agent.durable_codec import (
    checkpoint_envelope_digest,
    seal_checkpoint_envelope,
)
from phoenix_os.agent.durable_contracts import (
    CheckpointDigest,
    CheckpointEnvelope,
    CheckpointSequence,
    DurableRunVersion,
)
from phoenix_os.control_plane.task_completion_requirement import (
    COMPLETION_METADATA_PREFIX,
    CompletionRequirementMode,
    CompletionRequirementRejected,
    ServerOwnedCompletionRequirement,
)
from phoenix_os.control_plane.task_completion_root import (
    seal_server_owned_completion_root,
)
from phoenix_os.integrated_agent.admission import (
    IntegratedAgentAdmissionLease,
    IntegratedAgentRunBinding,
)
from phoenix_os.integrated_agent.durable_projection import (
    decode_integrated_durable_projection,
)
from phoenix_os.integrated_agent.durable_recovery import (
    IntegratedDurableRecoveryHistoryValidator,
)
from phoenix_os.integrated_agent.durable_root import (
    project_integrated_durable_root,
)
from test_integrated_agent_durable_root import _live_binding, _root


@asynccontextmanager
async def prepared(
    *, mode: CompletionRequirementMode = CompletionRequirementMode.HISTORICAL_READ
) -> AsyncIterator[
    tuple[
        CheckpointEnvelope,
        IntegratedAgentRunBinding,
        ServerOwnedCompletionRequirement,
        IntegratedAgentAdmissionLease,
    ]
]:
    _profile, _task, lease, provenance = await _live_binding()
    projected = project_integrated_durable_root(
        _root(lease.request), lease.binding, provenance=provenance
    )
    registration = RegisteredDevelopmentCheckout(
        workspace_id=UUID(int=671),
        workspace_name="project",
        generation=1,
        root_identity="sha256:" + ("b" * 64),
        read_prefixes=("src",),
    )
    requirement = ServerOwnedCompletionRequirement(
        task_id=lease.binding.task_id,
        task_digest=lease.binding.task_digest,
        run_id=lease.binding.run_id,
        profile_id=lease.binding.profile_id,
        profile_generation=lease.binding.profile_generation,
        mode=mode,
        logical_path="src/approved.py"
        if mode is CompletionRequirementMode.HISTORICAL_READ
        else None,
        checkout=registration if mode is CompletionRequirementMode.HISTORICAL_READ else None,
    )
    try:
        yield projected, lease.binding, requirement, lease
    finally:
        await lease.release()


@pytest.mark.asyncio
async def test_01_explicit_historical_read_seals_only_sequence_one() -> None:
    async with prepared() as (projected, binding, requirement, _lease):
        sealed = seal_server_owned_completion_root(projected, binding, requirement)
        assert sealed.sequence == CheckpointSequence(1)
        assert sealed.run_version == DurableRunVersion(1)
        assert sealed.digest == checkpoint_envelope_digest(sealed)
        assert sealed.digest != projected.digest


@pytest.mark.asyncio
async def test_02_original_integrated_projection_preserved() -> None:
    async with prepared() as (projected, binding, requirement, _lease):
        sealed = seal_server_owned_completion_root(projected, binding, requirement)
        assert decode_integrated_durable_projection(sealed) == decode_integrated_durable_projection(
            projected
        )


@pytest.mark.asyncio
async def test_03_legacy_projected_root_is_not_modified() -> None:
    async with prepared() as (projected, binding, requirement, _lease):
        before = dict(projected.metadata.metadata)
        seal_server_owned_completion_root(projected, binding, requirement)
        assert dict(projected.metadata.metadata) == before
        assert not any(key.startswith(COMPLETION_METADATA_PREFIX) for key in before)


@pytest.mark.asyncio
async def test_04_exact_versioned_fields_attached() -> None:
    async with prepared() as (projected, binding, requirement, _lease):
        sealed = seal_server_owned_completion_root(projected, binding, requirement)
        for key, value in requirement.versioned_fields().items():
            assert sealed.metadata.metadata[key] == value
        assert sealed.metadata.metadata["tenant"] == "demo"


@pytest.mark.asyncio
async def test_05_official_recovery_validator_accepts_root() -> None:
    async with prepared() as (projected, binding, requirement, _lease):
        sealed = seal_server_owned_completion_root(projected, binding, requirement)
        IntegratedDurableRecoveryHistoryValidator().validate_history(sealed, (sealed,))


@pytest.mark.asyncio
async def test_06_explicit_tool_free_is_not_legacy() -> None:
    async with prepared(mode=CompletionRequirementMode.TOOL_FREE) as (
        projected,
        binding,
        requirement,
        _lease,
    ):
        sealed = seal_server_owned_completion_root(projected, binding, requirement)
        assert sealed.metadata.metadata[COMPLETION_METADATA_PREFIX + "mode"] == "tool_free"
        assert sealed.metadata.metadata[COMPLETION_METADATA_PREFIX + "path_sha256"] == "-"


@pytest.mark.asyncio
async def test_07_duplicate_seal_rejected() -> None:
    async with prepared() as (projected, binding, requirement, _lease):
        sealed = seal_server_owned_completion_root(projected, binding, requirement)
        with pytest.raises(CompletionRequirementRejected):
            seal_server_owned_completion_root(sealed, binding, requirement)


@pytest.mark.asyncio
async def test_08_mismatched_run_id_rejected() -> None:
    async with prepared() as (projected, binding, requirement, _lease):
        wrong = replace(requirement, run_id=AgentRunId(UUID(int=7777)))
        with pytest.raises(CompletionRequirementRejected):
            seal_server_owned_completion_root(projected, binding, wrong)


@pytest.mark.asyncio
async def test_09_mismatched_task_digest_rejected() -> None:
    async with prepared() as (projected, binding, requirement, _lease):
        from phoenix_os.integrated_agent.contracts import IntegratedTaskRequest

        other_task = IntegratedTaskRequest(
            task_id=requirement.task_id, objective="different objective"
        )
        wrong = replace(requirement, task_digest=other_task.digest)
        with pytest.raises(CompletionRequirementRejected):
            seal_server_owned_completion_root(projected, binding, wrong)


@pytest.mark.asyncio
async def test_10_unprojected_original_root_rejected() -> None:
    async with prepared() as (_projected, binding, requirement, lease):
        with pytest.raises(CompletionRequirementRejected):
            seal_server_owned_completion_root(_root(lease.request), binding, requirement)


@pytest.mark.asyncio
async def test_11_unsealed_digest_rejected() -> None:
    async with prepared() as (projected, binding, requirement, _lease):
        invalid = replace(projected, digest=CheckpointDigest("0" * 64))
        with pytest.raises(CompletionRequirementRejected):
            seal_server_owned_completion_root(invalid, binding, requirement)


@pytest.mark.asyncio
async def test_12_later_checkpoint_rejected() -> None:
    async with prepared() as (projected, binding, requirement, _lease):
        later = seal_checkpoint_envelope(
            replace(
                projected,
                sequence=CheckpointSequence(2),
                run_version=DurableRunVersion(2),
                previous_digest=projected.digest,
            )
        )
        with pytest.raises(CompletionRequirementRejected):
            seal_server_owned_completion_root(later, binding, requirement)


@pytest.mark.asyncio
async def test_13_preexisting_extension_namespace_rejected() -> None:
    async with prepared() as (projected, binding, requirement, _lease):
        values = dict(projected.metadata.metadata)
        values[COMPLETION_METADATA_PREFIX + "extra"] = "unexpected"
        altered = seal_checkpoint_envelope(
            replace(projected, metadata=replace(projected.metadata, metadata=values))
        )
        with pytest.raises(CompletionRequirementRejected):
            seal_server_owned_completion_root(altered, binding, requirement)


@pytest.mark.asyncio
async def test_14_missing_typed_requirement_rejected() -> None:
    async with prepared() as (projected, binding, _requirement, _lease):
        with pytest.raises(CompletionRequirementRejected):
            seal_server_owned_completion_root(
                projected, binding, cast(ServerOwnedCompletionRequirement, None)
            )


@pytest.mark.asyncio
async def test_15_mismatched_official_projection_identity_rejected() -> None:
    async with prepared() as (projected, binding, requirement, _lease):
        values = dict(projected.metadata.metadata)
        values["rfc0036.task_digest"] = "sha256:" + ("f" * 64)
        altered = seal_checkpoint_envelope(
            replace(projected, metadata=replace(projected.metadata, metadata=values))
        )
        with pytest.raises(CompletionRequirementRejected):
            seal_server_owned_completion_root(altered, binding, requirement)


@pytest.mark.asyncio
async def test_16_root_sealing_never_grants_terminal_status() -> None:
    async with prepared() as (projected, binding, requirement, _lease):
        sealed = seal_server_owned_completion_root(projected, binding, requirement)
        assert not sealed.status.terminal
