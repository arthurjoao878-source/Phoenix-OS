"""Original root owner single-create opt-in seam, no live activation."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import replace
from typing import cast
from uuid import UUID

import pytest

from phoenix_os.agent.checkout_workspace import RegisteredDevelopmentCheckout
from phoenix_os.agent.durable_codec import seal_checkpoint_envelope
from phoenix_os.agent.durable_contracts import CheckpointDigest, CheckpointEnvelope, CheckpointId
from phoenix_os.agent.durable_memory import InMemoryDurableRunStore
from phoenix_os.agent.errors import AgentStateConflictError
from phoenix_os.control_plane.task_completion_requirement import (
    CompletionRequirementMode,
    ServerOwnedCompletionRequirement,
)
from phoenix_os.control_plane.task_completion_root import (
    seal_server_owned_completion_root,
)
from phoenix_os.integrated_agent.admission import (
    IntegratedAgentAdmissionLease,
    IntegratedAgentRunBinding,
)
from phoenix_os.integrated_agent.contracts import IntegratedDataProvenance
from phoenix_os.integrated_agent.durable_root import (
    create_integrated_durable_root,
    project_integrated_durable_root,
)
from phoenix_os.integrated_agent.errors import IntegratedAgentValidationError
from test_integrated_agent_durable_root import _live_binding, _root


@asynccontextmanager
async def setup() -> AsyncIterator[
    tuple[
        InMemoryDurableRunStore,
        IntegratedAgentAdmissionLease,
        IntegratedDataProvenance,
        ServerOwnedCompletionRequirement,
    ]
]:
    _profile, _task, lease, provenance = await _live_binding()
    store = InMemoryDurableRunStore()
    registration = RegisteredDevelopmentCheckout(
        workspace_id=UUID(int=673),
        workspace_name="project",
        generation=1,
        root_identity="sha256:" + "c" * 64,
        read_prefixes=("src",),
    )
    requirement = ServerOwnedCompletionRequirement(
        task_id=lease.binding.task_id,
        task_digest=lease.binding.task_digest,
        run_id=lease.binding.run_id,
        profile_id=lease.binding.profile_id,
        profile_generation=lease.binding.profile_generation,
        mode=CompletionRequirementMode.HISTORICAL_READ,
        logical_path="src/approved.py",
        checkout=registration,
    )
    try:
        yield store, lease, provenance, requirement
    finally:
        await lease.release()


def approved_seal(
    requirement: ServerOwnedCompletionRequirement,
) -> Callable[[CheckpointEnvelope, IntegratedAgentRunBinding], CheckpointEnvelope]:
    return lambda root, binding: seal_server_owned_completion_root(root, binding, requirement)


@pytest.mark.asyncio
async def test_01_legacy_without_sealer_still_creates_original_root() -> None:
    async with setup() as (store, lease, provenance, _requirement):
        root = _root(lease.request)
        created = await create_integrated_durable_root(
            store, root, lease.binding, provenance=provenance
        )
        expected = project_integrated_durable_root(root, lease.binding, provenance=provenance)
        assert created == expected
        assert await store.list_history(created.durable_run_id, limit=1) == (created,)


@pytest.mark.asyncio
async def test_02_optin_requirement_is_sealed_before_single_store_create() -> None:
    async with setup() as (store, lease, provenance, requirement):
        created = await create_integrated_durable_root(
            store,
            _root(lease.request),
            lease.binding,
            provenance=provenance,
            trusted_root_sealer=approved_seal(requirement),
        )
        history = await store.list_history(created.durable_run_id, limit=1)
        assert history == (created,)
        assert created.metadata.metadata["rfc0039.completion.mode"] == "historical_read"
        assert created.sequence.value == 1


@pytest.mark.asyncio
async def test_03_root_extension_is_called_once_with_official_binding() -> None:
    async with setup() as (store, lease, provenance, requirement):
        calls: list[tuple[CheckpointEnvelope, IntegratedAgentRunBinding]] = []

        def on_root(
            projected: CheckpointEnvelope, binding: IntegratedAgentRunBinding
        ) -> CheckpointEnvelope:
            calls.append((projected, binding))
            return seal_server_owned_completion_root(projected, binding, requirement)

        created = await create_integrated_durable_root(
            store,
            _root(lease.request),
            lease.binding,
            provenance=provenance,
            trusted_root_sealer=on_root,
        )
        assert len(calls) == 1
        assert calls[0][1] is lease.binding
        assert created.metadata.metadata["rfc0039.completion.version"] == "1"


@pytest.mark.asyncio
async def test_04_bad_return_type_does_not_create_store_root() -> None:
    async with setup() as (store, lease, provenance, _requirement):
        with pytest.raises(IntegratedAgentValidationError):
            await create_integrated_durable_root(
                store,
                _root(lease.request),
                lease.binding,
                provenance=provenance,
                trusted_root_sealer=lambda _root, _binding: cast(CheckpointEnvelope, None),
            )
        assert await store.get_current(_root(lease.request).durable_run_id) is None


@pytest.mark.asyncio
async def test_05_bad_checksum_rejected_before_store_create() -> None:
    async with setup() as (store, lease, provenance, requirement):

        def bad(
            projected: CheckpointEnvelope, binding: IntegratedAgentRunBinding
        ) -> CheckpointEnvelope:
            valid = seal_server_owned_completion_root(projected, binding, requirement)
            return replace(valid, digest=CheckpointDigest("0" * 64))

        with pytest.raises(IntegratedAgentValidationError):
            await create_integrated_durable_root(
                store,
                _root(lease.request),
                lease.binding,
                provenance=provenance,
                trusted_root_sealer=bad,
            )
        assert await store.get_current(_root(lease.request).durable_run_id) is None


@pytest.mark.asyncio
async def test_06_unrelated_metadata_rejected_before_create() -> None:
    async with setup() as (store, lease, provenance, requirement):

        def bad(
            projected: CheckpointEnvelope, binding: IntegratedAgentRunBinding
        ) -> CheckpointEnvelope:
            valid = seal_server_owned_completion_root(projected, binding, requirement)
            changed = dict(valid.metadata.metadata)
            changed["tenant"] = "intruder"
            return seal_checkpoint_envelope(
                replace(valid, metadata=replace(valid.metadata, metadata=changed))
            )

        with pytest.raises(IntegratedAgentValidationError):
            await create_integrated_durable_root(
                store,
                _root(lease.request),
                lease.binding,
                provenance=provenance,
                trusted_root_sealer=bad,
            )
        assert await store.get_current(_root(lease.request).durable_run_id) is None


@pytest.mark.asyncio
async def test_07_official_checkpoint_identity_change_rejected_before_create() -> None:
    async with setup() as (store, lease, provenance, requirement):

        def bad(
            projected: CheckpointEnvelope, binding: IntegratedAgentRunBinding
        ) -> CheckpointEnvelope:
            valid = seal_server_owned_completion_root(projected, binding, requirement)
            return seal_checkpoint_envelope(replace(valid, checkpoint_id=CheckpointId()))

        with pytest.raises(IntegratedAgentValidationError):
            await create_integrated_durable_root(
                store,
                _root(lease.request),
                lease.binding,
                provenance=provenance,
                trusted_root_sealer=bad,
            )
        assert await store.get_current(_root(lease.request).durable_run_id) is None


@pytest.mark.asyncio
async def test_08_no_completion_extension_is_rejected() -> None:
    async with setup() as (store, lease, provenance, _requirement):
        with pytest.raises(IntegratedAgentValidationError):
            await create_integrated_durable_root(
                store,
                _root(lease.request),
                lease.binding,
                provenance=provenance,
                trusted_root_sealer=lambda projected, _binding: projected,
            )
        assert await store.get_current(_root(lease.request).durable_run_id) is None


@pytest.mark.asyncio
async def test_09_noncallable_root_sealer_rejected_before_create() -> None:
    async with setup() as (store, lease, provenance, _requirement):
        with pytest.raises(TypeError):
            await create_integrated_durable_root(
                store,
                _root(lease.request),
                lease.binding,
                provenance=provenance,
                trusted_root_sealer=cast(
                    Callable[[CheckpointEnvelope, IntegratedAgentRunBinding], CheckpointEnvelope],
                    "not-a-callable",
                ),
            )
        assert await store.get_current(_root(lease.request).durable_run_id) is None


@pytest.mark.asyncio
async def test_10_duplicate_same_run_creation_rejected_by_official_store() -> None:
    async with setup() as (store, lease, provenance, requirement):
        root = _root(lease.request)
        await create_integrated_durable_root(
            store,
            root,
            lease.binding,
            provenance=provenance,
            trusted_root_sealer=approved_seal(requirement),
        )
        with pytest.raises(AgentStateConflictError):
            await create_integrated_durable_root(
                store,
                root,
                lease.binding,
                provenance=provenance,
                trusted_root_sealer=approved_seal(requirement),
            )
