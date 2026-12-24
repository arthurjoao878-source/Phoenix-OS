"""Pure authorized read candidate comparison; no terminal writes."""

from __future__ import annotations

from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from dataclasses import replace
from typing import cast
from uuid import UUID

import pytest

from phoenix_os.agent.checkout_workspace import RegisteredDevelopmentCheckout
from phoenix_os.agent.contracts import AgentRunId, ToolId, ToolInvocationResult, ToolResultStatus
from phoenix_os.agent.durable_tool import DurableToolAttemptBinding
from phoenix_os.control_plane.task_completion_read_candidate import (
    CompletionReadCandidateRejected,
    match_successful_required_checkout_read,
)
from phoenix_os.control_plane.task_completion_requirement import (
    CompletionRequirementMode,
    ServerOwnedCompletionRequirement,
)
from phoenix_os.integrated_agent.contracts import (
    IntegratedExecutionProfileGeneration,
    IntegratedExecutionProfileId,
    IntegratedTaskId,
    IntegratedTaskRequest,
)
from test_rfc0039_checkout_durable_evidence import (
    RUN_ID,
    WORKSPACE_ID,
    _binding,
    _digest,
    _result,
)


@asynccontextmanager
async def fixture() -> AsyncIterator[
    tuple[DurableToolAttemptBinding, ToolInvocationResult, ServerOwnedCompletionRequirement]
]:
    store, binding = await _binding()
    task = IntegratedTaskRequest(
        task_id=IntegratedTaskId(UUID(int=676)),
        objective="read the authorized file",
    )
    checkout = RegisteredDevelopmentCheckout(
        workspace_id=WORKSPACE_ID,
        workspace_name="project",
        generation=7,
        root_identity=_digest(b"root"),
        read_prefixes=("src",),
    )
    requirement = ServerOwnedCompletionRequirement(
        task_id=task.task_id,
        task_digest=task.digest,
        run_id=RUN_ID,
        profile_id=IntegratedExecutionProfileId("research"),
        profile_generation=IntegratedExecutionProfileGeneration(1),
        mode=CompletionRequirementMode.HISTORICAL_READ,
        logical_path="src/readme.txt",
        checkout=checkout,
    )
    try:
        yield binding, _result(), requirement
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_01_verified_exact_read_matches_path_and_identity() -> None:
    async with fixture() as (binding, result, requirement):
        found = match_successful_required_checkout_read(
            requirement=requirement, binding=binding, result=result
        )
        assert found.run_id == RUN_ID
        assert found.workspace_id == WORKSPACE_ID
        assert found.workspace_generation == 7
        assert found.root_identity == _digest(b"root")
        assert found.content_digest == _digest(b"hello\n")
        assert found.path_sha256 == requirement.versioned_fields()["rfc0039.completion.path_sha256"]
        assert not found.authorizes_terminal


@pytest.mark.asyncio
async def test_02_different_requested_required_path_denied() -> None:
    async with fixture() as (binding, result, requirement):
        altered = replace(requirement, logical_path="src/another.txt")
        with pytest.raises(CompletionReadCandidateRejected):
            match_successful_required_checkout_read(
                requirement=altered, binding=binding, result=result
            )


@pytest.mark.asyncio
async def test_03_wrong_checkout_workspace_denied() -> None:
    async with fixture() as (binding, result, requirement):
        assert requirement.checkout is not None
        altered_checkout = replace(requirement.checkout, workspace_id=UUID(int=677))
        altered = replace(requirement, checkout=altered_checkout)
        with pytest.raises(CompletionReadCandidateRejected):
            match_successful_required_checkout_read(
                requirement=altered, binding=binding, result=result
            )


@pytest.mark.asyncio
async def test_04_wrong_checkout_registration_generation_denied() -> None:
    async with fixture() as (binding, result, requirement):
        assert requirement.checkout is not None
        altered = replace(requirement, checkout=replace(requirement.checkout, generation=8))
        with pytest.raises(CompletionReadCandidateRejected):
            match_successful_required_checkout_read(
                requirement=altered, binding=binding, result=result
            )


@pytest.mark.asyncio
async def test_05_wrong_root_identity_denied() -> None:
    async with fixture() as (binding, result, requirement):
        assert requirement.checkout is not None
        altered = replace(
            requirement,
            checkout=replace(requirement.checkout, root_identity="sha256:" + ("f" * 64)),
        )
        with pytest.raises(CompletionReadCandidateRejected):
            match_successful_required_checkout_read(
                requirement=altered, binding=binding, result=result
            )


@pytest.mark.asyncio
async def test_06_wrong_run_identity_denied() -> None:
    async with fixture() as (binding, result, requirement):
        altered = replace(requirement, run_id=AgentRunId(UUID(int=678)))
        with pytest.raises(CompletionReadCandidateRejected):
            match_successful_required_checkout_read(
                requirement=altered, binding=binding, result=result
            )


@pytest.mark.asyncio
async def test_07_explicit_tool_free_mode_does_not_accept_read_witness() -> None:
    async with fixture() as (binding, result, requirement):
        altered = replace(
            requirement,
            mode=CompletionRequirementMode.TOOL_FREE,
            logical_path=None,
            checkout=None,
        )
        with pytest.raises(CompletionReadCandidateRejected):
            match_successful_required_checkout_read(
                requirement=altered, binding=binding, result=result
            )


@pytest.mark.asyncio
async def test_08_failed_result_does_not_become_candidate() -> None:
    async with fixture() as (binding, result, requirement):
        failed = replace(
            result,
            status=ToolResultStatus.FAILED,
            output=None,
            error_code="tool_failed",
        )
        with pytest.raises(CompletionReadCandidateRejected):
            match_successful_required_checkout_read(
                requirement=requirement, binding=binding, result=failed
            )


@pytest.mark.asyncio
async def test_09_wrong_tool_result_id_denied() -> None:
    async with fixture() as (binding, result, requirement):
        changed = replace(result, tool_id=ToolId("fake-read"))
        with pytest.raises(CompletionReadCandidateRejected):
            match_successful_required_checkout_read(
                requirement=requirement, binding=binding, result=changed
            )


@pytest.mark.asyncio
async def test_10_tampered_content_digest_denied_by_official_factory() -> None:
    async with fixture() as (binding, result, requirement):
        assert result.output is not None
        payload = dict(result.output)
        snapshot_value = payload["snapshot"]
        assert isinstance(snapshot_value, Mapping)
        snapshot = dict(snapshot_value)
        snapshot["content_digest"] = _digest(b"different")
        payload["snapshot"] = snapshot
        tampered = replace(result, output=payload)
        with pytest.raises(CompletionReadCandidateRejected):
            match_successful_required_checkout_read(
                requirement=requirement, binding=binding, result=tampered
            )


@pytest.mark.asyncio
async def test_11_tampered_snapshot_logical_path_denied() -> None:
    async with fixture() as (binding, result, requirement):
        assert result.output is not None
        payload = dict(result.output)
        snapshot_value = payload["snapshot"]
        assert isinstance(snapshot_value, Mapping)
        snapshot = dict(snapshot_value)
        snapshot["logical_path"] = "src/different.txt"
        payload["snapshot"] = snapshot
        tampered = replace(result, output=payload)
        with pytest.raises(CompletionReadCandidateRejected):
            match_successful_required_checkout_read(
                requirement=requirement, binding=binding, result=tampered
            )


@pytest.mark.asyncio
async def test_12_candidate_does_not_mutate_original_result() -> None:
    async with fixture() as (binding, result, requirement):
        assert result.output is not None
        original = dict(result.output)
        _candidate = match_successful_required_checkout_read(
            requirement=requirement, binding=binding, result=result
        )
        assert dict(result.output) == original


@pytest.mark.asyncio
async def test_13_malformed_requirement_is_rejected() -> None:
    async with fixture() as (binding, result, _requirement):
        with pytest.raises(CompletionReadCandidateRejected):
            match_successful_required_checkout_read(
                requirement=cast(ServerOwnedCompletionRequirement, object()),
                binding=binding,
                result=result,
            )
