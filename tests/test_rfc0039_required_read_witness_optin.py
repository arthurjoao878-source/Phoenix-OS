"""Official read projector opt-in path witness; legacy unchanged."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from uuid import UUID

import pytest

from phoenix_os.agent.checkout_durable_evidence import (
    CheckoutReadDurableResultMetadataProjectorFactory,
)
from phoenix_os.agent.checkout_required_read_witness import (
    WITNESS_KEYS,
    WITNESS_PREFIX,
    RequiredCheckoutReadWitnessPolicy,
    witness_fields,
)
from phoenix_os.agent.contracts import (
    AgentRunId,
    ToolCallId,
    ToolInvocationResult,
    ToolResultStatus,
)
from phoenix_os.agent.durable_codec import seal_checkpoint_envelope
from phoenix_os.agent.durable_contracts import (
    CheckpointEnvelope,
    CheckpointId,
    CheckpointNextOperation,
    CheckpointSequence,
    DurableRunStatus,
    DurableRunVersion,
    ExecutionAttempt,
)
from phoenix_os.agent.durable_tool import DurableToolAttemptBinding
from phoenix_os.agent.errors import AgentStateConflictError
from phoenix_os.control_plane.task_completion_requirement import ServerOwnedCompletionRequirement
from test_control_plane_completion_read_candidate import fixture
from test_rfc0039_checkout_durable_evidence import _succeeded_attempt


def _policy(requirement: ServerOwnedCompletionRequirement) -> RequiredCheckoutReadWitnessPolicy:
    assert requirement.logical_path is not None
    assert requirement.checkout is not None
    return RequiredCheckoutReadWitnessPolicy(
        run_id=requirement.run_id,
        logical_path=requirement.logical_path,
        workspace_id=requirement.checkout.workspace_id,
        registration_generation=requirement.checkout.generation,
        root_identity=requirement.checkout.root_identity,
    )


def _root_with_intent(
    binding: DurableToolAttemptBinding, requirement: ServerOwnedCompletionRequirement
) -> CheckpointEnvelope:
    root = binding.checkpoint
    return seal_checkpoint_envelope(
        replace(
            root,
            metadata=replace(
                root.metadata,
                metadata={**root.metadata.metadata, **requirement.versioned_fields()},
            ),
        )
    )


def _project(
    root: CheckpointEnvelope,
    binding: DurableToolAttemptBinding,
    result: ToolInvocationResult,
    policy: RequiredCheckoutReadWitnessPolicy | None = None,
    proposed: Mapping[str, str] | None = None,
    attempt: ExecutionAttempt | None = None,
) -> dict[str, str]:
    projector = CheckoutReadDurableResultMetadataProjectorFactory(
        required_read_policy=policy
    ).create_projector(binding, result)
    assert projector is not None
    return dict(
        projector.project_metadata(
            root,
            checkpoint_id=CheckpointId(),
            status=DurableRunStatus.ACTIVE,
            step_id=binding.invocation.step_id,
            next_operation=CheckpointNextOperation.VALIDATE_RESULT,
            active_attempt=_succeeded_attempt() if attempt is None else attempt,
            metadata=root.metadata.metadata if proposed is None else proposed,
        )
    )


def _later_root(root: CheckpointEnvelope, metadata: Mapping[str, str]) -> CheckpointEnvelope:
    return seal_checkpoint_envelope(
        replace(
            root,
            checkpoint_id=CheckpointId(),
            sequence=CheckpointSequence(2),
            run_version=DurableRunVersion(2),
            previous_digest=root.digest,
            metadata=replace(root.metadata, metadata=metadata),
        )
    )


def _second_read(
    binding: DurableToolAttemptBinding,
    result: ToolInvocationResult,
    logical_path: str = "src/another.txt",
) -> tuple[DurableToolAttemptBinding, ToolInvocationResult, ExecutionAttempt]:
    new_id = ToolCallId(UUID(int=679))
    invocation = replace(
        binding.invocation,
        call_id=new_id,
        arguments={"logical_path": logical_path},
    )
    new_binding = replace(binding, invocation=invocation)
    assert result.output is not None
    outer = dict(result.output)
    snapshot_value = outer["snapshot"]
    assert isinstance(snapshot_value, Mapping)
    snapshot = dict(snapshot_value)
    snapshot["logical_path"] = logical_path
    outer["snapshot"] = snapshot
    return (
        new_binding,
        replace(result, call_id=new_id, output=outer),
        replace(_succeeded_attempt(), tool_call_id=new_id),
    )


@pytest.mark.asyncio
async def test_01_legacy_factory_keeps_eight_original_read_keys() -> None:
    async with fixture() as (binding, result, requirement):
        root = _root_with_intent(binding, requirement)
        got = _project(root, binding, result)
        assert not witness_fields(got)
        assert len([k for k in got if k.startswith("rfc0039.checkout.read.")]) == 8


@pytest.mark.asyncio
async def test_02_optin_verified_exact_read_generates_complete_witness() -> None:
    async with fixture() as (binding, result, requirement):
        root = _root_with_intent(binding, requirement)
        got = _project(root, binding, result, _policy(requirement))
        assert set(witness_fields(got)) == WITNESS_KEYS
        assert got[WITNESS_PREFIX + "version"] == "1"
        assert got[WITNESS_PREFIX + "read_count_at_capture"] == "1"
        assert (
            got[WITNESS_PREFIX + "path_sha256"]
            == requirement.versioned_fields()["rfc0039.completion.path_sha256"]
        )
        assert "src/readme.txt" not in str(got)


@pytest.mark.asyncio
async def test_03_unrelated_successful_read_does_not_generate_witness() -> None:
    async with fixture() as (binding, result, requirement):
        root = _root_with_intent(binding, requirement)
        other_binding, other_result, other_attempt = _second_read(binding, result)
        got = _project(
            root,
            other_binding,
            other_result,
            _policy(requirement),
            attempt=other_attempt,
        )
        assert got["rfc0039.checkout.read.count"] == "1"
        assert witness_fields(got) == {}


@pytest.mark.asyncio
async def test_04_unrelated_read_after_match_keeps_sticky_witness() -> None:
    async with fixture() as (binding, result, requirement):
        root = _root_with_intent(binding, requirement)
        first = _project(root, binding, result, _policy(requirement))
        latter = _later_root(root, first)
        other_binding, other_result, other_attempt = _second_read(binding, result)
        final = _project(
            latter,
            other_binding,
            other_result,
            _policy(requirement),
            attempt=other_attempt,
        )
        assert witness_fields(first) == witness_fields(final)
        assert final["rfc0039.checkout.read.count"] == "2"
        assert final[WITNESS_PREFIX + "read_count_at_capture"] == "1"


@pytest.mark.asyncio
async def test_05_duplicate_matching_read_keeps_first_witness() -> None:
    async with fixture() as (binding, result, requirement):
        root = _root_with_intent(binding, requirement)
        first = _project(root, binding, result, _policy(requirement))
        latter = _later_root(root, first)
        another_binding, another_result, another_attempt = _second_read(
            binding, result, logical_path="src/readme.txt"
        )
        final = _project(
            latter,
            another_binding,
            another_result,
            _policy(requirement),
            attempt=another_attempt,
        )
        assert witness_fields(final) == witness_fields(first)


@pytest.mark.asyncio
async def test_06_client_injected_witness_before_success_denied() -> None:
    async with fixture() as (binding, result, requirement):
        root = _root_with_intent(binding, requirement)
        injected = {**root.metadata.metadata, WITNESS_PREFIX + "version": "1"}
        with pytest.raises(AgentStateConflictError):
            _project(root, binding, result, _policy(requirement), proposed=injected)


@pytest.mark.asyncio
async def test_07_modified_previous_witness_denied() -> None:
    async with fixture() as (binding, result, requirement):
        root = _root_with_intent(binding, requirement)
        first = _project(root, binding, result, _policy(requirement))
        latter = _later_root(root, first)
        edited = dict(first)
        edited[WITNESS_PREFIX + "path_sha256"] = "sha256:" + ("f" * 64)
        with pytest.raises(AgentStateConflictError):
            _project(latter, binding, result, _policy(requirement), proposed=edited)


@pytest.mark.asyncio
async def test_08_missing_previous_witness_denied() -> None:
    async with fixture() as (binding, result, requirement):
        root = _root_with_intent(binding, requirement)
        first = _project(root, binding, result, _policy(requirement))
        latter = _later_root(root, first)
        erased = {k: v for k, v in first.items() if not k.startswith(WITNESS_PREFIX)}
        with pytest.raises(AgentStateConflictError):
            _project(latter, binding, result, _policy(requirement), proposed=erased)


@pytest.mark.asyncio
async def test_09_legacy_root_cannot_activate_witness_even_with_policy() -> None:
    async with fixture() as (binding, result, requirement):
        with pytest.raises(AgentStateConflictError):
            _project(binding.checkpoint, binding, result, _policy(requirement))


@pytest.mark.asyncio
async def test_10_wrong_root_requirement_mode_denied() -> None:
    async with fixture() as (binding, result, requirement):
        root = _root_with_intent(binding, requirement)
        fields = dict(root.metadata.metadata)
        fields["rfc0039.completion.mode"] = "tool_free"
        root = seal_checkpoint_envelope(
            replace(root, metadata=replace(root.metadata, metadata=fields))
        )
        with pytest.raises(AgentStateConflictError):
            _project(root, binding, result, _policy(requirement))


@pytest.mark.asyncio
async def test_11_wrong_root_required_path_denied() -> None:
    async with fixture() as (binding, result, requirement):
        root = _root_with_intent(binding, requirement)
        fields = dict(root.metadata.metadata)
        fields["rfc0039.completion.path_sha256"] = "sha256:" + ("f" * 64)
        root = seal_checkpoint_envelope(
            replace(root, metadata=replace(root.metadata, metadata=fields))
        )
        with pytest.raises(AgentStateConflictError):
            _project(root, binding, result, _policy(requirement))


@pytest.mark.asyncio
async def test_12_wrong_run_policy_denied() -> None:
    async with fixture() as (binding, result, requirement):
        root = _root_with_intent(binding, requirement)
        bad = replace(_policy(requirement), run_id=AgentRunId(UUID(int=689)))
        with pytest.raises(AgentStateConflictError):
            _project(root, binding, result, bad)


@pytest.mark.asyncio
async def test_13_failed_result_still_rejected_by_official_factory() -> None:
    async with fixture() as (binding, result, requirement):
        failed = replace(
            result,
            status=ToolResultStatus.FAILED,
            output=None,
            error_code="tool_failed",
        )
        with pytest.raises(AgentStateConflictError):
            _project(
                _root_with_intent(binding, requirement),
                binding,
                failed,
                _policy(requirement),
            )


@pytest.mark.asyncio
async def test_14_tampered_result_digest_still_rejected() -> None:
    async with fixture() as (binding, result, requirement):
        assert result.output is not None
        data = dict(result.output)
        snapshot_value = data["snapshot"]
        assert isinstance(snapshot_value, Mapping)
        snapshot = dict(snapshot_value)
        snapshot["content_digest"] = "sha256:" + ("f" * 64)
        data["snapshot"] = snapshot
        with pytest.raises(AgentStateConflictError):
            _project(
                _root_with_intent(binding, requirement),
                binding,
                replace(result, output=data),
                _policy(requirement),
            )


@pytest.mark.asyncio
async def test_15_missing_partial_or_future_schema_is_denied() -> None:
    async with fixture() as (binding, result, requirement):
        root = _root_with_intent(binding, requirement)
        first = _project(root, binding, result, _policy(requirement))
        for changes in (
            {WITNESS_PREFIX + "version": "2"},
            {WITNESS_PREFIX + "version": None},
            {WITNESS_PREFIX + "extra": "x"},
        ):
            edited = dict(first)
            for key, value in changes.items():
                if value is None:
                    edited.pop(key)
                else:
                    edited[key] = value
            with pytest.raises(AgentStateConflictError):
                witness_fields(edited)


@pytest.mark.asyncio
async def test_16_legacy_and_optin_projectors_never_grant_terminal() -> None:
    async with fixture() as (binding, result, requirement):
        root = _root_with_intent(binding, requirement)
        got = _project(root, binding, result, _policy(requirement))
        assert witness_fields(got)
        assert not root.status.terminal
        assert not binding.checkpoint.status.terminal
