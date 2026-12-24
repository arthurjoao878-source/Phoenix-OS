"""Exact server-owned request -> admitted checkout binding, pure only."""

from __future__ import annotations

from dataclasses import replace
from typing import cast
from uuid import UUID

import pytest

from phoenix_os.agent.checkout_workspace import RegisteredDevelopmentCheckout
from phoenix_os.agent.contracts import AgentRunId
from phoenix_os.control_plane.task_completion_admission import (
    bind_admitted_required_read,
)
from phoenix_os.control_plane.task_completion_requirement import (
    CompletionRequirementMode,
    CompletionRequirementRejected,
)
from phoenix_os.control_plane.task_request_mapping import (
    ServerOwnedTaskRequest,
    ServerOwnedTaskRequestMapper,
)
from phoenix_os.integrated_agent.admission import IntegratedAgentAdmissionLease
from phoenix_os.integrated_agent.contracts import IntegratedTaskRequest
from test_control_plane_task_request_mapping import (
    _NOW,
    _configuration,
    _service_configuration,
)
from test_integrated_agent_durable_root import _live_binding


@pytest.fixture
def registration() -> RegisteredDevelopmentCheckout:
    return RegisteredDevelopmentCheckout(
        workspace_id=UUID(int=684),
        workspace_name="project",
        generation=2,
        root_identity="sha256:" + "a" * 64,
        read_prefixes=("src", "tests"),
    )


async def prepared(
    path: str = "src/approved.py",
) -> tuple[ServerOwnedTaskRequest, IntegratedAgentAdmissionLease]:
    _profile, task, lease, _provenance = await _live_binding()
    mapper = ServerOwnedTaskRequestMapper(
        _service_configuration(),
        clock=lambda: _NOW,
        task_id_factory=lambda: task.task_id,
        run_id_factory=lambda: lease.binding.run_id,
    )
    mapped = mapper.map(
        _configuration(),
        profile_name="development",
        workspace_name="project",
        task_text=task.objective,
        require_read=path,
    )
    assert mapped.task.digest == task.digest
    return mapped, lease


@pytest.mark.asyncio
async def test_01_exact_admitted_task_checkout_creates_typed_requirement(
    registration: RegisteredDevelopmentCheckout,
) -> None:
    mapped, lease = await prepared()
    try:
        requirement = bind_admitted_required_read(
            mapped=mapped,
            binding=lease.binding,
            registered_checkout=registration,
        )
        assert requirement.mode is CompletionRequirementMode.HISTORICAL_READ
        assert requirement.run_id == lease.binding.run_id
        assert requirement.task_digest == mapped.task.digest
        assert requirement.checkout is registration
        assert requirement.logical_path == "src/approved.py"
        requirement.require_exact_binding(lease.binding)
    finally:
        await lease.release()


@pytest.mark.asyncio
async def test_02_missing_explicit_intent_denied(
    registration: RegisteredDevelopmentCheckout,
) -> None:
    mapped, lease = await prepared()
    try:
        with pytest.raises(CompletionRequirementRejected):
            bind_admitted_required_read(
                mapped=replace(mapped, required_read_intent=None),
                binding=lease.binding,
                registered_checkout=registration,
            )
    finally:
        await lease.release()


@pytest.mark.asyncio
async def test_03_changed_task_id_is_denied(registration: RegisteredDevelopmentCheckout) -> None:
    mapped, lease = await prepared()
    try:
        assert mapped.required_read_intent is not None
        changed = replace(
            mapped.required_read_intent,
            task_id=type(mapped.task.task_id)(UUID(int=9901)),
        )
        with pytest.raises(CompletionRequirementRejected):
            bind_admitted_required_read(
                mapped=replace(mapped, required_read_intent=changed),
                binding=lease.binding,
                registered_checkout=registration,
            )
    finally:
        await lease.release()


@pytest.mark.asyncio
async def test_04_changed_run_id_denied(registration: RegisteredDevelopmentCheckout) -> None:
    mapped, lease = await prepared()
    try:
        assert mapped.required_read_intent is not None
        bad = replace(
            mapped.required_read_intent,
            run_id=AgentRunId(UUID(int=6849)),
        )
        with pytest.raises(CompletionRequirementRejected):
            bind_admitted_required_read(
                mapped=replace(mapped, required_read_intent=bad),
                binding=lease.binding,
                registered_checkout=registration,
            )
    finally:
        await lease.release()


@pytest.mark.asyncio
async def test_05_registered_checkout_wrong_name_denied(
    registration: RegisteredDevelopmentCheckout,
) -> None:
    mapped, lease = await prepared()
    try:
        wrong = replace(registration, workspace_name="another")
        with pytest.raises(CompletionRequirementRejected):
            bind_admitted_required_read(
                mapped=mapped,
                binding=lease.binding,
                registered_checkout=wrong,
            )
    finally:
        await lease.release()


@pytest.mark.asyncio
async def test_06_registered_checkout_narrower_prefix_denies_path(
    registration: RegisteredDevelopmentCheckout,
) -> None:
    mapped, lease = await prepared()
    try:
        wrong = replace(registration, read_prefixes=("tests",))
        with pytest.raises(CompletionRequirementRejected):
            bind_admitted_required_read(
                mapped=mapped,
                binding=lease.binding,
                registered_checkout=wrong,
            )
    finally:
        await lease.release()


@pytest.mark.asyncio
async def test_07_mismatched_task_digest_denied(
    registration: RegisteredDevelopmentCheckout,
) -> None:
    mapped, lease = await prepared()
    try:
        altered = replace(
            mapped,
            task=IntegratedTaskRequest(
                task_id=mapped.task.task_id,
                objective="other task",
            ),
        )
        with pytest.raises(CompletionRequirementRejected):
            bind_admitted_required_read(
                mapped=altered,
                binding=lease.binding,
                registered_checkout=registration,
            )
    finally:
        await lease.release()


@pytest.mark.asyncio
async def test_08_untyped_checkout_refused() -> None:
    mapped, lease = await prepared()
    try:
        with pytest.raises(CompletionRequirementRejected):
            bind_admitted_required_read(
                mapped=mapped,
                binding=lease.binding,
                registered_checkout=cast(RegisteredDevelopmentCheckout, object()),
            )
    finally:
        await lease.release()


@pytest.mark.asyncio
async def test_09_no_execution_or_terminal_authority_minted(
    registration: RegisteredDevelopmentCheckout,
) -> None:
    mapped, lease = await prepared()
    try:
        requirement = bind_admitted_required_read(
            mapped=mapped,
            binding=lease.binding,
            registered_checkout=registration,
        )
        assert not hasattr(requirement, "authorizes_terminal")
        assert requirement.versioned_fields()["rfc0039.completion.mode"] == "historical_read"
    finally:
        await lease.release()
