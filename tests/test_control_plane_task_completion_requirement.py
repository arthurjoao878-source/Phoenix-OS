"""Opt-in completion contract; no official execution is enabled."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import FrozenInstanceError, replace
from typing import TypedDict, Unpack, cast
from uuid import UUID

import pytest

from phoenix_os.agent.checkout_workspace import RegisteredDevelopmentCheckout
from phoenix_os.agent.contracts import AgentRunId
from phoenix_os.control_plane.task_completion_requirement import (
    COMPLETION_METADATA_PREFIX,
    COMPLETION_SCHEMA_VERSION,
    CompletionRequirementMode,
    CompletionRequirementRejected,
    ServerOwnedCompletionRequirement,
)
from phoenix_os.integrated_agent.admission import IntegratedAgentRunBinding
from phoenix_os.integrated_agent.contracts import (
    IntegratedExecutionProfileGeneration,
    IntegratedExecutionProfileId,
    IntegratedTaskDigest,
    IntegratedTaskId,
    IntegratedTaskRequest,
)


class _Identities(TypedDict):
    task_id: IntegratedTaskId
    task_digest: IntegratedTaskDigest
    run_id: AgentRunId
    profile_id: IntegratedExecutionProfileId
    profile_generation: IntegratedExecutionProfileGeneration
    checkout: RegisteredDevelopmentCheckout


class _Overrides(TypedDict, total=False):
    mode: CompletionRequirementMode
    logical_path: str | None
    checkout: RegisteredDevelopmentCheckout | None
    task_id: IntegratedTaskId
    profile_generation: IntegratedExecutionProfileGeneration


@pytest.fixture
def identities() -> _Identities:
    task = IntegratedTaskRequest(
        task_id=IntegratedTaskId(UUID(int=601)), objective="review src/approved.py"
    )
    checkout = RegisteredDevelopmentCheckout(
        workspace_id=UUID(int=602),
        workspace_name="project",
        generation=2,
        root_identity="sha256:" + "a" * 64,
        read_prefixes=("src", "tests"),
    )
    return {
        "task_id": task.task_id,
        "task_digest": task.digest,
        "run_id": AgentRunId(UUID(int=603)),
        "profile_id": IntegratedExecutionProfileId("research"),
        "profile_generation": IntegratedExecutionProfileGeneration(3),
        "checkout": checkout,
    }


def historical(
    identities: _Identities, **overrides: Unpack[_Overrides]
) -> ServerOwnedCompletionRequirement:
    return ServerOwnedCompletionRequirement(
        task_id=overrides.get("task_id", identities["task_id"]),
        task_digest=identities["task_digest"],
        run_id=identities["run_id"],
        profile_id=identities["profile_id"],
        profile_generation=overrides.get("profile_generation", identities["profile_generation"]),
        mode=overrides.get("mode", CompletionRequirementMode.HISTORICAL_READ),
        logical_path=overrides.get("logical_path", "src/approved.py"),
        checkout=overrides.get("checkout", identities["checkout"]),
    )


def tool_free(identities: _Identities) -> ServerOwnedCompletionRequirement:
    return ServerOwnedCompletionRequirement(
        task_id=identities["task_id"],
        task_digest=identities["task_digest"],
        run_id=identities["run_id"],
        profile_id=identities["profile_id"],
        profile_generation=identities["profile_generation"],
        mode=CompletionRequirementMode.TOOL_FREE,
    )


def test_explicit_read_binds_canonical_checkout_and_task(identities: _Identities) -> None:
    requirement = historical(identities)
    assert requirement.logical_path == "src/approved.py"
    assert requirement.checkout is identities["checkout"]
    assert requirement.mode is CompletionRequirementMode.HISTORICAL_READ


def test_explicit_tool_free_has_no_read_fields(identities: _Identities) -> None:
    requirement = tool_free(identities)
    assert requirement.logical_path is None
    assert requirement.checkout is None


def test_legacy_is_absence_not_tool_free_default(identities: _Identities) -> None:
    assert ServerOwnedCompletionRequirement.__dataclass_fields__["mode"].default is not (
        CompletionRequirementMode.TOOL_FREE
    )
    with pytest.raises(TypeError):
        constructor = cast(
            Callable[..., ServerOwnedCompletionRequirement], ServerOwnedCompletionRequirement
        )
        constructor(**{k: v for k, v in identities.items() if k != "checkout"})


def test_versioned_keys_are_exactly_namespaced(identities: _Identities) -> None:
    fields = historical(identities).versioned_fields()
    assert len(fields) == 11
    assert all(key.startswith(COMPLETION_METADATA_PREFIX) for key in fields)
    assert fields[COMPLETION_METADATA_PREFIX + "version"] == COMPLETION_SCHEMA_VERSION


def test_read_path_not_persisted_as_plaintext(identities: _Identities) -> None:
    fields = historical(identities).versioned_fields()
    assert "src/approved.py" not in fields.values()
    assert fields[COMPLETION_METADATA_PREFIX + "path_sha256"].startswith("sha256:")


def test_checkout_binding_is_metadata_only(identities: _Identities) -> None:
    fields = historical(identities).versioned_fields()
    assert fields[COMPLETION_METADATA_PREFIX + "workspace_id"] == str(
        identities["checkout"].workspace_id
    )
    assert fields[COMPLETION_METADATA_PREFIX + "workspace_generation"] == "2"
    assert fields[COMPLETION_METADATA_PREFIX + "checkout_root_identity"] == (
        identities["checkout"].root_identity
    )


def test_tool_free_requires_explicit_versioned_mode(identities: _Identities) -> None:
    fields = tool_free(identities).versioned_fields()
    assert fields[COMPLETION_METADATA_PREFIX + "mode"] == "tool_free"
    for key in (
        "path_sha256",
        "workspace_id",
        "workspace_generation",
        "checkout_root_identity",
    ):
        assert fields[COMPLETION_METADATA_PREFIX + key] == "-"


@pytest.mark.parametrize(
    "path",
    (
        "../secret.py",
        "/src/approved.py",
        "src/../tests/approved.py",
        "src\\approved.py",
        "SRC/Approved.py",
        "",
    ),
)
def test_invalid_or_noncanonical_required_paths_fail(identities: _Identities, path: str) -> None:
    with pytest.raises(CompletionRequirementRejected):
        historical(identities, logical_path=path)


def test_required_read_without_checkout_fails(identities: _Identities) -> None:
    with pytest.raises(CompletionRequirementRejected):
        historical(identities, checkout=None)


def test_required_read_outside_allowed_prefix_fails(identities: _Identities) -> None:
    with pytest.raises(CompletionRequirementRejected):
        historical(identities, logical_path="private/secret.txt")


def test_prefix_lookalike_is_not_authorized(identities: _Identities) -> None:
    with pytest.raises(CompletionRequirementRejected):
        historical(identities, logical_path="src-other/a.py")


def test_tool_free_rejects_read_path(identities: _Identities) -> None:
    with pytest.raises(CompletionRequirementRejected):
        replace(tool_free(identities), logical_path="src/approved.py")


def test_tool_free_rejects_checkout(identities: _Identities) -> None:
    with pytest.raises(CompletionRequirementRejected):
        replace(tool_free(identities), checkout=identities["checkout"])


@pytest.mark.parametrize("mode", ("tool_free", None, 1))
def test_untyped_mode_cannot_be_used(identities: _Identities, mode: object) -> None:
    with pytest.raises(CompletionRequirementRejected):
        historical(identities, mode=cast(CompletionRequirementMode, mode))


def test_wrong_task_type_fails(identities: _Identities) -> None:
    with pytest.raises(CompletionRequirementRejected):
        historical(identities, task_id=cast(IntegratedTaskId, object()))


def test_wrong_profile_generation_type_fails(identities: _Identities) -> None:
    with pytest.raises(CompletionRequirementRejected):
        historical(identities, profile_generation=cast(IntegratedExecutionProfileGeneration, 3))


def test_requirement_is_frozen(identities: _Identities) -> None:
    requirement = historical(identities)
    with pytest.raises(FrozenInstanceError):
        field_name = "mode"
        setattr(requirement, field_name, CompletionRequirementMode.TOOL_FREE)


def test_repr_does_not_disclose_path(identities: _Identities) -> None:
    requirement = historical(identities)
    assert "src/approved.py" not in repr(requirement)
    assert "RegisteredDevelopmentCheckout" not in repr(requirement)


def test_official_binding_object_is_required(identities: _Identities) -> None:
    with pytest.raises(CompletionRequirementRejected):
        historical(identities).require_exact_binding(cast(IntegratedAgentRunBinding, object()))
