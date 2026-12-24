from __future__ import annotations

import hashlib
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast
from uuid import UUID

import pytest

from phoenix_os.agent import (
    AgentId,
    AgentJsonInput,
    AgentMessage,
    AgentMessageRole,
    AgentRunRequest,
    AgentStepId,
    ToolCallId,
    ToolId,
    ToolInvocationRequest,
    ToolInvocationResult,
    ToolResultStatus,
)
from phoenix_os.agent.checkout_agent_tools import (
    CHECKOUT_LIST_TOOL_ID,
    CHECKOUT_READ_TOOL_ID,
    CheckoutToolAdapter,
    checkout_integrated_binding_id,
    checkout_tool_surface_resource,
)
from phoenix_os.agent.checkout_authorization import (
    CheckoutListAuthorizationRequest,
    CheckoutPatchAuthorizationRequest,
    CheckoutReadAuthorizationRequest,
)
from phoenix_os.agent.checkout_patch_agent_tool import (
    CHECKOUT_PATCH_TOOL_ID,
    CheckoutPatchToolAdapter,
)
from phoenix_os.agent.checkout_workspace import (
    RegisteredDevelopmentCheckoutAdapter,
    checkout_path_resource,
    checkout_prefix_resource,
)
from phoenix_os.agent.contracts import (
    canonical_agent_json_bytes,
    freeze_agent_json_object,
)
from phoenix_os.inference import ModelId, ModelProviderId
from phoenix_os.integrated_agent import (
    IntegratedDataProvenance,
    IntegratedDataProvenanceAtom,
    IntegratedDataSourceKind,
    IntegratedDownstreamBoundary,
    IntegratedDownstreamBridgeBinding,
)
from phoenix_os.integrated_agent.errors import IntegratedAgentValidationError
from phoenix_os.integrated_agent.execution_guard import _tool_result_provenance
from phoenix_os.policy import SecurityContext

_NOW = datetime(2026, 9, 10, 12, tzinfo=UTC)
_WORKSPACE_ID = UUID("10000000-0000-4000-8000-000000000039")


class _CheckoutAuthorizer:
    async def authorize_list(
        self,
        request: CheckoutListAuthorizationRequest,
        context: SecurityContext,
    ) -> None:
        del request, context

    async def authorize_read(
        self,
        request: CheckoutReadAuthorizationRequest,
        context: SecurityContext,
    ) -> None:
        del request, context

    async def authorize_patch(
        self,
        request: CheckoutPatchAuthorizationRequest,
        context: SecurityContext,
    ) -> None:
        del request, context
        raise AssertionError("patch authorization is not expected")


def _request() -> AgentRunRequest:
    return AgentRunRequest(
        agent_id=AgentId("rfc0039-checkout-provenance"),
        provider_id=ModelProviderId("local"),
        model_id=ModelId("chat"),
        messages=(AgentMessage(AgentMessageRole.USER, "inspect checkout"),),
        created_at=_NOW,
        deadline=_NOW + timedelta(minutes=5),
    )


def _checkout(root: Path) -> RegisteredDevelopmentCheckoutAdapter:
    (root / "src").mkdir(exist_ok=True)
    return RegisteredDevelopmentCheckoutAdapter(
        workspace_id=_WORKSPACE_ID,
        workspace_name="rfc0039-development",
        generation=7,
        root=root,
        read_prefixes=("src",),
    )


def _adapter(
    checkout: RegisteredDevelopmentCheckoutAdapter,
    tool_id: ToolId,
) -> CheckoutToolAdapter:
    return CheckoutToolAdapter(
        checkout,
        _CheckoutAuthorizer(),
        tool_id=tool_id,
    )


def _invocation(
    adapter: CheckoutToolAdapter,
    *,
    arguments: dict[str, AgentJsonInput],
    call: int,
) -> ToolInvocationRequest:
    request = _request()
    return ToolInvocationRequest(
        agent_id=request.agent_id,
        run_id=request.run_id,
        step_id=AgentStepId(UUID(int=call + 1)),
        call_id=ToolCallId(UUID(int=call)),
        tool_id=adapter.tool_id,
        arguments=arguments,
        resolved_resource=checkout_tool_surface_resource(adapter.registration),
        created_at=_NOW,
        deadline=_NOW + timedelta(minutes=1),
    )


def _binding(adapter: CheckoutToolAdapter) -> IntegratedDownstreamBridgeBinding:
    action = "workspace.list" if adapter.tool_id == CHECKOUT_LIST_TOOL_ID else "workspace.read"
    return IntegratedDownstreamBridgeBinding(
        tool_id=adapter.tool_id,
        boundary=IntegratedDownstreamBoundary.WORKSPACE,
        binding_id=checkout_integrated_binding_id(adapter.registration),
        action_family=action,
        generation=adapter.registration.generation,
    )


def _base_provenance() -> IntegratedDataProvenance:
    return IntegratedDataProvenance(
        (
            IntegratedDataProvenanceAtom(
                source_kind=IntegratedDataSourceKind.USER_TASK,
                source_binding="integrated-task:00000000-0000-4000-8000-000000000039",
            ),
        )
    )


def _result(
    invocation: ToolInvocationRequest,
    output: dict[str, AgentJsonInput],
) -> ToolInvocationResult:
    return ToolInvocationResult(
        run_id=invocation.run_id,
        step_id=invocation.step_id,
        call_id=invocation.call_id,
        tool_id=invocation.tool_id,
        status=ToolResultStatus.SUCCEEDED,
        output=output,
        started_at=_NOW,
        completed_at=_NOW,
    )


def _workspace_atom(
    provenance: IntegratedDataProvenance,
) -> IntegratedDataProvenanceAtom:
    atoms = tuple(
        atom for atom in provenance.atoms if atom.source_kind is IntegratedDataSourceKind.WORKSPACE
    )
    assert len(atoms) == 1
    return atoms[0]


def test_checkout_list_result_uses_exact_prefix_and_replayable_listing_freshness(
    tmp_path: Path,
) -> None:
    checkout = _checkout(tmp_path)
    adapter = _adapter(checkout, CHECKOUT_LIST_TOOL_ID)
    invocation = _invocation(
        adapter,
        arguments={"prefix": "src", "max_entries": 3},
        call=3901,
    )
    output: dict[str, AgentJsonInput] = {
        "workspace_id": str(_WORKSPACE_ID),
        "registration_generation": 7,
        "prefix": "src",
        "entries": [
            {"logical_path": "src/a.py", "category": "file"},
            {"logical_path": "src/pkg", "category": "directory"},
        ],
        "excluded_count": 0,
    }

    provenance = _tool_result_provenance(
        _base_provenance(),
        _binding(adapter),
        invocation,
        _result(invocation, output),
        adapter=adapter,
    )

    atom = _workspace_atom(provenance)
    listing_digest = (
        "sha256:"
        + hashlib.sha256(canonical_agent_json_bytes(freeze_agent_json_object(output))).hexdigest()
    )
    assert atom.source_binding == checkout_prefix_resource(adapter.registration, "src")
    assert set(atom.freshness_bindings) == {
        f"tool-call:{invocation.call_id}",
        "registration-generation:7",
        f"root-identity:{adapter.registration.root_identity}",
        "operation:list",
        "list-limit:3",
        f"listing-digest:{listing_digest}",
    }


def test_checkout_read_result_uses_exact_path_and_snapshot_freshness(
    tmp_path: Path,
) -> None:
    checkout = _checkout(tmp_path)
    adapter = _adapter(checkout, CHECKOUT_READ_TOOL_ID)
    invocation = _invocation(
        adapter,
        arguments={"logical_path": "src/a.py"},
        call=3911,
    )
    file_identity = "sha256:" + ("a" * 64)
    content_digest = "sha256:" + ("b" * 64)
    output: dict[str, AgentJsonInput] = {
        "snapshot": {
            "run_id": str(invocation.run_id),
            "workspace_id": str(_WORKSPACE_ID),
            "registration_generation": 7,
            "logical_path": "src/a.py",
            "root_identity": adapter.registration.root_identity,
            "file_identity": file_identity,
            "content_digest": content_digest,
            "byte_length": 5,
        },
        "content_encoding": "base64-utf8",
        "content_base64_chunks": ["aGVsbG8="],
    }

    provenance = _tool_result_provenance(
        _base_provenance(),
        _binding(adapter),
        invocation,
        _result(invocation, output),
        adapter=adapter,
    )

    atom = _workspace_atom(provenance)
    assert atom.source_binding == checkout_path_resource(adapter.registration, "src/a.py")
    assert set(atom.freshness_bindings) == {
        f"tool-call:{invocation.call_id}",
        "registration-generation:7",
        f"root-identity:{adapter.registration.root_identity}",
        "operation:read",
        f"file-identity:{file_identity}",
        f"content-digest:{content_digest}",
        "byte-length:5",
    }


@pytest.mark.parametrize(
    ("field", "replacement"),
    (
        ("workspace_id", str(UUID("20000000-0000-4000-8000-000000000039"))),
        ("registration_generation", 8),
    ),
)
def test_checkout_list_result_rejects_changed_registration_identity(
    tmp_path: Path,
    field: str,
    replacement: AgentJsonInput,
) -> None:
    checkout = _checkout(tmp_path)
    adapter = _adapter(checkout, CHECKOUT_LIST_TOOL_ID)
    invocation = _invocation(adapter, arguments={"prefix": "src"}, call=3921)
    output: dict[str, AgentJsonInput] = {
        "workspace_id": str(_WORKSPACE_ID),
        "registration_generation": 7,
        "prefix": "src",
        "entries": [],
        "excluded_count": 0,
    }
    output[field] = replacement

    with pytest.raises(IntegratedAgentValidationError):
        _tool_result_provenance(
            _base_provenance(),
            _binding(adapter),
            invocation,
            _result(invocation, output),
            adapter=adapter,
        )


@pytest.mark.parametrize("tool_id", [CHECKOUT_LIST_TOOL_ID, CHECKOUT_READ_TOOL_ID])
def test_unavailable_answer_keeps_workspace_lineage_and_cannot_be_forged(
    tmp_path: Path, tool_id: ToolId
) -> None:
    adapter = _adapter(_checkout(tmp_path), tool_id)
    key = "prefix" if tool_id == CHECKOUT_LIST_TOOL_ID else "logical_path"
    invocation = _invocation(adapter, arguments={key: "src/missing"}, call=1)
    answer: dict[str, AgentJsonInput] = {"requested": "src/missing", "readable_prefixes": ["src"]}

    def project(output: dict[str, AgentJsonInput]) -> IntegratedDataProvenance:
        return _tool_result_provenance(
            _base_provenance(),
            _binding(adapter),
            invocation,
            _result(invocation, output),
            adapter=adapter,
        )

    atoms = project({"unavailable": answer}).atoms
    workspace = [a for a in atoms if a.source_kind is IntegratedDataSourceKind.WORKSPACE]
    assert [a.source_binding for a in workspace] == [
        checkout_tool_surface_resource(adapter.registration)
    ]
    assert "operation:unavailable" in workspace[0].freshness_bindings
    assert "missing" not in repr(workspace)

    for forged in (
        {"unavailable": {**answer, "requested": "src/other"}},
        {"unavailable": {**answer, "readable_prefixes": ["secret"]}},
        {"unavailable": answer, "entries": []},
        {"unavailable": "src/missing"},
    ):
        with pytest.raises(IntegratedAgentValidationError):
            project(cast("dict[str, AgentJsonInput]", forged))


def test_checkout_result_cannot_fall_back_to_generic_workspace_binding(
    tmp_path: Path,
) -> None:
    checkout = _checkout(tmp_path)
    adapter = _adapter(checkout, CHECKOUT_READ_TOOL_ID)
    invocation = _invocation(
        adapter,
        arguments={"logical_path": "src/a.py"},
        call=3931,
    )
    wrong_binding = IntegratedDownstreamBridgeBinding(
        tool_id=adapter.tool_id,
        boundary=IntegratedDownstreamBoundary.WORKSPACE,
        binding_id="agent-workspace:wrong/scope:agent",
        action_family="workspace.read",
        generation=adapter.registration.generation,
    )
    output: dict[str, AgentJsonInput] = {
        "workspace_id": str(_WORKSPACE_ID),
        "registration_generation": 7,
        "snapshot": {
            "run_id": str(invocation.run_id),
            "workspace_id": str(_WORKSPACE_ID),
            "registration_generation": 7,
            "logical_path": "src/a.py",
            "root_identity": adapter.registration.root_identity,
            "file_identity": "sha256:" + ("a" * 64),
            "content_digest": "sha256:" + ("b" * 64),
            "byte_length": 5,
        },
        "content_encoding": "base64-utf8",
        "content_base64_chunks": ["aGVsbG8="],
    }

    with pytest.raises(IntegratedAgentValidationError):
        _tool_result_provenance(
            _base_provenance(),
            wrong_binding,
            invocation,
            _result(invocation, output),
            adapter=adapter,
        )


_BEFORE = "sha256:" + "1" * 64
_AFTER = "sha256:" + "2" * 64
_PREPARATION = "sha256:" + "3" * 64


def _patch_provenance(
    tmp_path: Path,
    *,
    changed_output: dict[str, AgentJsonInput] | None = None,
    changed_binding: dict[str, object] | None = None,
) -> tuple[IntegratedDataProvenance, CheckoutPatchToolAdapter]:
    checkout = _checkout(tmp_path)
    registration = checkout.registration
    adapter = CheckoutPatchToolAdapter(checkout, _CheckoutAuthorizer())
    request = _request()
    invocation = ToolInvocationRequest(
        agent_id=request.agent_id,
        run_id=request.run_id,
        step_id=AgentStepId(UUID(int=31)),
        call_id=ToolCallId(UUID(int=30)),
        tool_id=CHECKOUT_PATCH_TOOL_ID,
        arguments={"logical_path": "src/a.py", "base_content_digest": _BEFORE},
        resolved_resource=checkout_tool_surface_resource(registration),
        created_at=_NOW,
        deadline=_NOW + timedelta(minutes=1),
    )
    output: dict[str, AgentJsonInput] = {
        "workspace_id": str(registration.workspace_id),
        "logical_path": "src/a.py",
        "before_content_digest": _BEFORE,
        "after_content_digest": _AFTER,
        "preparation_digest": _PREPARATION,
        "changed_line_count": 1,
        "files_changed": 1,
        "review_status": "approved",
        "status": "applied",
        **(changed_output or {}),
    }
    binding = IntegratedDownstreamBridgeBinding(
        tool_id=CHECKOUT_PATCH_TOOL_ID,
        boundary=IntegratedDownstreamBoundary.WORKSPACE,
        binding_id=checkout_integrated_binding_id(registration),
        action_family="workspace.patch",
        generation=registration.generation,
    )
    if changed_binding is not None:
        binding = replace(binding, **cast(Any, changed_binding))
    result = ToolInvocationResult(
        run_id=invocation.run_id,
        step_id=invocation.step_id,
        call_id=invocation.call_id,
        tool_id=invocation.tool_id,
        status=ToolResultStatus.SUCCEEDED,
        output=output,
        started_at=_NOW,
        completed_at=_NOW,
    )
    inherited = IntegratedDataProvenance(
        (
            IntegratedDataProvenanceAtom(
                source_kind=IntegratedDataSourceKind.USER_TASK,
                source_binding="run:test",
                freshness_bindings=("request:test",),
            ),
        )
    )
    return (
        _tool_result_provenance(inherited, binding, invocation, result, adapter=adapter),
        adapter,
    )


def test_applied_patch_result_has_exact_content_free_provenance(tmp_path: Path) -> None:
    provenance, adapter = _patch_provenance(tmp_path)
    (atom,) = (
        item for item in provenance.atoms if item.source_kind is IntegratedDataSourceKind.WORKSPACE
    )
    assert atom.source_binding == checkout_path_resource(adapter.registration, "src/a.py")
    assert {
        "operation:patch",
        "registration-generation:7",
        f"before-content-digest:{_BEFORE}",
        f"content-digest:{_AFTER}",
        f"preparation-digest:{_PREPARATION}",
    } <= set(atom.freshness_bindings)


@pytest.mark.parametrize(
    "changed_output",
    [
        {"workspace_id": str(UUID(int=9))},
        {"logical_path": "src/b.py"},
        {"before_content_digest": _AFTER},
        {"after_content_digest": _BEFORE},
        {"after_content_digest": "x"},
        {"preparation_digest": "x"},
        {"review_status": "pending"},
        {"status": "skipped"},
    ],
)
def test_changed_patch_result_is_rejected(
    tmp_path: Path, changed_output: dict[str, AgentJsonInput]
) -> None:
    with pytest.raises(IntegratedAgentValidationError):
        _patch_provenance(tmp_path, changed_output=changed_output)


@pytest.mark.parametrize(
    "changed_binding",
    [{"generation": 8}, {"action_family": "workspace.read"}],
)
def test_changed_patch_binding_is_rejected(
    tmp_path: Path, changed_binding: dict[str, object]
) -> None:
    with pytest.raises(IntegratedAgentValidationError):
        _patch_provenance(tmp_path, changed_binding=changed_binding)
