"""How a listed program reaches the model, the policy, the profile, and the time of one task."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Mapping
from dataclasses import fields, replace
from datetime import timedelta
from pathlib import Path
from typing import Any, cast

import pytest

from phoenix_os.agent.contracts import AgentLimits, ToolEffect, ToolId
from phoenix_os.authority.catalog import BUILTIN_AUTHORITY_CATALOG
from phoenix_os.control_plane import task_runtime_bootstrap as bootstrap
from phoenix_os.control_plane.operator_configuration import OperatorConfiguration
from phoenix_os.control_plane.task_policy_binding import (
    TaskExecutionPolicyBinding,
    TaskLaunchAuthorityTarget,
    TaskToolAuthorityTarget,
)
from phoenix_os.control_plane.task_runtime_bridge import TaskExecutionAuthority, TaskStatusSummary
from phoenix_os.host_automation.agent_control_tools import HostApplicationLaunchToolAdapter
from phoenix_os.host_automation.authorization import (
    HOST_APPLICATION_LAUNCH_ACTION,
    PolicyEngineHostAutomationAuthorizer,
    host_application_resource,
)
from phoenix_os.host_automation.contracts import (
    HostApplicationId,
    HostApplicationLaunchRequest,
    HostId,
)
from phoenix_os.host_automation.errors import HostAutomationAuthorizationRejectedError
from phoenix_os.host_automation.governed_launch import LaunchTimes
from phoenix_os.inference import InferenceMessage
from phoenix_os.inference.errors import InferenceMalformedOutputError, ModelProviderExecutionError
from phoenix_os.inference.ollama_native_tools import NativeToolTurn, project_native_tool_turn
from phoenix_os.integrated_agent.composition import (
    integrated_governed_launch_registration,
    integrated_host_binding_id,
)
from phoenix_os.integrated_agent.contracts import IntegratedBudgetExtension, IntegratedDataSink
from phoenix_os.integrated_agent.dogfood_profiles import DogfoodTaskClass, IntegratedDogfoodProfile
from phoenix_os.integrated_agent.errors import IntegratedAgentConfigurationError
from phoenix_os.integrated_agent.profiles import (
    IntegratedDownstreamBridgeBinding,
    IntegratedExecutionProfile,
)
from phoenix_os.policy import PolicyEngine
from test_inference_ollama_native_tools import _ALL, _call, _control, _tool, _user
from test_rfc0039_task_policy_binding import _context, _targets
from test_rfc0040_application_configuration import _load

_LAUNCH = HOST_APPLICATION_LAUNCH_ACTION
_LOCAL = HostId("local")
_NOTEPAD, _CALC = HostApplicationId("notepad"), HostApplicationId("calc")


# --- What a local model is offered


def _offer(enum: object = ("calc", "notepad")) -> InferenceMessage:
    control = _control(*_ALL)
    context = json.loads(control.content)
    properties = {"application_id": {"type": "string", "enum": enum}}
    context["tools"].append(
        {"tool_id": _LAUNCH, "input_schema": {"type": "object", "properties": properties}}
    )
    return replace(control, content=json.dumps(context))


def _turn(*messages: InferenceMessage, enum: object = ("calc", "notepad")) -> NativeToolTurn:
    return project_native_tool_turn((_offer(enum), _user("Abra a calculadora."), *messages))


def test_model_is_offered_only_the_listed_names() -> None:
    turn = _turn()
    function = cast(Mapping[str, Any], turn.tools[-1])["function"]
    assert function["name"] == "host_app_launch"
    assert function["parameters"]["required"] == ["application_id"]
    assert list(function["parameters"]["properties"]) == ["application_id"]
    assert function["parameters"]["properties"]["application_id"]["enum"] == ["calc", "notepad"]
    instructions = cast(str, turn.messages[0]["content"])
    assert "host_app_launch" in instructions
    # Measured: without this, qwen3:8b asked to open the program that it was told to close.
    assert "you cannot close or control a program" in instructions


@pytest.mark.parametrize("enum", [None, [], "calc", ["calc", 1]])
def test_program_tool_without_a_closed_list_is_not_offered(enum: object) -> None:
    turn = _turn(enum=enum)
    plain = project_native_tool_turn((_control(*_ALL), _user("Abra a calculadora.")))
    assert (turn.tools, turn.messages) == (plain.tools, plain.messages)
    assert "host_app_launch" not in cast(str, plain.messages[0]["content"])
    with pytest.raises(InferenceMalformedOutputError):
        turn.envelope("", _call("host_app_launch", application_id="calc"))


@pytest.mark.parametrize(
    "arguments",
    [
        {"application_id": "calc"},
        # The closed schema refuses all of these, so nothing may be dropped or corrected before it.
        {"application_id": "powershell"},
        {"application_id": "Calc"},
        {"application_id": "calc", "file": "C:/secret.txt"},
        {},
    ],
)
def test_program_request_reaches_the_closed_schema_unchanged(arguments: dict[str, object]) -> None:
    envelope = json.loads(_turn().envelope("", _call("host_app_launch", **arguments)))
    assert (envelope["tool"], envelope["arguments"]) == (_LAUNCH, arguments)


def test_opened_program_is_told_to_the_model_by_name() -> None:
    result: dict[str, object] = {"application_id": "calc", "host_epoch": "e", "process_id": "p"}
    turn = _turn(_tool(_LAUNCH, result))
    assert turn.messages[-2]["tool_calls"] == [
        {"function": {"name": "host_app_launch", "arguments": {"application_id": "calc"}}}
    ]
    assert turn.messages[-1]["tool_name"] == "host_app_launch"
    assert json.loads(cast(str, turn.messages[-1]["content"])) == result
    with pytest.raises(ModelProviderExecutionError):
        _turn(_tool(_LAUNCH, {"application_id": 1}))


# --- What the policy allows during the task


def test_policy_allows_exactly_the_listed_programs_during_the_task() -> None:
    async def run(*permissions: str) -> list[bool]:
        policy = PolicyEngine()
        context = _context()
        context = replace(context, permissions=context.permissions | set(permissions))
        targets = replace(
            _targets(),
            tools=(TaskToolAuthorityTarget(ToolId(_LAUNCH), ToolEffect.IRREVERSIBLE_WRITE),),
            launches=(TaskLaunchAuthorityTarget(_LOCAL, _NOTEPAD),),
        )

        async def allowed(host: HostId, application: HostApplicationId) -> bool:
            request = HostApplicationLaunchRequest(host_id=host, application_id=application)
            try:
                await PolicyEngineHostAutomationAuthorizer(policy).authorize_application_launch(
                    request, context
                )
            except HostAutomationAuthorizationRejectedError:
                return False
            return True

        binding = await TaskExecutionPolicyBinding.open(
            TaskExecutionAuthority(policy=policy, context=context), targets
        )
        (rule,) = [rule for rule in await policy.list_rules() if _LAUNCH in rule.actions]
        assert set(rule.resources) == {host_application_resource(_LOCAL, _NOTEPAD)}
        answers = [
            await allowed(_LOCAL, _NOTEPAD),
            await allowed(_LOCAL, _CALC),
            await allowed(HostId("other"), _NOTEPAD),
        ]
        await binding.close()
        return [*answers, await allowed(_LOCAL, _NOTEPAD), bool(await policy.list_rules())]

    assert asyncio.run(run(_LAUNCH)) == [True, False, False, False, False]
    # The other tools of the task keep working, so a missing permission is not a failure here.
    assert asyncio.run(run()) == [False] * 5


@pytest.mark.parametrize(
    ("launches", "error"),
    [
        ((TaskLaunchAuthorityTarget(_LOCAL, _CALC),) * 2, ValueError),
        (("notepad",), TypeError),
    ],
)
def test_policy_targets_are_exact(launches: Any, error: type[Exception]) -> None:
    with pytest.raises(error):
        replace(_targets(), launches=launches)
    for host, application in (("local", _CALC), (_LOCAL, "calc")):
        with pytest.raises(TypeError):
            TaskLaunchAuthorityTarget(cast(Any, host), cast(Any, application))


@pytest.mark.parametrize(
    "changed",
    [
        {"unconfirmed_application": ""},
        {"unconfirmed_application": 1},
        {"recover_expected_version": -1},
        {"recover_expected_version": True},
        {"recover_expected_version": "3"},
    ],
)
def test_status_refuses_a_program_or_version_that_is_not_one(changed: dict[str, Any]) -> None:
    values: dict[str, Any] = {
        item.name: "x" if "str" in str(item.type) else 1 for item in fields(TaskStatusSummary)
    }
    TaskStatusSummary(**values)
    with pytest.raises(ValueError, match=next(iter(changed))):
        TaskStatusSummary(**{**values, **changed})


def test_authority_inspection_knows_the_program_that_a_task_may_open() -> None:
    assert ("tool.invoke", _LAUNCH) in BUILTIN_AUTHORITY_CATALOG.mediated_transitions
    entry = BUILTIN_AUTHORITY_CATALOG.require(_LAUNCH)
    assert entry.accepts_resource(host_application_resource(_LOCAL, _NOTEPAD))


# --- What the runtime of one task is made of


def _configuration(tmp_path: Path, **profile: object) -> OperatorConfiguration:
    (tmp_path / "checkout").mkdir()
    state = f'[runtime]\ndurable_state_path = "{(tmp_path / "state.sqlite3").as_posix()}"\n'
    return _load(tmp_path, profile=profile, model={"expected_digest": "a" * 64}, extra=state)


def _composed(configuration: OperatorConfiguration) -> tuple[Any, Any]:
    async def run() -> tuple[Any, Any]:
        surface = await bootstrap._compose_runtime(configuration, configuration.profiles[0])
        owner = surface.runtime.service("control_plane.task-runtime")
        await surface.runtime.stop()
        return surface, owner

    return asyncio.run(run())


def test_person_has_the_whole_reading_time_inside_one_task(tmp_path: Path) -> None:
    surface, owner = _composed(_configuration(tmp_path))
    times = LaunchTimes()
    assert times.reading >= timedelta(seconds=120)
    assert surface.launch_host.times == times
    service_limits = owner.request_mapper.service_configuration.limits
    for limits in (owner.profile.limits, service_limits):
        assert limits.tool_call_timeout >= times.total
        assert limits.total_duration > times.total * 3
    # Nothing else changes.
    ordinary = AgentLimits().tool_call_timeout
    assert replace(service_limits, tool_call_timeout=ordinary) == AgentLimits()
    assert surface.approval_resolver.approval_service._ttl >= times.reading + times.settling
    assert owner.profile.budget_extension.max_host_operations == 3


def test_task_without_programs_keeps_every_limit(tmp_path: Path) -> None:
    surface, owner = _composed(_configuration(tmp_path, applications=[]))
    assert surface.launch_host is None and surface.approval_resolver is None
    assert owner.request_mapper.service_configuration.limits == AgentLimits()
    assert owner.profile.limits.tool_call_timeout == AgentLimits().tool_call_timeout
    assert owner.profile.host_profile_binding is None
    assert owner.profile.budget_extension == IntegratedBudgetExtension()
    assert IntegratedDataSink.HOST_EFFECT not in {
        route.sink for route in owner.profile.data_flow_policy.routes
    }


def test_composition_that_offers_other_programs_is_refused(tmp_path: Path) -> None:
    configuration = _configuration(tmp_path)
    _surface, owner = _composed(configuration)
    request = owner.request_mapper.map(
        configuration, profile_name="desktop", workspace_name="project", task_text="Abra."
    )
    targets = owner.derive_policy_targets(request)
    assert targets.launches == (TaskLaunchAuthorityTarget(_LOCAL, _NOTEPAD),)

    adapter = owner.composition.require_registration(ToolId(_LAUNCH)).adapter
    adapter.host._applications[_CALC] = adapter.host._applications[_NOTEPAD]
    with pytest.raises(IntegratedAgentConfigurationError):
        owner.derive_policy_targets(request)
    del adapter.host._applications[_CALC]
    owner.derive_policy_targets(request)

    # The adapter of the native Windows host asks nobody, so it can never be behind this tool.
    registration = owner.composition.require_registration(ToolId(_LAUNCH))
    direct = HostApplicationLaunchToolAdapter(
        adapter.service, host_id=_LOCAL, limits=adapter.host.limits, applications=(_NOTEPAD,)
    )
    object.__setattr__(registration, "adapter", direct)
    with pytest.raises(IntegratedAgentConfigurationError):
        owner.derive_policy_targets(request)


def test_program_tool_belongs_to_one_host(tmp_path: Path) -> None:
    _surface, owner = _composed(_configuration(tmp_path))
    registration = owner.composition.require_registration(ToolId(_LAUNCH))
    binding, host = registration.binding, registration.adapter.host
    integrated_governed_launch_registration(binding, registration.adapter.service, host)
    for changed in (
        replace(binding, binding_id=integrated_host_binding_id(HostId("other"))),
        replace(binding, action_family="host.app.close"),
    ):
        with pytest.raises(IntegratedAgentConfigurationError):
            integrated_governed_launch_registration(changed, registration.adapter.service, host)


def test_development_profile_accepts_the_host_only_to_open_programs(tmp_path: Path) -> None:
    _surface, owner = _composed(_configuration(tmp_path))
    profile: IntegratedExecutionProfile = owner.profile
    IntegratedDogfoodProfile(DogfoodTaskClass.DEVELOPMENT, profile)

    launch = next(item for item in profile.tool_bindings if str(item.tool_id) == _LAUNCH)
    assert isinstance(launch, IntegratedDownstreamBridgeBinding)
    others = tuple(item for item in profile.tool_bindings if item is not launch)
    close = replace(launch, tool_id=ToolId("host.app.close"), action_family="host.app.close")
    for bindings in (others, (*others, close), (*others, launch, close)):
        with pytest.raises(ValueError, match="dogfood"):
            IntegratedDogfoodProfile(
                DogfoodTaskClass.DEVELOPMENT, replace(profile, tool_bindings=bindings)
            )
