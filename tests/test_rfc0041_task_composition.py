"""How a closable program reaches the model, the policy, the profile, and the time of one task."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Mapping
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any, cast

import pytest

from phoenix_os.agent.contracts import AgentLimits, ToolEffect, ToolId
from phoenix_os.control_plane import task_runtime_bootstrap as bootstrap
from phoenix_os.control_plane.task_policy_binding import (
    TaskCloseAuthorityTarget,
    TaskExecutionPolicyBinding,
    TaskLaunchAuthorityTarget,
    TaskToolAuthorityTarget,
)
from phoenix_os.control_plane.task_runtime_bridge import TaskExecutionAuthority
from phoenix_os.host_automation.agent_control_tools import (
    HostApplicationCloseToolAdapter,
    HostApplicationLaunchToolAdapter,
)
from phoenix_os.host_automation.authorization import (
    PolicyEngineHostAutomationAuthorizer,
    host_application_resource,
)
from phoenix_os.host_automation.contracts import (
    HostApplicationId,
    HostApplicationLaunchRequest,
    HostId,
    HostWindowCloseRequest,
)
from phoenix_os.host_automation.errors import HostAutomationAuthorizationRejectedError
from phoenix_os.host_automation.governed_close import CloseTimes, GovernedWindowHost
from phoenix_os.host_automation.governed_launch import GovernedLaunchHost, LaunchTimes
from phoenix_os.inference import InferenceMessage
from phoenix_os.inference.errors import InferenceMalformedOutputError, ModelProviderExecutionError
from phoenix_os.inference.ollama_native_tools import NativeToolTurn, project_native_tool_turn
from phoenix_os.integrated_agent.composition import (
    integrated_development_checkout_dogfood_profile,
    integrated_governed_close_registration,
    integrated_host_binding_id,
)
from phoenix_os.integrated_agent.contracts import IntegratedDataSink
from phoenix_os.integrated_agent.dogfood_profiles import DogfoodTaskClass, IntegratedDogfoodProfile
from phoenix_os.integrated_agent.errors import IntegratedAgentConfigurationError
from phoenix_os.integrated_agent.profiles import (
    IntegratedDownstreamBridgeBinding,
    IntegratedExecutionProfile,
)
from phoenix_os.policy import PolicyEngine
from test_inference_ollama_native_tools import _ALL, _call, _control, _tool, _user
from test_rfc0039_task_policy_binding import _context, _targets
from test_rfc0040_task_composition import _composed, _configuration

_LAUNCH, _CLOSE = "host.app.launch", "host.window.close"
_LOCAL = HostId("local")
_NOTEPAD, _CALC = HostApplicationId("notepad"), HostApplicationId("calc")
_CLOSING: dict[str, Any] = {"applications": [], "closable_applications": ["notepad"]}


# --- What a local model is offered


def _turn(*messages: InferenceMessage, **offers: object) -> NativeToolTurn:
    """Offer the usual tools and these program tools, each one with its own list of names."""

    control = _control(*_ALL)
    context = json.loads(control.content)
    for name, enum in offers.items():
        properties = {"application_id": {"type": "string", "enum": enum}}
        schema = {"type": "object", "properties": properties}
        context["tools"].append(
            {"tool_id": {"launch": _LAUNCH, "close": _CLOSE}[name], "input_schema": schema}
        )
    offer = replace(control, content=json.dumps(context))
    return project_native_tool_turn((offer, _user("Feche o bloco de notas."), *messages))


def _names(turn: NativeToolTurn) -> dict[str, Any]:
    functions = [cast(Mapping[str, Any], tool)["function"] for tool in turn.tools]
    return {
        item["name"]: item["parameters"]["properties"].get("application_id", {}).get("enum")
        for item in functions
    }


def _instructions(turn: NativeToolTurn) -> str:
    return cast(str, turn.messages[0]["content"])


def test_model_is_offered_only_the_names_of_the_closing_list() -> None:
    names = _names(_turn(launch=["calc", "paint"], close=["notepad"]))
    assert names["host_app_launch"] == ["calc", "paint"]
    assert names["host_window_close"] == ["notepad"]
    assert "host_window_close" not in _names(_turn(launch=["calc"]))
    assert "host_app_launch" not in _names(_turn(close=["notepad"]))


def test_each_profile_explains_only_the_tools_that_it_has() -> None:
    plain, opens, closes, both = (
        _instructions(turn)
        for turn in (
            _turn(),
            _turn(launch=["calc"]),
            _turn(close=["notepad"]),
            _turn(launch=["calc"], close=["notepad"]),
        )
    )
    assert opens.startswith(plain) and closes.startswith(plain) and both.startswith(plain)
    assert "host_window_close" not in opens and "you cannot close or control a program" in opens
    assert "host_app_launch" not in closes and "you cannot open a program" in closes
    assert "host_app_launch" in both and "host_window_close" in both
    # Measured: a model told that it cannot close would not use the tool that closes.
    assert "you cannot close" not in both and "you cannot open" not in both
    # Measured: qwen3:8b followed a longer explanation of both tools less often.
    assert len(both) - len(plain) < 850


def test_closing_tool_says_the_words_that_people_use() -> None:
    # Measured: without them, "fecha a calculadora" asked to open the calculator.
    offers = [_turn(close=["notepad"]), _turn(launch=["calc"], close=["notepad"])]
    for turn in offers:
        (text,) = (
            cast(str, tool["function"]["description"])
            for tool in cast(list[dict[str, dict[str, object]]], turn.tools)
            if tool["function"]["name"] == "host_window_close"
        )
        assert all(word in text for word in ("close", "quit", "fechar", "encerrar", "cerrar"))
    (opening,) = (
        cast(str, tool["function"]["description"])
        for tool in cast(list[dict[str, dict[str, object]]], offers[1].tools)
        if tool["function"]["name"] == "host_app_launch"
    )
    assert opening == "Open one program on this computer, once."


@pytest.mark.parametrize("enum", [None, [], "notepad", ["notepad", 1]])
def test_closing_tool_without_a_closed_list_is_not_offered(enum: object) -> None:
    turn, plain = _turn(close=enum), _turn()
    assert (turn.tools, turn.messages) == (plain.tools, plain.messages)
    with pytest.raises(InferenceMalformedOutputError):
        turn.envelope("", _call("host_window_close", application_id="notepad"))
    # A list that is missing for one tool does not take the other one away.
    assert _names(_turn(launch=["calc"], close=enum))["host_app_launch"] == ["calc"]


@pytest.mark.parametrize(
    "arguments",
    [
        {"application_id": "notepad"},
        # The closed schema refuses all of these, so nothing may be dropped or corrected before it.
        {"application_id": "calc"},
        {"application_id": "Notepad"},
        {"application_id": "notepad", "title": "notes.txt"},
        {"title": "notes.txt"},
        {},
    ],
)
def test_close_request_reaches_the_closed_schema_unchanged(arguments: dict[str, object]) -> None:
    turn = _turn(launch=["calc"], close=["notepad"])
    envelope = json.loads(turn.envelope("", _call("host_window_close", **arguments)))
    assert (envelope["tool"], envelope["arguments"]) == (_CLOSE, arguments)


def test_result_is_told_to_the_model_as_the_answer_of_its_own_request() -> None:
    result: dict[str, object] = {"application_id": "notepad", "state": "hidden", "result": "Oi."}
    turn = _turn(_tool(_CLOSE, result), launch=["notepad"], close=["notepad"])
    assert turn.messages[-2]["tool_calls"] == [
        {"function": {"name": "host_window_close", "arguments": {"application_id": "notepad"}}}
    ]
    assert turn.messages[-1]["tool_name"] == "host_window_close"
    assert json.loads(cast(str, turn.messages[-1]["content"])) == result
    with pytest.raises(ModelProviderExecutionError):
        _turn(_tool(_CLOSE, {"application_id": 1}), close=["notepad"])


# --- What the policy allows during the task


def test_opening_and_closing_are_separate_permissions_for_each_program() -> None:
    async def run(*permissions: str) -> dict[str, bool]:
        policy = PolicyEngine()
        context = _context()
        context = replace(context, permissions=context.permissions | set(permissions))
        tools = tuple(
            TaskToolAuthorityTarget(ToolId(action), ToolEffect.IRREVERSIBLE_WRITE)
            for action in (_LAUNCH, _CLOSE)
        )
        targets = replace(
            _targets(),
            tools=tools,
            launches=(TaskLaunchAuthorityTarget(_LOCAL, _CALC),),
            closes=(TaskCloseAuthorityTarget(_LOCAL, _NOTEPAD),),
        )
        authorizer = PolicyEngineHostAutomationAuthorizer(policy)

        async def allowed(action: str, application: HostApplicationId, host: HostId) -> bool:
            try:
                if action == "open":
                    await authorizer.authorize_application_launch(
                        HostApplicationLaunchRequest(host_id=host, application_id=application),
                        context,
                    )
                else:
                    await authorizer.authorize_window_close(
                        HostWindowCloseRequest(host_id=host, application_id=application), context
                    )
            except HostAutomationAuthorizationRejectedError:
                return False
            return True

        async def answers(prefix: str = "") -> dict[str, bool]:
            return {
                f"{prefix}{action} {application} on {host}": True
                for action in ("open", "close")
                for application in (_NOTEPAD, _CALC)
                for host in (_LOCAL, HostId("other"))
                if await allowed(action, application, host)
            }

        binding = await TaskExecutionPolicyBinding.open(
            TaskExecutionAuthority(policy=policy, context=context), targets
        )
        result = await answers()
        await binding.close()
        return {**result, **await answers("after the task: ")}

    opens, closes = {"open calc on local": True}, {"close notepad on local": True}
    assert asyncio.run(run(_LAUNCH, _CLOSE)) == {**opens, **closes}
    assert asyncio.run(run(_LAUNCH)) == opens
    assert asyncio.run(run(_CLOSE)) == closes
    assert asyncio.run(run("host.app.close", "host.window.focus")) == {}


@pytest.mark.parametrize(
    ("closes", "error"),
    [
        ((TaskCloseAuthorityTarget(_LOCAL, _CALC),) * 2, ValueError),
        ((TaskLaunchAuthorityTarget(_LOCAL, _CALC),), TypeError),
        (("notepad",), TypeError),
    ],
)
def test_policy_targets_are_exact(closes: Any, error: type[Exception]) -> None:
    with pytest.raises(error):
        replace(_targets(), closes=closes)
    with pytest.raises(TypeError):
        replace(_targets(), launches=cast(Any, (TaskCloseAuthorityTarget(_LOCAL, _CALC),)))
    for host, application in (("local", _CALC), (_LOCAL, "calc")):
        with pytest.raises(TypeError):
            TaskCloseAuthorityTarget(cast(Any, host), cast(Any, application))


# --- What the runtime of one task is made of


@pytest.mark.parametrize(
    ("opens", "closes", "tools"),
    [
        (["notepad"], [], {_LAUNCH}),
        ([], ["notepad"], {_CLOSE}),
        (["notepad"], ["notepad"], {_LAUNCH, _CLOSE}),
    ],
)
def test_profile_has_only_the_tools_that_its_lists_give(
    tmp_path: Path, opens: list[str], closes: list[str], tools: set[str]
) -> None:
    configuration = _configuration(tmp_path, applications=opens, closable_applications=closes)
    surface, owner = _composed(configuration)
    assert {str(tool) for tool in owner.profile.tool_ids if str(tool).startswith("host.")} == tools
    host = surface.launch_host
    # A task that closes nothing has a host that cannot read a window at all.
    assert type(host) is (GovernedWindowHost if closes else GovernedLaunchHost)
    assert [str(item) for item in host.application_ids] == opens
    resolver = surface.approval_resolver
    assert (resolver.reviews_launches, resolver.reviews_closes) == (bool(opens), bool(closes))
    assert owner.profile.host_profile_binding.binding_id == integrated_host_binding_id(_LOCAL)
    assert IntegratedDataSink.HOST_EFFECT in {
        route.sink for route in owner.profile.data_flow_policy.routes
    }

    request = owner.request_mapper.map(
        configuration, profile_name="desktop", workspace_name="project", task_text="Feche."
    )
    targets = owner.derive_policy_targets(request)
    assert targets.launches == tuple(
        TaskLaunchAuthorityTarget(_LOCAL, HostApplicationId(name)) for name in opens
    )
    assert targets.closes == tuple(
        TaskCloseAuthorityTarget(_LOCAL, HostApplicationId(name)) for name in closes
    )


def test_person_has_the_whole_choosing_and_reading_time_inside_one_task(tmp_path: Path) -> None:
    surface, owner = _composed(_configuration(tmp_path, closable_applications=["notepad"]))
    times = CloseTimes()
    assert times.reading >= timedelta(seconds=120) and times.choice >= timedelta(seconds=60)
    assert surface.launch_host.close_times == times and surface.launch_host.times == LaunchTimes()
    service_limits = owner.request_mapper.service_configuration.limits
    for limits in (owner.profile.limits, service_limits):
        assert limits.tool_call_timeout >= max(times.total, LaunchTimes().total)
        assert limits.total_duration > times.total * 3
    ordinary = AgentLimits().tool_call_timeout
    assert replace(service_limits, tool_call_timeout=ordinary) == AgentLimits()
    assert surface.approval_resolver.approval_service._ttl >= times.reading + times.settling
    # One limit for both kinds, so a person can follow what a task does.
    assert owner.profile.budget_extension.max_host_operations == 3


def test_only_opening_programs_keeps_the_limits_of_opening(tmp_path: Path) -> None:
    _surface, owner = _composed(_configuration(tmp_path))
    limits = owner.request_mapper.service_configuration.limits
    assert limits.tool_call_timeout == max(AgentLimits().tool_call_timeout, LaunchTimes().total)


def test_composition_that_closes_other_programs_is_refused(tmp_path: Path) -> None:
    configuration = _configuration(tmp_path, **_CLOSING)
    _surface, owner = _composed(configuration)
    request = owner.request_mapper.map(
        configuration, profile_name="desktop", workspace_name="project", task_text="Feche."
    )
    registration = owner.composition.require_registration(ToolId(_CLOSE))
    adapter = registration.adapter
    owner.derive_policy_targets(request)
    adapter.host._closable[_CALC] = adapter.host._closable[_NOTEPAD]
    with pytest.raises(IntegratedAgentConfigurationError):
        owner.derive_policy_targets(request)
    del adapter.host._closable[_CALC]
    owner.derive_policy_targets(request)

    # The adapters of the native Windows host ask nobody, so they can never be behind this tool.
    for kind in (HostApplicationCloseToolAdapter, HostApplicationLaunchToolAdapter):
        direct = kind.__new__(kind)
        object.__setattr__(registration, "adapter", direct)
        with pytest.raises(IntegratedAgentConfigurationError):
            owner.derive_policy_targets(request)


def test_closing_tool_belongs_to_one_host(tmp_path: Path) -> None:
    _surface, owner = _composed(_configuration(tmp_path, **_CLOSING))
    registration = owner.composition.require_registration(ToolId(_CLOSE))
    binding, host = registration.binding, registration.adapter.host
    integrated_governed_close_registration(binding, registration.adapter.service, host)
    for changed in (
        replace(binding, binding_id=integrated_host_binding_id(HostId("other"))),
        replace(binding, action_family="host.app.close"),
        replace(binding, tool_id=ToolId(_LAUNCH), action_family=_LAUNCH),
    ):
        with pytest.raises(IntegratedAgentConfigurationError):
            integrated_governed_close_registration(changed, registration.adapter.service, host)


def test_one_profile_never_uses_two_hosts(tmp_path: Path) -> None:
    configuration = _configuration(tmp_path)
    composed: list[dict[str, Any]] = []
    build = integrated_development_checkout_dogfood_profile

    def remember(**options: Any) -> IntegratedDogfoodProfile:
        composed.append(options)
        return build(**options)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(bootstrap, "integrated_development_checkout_dogfood_profile", remember)
        _composed(configuration)
    (options,) = composed
    both = build(**{**options, "close_host_id": _LOCAL}).execution_profile
    assert {str(tool) for tool in both.tool_ids} >= {_LAUNCH, _CLOSE}
    with pytest.raises(ValueError, match="two hosts"):
        build(**{**options, "close_host_id": HostId("other")})


def test_development_profile_accepts_nothing_else_on_the_host(tmp_path: Path) -> None:
    _surface, owner = _composed(_configuration(tmp_path, closable_applications=["notepad"]))
    profile: IntegratedExecutionProfile = owner.profile
    host_tools = {
        str(item.tool_id): item
        for item in profile.tool_bindings
        if isinstance(item, IntegratedDownstreamBridgeBinding)
        and str(item.tool_id)
        in {
            _LAUNCH,
            _CLOSE,
        }
    }
    launch, close = host_tools[_LAUNCH], host_tools[_CLOSE]
    others = tuple(item for item in profile.tool_bindings if item not in (launch, close))

    def accepted(*bindings: Any) -> bool:
        try:
            IntegratedDogfoodProfile(
                DogfoodTaskClass.DEVELOPMENT, replace(profile, tool_bindings=bindings)
            )
        except ValueError:
            return False
        return True

    assert accepted(*others, launch, close)
    assert accepted(*others, launch) and accepted(*others, close)
    for action in ("host.app.close", "host.window.focus", "host.window.list", "host.process.list"):
        other = replace(close, tool_id=ToolId(action), action_family=action)
        assert not accepted(*others, close, other) and not accepted(*others, other)
    twice = replace(close, tool_id=ToolId("host.window.close-again"))
    assert not accepted(*others, close, twice)


def test_closing_resource_is_the_program_and_never_a_window() -> None:
    assert host_application_resource(_LOCAL, _NOTEPAD).endswith("/application:notepad")
