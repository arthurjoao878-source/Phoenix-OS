"""The host service checks one close request, and never says anything about the window."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import replace
from datetime import datetime
from typing import Any
from uuid import uuid4

import pytest

from phoenix_os.audit import AuditLedger, AuditQuery, InMemoryAuditStore
from phoenix_os.events import Event, EventBus
from phoenix_os.host_automation import (
    HOST_APPLICATION_CLOSE_ACTION,
    HOST_APPLICATION_LAUNCH_ACTION,
    HOST_WINDOW_CLOSE_ACTION,
    HOST_WINDOW_FOCUS_ACTION,
    ContentFreeHostAutomationObserver,
    DeterministicHostAutomationAdapter,
    HostApplicationId,
    HostAutomationAuthorizationRejectedError,
    HostAutomationError,
    HostAutomationIndeterminateEffectError,
    HostAutomationObservabilityConfiguration,
    HostAutomationOperationDisabledError,
    HostAutomationService,
    HostEpoch,
    HostWindowCloseAuthorizer,
    HostWindowCloseRequest,
    HostWindowCloseResult,
    HostWindowCloseState,
    PolicyEngineHostAutomationAuthorizer,
    host_application_resource,
)
from phoenix_os.observability import InMemorySink, ObservabilityHub
from phoenix_os.policy import PolicyEngine, SecurityContext
from test_host_automation_authorization import _allow, _context, _RecordingPolicyEngine
from test_host_automation_observer import _APP_ID, _HOST_ID, _native

_RESOURCE = host_application_resource(_HOST_ID, _APP_ID)
_SECRET = "TOP-SECRET-NATIVE-ERROR-41"


def _request(application_id: HostApplicationId = _APP_ID) -> HostWindowCloseRequest:
    return HostWindowCloseRequest(host_id=_HOST_ID, application_id=application_id)


class _ClosingAdapter(DeterministicHostAutomationAdapter):
    failure: Exception | None = None
    requests: list[HostWindowCloseRequest]

    async def close_window(self, request: HostWindowCloseRequest) -> HostWindowCloseResult:
        self.requests.append(request)
        if self.failure is not None:
            raise self.failure
        return HostWindowCloseResult(
            request_id=request.request_id,
            host_id=request.host_id,
            host_epoch=self.host_epoch,
            application_id=request.application_id,
            state=HostWindowCloseState.STILL_OPEN,
            other_window_open=None,
        )


def _closing() -> _ClosingAdapter:
    native = _native()
    adapter = _ClosingAdapter(
        host_id=native.host_id,
        host_epoch=native.host_epoch,
        limits=native.limits,
        applications=(_APP_ID,),
    )
    adapter.requests = []
    return adapter


def _policy(*actions: str) -> _RecordingPolicyEngine:
    return _RecordingPolicyEngine(tuple(_allow(action, _RESOURCE) for action in actions))


def _service(adapter: Any, policy: PolicyEngine, **options: Any) -> HostAutomationService:
    return HostAutomationService(
        adapter=adapter, authorizer=PolicyEngineHostAutomationAuthorizer(policy), **options
    )


async def test_policy_is_asked_about_the_program_and_nothing_else() -> None:
    policy, request = _policy(HOST_WINDOW_CLOSE_ACTION), _request()
    adapter = _closing()
    await _service(adapter, policy).authorize_window_close(request, _context())
    assert [(item.action, item.resource) for item in policy.requests] == [
        ("host.window.close", _RESOURCE)
    ]
    assert dict(policy.requests[0].attributes) == {
        "host_id": str(_HOST_ID),
        "request_id": str(request.request_id),
        "application_id": str(_APP_ID),
    }
    assert adapter.requests == []


@pytest.mark.parametrize(
    "allowed",
    [
        (),
        (HOST_APPLICATION_LAUNCH_ACTION, HOST_APPLICATION_CLOSE_ACTION, HOST_WINDOW_FOCUS_ACTION),
    ],
)
async def test_no_other_permission_closes_a_window(allowed: tuple[str, ...]) -> None:
    adapter = _closing()
    service = _service(adapter, _policy(*allowed))
    for attempt in (service.authorize_window_close, service.close_window):
        with pytest.raises(HostAutomationAuthorizationRejectedError):
            await attempt(_request(), _context())
    assert adapter.requests == []


async def test_permission_for_one_program_is_not_permission_for_another() -> None:
    adapter = _closing()
    service = _service(adapter, _policy(HOST_WINDOW_CLOSE_ACTION))
    with pytest.raises(HostAutomationAuthorizationRejectedError):
        await service.close_window(_request(HostApplicationId("another")), _context())
    assert adapter.requests == []


async def test_only_an_authenticated_caller_with_the_right_request_is_checked() -> None:
    policy = _policy(HOST_WINDOW_CLOSE_ACTION)
    authorizer = PolicyEngineHostAutomationAuthorizer(policy)
    with pytest.raises(HostAutomationAuthorizationRejectedError):
        await authorizer.authorize_window_close(_request(), _context(authenticated=False))
    with pytest.raises(TypeError):
        await authorizer.authorize_window_close("notepad", _context())  # type: ignore[arg-type]
    assert policy.requests == []


async def _admitted(calls: list[str]) -> None:
    calls.append("admitted")


async def test_final_admission_comes_after_the_policy_and_before_the_effect() -> None:
    adapter, calls = _closing(), list[str]()
    service = _service(adapter, _policy(HOST_WINDOW_CLOSE_ACTION))
    result = await service.close_window(
        _request(), _context(), final_admission=lambda: _admitted(calls)
    )
    assert result.state is HostWindowCloseState.STILL_OPEN
    assert calls == ["admitted"] and len(adapter.requests) == 1

    async def refuse() -> None:
        raise HostAutomationAuthorizationRejectedError()

    with pytest.raises(HostAutomationAuthorizationRejectedError):
        await service.close_window(_request(), _context(), final_admission=refuse)
    assert len(adapter.requests) == 1


async def test_adapter_without_the_ability_is_refused_before_the_final_admission() -> None:
    calls = list[str]()
    service = _service(_native(), _policy(HOST_WINDOW_CLOSE_ACTION))
    with pytest.raises(HostAutomationOperationDisabledError):
        await service.close_window(_request(), _context(), final_admission=lambda: _admitted(calls))
    assert calls == []


async def test_authorizer_without_the_ability_closes_nothing() -> None:
    class Previous:
        """An authorizer written before a window could be closed."""

        async def _allow(self, request: object, context: SecurityContext) -> None:
            return None

        authorize_process_list = authorize_window_list = authorize_window_focus = _allow
        authorize_application_launch = authorize_application_close = _allow
        authorize_clipboard_write = authorize_clipboard_read = _allow

    adapter = _closing()
    service = HostAutomationService(adapter=adapter, authorizer=Previous())
    assert not isinstance(Previous(), HostWindowCloseAuthorizer)
    attempts: tuple[Callable[..., Awaitable[object]], ...] = (
        service.authorize_window_close,
        service.close_window,
    )
    for attempt in attempts:
        with pytest.raises(HostAutomationOperationDisabledError):
            await attempt(_request(), _context())
    assert adapter.requests == []


@pytest.mark.parametrize(
    ("failure", "seen", "outcome"),
    [
        (None, None, "succeeded"),
        (RuntimeError(_SECRET), HostAutomationIndeterminateEffectError, "indeterminate"),
        (HostAutomationOperationDisabledError(), HostAutomationOperationDisabledError, "failed"),
    ],
)
async def test_records_say_that_a_request_happened_and_nothing_about_it(
    failure: Exception | None, seen: type[HostAutomationError] | None, outcome: str
) -> None:
    events, captured = EventBus(), list[Event]()

    async def capture(event: Event) -> None:
        captured.append(event)

    await events.subscribe("*", capture)
    store, sink = InMemoryAuditStore(), InMemorySink(capacity=100)
    adapter = _closing()
    adapter.failure = failure
    service = _service(
        adapter,
        _policy(HOST_WINDOW_CLOSE_ACTION),
        observer=ContentFreeHostAutomationObserver(
            _HOST_ID,
            HostAutomationObservabilityConfiguration(),
            events=events,
            audit=AuditLedger(store),
            observability=ObservabilityHub((sink,)),
        ),
    )
    if seen is None:
        await service.close_window(_request(), _context())
    else:
        with pytest.raises(seen):
            await service.close_window(_request(), _context())

    names = [event.name for event in captured if event.name.startswith("host.")]
    assert names == [f"host.window.close.{kind}" for kind in ("started", outcome)]
    records = await store.read(AuditQuery(limit=100))
    text = repr((captured, records, (await sink.snapshot()).records))
    assert "host.window.close" in text
    assert _SECRET not in text and str(_APP_ID) not in text and "still_open" not in text


def test_request_and_result_refuse_values_of_another_kind() -> None:
    request = _request()
    result = HostWindowCloseResult(
        request.request_id, _HOST_ID, HostEpoch(), _APP_ID, HostWindowCloseState.CLOSED, True
    )
    naive = datetime(2026, 12, 25)
    wrong: tuple[tuple[Any, dict[str, Any]], ...] = (
        (request, {"host_id": "local"}),
        (request, {"application_id": "notepad"}),
        (request, {"request_id": "1"}),
        (request, {"created_at": naive}),
        (result, {"host_id": "local"}),
        (result, {"host_epoch": uuid4()}),
        (result, {"application_id": "notepad"}),
        (result, {"request_id": "1"}),
        (result, {"state": "closed"}),
        (result, {"other_window_open": 1}),
        (result, {"other_window_open": "no"}),
        (result, {"created_at": naive}),
    )
    for value, change in wrong:
        with pytest.raises((TypeError, ValueError)):
            replace(value, **change)
    assert replace(result, other_window_open=None).other_window_open is None
