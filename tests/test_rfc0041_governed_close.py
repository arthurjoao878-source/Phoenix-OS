"""One request to close a window, from the proposal to the record, with a real executor process."""

from __future__ import annotations

import asyncio
import io
import json
import sys
import time
from collections.abc import Callable
from dataclasses import fields, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from tests_support.pretended_desktop import PretendedDesktop, PretendedWindow

from phoenix_os.agent.approval import (
    PERSON_APPROVED_ADAPTERS,
    InMemoryToolApprovalService,
)
from phoenix_os.agent.authorization import canonical_tool_argument_digest
from phoenix_os.agent.contracts import ToolId, ToolInvocationResult, ToolResultStatus
from phoenix_os.agent.durable_attempts import StoreBackedDurableExecutionAttemptRecorder
from phoenix_os.agent.durable_contracts import (
    DurableLease,
    DurableRunStatus,
    ExecutionAttempt,
    ExecutionAttemptStatus,
)
from phoenix_os.agent.durable_lease import InMemoryDurableLeaseManager
from phoenix_os.agent.durable_lease_keepalive import StoreBackedDurableLeaseKeepaliveFactory
from phoenix_os.agent.durable_live_binding import StoreBackedDurableToolInvocationBindingProvider
from phoenix_os.agent.durable_memory import InMemoryDurableRunStore
from phoenix_os.agent.errors import (
    AgentApprovalRejectedError,
    AgentAuthorizationRejectedError,
    AgentCancelledError,
    AgentError,
    AgentStateConflictError,
    AgentTimeoutError,
)
from phoenix_os.agent.state import AgentCancellationToken
from phoenix_os.control_plane import task_runtime_bootstrap as bootstrap
from phoenix_os.control_plane.authority_integration import control_plane_authority_security_context
from phoenix_os.control_plane.task_failure_reason import TaskFailureReason
from phoenix_os.host_automation import executor_session
from phoenix_os.host_automation.close_driver import (
    GovernedCloseDurableToolExecutionDriver,
    _close_approval_request,
)
from phoenix_os.host_automation.contracts import (
    HostApplicationId,
    HostWindowCloseAdapter,
    HostWindowCloseRequest,
    HostWindowCloseState,
)
from phoenix_os.host_automation.errors import (
    HostApplicationNotConfiguredError,
    HostAutomationApprovalRejectedError,
    HostAutomationAuthorizationRejectedError,
    HostAutomationIndeterminateEffectError,
)
from phoenix_os.host_automation.executor_session import ExecutorTimes
from phoenix_os.host_automation.governed_close import (
    CloseAttempt,
    CloseTimes,
    GovernedWindowCloseToolAdapter,
    GovernedWindowHost,
    HostWindowNotAskedError,
    PreparedClose,
    governed_window_close_tool_descriptor,
)
from phoenix_os.host_automation.governed_launch import GovernedLaunchHost, LaunchTimes
from phoenix_os.host_automation.launch_record import launch_record
from phoenix_os.host_automation.service import HostAutomationService
from phoenix_os.host_automation.window_view import WindowsUnreadableError, WindowTarget
from phoenix_os.host_automation.windows_effects import WindowsApplicationProfile
from phoenix_os.policy import SecurityContext
from test_rfc0040_executor_session import _notes, _wait_until
from test_rfc0040_governed_launch import (  # noqa: F401
    _HOST,
    _NOTEPAD,
    _authentication,
    _Fallback,
    _reason,
    native_program_paths,
    not_elevated,
)
from test_rfc0040_governed_launch import _World as _LaunchWorld
from test_rfc0041_executor_session import closing_executor

_CLOSE = "host.window.close"
_CALC = HostApplicationId("calc")
_TIMES = CloseTimes(
    executor=ExecutorTimes(
        start=timedelta(seconds=10), order=timedelta(seconds=2), shutdown=timedelta(seconds=3)
    ),
    choice=timedelta(seconds=20),
    reading=timedelta(seconds=20),
    settling=timedelta(seconds=5),
    observation=timedelta(seconds=1.5),
    question_settled=timedelta(seconds=0.2),
    hidden_settled=timedelta(seconds=0.5),
)
_SECRET = "diary of a person.txt"
_State = HostWindowCloseState


class _Authorizer:
    """Allow the first requests and refuse the others, as a policy that changed would do."""

    def __init__(self, allowed: int = 99) -> None:
        self.allowed = allowed

    async def authorize_window_close(
        self, request: HostWindowCloseRequest, context: SecurityContext
    ) -> None:
        assert _CLOSE in context.permissions
        self.allowed -= 1
        if self.allowed < 0:
            raise HostAutomationAuthorizationRejectedError()

    async def _refuse(self, request: object, context: SecurityContext) -> None:
        raise HostAutomationAuthorizationRejectedError()

    authorize_process_list = authorize_window_list = authorize_window_focus = _refuse
    authorize_application_launch = authorize_application_close = _refuse
    authorize_clipboard_write = authorize_clipboard_read = _refuse


class _Person(io.StringIO):
    """Someone who answers each question in turn, and who may do something before that."""

    def __init__(self, *answers: str | Callable[[], str]) -> None:
        super().__init__()
        self._answers = list(answers)

    def readline(self, size: int | None = -1, /) -> str:  # type: ignore[override]
        answer = self._answers.pop(0) if self._answers else ""
        return answer if isinstance(answer, str) else answer()


class _World(_LaunchWorld):
    """One task that may close windows of two programs, and open none."""

    host: GovernedWindowHost
    adapter: Any

    def __init__(
        self,
        tmp_path: Path,
        *windows: PretendedWindow,
        behavior: str = "",
        times: CloseTimes = _TIMES,
        allowed: int = 99,
        permissions: tuple[str, ...] = ("tool.invoke", _CLOSE),
    ) -> None:
        self.tmp_path = tmp_path
        self.programs = tmp_path / "programs"
        self.programs.mkdir()
        for name in ("notepad", "calc"):
            (self.programs / f"{name}.exe").write_bytes(name.encode())
        self.desktop = PretendedDesktop(tmp_path, *windows)
        self.executor = closing_executor(tmp_path, behavior)
        self.times = times
        self.host = self.window_host()
        self.authorizer = _Authorizer(allowed)
        self.service = HostAutomationService(adapter=self.host, authorizer=self.authorizer)
        self.adapter = GovernedWindowCloseToolAdapter(self.service, self.host)
        self.descriptor = governed_window_close_tool_descriptor(self.host)
        self.approvals = InMemoryToolApprovalService(ttl=timedelta(minutes=5))
        self.resolver = bootstrap._StandalonePatchApprovalResolver(
            self.approvals, patches=False, closes_asked_by="dev"
        )
        authentication = _authentication(*permissions)
        self.resolver.bind(authentication)
        self.context = control_plane_authority_security_context(authentication)
        self.fallback = _Fallback()
        self.token = AgentCancellationToken()
        self.admissions = 0
        self.admission: Callable[[], None] = lambda: None
        self.attempt: ExecutionAttempt | None = None
        self.status: DurableRunStatus | None = None
        self.timeout = timedelta(minutes=4)
        self.recorded = True
        self.renewal = timedelta(seconds=1)

    def window_host(self) -> GovernedWindowHost:
        return GovernedWindowHost(
            host_id=_HOST,
            executor=self.executor,
            applications=[],
            closable=[
                WindowsApplicationProfile(
                    HostApplicationId(name),
                    str(self.programs / f"{name}.exe"),
                    str(self.programs),
                )
                for name in ("notepad", "calc")
            ],
            times=LaunchTimes(executor=self.times.executor),
            close_times=self.times,
            desktop=self.desktop,
        )

    def driver(self, store: InMemoryDurableRunStore, lease: DurableLease) -> Any:
        return GovernedCloseDurableToolExecutionDriver(
            fallback=self.fallback,
            binding_provider=StoreBackedDurableToolInvocationBindingProvider(
                store=store,
                lease_manager=store.lease_manager,
                lease=lease,
                invocation_record=launch_record if self.recorded else None,
            ),
            recorder=StoreBackedDurableExecutionAttemptRecorder(
                store=store, lease_manager=store.lease_manager
            ),
            lease_keepalive_factory=StoreBackedDurableLeaseKeepaliveFactory(
                lease_manager=store.lease_manager, renewal_interval=self.renewal
            ),
            lease=lease,
            approval_service=self.approvals,
            approval_resolver=self.resolver,
        )

    @property
    def asked(self) -> list[int]:
        """The windows that the executor really asked to close."""

        return list(self.desktop.asked())

    @property
    def received(self) -> list[str]:
        """What reached the executor. This needs the behavior ``echo``."""

        lines = [line for line in _notes(self.tmp_path) if line.startswith("{")]
        return [json.loads(line)["type"] for line in lines]


# Tests search for these numbers where they must not be. They are long, because five digits may
# appear by chance inside a digest or a run identifier.
_PRIVATE_WINDOW, _PRIVATE_THREAD, _PRIVATE_PROCESS = 3_070_707_070, 3_080_808_080, 3_090_909_090
_PRIVATE_NUMBERS = (str(_PRIVATE_WINDOW), str(_PRIVATE_THREAD), str(_PRIVATE_PROCESS))


def _window(tmp_path: Path, number: int = 101, **values: Any) -> PretendedWindow:
    program = str(tmp_path / "programs" / f"{values.pop('of', 'notepad')}.exe")
    return PretendedWindow(number, values.pop("title", _SECRET), program, **values)


def _types(monkeypatch: pytest.MonkeyPatch, *answers: str | Callable[[], str]) -> None:
    monkeypatch.setattr(sys, "stdin", _Person(*answers))


def _doing(action: Callable[[], object], answer: str = "CLOSE\n") -> Callable[[], str]:
    def act() -> str:
        action()
        return answer

    return act


def _state(result: ToolInvocationResult) -> tuple[ToolResultStatus, object, object]:
    output = dict(result.output or {})
    return result.status, output.get("state"), output.get("other_window_open")


# --- What the person sees and approves


def test_approved_request_closes_one_window_and_is_recorded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    world = _World(tmp_path, _window(tmp_path), _window(tmp_path, 102, of="calc"))
    _types(monkeypatch, "CLOSE\n")
    result = world.run()

    assert _state(result) == (ToolResultStatus.SUCCEEDED, "closed", False)
    assert world.asked == [101] and world.admissions == 1
    assert world.attempt is not None and world.status is DurableRunStatus.ACTIVE
    assert world.attempt.status is ExecutionAttemptStatus.SUCCEEDED
    assert world.resolver.closed_windows == ("notepad",)
    assert world.resolver.unconfirmed_window is None
    review = capsys.readouterr().err
    assert review.startswith("\nPhoenix window close review\n  run_id:")
    assert f'  window title:     "{_SECRET}"\n' in review
    assert f"  program:          {world.programs / 'notepad.exe'}\n" in review
    assert review.endswith(
        "\nPhoenix waits up to 20 seconds for this answer.\n"
        "Type CLOSE to ask exactly this window to close, once: "
    )


def test_model_receives_the_state_and_nothing_about_the_window(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    window = _window(
        tmp_path,
        _PRIVATE_WINDOW,
        thread=_PRIVATE_THREAD,
        process=_PRIVATE_PROCESS,
        kind="SecretClass",
    )
    world = _World(tmp_path, window, _window(tmp_path, 102))
    _types(monkeypatch, "1\n", "CLOSE\n")
    result = world.run()
    assert dict(result.output or {}) == {
        "application_id": "notepad",
        "state": "closed",
        "result": "That window is closed. The program still has another open window. If the user "
        "asked to close all of them, close the next one too.",
        "other_window_open": True,
    }
    public = repr(result) + repr(world.attempt) + repr(world.adapter) + repr(world.descriptor)
    for private in (_SECRET, *_PRIVATE_NUMBERS, "SecretClass", window.program):
        assert private not in public and json.dumps(private)[1:-1] not in public


def test_only_the_person_chooses_between_windows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    windows = [_window(tmp_path, number, title=f"file {number}") for number in (101, 102, 103)]
    world = _World(tmp_path, *windows)
    _types(monkeypatch, "2\n", "CLOSE\n")
    assert _state(world.run()) == (ToolResultStatus.SUCCEEDED, "closed", True)
    assert world.asked == [102]
    text = capsys.readouterr().err
    choice, review = text.split("Phoenix window close review")
    assert "Phoenix found 3 open windows of notepad, the front one first.\n" in choice
    assert choice.index("file 101") < choice.index("file 102") < choice.index("file 103")
    assert choice.endswith(
        "\nPhoenix waits up to 20 seconds for this answer.\nType the number of one window: \n"
    )
    assert "file 102" in review and "file 101" not in review and "file 103" not in review


@pytest.mark.parametrize("typed", ["", "\n", "0\n", "3\n", "01\n", "CLOSE\n", "1 2\n", "\uff11\n"])
def test_anything_but_a_listed_number_is_a_refusal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    typed: str,
) -> None:
    world = _World(tmp_path, _window(tmp_path), _window(tmp_path, 102))
    _types(monkeypatch, typed, "CLOSE\n")
    assert _reason(world.refused()) is TaskFailureReason.CLOSE_NOT_APPROVED
    assert (world.asked, world.attempt, world.status) == ([], None, DurableRunStatus.ACTIVE)
    assert "review" not in capsys.readouterr().err


@pytest.mark.parametrize("number", [0, -1, 3, True, "1"])
def test_number_outside_the_list_chooses_no_window(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, number: object
) -> None:
    """The terminal refuses it before. This is for any other way to ask a person."""

    world = _World(tmp_path, _window(tmp_path), _window(tmp_path, 102))

    async def choose(*_choice: object, **_waiting: object) -> object:
        return number

    monkeypatch.setattr(world.resolver, "choose_window", choose)
    _types(monkeypatch, "CLOSE\n")
    assert _reason(world.refused()) is TaskFailureReason.CLOSE_NOT_APPROVED
    assert world.asked == [] and world.attempt is None


@pytest.mark.parametrize(
    "typed", ["", "\n", "close\n", "CLOSE it\n", " CLOSE\n", "OPEN\n", "yes\n", "1\n"]
)
def test_anything_but_the_exact_word_closes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, typed: str
) -> None:
    world = _World(tmp_path, _window(tmp_path), behavior="echo")
    _types(monkeypatch, typed)
    assert _reason(world.refused()) is TaskFailureReason.CLOSE_NOT_APPROVED
    assert (world.asked, world.attempt, world.status) == ([], None, DurableRunStatus.ACTIVE)
    assert world.received == ["open", "close"]
    assert world.resolver.closed_windows == () and world.resolver.unconfirmed_window is None


def test_choosing_is_not_approving(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    world = _World(tmp_path, _window(tmp_path), _window(tmp_path, 102))
    _types(monkeypatch, "1\n", "1\n")
    assert _reason(world.refused()) is TaskFailureReason.CLOSE_NOT_APPROVED
    assert world.asked == [] and world.attempt is None


def test_only_the_nine_windows_in_front_can_be_chosen(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    windows = [_window(tmp_path, number, title=f"file {number}") for number in range(101, 113)]
    world = _World(tmp_path, *windows)
    _types(monkeypatch, "10\n")
    assert _reason(world.refused()) is TaskFailureReason.CLOSE_NOT_APPROVED
    text = capsys.readouterr().err
    assert "Phoenix found 12 open windows of notepad, and shows the 9 closest" in text
    assert "file 109" in text and "file 110" not in text


@pytest.mark.parametrize(
    ("condition", "state", "line"),
    [
        ("protected", "protected", "Phoenix may not close this window of notepad"),
        ("not_responding", "not_responding", "notepad is not responding"),
        ("question_open", "question_open", "notepad is asking something on the screen"),
    ],
)
@pytest.mark.parametrize("windows", [1, 2])
def test_window_that_cannot_be_asked_needs_no_review(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    condition: str,
    state: str,
    line: str,
    windows: int,
) -> None:
    others = [_window(tmp_path, 102, title="another")] if windows == 2 else []
    blocked = _window(tmp_path, condition=condition)
    world = _World(tmp_path, blocked, *others, behavior="echo")
    _types(monkeypatch, "1\n", "CLOSE\n")
    assert _state(world.run()) == (ToolResultStatus.SUCCEEDED, state, windows == 2)
    assert world.received == ["open", "close"] and world.asked == []
    assert world.attempt is not None
    assert world.attempt.status is ExecutionAttemptStatus.SUCCEEDED
    text = capsys.readouterr().err
    assert "review" not in text and f"\nphoenix: {line}" in text
    assert ("Type the number" in text) is (windows == 2)
    assert world.resolver.closed_windows == ()


def test_nobody_is_asked_when_there_is_no_window(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A title of another program is not even read, and the executor does not start."""

    world = _World(tmp_path, _window(tmp_path, of="calc"))
    _types(monkeypatch, "CLOSE\n")
    assert _state(world.run()) == (ToolResultStatus.SUCCEEDED, "no_window", False)
    assert capsys.readouterr().err == (
        "\nphoenix: notepad has no open window, so nothing was asked to close\n"
    )
    assert set(world.desktop.programs_read) == {str(world.programs / "notepad.exe")}
    assert _notes(tmp_path) == [] and world.host._session is None
    assert world.attempt is not None
    assert world.attempt.status is ExecutionAttemptStatus.SUCCEEDED


def test_approval_that_was_already_used_closes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = _World(tmp_path, _window(tmp_path))
    ask, answer = world.approvals.request, world.resolver.resolve_prepared_close
    asked: list[Any] = []

    async def request(*arguments: Any) -> Any:
        asked.extend(arguments)
        return await ask(*arguments)

    async def resolve(*arguments: Any, **options: Any) -> Any:
        evidence = await answer(*arguments, **options)
        await world.approvals.verify_and_consume(evidence, *asked)
        return evidence

    monkeypatch.setattr(world.approvals, "request", request)
    monkeypatch.setattr(world.resolver, "resolve_prepared_close", resolve)
    _types(monkeypatch, "CLOSE\n")
    assert isinstance(world.refused(), AgentApprovalRejectedError)
    assert world.asked == [] and world.attempt is None


@pytest.mark.parametrize("problem", ["another tool", "closing is off", "nobody is signed in"])
def test_terminal_asks_only_for_the_closing_tool_and_a_bound_person(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    problem: str,
) -> None:
    world = _World(tmp_path, _window(tmp_path), _window(tmp_path, 102))
    if problem == "another tool":
        monkeypatch.setattr(bootstrap, "GOVERNED_CLOSE_TOOL_ADAPTER_ID", "other-tool")
    elif problem == "closing is off":
        world.resolver._closes_asked_by = None
    else:
        world.resolver.unbind()
    _types(monkeypatch, "1\n", "CLOSE\n")
    assert _reason(world.refused()) is TaskFailureReason.CLOSE_NOT_APPROVED
    assert "review" not in capsys.readouterr().err and world.asked == []


def test_broken_terminal_closes_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    world = _World(tmp_path, _window(tmp_path))
    _types(monkeypatch, "CLOSE\n")
    screen = io.StringIO()
    screen.close()
    monkeypatch.setattr(sys, "stderr", screen)
    assert _reason(world.refused()) is TaskFailureReason.CLOSE_NOT_APPROVED
    assert world.asked == []


def test_keys_pressed_before_each_question_are_not_an_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    world = _World(tmp_path, _window(tmp_path), _window(tmp_path, 102))
    shown: list[str] = []
    monkeypatch.setattr(
        bootstrap, "_discard_typed_ahead", lambda: shown.append(capsys.readouterr().err)
    )
    _types(monkeypatch, "1\n", "CLOSE\n")
    assert world.run().status is ToolResultStatus.SUCCEEDED
    assert len(shown) == 2
    assert _SECRET in shown[0] and "Type the number" not in shown[0]
    assert "close review" in shown[1] and "Type CLOSE" not in shown[1]


def test_approval_is_bound_to_everything_that_was_reviewed(tmp_path: Path) -> None:
    window = _window(tmp_path)
    world = _World(tmp_path, window)
    invocation = world.invocation()
    view = world.desktop.windows(window.program)[0]
    prepared = PreparedClose(_NOTEPAD, window.program, view, "b" * 64)

    def digest(value: PreparedClose, host: GovernedWindowHost = world.host) -> str:
        request = _close_approval_request(invocation, host, value, deadline=invocation.deadline)
        assert request.run_id == invocation.run_id and request.call_id == invocation.call_id
        return canonical_tool_argument_digest(request.arguments)

    changed = [
        prepared,
        replace(prepared, application_id=_CALC),
        replace(prepared, program="C:/b.exe"),
        replace(prepared, executor_sha256="c" * 64),
    ]
    for item in fields(WindowTarget):
        value = getattr(view.target, item.name)
        other: Any = value + 1 if isinstance(value, int) else "d" * 64
        target = replace(view.target, **{item.name: other})
        changed.append(replace(prepared, window=replace(view, target=target)))
    digests = {digest(value) for value in changed} | {digest(prepared, world.window_host())}
    assert len(digests) == 11


def test_permission_to_open_is_not_permission_to_close(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    permissions = ("tool.invoke", "host.app.launch", "host.app.close", "host.window.focus")
    world = _World(tmp_path, _window(tmp_path), permissions=permissions)
    _types(monkeypatch, "CLOSE\n")
    reason = _reason(world.refused())
    assert reason is TaskFailureReason.CLOSE_PERMISSION_MISSING
    assert "phoenix operator permissions" in reason.value
    assert world.desktop.programs_read == [] and world.host._session is None
    assert capsys.readouterr().err == ""


def test_an_approver_needs_the_permission_to_close() -> None:
    assert PERSON_APPROVED_ADAPTERS["governed-window-close"] == _CLOSE


# --- Time


def test_choice_does_not_reduce_the_time_to_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Measured on the screen, because every automatic answer hides a window that is too short."""

    moments: dict[str, float] = {}

    class Screen(io.StringIO):
        def write(self, text: str, /) -> int:
            for mark in ("Type CLOSE", "no answer in time"):
                if mark in text:
                    moments[mark] = time.monotonic()
            return super().write(text)

    second = timedelta(seconds=1)
    times = replace(_TIMES, choice=4 * second, reading=2 * second, settling=2 * second)
    world = _World(tmp_path, _window(tmp_path), _window(tmp_path, 102), times=times)
    world.timeout = times.total
    _types(monkeypatch, _doing(lambda: time.sleep(2.5), "1\n"), _doing(lambda: time.sleep(3)))
    monkeypatch.setattr(sys, "stderr", Screen())
    assert _reason(world.refused()) is TaskFailureReason.CLOSE_NOT_APPROVED
    assert moments["no answer in time"] - moments["Type CLOSE"] >= 1.9
    assert world.asked == []


def test_choice_that_comes_too_late_is_a_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    times = replace(_TIMES, choice=timedelta(seconds=1))
    world = _World(tmp_path, _window(tmp_path), _window(tmp_path, 102), times=times)
    _types(monkeypatch, _doing(lambda: time.sleep(1.5), "1\n"), "CLOSE\n")
    assert _reason(world.refused()) is TaskFailureReason.CLOSE_NOT_APPROVED
    text = capsys.readouterr().err
    assert "no answer in time; nothing was approved" in text and "review" not in text


def test_answer_in_the_last_moment_still_has_the_whole_order_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    times = replace(_TIMES, reading=timedelta(seconds=2), settling=timedelta(seconds=1))
    world = _World(tmp_path, _window(tmp_path), behavior="order:wait 1.4", times=times)
    world.timeout = times.total
    _types(monkeypatch, _doing(lambda: time.sleep(1.6)))
    assert _state(world.run())[1] == "closed"
    assert world.asked == [101]


def test_task_is_still_held_after_a_slow_choice_and_a_slow_reading(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = _World(tmp_path, _window(tmp_path), _window(tmp_path, 102))
    # The lease of the task lasts 3 seconds.
    _types(monkeypatch, _doing(lambda: time.sleep(2), "1\n"), _doing(lambda: time.sleep(2)))
    assert world.run().status is ToolResultStatus.SUCCEEDED


@pytest.mark.parametrize("windows", [1, 2])
def test_person_is_not_asked_when_the_time_would_not_be_enough(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    windows: int,
) -> None:
    world = _World(tmp_path, *(_window(tmp_path, 100 + number) for number in range(windows)))
    world.timeout = _TIMES.after_review + (windows - 1) * _TIMES.choice
    _types(monkeypatch, "1\n", "CLOSE\n")
    assert isinstance(world.refused(), AgentTimeoutError)
    assert world.asked == [] and capsys.readouterr().err == ""


def test_default_times_follow_the_specification() -> None:
    times, second = CloseTimes(), timedelta(seconds=1)
    assert (times.choice, times.reading) == (60 * second, 120 * second)
    assert (times.observation, times.question_settled) == (10 * second, second)
    assert times.hidden_settled == 3 * second
    assert times.executor == ExecutorTimes(10 * second, 15 * second, 5 * second)
    assert times.after_review > times.reading + times.observation + 20 * second
    assert times.total >= times.after_review + times.choice + 10 * second
    assert times.total <= timedelta(minutes=5)
    for wrong in (
        {"reading": timedelta(0)},
        {"choice": timedelta(0)},
        {"settling": -second},
        {"hidden_settled": timedelta(0)},
        {"reading": timedelta(minutes=5)},
    ):
        with pytest.raises(ValueError):
            replace(times, **wrong)  # type: ignore[arg-type]


def test_one_executor_has_one_set_of_times(tmp_path: Path) -> None:
    world = _World(tmp_path)
    with pytest.raises(ValueError, match="two sets of times"):
        GovernedWindowHost(
            host_id=_HOST,
            executor=world.executor,
            applications=[],
            closable=list(world.host._closable.values()),
            close_times=_TIMES,
        )


# --- The target changes, so nothing is asked


@pytest.mark.parametrize(
    "change",
    [
        {"title": "another.txt"},
        {"title": _SECRET + " "},
        {"kind": "Another"},
        {"thread": 22},
        {"process": 1_002},
        {"creation_time": 134_110_602_680_000_001},
        {"number": 199},
    ],
)
def test_no_order_leaves_when_the_window_changed_during_the_reading(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    change: dict[str, Any],
) -> None:
    window = _window(tmp_path)
    world = _World(tmp_path, window, behavior="echo")
    _types(monkeypatch, _doing(lambda: world.desktop.show(replace(window, **change))))
    another = not {"title", "kind"} & set(change)
    assert _state(world.run()) == (ToolResultStatus.SUCCEEDED, "changed", another)
    assert world.received == ["open", "close"] and world.asked == []
    assert "changed or closed after it was shown" in capsys.readouterr().err
    assert world.attempt is not None
    assert world.attempt.status is ExecutionAttemptStatus.SUCCEEDED


@pytest.mark.parametrize("condition", ["protected", "not_responding", "question_open"])
def test_no_order_leaves_when_the_window_may_not_be_asked_any_more(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, condition: str
) -> None:
    world = _World(tmp_path, _window(tmp_path), behavior="echo")
    _types(monkeypatch, _doing(lambda: world.desktop.change(101, condition=condition)))
    assert _state(world.run()) == (ToolResultStatus.SUCCEEDED, condition, False)
    assert world.received == ["open", "close"] and world.asked == []


def test_window_that_closed_during_the_reading_is_not_called_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = _World(tmp_path, _window(tmp_path), behavior="echo")
    _types(monkeypatch, _doing(world.desktop.show))
    assert _state(world.run()) == (ToolResultStatus.SUCCEEDED, "changed", False)
    assert world.received == ["open", "close"] and world.resolver.closed_windows == ()


def test_window_that_changed_during_the_choice_is_not_reviewed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    world = _World(tmp_path, _window(tmp_path), _window(tmp_path, 102), behavior="echo")
    _types(monkeypatch, _doing(lambda: world.desktop.change(101, title="other"), "1\n"), "CLOSE\n")
    assert _state(world.run()) == (ToolResultStatus.SUCCEEDED, "changed", True)
    assert world.received == ["open", "close"] and "review" not in capsys.readouterr().err


def test_windows_change_places_during_the_choice_and_the_chosen_one_is_asked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first, second = _window(tmp_path, 101), _window(tmp_path, 102)
    world = _World(tmp_path, first, second)
    _types(monkeypatch, _doing(lambda: world.desktop.show(second, first), "1\n"), "CLOSE\n")
    assert _state(world.run()) == (ToolResultStatus.SUCCEEDED, "closed", True)
    assert world.asked == [101]


# --- What the program did


@pytest.mark.parametrize(
    ("reaction", "state", "line"),
    [
        (((0, "gone"),), "closed", ""),
        (((0.7, "gone"),), "closed", ""),
        (((0, "question_open"), (0.1, "gone")), "closed", ""),
        (((0, "hidden"), (0.3, "gone")), "closed", ""),
        (((0, "hidden"),), "hidden", "is not on the screen any more"),
        (((0, "question_open"),), "question_open", "only you can answer it"),
        (((0.5, "question_open"),), "question_open", "only you can answer it"),
        (((0, "open"),), "still_open", "was asked to close and is still open"),
        (((5, "gone"),), "still_open", "was asked to close and is still open"),
        (((0, "question_open"), (0.1, "open")), "still_open", "is still open"),
    ],
)
def test_result_is_what_phoenix_saw(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    reaction: tuple[tuple[float, str], ...],
    state: str,
    line: str,
) -> None:
    world = _World(tmp_path, _window(tmp_path, reaction=reaction))
    _types(monkeypatch, "CLOSE\n")
    assert _state(world.run()) == (ToolResultStatus.SUCCEEDED, state, False)
    assert world.asked == [101]  # Asked once, whatever the program did.
    assert world.attempt is not None
    assert world.attempt.status is ExecutionAttemptStatus.SUCCEEDED
    assert world.resolver.closed_windows == (("notepad",) if state == "closed" else ())
    said = capsys.readouterr().err.partition("once: ")[2]
    assert line in said and (said == "") is (state == "closed")


def test_program_that_opens_another_window_closed_the_first_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    another = _window(tmp_path, 102, title="Welcome")
    world = _World(tmp_path, _window(tmp_path, opens=another))
    _types(monkeypatch, "CLOSE\n")
    assert _state(world.run()) == (ToolResultStatus.SUCCEEDED, "closed", True)


def test_new_title_does_not_make_it_another_window(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = _World(tmp_path, _window(tmp_path, reaction=((0, "open"),)))

    def rename(count: int) -> None:
        if world.desktop.asked():
            world.desktop.before_reading = lambda _count: None
            world.desktop.change(101, title="notes.txt (closing)", executor_sees=False)

    world.desktop.before_reading = rename
    _types(monkeypatch, "CLOSE\n")
    assert _state(world.run()) == (ToolResultStatus.SUCCEEDED, "still_open", False)


def test_executor_that_only_says_it_asked_is_not_believed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = _World(tmp_path, _window(tmp_path), behavior="lie")
    _types(monkeypatch, "CLOSE\n")
    assert _state(world.run()) == (ToolResultStatus.SUCCEEDED, "still_open", False)


@pytest.mark.parametrize(
    ("reason", "state"),
    [
        ("window_changed", "changed"),
        ("window_protected", "protected"),
        ("window_not_responding", "not_responding"),
        ("question_open", "question_open"),
    ],
)
def test_executor_may_see_the_change_first(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reason: str, state: str
) -> None:
    world = _World(tmp_path, _window(tmp_path), behavior=f"refuse:{reason}")
    _types(monkeypatch, "CLOSE\n")
    assert _state(world.run()) == (ToolResultStatus.SUCCEEDED, state, False)
    assert world.asked == [] and world.resolver.unconfirmed_window is None


@pytest.mark.parametrize("reason", ["order_refused", "windows_refused"])
def test_executor_that_asked_nothing_is_a_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reason: str
) -> None:
    world = _World(tmp_path, _window(tmp_path), behavior=f"refuse:{reason}")
    _types(monkeypatch, "CLOSE\n")
    assert _reason(world.refused()) is TaskFailureReason.CLOSE_NOT_ASKED
    assert world.attempt is not None and world.asked == []
    assert world.attempt.status is ExecutionAttemptStatus.FAILED
    assert world.attempt.error_code == "close_not_asked"
    assert world.resolver.closed_windows == () and world.resolver.unconfirmed_window is None


def test_windows_that_cannot_be_read_at_the_end_are_not_counted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = _World(tmp_path, _window(tmp_path))

    def fail(_count: int) -> None:
        if world.desktop.asked():
            raise WindowsUnreadableError()

    world.desktop.before_reading = fail
    _types(monkeypatch, "CLOSE\n")
    result = world.run()
    assert _state(result) == (ToolResultStatus.SUCCEEDED, "closed", None)
    assert "other_window_open" not in dict(result.output or {})


# --- Nothing was asked, and Phoenix can say why


@pytest.mark.parametrize(("allowed", "recorded"), [(0, False), (1, False), (2, True)])
def test_policy_that_changes_refuses_before_the_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, allowed: int, recorded: bool
) -> None:
    world = _World(tmp_path, _window(tmp_path), allowed=allowed, behavior="echo")
    _types(monkeypatch, "CLOSE\n")
    assert isinstance(world.refused(), AgentAuthorizationRejectedError)
    assert "order" not in world.received and world.resolver.unconfirmed_window is None
    assert (world.desktop.programs_read == []) is (allowed == 0)
    assert (world.attempt is not None) is recorded
    if world.attempt is not None:
        assert world.attempt.status is ExecutionAttemptStatus.FAILED


@pytest.mark.parametrize("windows", [0, 1])
@pytest.mark.parametrize(
    ("error", "status"),
    [
        (AgentAuthorizationRejectedError, ExecutionAttemptStatus.FAILED),
        (AgentCancelledError, ExecutionAttemptStatus.CANCELLED),
    ],
)
def test_final_admission_refuses_before_the_order(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    error: type[AgentError],
    status: ExecutionAttemptStatus,
    windows: int,
) -> None:
    world = _World(tmp_path, *[_window(tmp_path)] * windows)

    def refuse() -> None:
        raise error()

    world.admission = refuse
    _types(monkeypatch, "CLOSE\n")
    assert isinstance(world.refused(), error)
    assert world.attempt is not None and world.attempt.status is status
    assert world.asked == []


@pytest.mark.parametrize("behavior", ["not-governed", "ready:exit", "ready:other-version"])
def test_executor_that_is_not_ready_is_found_before_any_question(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    behavior: str,
) -> None:
    world = _World(tmp_path, _window(tmp_path), _window(tmp_path, 102), behavior=behavior)
    _types(monkeypatch, "1\n", "CLOSE\n")
    error = world.refused()
    assert error.failure_reason == "close_executor_not_ready"
    assert _reason(error) is TaskFailureReason.LAUNCH_EXECUTOR_NOT_READY
    assert world.attempt is None and capsys.readouterr().err == ""


@pytest.mark.parametrize("problem", ["missing", "unreadable"])
def test_windows_that_cannot_be_read_end_the_task_without_a_question(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    problem: str,
) -> None:
    world = _World(tmp_path, _window(tmp_path))

    def fail(_count: int) -> None:
        raise WindowsUnreadableError()

    if problem == "missing":
        (world.programs / "notepad.exe").unlink()
    else:
        world.desktop.before_reading = fail
    _types(monkeypatch, "CLOSE\n")
    assert _reason(world.refused()) is (
        TaskFailureReason.LAUNCH_PROGRAM_NOT_READY
        if problem == "missing"
        else TaskFailureReason.CLOSE_WINDOWS_UNREADABLE
    )
    assert world.attempt is None and capsys.readouterr().err == ""
    assert _notes(tmp_path) == []


@pytest.mark.parametrize("problem", ["missing", "unreadable"])
def test_windows_that_cannot_be_read_after_the_review_receive_no_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, problem: str
) -> None:
    world = _World(tmp_path, _window(tmp_path), behavior="echo")

    def fail(_count: int) -> None:
        raise WindowsUnreadableError()

    def act() -> None:
        if problem == "missing":
            (world.programs / "notepad.exe").unlink()
        else:
            world.desktop.before_reading = fail

    _types(monkeypatch, _doing(act))
    assert _reason(world.refused()) is TaskFailureReason.CLOSE_NOT_ASKED
    assert world.attempt is not None
    assert world.attempt.status is ExecutionAttemptStatus.FAILED
    assert "order" not in world.received


@pytest.mark.parametrize("windows", [0, 1])
def test_record_that_cannot_name_the_program_receives_no_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, windows: int
) -> None:
    world = _World(tmp_path, *[_window(tmp_path)] * windows)
    world.recorded = False
    _types(monkeypatch, "CLOSE\n")
    assert isinstance(world.refused(), AgentStateConflictError)
    assert world.asked == [] and world.attempt is None


def test_executor_that_left_during_the_review_receives_no_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = _World(tmp_path, _window(tmp_path))

    def leave() -> None:
        session = world.host._session
        assert session is not None
        session._process.terminate()
        while session._process.active_processes():
            time.sleep(0.01)

    _types(monkeypatch, _doing(leave))
    assert _reason(world.refused()) is TaskFailureReason.CLOSE_NOT_ASKED
    assert world.attempt is not None and world.asked == []
    assert world.attempt.status is ExecutionAttemptStatus.FAILED


# --- Phoenix does not know


_LOST = ["order:hang", "order:exit", "order:other-version", 'order:set {"outcome": "closed"}']


@pytest.mark.parametrize("behavior", [*_LOST, "leave-before"])
@pytest.mark.parametrize("sight", ["open", "question_open", "hidden"])
def test_lost_answer_with_the_window_still_there_is_not_known(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, behavior: str, sight: str
) -> None:
    world = _World(tmp_path, _window(tmp_path, reaction=((0, sight),)), behavior=behavior)
    _types(monkeypatch, "CLOSE\n")
    result = world.run()
    assert (result.status, result.error_code) == (
        ToolResultStatus.INDETERMINATE,
        "close_not_confirmed",
    )
    assert world.status is DurableRunStatus.INDETERMINATE_TOOL
    assert world.attempt is not None
    assert world.attempt.status is ExecutionAttemptStatus.INDETERMINATE
    assert world.resolver.unconfirmed_window == "notepad"
    assert world.resolver.closed_windows == ()


@pytest.mark.parametrize("behavior", _LOST)
def test_lost_answer_with_the_window_gone_is_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, behavior: str
) -> None:
    world = _World(tmp_path, _window(tmp_path), behavior=behavior)
    _types(monkeypatch, "CLOSE\n")
    assert _state(world.run()) == (ToolResultStatus.SUCCEEDED, "closed", False)
    assert world.resolver.closed_windows == ("notepad",)
    assert world.resolver.unconfirmed_window is None


@pytest.mark.parametrize("sight", ["open", "gone"])
def test_lost_answer_of_an_executor_that_was_not_seen_to_end_is_the_same_doubt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sight: str
) -> None:
    window = _window(tmp_path, reaction=((0, sight),))
    world = _World(tmp_path, window, behavior="order:hang")
    end, ended = executor_session.ExecutorSession._end, []

    async def not_seen(session: executor_session.ExecutorSession) -> None:
        await end(session)
        ended.append(session)
        if len(ended) == 1:
            raise executor_session.ExecutorNotEndedError()

    monkeypatch.setattr(executor_session.ExecutorSession, "_end", not_seen)
    _types(monkeypatch, "CLOSE\n")
    result = world.run()
    assert ended and (result.error_code == "close_not_confirmed") is (sight == "open")
    assert world.resolver.closed_windows == (("notepad",) if sight == "gone" else ())
    assert world.resolver.unconfirmed_window == ("notepad" if sight == "open" else None)


@pytest.mark.parametrize("behavior", ["order:hang", ""])
@pytest.mark.parametrize("sight", ["open", "hidden", "gone"])
def test_stopping_phoenix_records_what_is_known(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, behavior: str, sight: str
) -> None:
    """Stopped while it waits for the answer, and while it watches the window."""

    minute = timedelta(minutes=1)  # Phoenix waits longer than any machine needs to stop it.
    executor = replace(_TIMES.executor, order=minute)
    times = replace(_TIMES, executor=executor, observation=minute, hidden_settled=minute)
    before = "open" if sight == "gone" else sight
    window = _window(tmp_path, reaction=((0, before),))
    world = _World(tmp_path, window, behavior=behavior, times=times)

    async def run() -> None:
        task = asyncio.create_task(world.launch())
        await asyncio.to_thread(_wait_until, lambda: bool(world.asked))
        if not behavior:
            await asyncio.to_thread(_wait_until, lambda: world.desktop.looks > 1)
        if sight == "gone":
            world.desktop.show()  # It closes in the moment in which Phoenix is stopped.
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    _types(monkeypatch, "CLOSE\n")
    asyncio.run(run())
    assert world.attempt is not None and world.asked == [101]
    known = sight == "gone"
    assert world.attempt.status is (
        ExecutionAttemptStatus.SUCCEEDED if known else ExecutionAttemptStatus.INDETERMINATE
    )
    assert world.resolver.closed_windows == (("notepad",) if known else ())
    assert (world.resolver.unconfirmed_window is None) is known


@pytest.mark.parametrize("answers", [("1\n",), ("1\n", "CLOSE\n")])
def test_stopping_during_a_question_leaves_no_attempt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, answers: tuple[str, ...]
) -> None:
    world = _World(tmp_path, _window(tmp_path), _window(tmp_path, 102))

    async def run() -> None:
        loop = asyncio.get_running_loop()

        def stop() -> None:
            loop.call_soon_threadsafe(world.token.cancel)
            time.sleep(0.3)

        _types(monkeypatch, *answers[:-1], _doing(stop, answers[-1]))
        with pytest.raises(AgentCancelledError):
            await world.launch()

    asyncio.run(run())
    assert world.asked == [] and world.attempt is None


@pytest.mark.parametrize(
    ("behavior", "reaction", "status"),
    [
        ("order:wait 0.5", ((0, "gone"),), ExecutionAttemptStatus.SUCCEEDED),
        ("order:hang", ((0, "open"),), ExecutionAttemptStatus.INDETERMINATE),
    ],
)
def test_lost_lease_ends_the_task_but_not_the_record(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    behavior: str,
    reaction: tuple[tuple[float, str], ...],
    status: ExecutionAttemptStatus,
) -> None:
    short = replace(_TIMES.executor, order=timedelta(seconds=1))
    times = replace(_TIMES, executor=short, observation=timedelta(seconds=0.1))
    world = _World(tmp_path, _window(tmp_path, reaction=reaction), behavior=behavior, times=times)
    world.renewal = timedelta(seconds=0.1)  # Most of the lease is left to write the record.
    original = InMemoryDurableLeaseManager.renew

    async def renew(manager: InMemoryDurableLeaseManager, *arguments: Any, **options: Any) -> Any:
        if world.asked:
            raise AgentStateConflictError()
        return await original(manager, *arguments, **options)

    monkeypatch.setattr(InMemoryDurableLeaseManager, "renew", renew)
    _types(monkeypatch, "CLOSE\n")
    assert isinstance(world.refused(), AgentStateConflictError)
    assert world.attempt is not None and world.attempt.status is status


# --- The governed host by itself


def _prepared(world: _World, window: PretendedWindow) -> CloseAttempt:
    view = next(v for v in world.desktop.windows(window.program) if v.target == window.target)
    return CloseAttempt(_NOTEPAD, PreparedClose(_NOTEPAD, window.program, view, "a" * 64))


def test_host_closes_only_what_was_allowed_and_only_once(tmp_path: Path) -> None:
    first, second = _window(tmp_path), _window(tmp_path, 102)
    world = _World(tmp_path, first, second)

    async def run() -> None:
        host = world.host
        notepad = HostWindowCloseRequest(host_id=_HOST, application_id=_NOTEPAD)
        calc = HostWindowCloseRequest(host_id=_HOST, application_id=_CALC)
        await host.require_executor()
        with pytest.raises(HostAutomationApprovalRejectedError):
            await host.close_window(notepad)
        host.allow_close(_prepared(world, first))
        with pytest.raises(HostAutomationApprovalRejectedError):
            await host.close_window(calc)
        with pytest.raises(HostAutomationApprovalRejectedError):
            await host.close_window(notepad)  # The mistake also spent the permission.
        assert world.asked == []

        for window in (first, second):
            attempt = _prepared(world, window)
            host.allow_close(attempt)
            assert (await host.close_window(notepad)).state is _State.CLOSED
            assert attempt.state is _State.CLOSED and not attempt.not_done
        with pytest.raises(HostAutomationApprovalRejectedError):
            await host.close_window(notepad)
        await host.close()

    asyncio.run(run())
    assert world.asked == [101, 102] and _notes(tmp_path).count("closed") == 1


def test_host_never_starts_a_second_executor(tmp_path: Path) -> None:
    window = _window(tmp_path, reaction=((0, "open"),))
    world = _World(tmp_path, window, behavior="order:exit")

    async def run() -> None:
        host, request = world.host, HostWindowCloseRequest(host_id=_HOST, application_id=_NOTEPAD)
        await host.require_executor()
        host.allow_close(_prepared(world, window))
        with pytest.raises(HostAutomationIndeterminateEffectError):
            await host.close_window(request)
        for _ in range(2):
            with pytest.raises(executor_session.ExecutorUnavailableError):
                await host.require_executor()
            await host.close()

    asyncio.run(run())
    assert world.asked == [101]


def test_host_does_not_ask_without_a_checked_executor(tmp_path: Path) -> None:
    window = _window(tmp_path)
    world = _World(tmp_path, window)

    async def run() -> None:
        world.host.allow_close(_prepared(world, window))
        with pytest.raises(HostAutomationApprovalRejectedError):
            await world.host.close_window(
                HostWindowCloseRequest(host_id=_HOST, application_id=_NOTEPAD)
            )
        await world.host.close()

    asyncio.run(run())
    assert _notes(tmp_path) == []


@pytest.mark.parametrize("reason", ["order_refused", "windows_refused"])
def test_host_never_calls_a_refusal_a_doubt(tmp_path: Path, reason: str) -> None:
    window = _window(tmp_path)
    world = _World(tmp_path, window, behavior=f"refuse:{reason}")

    async def run() -> None:
        attempt = _prepared(world, window)
        await world.host.require_executor()
        world.host.allow_close(attempt)
        with pytest.raises(HostWindowNotAskedError):
            await world.host.close_window(
                HostWindowCloseRequest(host_id=_HOST, application_id=_NOTEPAD)
            )
        assert attempt.not_done and not attempt.answered
        await world.host.close()

    asyncio.run(run())
    assert world.asked == []


def test_host_looks_only_at_programs_of_its_list(tmp_path: Path) -> None:
    world = _World(tmp_path, _window(tmp_path))
    with pytest.raises(HostApplicationNotConfiguredError):
        asyncio.run(world.host.look(HostApplicationId("powershell")))
    assert world.desktop.programs_read == []


def test_host_that_only_opens_programs_cannot_read_a_window(tmp_path: Path) -> None:
    world = _World(tmp_path)
    host = GovernedLaunchHost(
        host_id=_HOST,
        executor=world.executor,
        applications=[],
        closable=list(world.host._closable.values()),
    )
    assert not isinstance(host, HostWindowCloseAdapter)
    assert isinstance(world.host, HostWindowCloseAdapter)
    assert not hasattr(host, "look") and not hasattr(host, "_desktop")


def test_tool_offers_only_the_configured_names(tmp_path: Path) -> None:
    world = _World(tmp_path, _window(tmp_path))
    schema = world.descriptor.input_schema.root
    assert set(schema.properties) == {"application_id"}
    assert schema.properties["application_id"].enum == ("calc", "notepad")
    assert world.descriptor.tool_id == ToolId(_CLOSE)
    assert world.descriptor.timeout == _TIMES.total
    public = repr(world.descriptor) + repr(world.host.closable_ids) + repr(world.adapter)
    assert "programs" not in public and str(tmp_path) not in public


def test_prepared_values_stay_out_of_records(tmp_path: Path) -> None:
    window = _window(tmp_path, _PRIVATE_WINDOW, thread=_PRIVATE_THREAD, process=_PRIVATE_PROCESS)
    attempt = _prepared(_World(tmp_path, window), window)
    text = repr(attempt) + repr(attempt.prepared)
    assert "notepad" in text
    for private in (_SECRET, *_PRIVATE_NUMBERS, tmp_path.name, window.target.title_sha256):
        assert private not in text


# --- What the operator reads at the end


def test_end_of_the_task_lists_what_was_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    resolver = _World(tmp_path).resolver
    assert resolver.reviews_closes and not resolver.reviews_launches

    def shown(*, finished: bool = True, resumed: bool = False) -> str:
        bootstrap._show_closed_windows(resolver, finished=finished, resumed=resumed)
        return capsys.readouterr().err

    assert shown(finished=False) == ""
    assert shown() == "\nphoenix: windows closed: none\n"
    resolver.report_close(application="calc", state=_State.STILL_OPEN)
    assert "calc" in capsys.readouterr().err
    assert shown() == "\nphoenix: windows closed: none\n"
    resolver.report_close(application="notepad", state=None)
    assert shown() == "\nphoenix: closing not confirmed, check the screen: notepad\n"
    for application in ("calc", "notepad", "calc"):
        resolver.report_close(application=application, state=_State.CLOSED)
    assert shown(resumed=True) == (
        "\nphoenix: windows closed since the task was resumed: calc, notepad, calc\n"
        "phoenix: closing not confirmed, check the screen: notepad\n"
    )
    assert shown(finished=False) == shown()


# --- The other tools


def test_other_tools_keep_their_driver(tmp_path: Path) -> None:
    launching = tmp_path / "launching"
    launching.mkdir()
    other, world = _LaunchWorld(launching), _World(tmp_path)

    async def run() -> tuple[bool, bool]:
        store = InMemoryDurableRunStore()
        now = datetime.now(UTC)
        from test_agent_durable_tool_driver import DURABLE_RUN_ID

        lease = await store.lease_manager.acquire(DURABLE_RUN_ID, owner_id="test", now=now)
        launches = other.driver(store, lease)
        alone, both = world.driver(store, lease), world.driver(store, lease)
        both._fallback = launches
        assert both.owns_approval(world.adapter)
        return alone.owns_approval(other.adapter), both.owns_approval(other.adapter)

    assert asyncio.run(run()) == (False, True)
