"""The complete ``phoenix task`` command that closes a window, with the test executor.

Only the model and the windows are pretended. A program path starts with a drive letter, so a
program is never ready outside Windows, and the tests that reach the choice or the review run there.
"""

from __future__ import annotations

import json
import signal
from pathlib import Path
from typing import Any

import pytest
from tests_support.pretended_desktop import PretendedDesktop

import test_rfc0040_task_command as command
from phoenix_os.agent.durable_contracts import DurableRunStatus, IndeterminateReason
from phoenix_os.control_plane import task_runtime_bootstrap as bootstrap
from phoenix_os.control_plane.operator_bootstrap import run_operator_bootstrap
from phoenix_os.events import EventBus
from phoenix_os.host_automation import executor_session
from phoenix_os.host_automation.executor_session import ExecutorSession
from phoenix_os.host_automation.governed_close import CloseTimes, GovernedWindowHost
from phoenix_os.host_automation.window_view import WindowsUnreadableError, window_text_sha256
from test_rfc0039_native_tool_task_end_to_end import _FILE, _TARGET, _call, _source
from test_rfc0040_executor_session import _executor, _executors_of, _notes
from test_rfc0040_task_command import _QUICK, _Cut, _Desk, _Shown, windows
from test_rfc0041_executor_session import closing_executor
from test_rfc0041_governed_close import (
    _PRIVATE_NUMBERS,
    _PRIVATE_PROCESS,
    _PRIVATE_THREAD,
    _PRIVATE_WINDOW,
    _TIMES,
    _window,
)

_NOT_CONFIRMED = "phoenix: closing not confirmed, check the screen: notepad\n"
_NONE_OPENED = "phoenix: programs opened: none\n"
_TOOLS = {"open": "host_app_launch", "close": "host_window_close"}


def _asks(*requests: str) -> command.Script:
    """A model that makes each request in turn, whatever the answers are, and then ends."""

    def model(messages: list[dict[str, Any]]) -> dict[str, Any]:
        done = sum(message["role"] == "tool" for message in messages)
        if done < len(requests):
            action, name = requests[done].split()
            return _call(_TOOLS[action], application_id=name)
        return {"content": "Pronto."}

    return model


class _CloseDesk(_Desk):
    """One operator who may also close windows, and the windows on the screen."""

    def __init__(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        super().__init__(tmp_path, monkeypatch, capsys)
        self.desktop = PretendedDesktop(tmp_path, _window(tmp_path))
        self.script = _asks("close notepad")
        self.times: CloseTimes = _TIMES
        monkeypatch.setattr(command, "_executor", closing_executor)
        desk = self

        class Host(GovernedWindowHost):
            def __init__(self, **values: Any) -> None:
                super().__init__(
                    **values, times=_QUICK, close_times=desk.times, desktop=desk.desktop
                )

        monkeypatch.setattr(bootstrap, "GovernedWindowHost", Host)

    def set_up(
        self,
        behavior: str = "",
        *,
        closable: tuple[str, ...] = ("notepad", "calc"),
        operator: bool = True,
        **options: Any,
    ) -> _CloseDesk:
        super().set_up(behavior, operator=False, **options)
        self.without_closing = self.path.read_text(encoding="utf-8")
        tables = "[executors.local-hands]\n"
        assert self.without_closing.count(tables) == 1
        line = f"closable_applications = {json.dumps(closable)}\n"
        self.path.write_text(self.without_closing.replace(tables, line + tables), encoding="utf-8")
        if operator:
            assert run_operator_bootstrap(self.path) == 0
        self.capsys.readouterr()
        return self

    def run(self, answers: str = "CLOSE\n", **options: Any) -> _Shown:
        return super().run(answers, **options)

    @property
    def asked(self) -> list[int]:
        """The windows that the executor asked to close, in the order of their numbers."""

        return sorted(self.desktop.asked())

    @property
    def answers(self) -> list[dict[str, Any]]:
        """What the model received after each of its requests."""

        messages = self.seen[-1]["messages"]
        return [json.loads(item["content"]) for item in messages if item["role"] == "tool"]


@pytest.fixture
def desk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> _CloseDesk:
    return _CloseDesk(tmp_path, monkeypatch, capsys)


def _ending(closed: str, opened: str = _NONE_OPENED) -> str:
    return f"phoenix: files changed: none\n\n{opened}\n{closed}"


# --- What the operator, the model, and the record receive


@windows
def test_approved_window_is_closed_once_and_the_task_completes(desk: _CloseDesk) -> None:
    shown = desk.set_up().run()

    assert (shown.code, shown.document["status"]) == (0, "completed")
    assert desk.asked == [101]
    assert _notes(desk.tmp_path)[-1] == "closed" and _executors_of(desk.executor) == []
    review = shown.err[shown.err.index("Phoenix window close review") :]
    for line in (
        f"  run_id:           {shown.document['run_id']}\n",
        "  asked by:         model dev, in this task\n",
        "  application:      notepad\n",
        f"  program:          {desk.programs / 'notepad.exe'}\n",
        '  window title:     "diary of a person.txt"\n',
        "What was not saved may be lost.\n",
        "Pronto.",
    ):
        assert line in review
    assert shown.last_lines == _ending("phoenix: windows closed: notepad\n")
    assert desk.answers == [
        {
            "application_id": "notepad",
            "state": "closed",
            "result": "That window is closed.",
            "other_window_open": False,
        }
    ]
    assert desk.tool_attempts == ["succeeded"]
    assert desk.history[-1].status is DurableRunStatus.COMPLETED


@windows
def test_title_is_shown_to_the_person_and_goes_nowhere_else(
    desk: _CloseDesk, caplog: pytest.LogCaptureFixture
) -> None:
    title, other, kind = "Carta para Ana.txt", "Contas de 2026.xlsx", "ClasseSecreta"
    values: dict[str, Any] = {
        "thread": _PRIVATE_THREAD,
        "process": _PRIVATE_PROCESS,
        "kind": kind,
    }
    not_chosen = 3_060_606_060
    desk.desktop.show(
        _window(desk.tmp_path, _PRIVATE_WINDOW, title=title, **values),
        _window(desk.tmp_path, not_chosen, title=other),
        _window(desk.tmp_path, 50_505, title="Outro programa", of="calc"),
    )
    events: list[str] = []
    publish = EventBus.publish

    async def remember(bus: EventBus, event: Any, **options: Any) -> Any:
        events.append(repr(event))
        return await publish(bus, event, **options)

    desk.monkeypatch.setattr(EventBus, "publish", remember)
    caplog.set_level(0)
    shown = desk.set_up("echo", closable=("notepad",)).run("1\nCLOSE\n")
    status = desk.command("status", shown.document["run_id"])
    assert shown.document["status"] == "completed" and status.err == ""

    pipe = "\n".join(_notes(desk.tmp_path))
    everything = {
        "the model": json.dumps(desk.seen),
        "the durable record": desk.stored(),
        "the events": "\n".join(events),
        "the logs": "\n".join(record.getMessage() for record in caplog.records),
        "the result": shown.out + status.out,
        "the pipe": pipe,
    }
    # Each search below must be able to find something.
    assert title in shown.err and other in shown.err
    assert '"notepad"' in everything["the model"] and "notepad" in everything["the durable record"]
    assert "agent" in everything["the events"]
    assert window_text_sha256(title) in pipe and str(_PRIVATE_PROCESS) in pipe
    for place, text in everything.items():
        for private in (title, other, kind, "Carta", "Contas", json.dumps(title)[1:-1]):
            assert private not in text, (place, private)
    for place in ("the model", "the durable record", "the events", "the logs", "the result"):
        for private in (
            *(*_PRIVATE_NUMBERS, str(not_chosen), "notepad.exe", desk.programs.name + "\\"),
            window_text_sha256(title),
            window_text_sha256(kind),
        ):
            assert private not in everything[place], (place, private)
    # Not even a window that the person did not choose, and never one of another program.
    assert window_text_sha256(other) not in pipe and "Outro" not in shown.err
    assert set(desk.desktop.programs_read) == {str(desk.programs / "notepad.exe")}


@windows
def test_person_chooses_and_the_model_does_not_learn_it(desk: _CloseDesk) -> None:
    desk.desktop.show(*(_window(desk.tmp_path, n, title=f"file {n}") for n in (101, 102, 103)))
    shown = desk.set_up().run("2\nCLOSE\n")
    assert shown.document["status"] == "completed" and desk.asked == [102]
    choice, _, review = shown.err.partition("Phoenix window close review")
    assert f"run_id={shown.document['run_id']}\n" in choice
    assert "Phoenix found 3 open windows of notepad, the front one first.\n" in choice
    assert choice.endswith("Type the number of one window: \n")
    assert '"file 102"' in review and "file 101" not in review
    (answer,) = desk.answers
    assert answer["other_window_open"] is True
    assert answer["result"] == (
        "That window is closed. The program still has another open window. If the user asked to "
        "close all of them, close the next one too."
    )


@windows
@pytest.mark.parametrize(
    ("case", "state", "asked", "line"),
    [
        (
            {"reaction": ((0, "hidden"),)},
            "hidden",
            True,
            "the window of notepad is not on the screen any more, but the program is still running",
        ),
        (
            {"reaction": ((0, "open"),)},
            "still_open",
            True,
            "the window of notepad was asked to close and is still open; the program may be asking "
            "something",
        ),
        (
            {"reaction": ((0.1, "question_open"),)},
            "question_open",
            True,
            "notepad is asking something on the screen, so its window is still open; only you can "
            "answer it",
        ),
        (
            {"condition": "question_open"},
            "question_open",
            False,
            "notepad is asking something on the screen, so its window is still open; only you can "
            "answer it",
        ),
        (
            {"condition": "protected"},
            "protected",
            False,
            "Phoenix may not close this window of notepad, so nothing was asked to close",
        ),
        (
            {"condition": "not_responding"},
            "not_responding",
            False,
            "notepad is not responding, so nothing was asked to close",
        ),
        (
            {"of": "calc"},
            "no_window",
            False,
            "notepad has no open window, so nothing was asked to close",
        ),
        (
            "changed",
            "changed",
            False,
            "the window of notepad changed or closed after it was shown, so nothing was asked to "
            "close",
        ),
    ],
)
def test_window_that_is_not_closed_is_an_answer_and_the_task_goes_on(
    desk: _CloseDesk, case: Any, state: str, asked: bool, line: str
) -> None:
    window = _window(desk.tmp_path, **(case if isinstance(case, dict) else {}))
    desk.desktop.show(window)

    def meanwhile(_: int) -> None:
        if case == "changed":
            desk.desktop.change(101, title="another file")

    desk.script = _asks("close notepad", "open calc")
    shown = desk.set_up().run(
        "CLOSE\nOPEN\n" if asked or case == "changed" else "OPEN\n", before=meanwhile
    )
    assert (shown.code, shown.document["status"]) == (0, "completed")
    assert desk.asked == ([101] if asked else [])
    assert f"\nphoenix: {line}\n" in shown.err
    assert ("Phoenix window close review" in shown.err) is (asked or case == "changed")
    assert [answer.get("state") for answer in desk.answers] == [state, None]
    assert desk.tool_attempts == ["succeeded", "succeeded"]
    opened = "phoenix: programs opened: calc (started; Phoenix did not see it stay open)\n"
    assert shown.last_lines == _ending("phoenix: windows closed: none\n", opened)


@windows
def test_nothing_is_started_when_no_window_is_open(desk: _CloseDesk) -> None:
    desk.desktop.show()
    shown = desk.set_up(behavior="not-governed").run("")
    assert shown.document["status"] == "completed"
    assert _notes(desk.tmp_path) == [] and "waits up to" not in shown.err


# --- Each way in which a task ends


@windows
@pytest.mark.parametrize(
    ("case", "sentence", "reviewed"),
    [
        ("refused", "it was not approved, so no window was asked to close", True),
        ("no answer", "it was not approved, so no window was asked to close", True),
        ("other word", "it was not approved, so no window was asked to close", True),
        ("no such number", "it was not approved, so no window was asked to close", False),
        ("missing", "the program is not ready; run `phoenix doctor`", False),
        ("unreadable", "the open windows could not be read, so none was asked to close", False),
        ("other executor", "the executor is not ready; run `phoenix doctor`", False),
        ("not governed", "the executor is not ready; run `phoenix doctor`", False),
        ("only opens", "the executor is not ready; run `phoenix doctor`", False),
        ("elevated", "the executor is not ready; run `phoenix doctor`", False),
    ],
)
def test_nothing_is_asked_to_close(
    desk: _CloseDesk, case: str, sentence: str, reviewed: bool
) -> None:
    if case == "only opens":
        # The companion of 0.40, which refuses the first message of version 2.
        desk.monkeypatch.setattr(command, "_executor", _executor)
    desk.set_up("not-governed" if case == "not governed" else "")
    if case == "no such number":
        desk.desktop.show(_window(desk.tmp_path), _window(desk.tmp_path, 102))
    if case == "missing":
        (desk.programs / "notepad.exe").unlink()
    if case == "other executor":
        (Path(desk.executor.package_root) / "added.py").write_text("", encoding="utf-8")
    if case == "elevated":
        desk.monkeypatch.setattr(executor_session, "process_is_elevated", lambda: True)

    def unreadable(_: int) -> None:
        if case == "unreadable":
            raise WindowsUnreadableError

    desk.desktop.before_reading = unreadable
    typed = {"refused": "close\n", "no answer": "", "other word": "OPEN\n", "no such number": "3\n"}
    shown = desk.run(typed.get(case, "CLOSE\n"))
    assert (shown.code, shown.document["status"]) == (0, "failed")
    assert f"phoenix: task did not complete: {sentence}\n" in shown.err
    assert ("Phoenix window close review" in shown.err) is reviewed
    assert shown.last_lines == _ending("phoenix: windows closed: none\n")
    assert desk.tool_attempts == [] and desk.asked == []
    assert _executors_of(desk.executor) == []
    # The model is not given a second attempt, and neither is the task.
    assert len(desk.seen) == 1
    assert desk.command("resume", shown.document["run_id"], answers="CLOSE\n").code == 4
    assert desk.asked == []


@windows
def test_order_that_the_executor_refuses_is_a_failure(desk: _CloseDesk) -> None:
    shown = desk.set_up("refuse:windows_refused").run()
    # An attempt that started and failed pauses the task, as it does for the other tools.
    assert shown.document["status"] == "paused_operator"
    assert "task did not complete: no window was asked to close\n" in shown.err
    assert shown.last_lines == _ending("phoenix: windows closed: none\n")
    assert desk.tool_attempts == ["failed"] and desk.asked == []


@windows
@pytest.mark.parametrize(
    "behavior", ["order:exit", "order:hang", "leave-before", 'order:set {"number": 9}']
)
def test_doubt_is_said_and_recorded_as_doubt(desk: _CloseDesk, behavior: str) -> None:
    desk.desktop.show(_window(desk.tmp_path, reaction=((0, "open"),)))
    shown = desk.set_up(behavior).run()

    assert shown.document["status"] == "indeterminate_tool"
    assert "does not know whether the window closed; check the screen" in shown.err
    assert shown.last_lines == _ending(_NOT_CONFIRMED)
    assert desk.tool_attempts == ["indeterminate"]
    assert len(desk.seen) == 1 and _executors_of(desk.executor) == []

    status = desk.command("status", shown.document["run_id"])
    assert status.document["unconfirmed_window_close"] == "notepad"
    assert "unconfirmed_application" not in status.document
    assert status.err == "\n" + _NOT_CONFIRMED  # Already recorded: there is nothing to recover.


@windows
@pytest.mark.parametrize("behavior", ["order:exit", "order:hang"])
def test_lost_answer_does_not_hide_a_window_that_closed(desk: _CloseDesk, behavior: str) -> None:
    shown = desk.set_up(behavior).run()
    assert desk.asked == [101]
    assert shown.document["status"] == "completed"
    assert shown.last_lines == _ending("phoenix: windows closed: notepad\n")
    assert desk.tool_attempts == ["succeeded"]


@windows
@pytest.mark.parametrize("gone", [False, True])
def test_person_who_stops_phoenix_while_it_watches_learns_what_is_known(
    desk: _CloseDesk, gone: bool
) -> None:
    desk.desktop.show(_window(desk.tmp_path, reaction=((0, "open"),)))
    sight, looks = desk.desktop.sight, 0

    def look(target: Any) -> Any:
        nonlocal looks
        looks += 1
        if looks == 3:
            if gone:
                desk.desktop.show()
            signal.raise_signal(signal.SIGINT)
        return sight(target)

    desk.monkeypatch.setattr(desk.desktop, "sight", look)
    shown = desk.set_up().run()
    assert desk.asked == [101]
    line = "phoenix: windows closed: notepad\n" if gone else _NOT_CONFIRMED
    assert f"\n{line}" in shown.err and shown.code != 0
    assert desk.tool_attempts == ["succeeded" if gone else "indeterminate"]
    assert _executors_of(desk.executor) == []


def test_name_outside_the_list_reads_no_window(desk: _CloseDesk) -> None:
    shown = desk.set_up(closable=("calc",)).run()
    assert shown.document["status"] == "failed"
    assert "review" not in shown.err and "Type " not in shown.err
    assert desk.desktop.programs_read == [] and _notes(desk.tmp_path) == []
    assert desk.tool_attempts == []
    assert shown.last_lines.endswith("phoenix: windows closed: none\n")


def test_operator_without_the_permission_learns_the_command(desk: _CloseDesk) -> None:
    """Permission to open programs is not permission to close windows."""

    desk.set_up(operator=False)
    configured = desk.path.read_text(encoding="utf-8")
    desk.path.write_text(desk.without_closing, encoding="utf-8")
    assert run_operator_bootstrap(desk.path) == 0
    desk.path.write_text(configured, encoding="utf-8")

    shown = desk.run()
    assert shown.document["status"] == "failed"
    assert "may not close windows; run `phoenix operator permissions`" in shown.err
    assert desk.desktop.programs_read == [] and _notes(desk.tmp_path) == []


# --- More than one request in one task


@windows
def test_one_task_may_close_a_window_open_a_program_and_change_a_file(desk: _CloseDesk) -> None:
    def model(messages: list[dict[str, Any]]) -> dict[str, Any]:
        last = messages[-1]
        if last["role"] == "user":
            return _call("host_window_close", application_id="notepad")
        if last["tool_name"] == "host_window_close":
            return _call("host_app_launch", application_id="calc")
        if last["tool_name"] == "host_app_launch":
            return _call("workspace_read", logical_path=_FILE)
        if last["tool_name"] == "workspace_read":
            return _call(
                "workspace_patch", logical_path=_FILE, old_text="return 41", new_text="return 7"
            )
        return {"content": "Pronto."}

    desk.script = model
    shown = desk.set_up(patch=True).run("CLOSE\nOPEN\nPREPARE\nAPPLY\n")
    assert shown.document["status"] == "completed"
    assert desk.asked == [101] and _source(desk.tmp_path) == _TARGET
    assert shown.last_lines == (
        f"phoenix: files changed: {_FILE}\n\n"
        "phoenix: programs opened: calc (started; Phoenix did not see it stay open)\n\n"
        "phoenix: windows closed: notepad\n"
    )
    # One executor for the whole task.
    assert _notes(desk.tmp_path).count("closed") == 1


@windows
def test_word_for_one_review_never_answers_the_other(desk: _CloseDesk) -> None:
    desk.script = _asks("open calc")
    shown = desk.set_up().run("CLOSE\n")
    assert shown.document["status"] == "failed"
    assert "the program was not approved, so nothing was opened" in shown.err
    assert not [note for note in _notes(desk.tmp_path) if note.startswith("open")]


@windows
def test_opening_and_closing_share_one_limit(desk: _CloseDesk) -> None:
    desk.desktop.show(_window(desk.tmp_path), _window(desk.tmp_path, 201, of="calc"))
    desk.script = _asks("close notepad", "open calc", "close calc", "close notepad", "open calc")
    shown = desk.set_up().run("CLOSE\nOPEN\nCLOSE\nCLOSE\nOPEN\n")
    assert desk.asked == [101, 201]
    assert (shown.err.count("Type CLOSE"), shown.err.count("Type OPEN")) == (2, 1)
    assert shown.document["status"] == "failed"
    assert "it reached the limit of model calls, tool calls, or size" in shown.err
    assert "phoenix: windows closed: notepad, calc\n" in shown.last_lines


@windows
def test_request_without_a_window_also_counts(desk: _CloseDesk) -> None:
    desk.desktop.show()
    desk.script = _asks(*["close notepad"] * 5)
    shown = desk.set_up().run("")
    assert shown.err.count("notepad has no open window") == 3
    assert "it reached the limit of model calls, tool calls, or size" in shown.err


@windows
def test_resumed_task_does_not_start_the_limit_again(desk: _CloseDesk) -> None:
    desk.desktop.show(_window(desk.tmp_path), _window(desk.tmp_path, 201, of="calc"))
    cut = _Cut(desk)
    asked: list[int] = []

    def before(number: int) -> None:
        asked.append(number)
        if len(asked) == 2:
            cut.kill()

    desk.script = _asks("close notepad", "close calc")
    run_id = desk.set_up().run("CLOSE\nno\n", before=before).document["run_id"]
    cut.restore()
    assert desk.asked == [101]

    # The model begins again and finds no window of the first program. That is its second request.
    desk.script = _asks("close notepad", "close calc", "close notepad")
    shown = desk.command("resume", run_id, answers="CLOSE\nCLOSE\n")
    assert desk.asked == [101, 201]
    assert "it reached the limit of model calls, tool calls, or size" in shown.err
    assert "phoenix: windows closed since the task was resumed: calc\n" in shown.err


# --- Profiles that only open, or only close


@windows
def test_profile_that_only_closes_has_no_tool_to_open(desk: _CloseDesk) -> None:
    shown = desk.set_up("echo", listed=None, closable=("notepad",)).run()
    assert shown.document["status"] == "completed" and desk.asked == [101]
    assert [tool["function"]["name"] for tool in desk.seen[0]["tools"]] == [
        "workspace_list",
        "workspace_read",
        "host_window_close",
    ]
    assert shown.last_lines == (
        "phoenix: files changed: none\n\nphoenix: windows closed: notepad\n"
    )
    opened = json.loads(_notes(desk.tmp_path)[0])
    assert opened["protocol"] == "phoenix.governed-executor.v2"
    assert [item["actions"] for item in opened["catalogue"]] == [["close_window"]]


@windows
def test_profile_that_only_opens_never_reads_a_window(desk: _CloseDesk) -> None:
    desk.set_up("echo")
    desk.path.write_text(desk.without_closing, encoding="utf-8")
    desk.script = _asks("open notepad")
    shown = desk.run("OPEN\n")
    assert shown.document["status"] == "completed" and desk.desktop.programs_read == []
    assert "host_window_close" not in json.dumps(desk.seen)
    assert "windows closed" not in shown.err
    opened = json.loads(_notes(desk.tmp_path)[0])
    assert opened["protocol"] == "phoenix.governed-executor.v1"
    assert all("actions" not in item for item in opened["catalogue"])
    status = desk.command("status", shown.document["run_id"])
    assert "unconfirmed_window_close" not in status.document


@windows
def test_profile_without_native_calls_also_closes_windows(desk: _CloseDesk) -> None:
    """The structured answers of a profile that does not turn on ``native_tool_calling``."""

    def model(messages: list[dict[str, Any]]) -> dict[str, Any]:
        closed = any("host.window.close" in message["content"] for message in messages[1:])
        answer: dict[str, Any] = {"version": 1, "kind": "final", "content": "Pronto."}
        if not closed:
            answer = {"version": 1, "kind": "tool", "tool": "host.window.close"}
            answer["arguments"] = {"application_id": "notepad"}
        return {"content": json.dumps(answer)}

    desk.script = model
    desk.set_up()
    text = desk.path.read_text(encoding="utf-8")
    assert text.count("native_tool_calling = true\n") == 1
    desk.path.write_text(text.replace("native_tool_calling = true\n", ""), encoding="utf-8")
    shown = desk.run()
    assert shown.document["status"] == "completed" and desk.asked == [101]
    assert "tools" not in desk.seen[0] and len(desk.seen) == 2


# --- Phoenix stopped in the middle


@windows
@pytest.mark.parametrize("moment", ["before the order", "after the order"])
def test_interrupted_request_is_closed_and_never_repeated(desk: _CloseDesk, moment: str) -> None:
    cut = _Cut(desk)
    order = ExecutorSession.close_window

    async def close_window(session: ExecutorSession, *arguments: Any) -> Any:
        if moment == "before the order":
            cut.kill()
        answer = await order(session, *arguments)
        cut.kill()
        return answer

    desk.monkeypatch.setattr(ExecutorSession, "close_window", close_window)
    run_id = desk.set_up().run().document["run_id"]
    cut.put_back()
    asked = desk.desktop.asked()
    assert list(asked) == [101] and desk.tool_attempts == ["started"]

    status = desk.command("status", run_id)
    assert status.document["unconfirmed_window_close"] == "notepad"
    assert "unconfirmed_application" not in status.document
    version = status.document["recover_expected_version"]
    assert status.err == (
        f"\n{_NOT_CONFIRMED}phoenix: if this task was stopped, close it with: "
        f"phoenix task recover {run_id} --expected-version {version} --config <the same file>\n"
    )
    recover = ("recover", run_id, "--expected-version")
    # The interrupted process may still be alive while its lease is.
    assert desk.command(*recover, str(version)).code == 4
    cut.expire_lease()

    resumed = desk.command("resume", run_id, answers="CLOSE\n")
    assert resumed.code == 4 and "task not resumed" in resumed.err
    assert desk.command(*recover, str(version + 1)).code == 4
    assert desk.tool_attempts == ["started"]

    read = len(desk.desktop.programs_read)
    recovered = desk.command(*recover, str(version))
    assert (recovered.code, recovered.document["status"]) == (0, "indeterminate_tool")
    assert recovered.err == "\n" + _NOT_CONFIRMED
    assert desk.tool_attempts == ["indeterminate"]
    attempt = desk.history[-1].metadata.active_attempt
    assert attempt is not None
    assert attempt.indeterminate_reason is IndeterminateReason.TOOL_STATUS_UNKNOWN

    after = desk.command("status", run_id)
    assert after.document["unconfirmed_window_close"] == "notepad"
    assert "recover_expected_version" not in after.document
    assert after.err == "\n" + _NOT_CONFIRMED
    assert desk.command(*recover, str(version + 1)).code == 4
    assert desk.command("resume", run_id, answers="CLOSE\n").code == 4
    # After a restart, a window with the same title is not evidence, so nobody looks for one.
    assert desk.desktop.asked() == asked and len(desk.desktop.programs_read) == read


@windows
@pytest.mark.parametrize("question", ["the choice", "the review"])
def test_task_stopped_during_a_question_looks_and_asks_again(
    desk: _CloseDesk, question: str
) -> None:
    desk.desktop.show(_window(desk.tmp_path, title="old one"), _window(desk.tmp_path, 102))
    cut = _Cut(desk)
    last = 1 if question == "the choice" else 2

    def before(number: int) -> None:
        if number == last:
            cut.kill()

    typed = "no\n" if question == "the choice" else "1\nno\n"
    run_id = desk.set_up().run(typed, before=before).document["run_id"]
    cut.restore()
    assert desk.asked == [] and desk.tool_attempts == []
    status = desk.command("status", run_id)
    assert status.err == "" and "unconfirmed_window_close" not in status.document

    # Other windows are open now. The word alone does not approve one of them.
    desk.desktop.show(
        _window(desk.tmp_path, 301, title="new one"), _window(desk.tmp_path, 302, title="another")
    )
    refused = desk.command("resume", run_id, answers="CLOSE\n", before=lambda _: cut.kill())
    assert refused.document["status"] == "failed" and desk.asked == []
    cut.restore()

    shown = desk.command("resume", run_id, answers="1\nCLOSE\n")
    assert shown.document["status"] == "completed" and desk.asked == [301]
    assert '"new one"' in shown.err and "old one" not in shown.err
    assert "phoenix: windows closed since the task was resumed: notepad\n" in shown.err


@windows
def test_status_separates_what_to_look_for(desk: _CloseDesk) -> None:
    """A launch that was not confirmed is still told as a launch, also in a task that closes."""

    desk.script = _asks("open notepad")
    shown = desk.set_up("order:exit").run("OPEN\n")
    assert shown.last_lines == _ending(
        "phoenix: windows closed: none\n",
        "phoenix: opening not confirmed, check the screen: notepad\n",
    )
    status = desk.command("status", shown.document["run_id"])
    assert status.document["unconfirmed_application"] == "notepad"
    assert "unconfirmed_window_close" not in status.document
