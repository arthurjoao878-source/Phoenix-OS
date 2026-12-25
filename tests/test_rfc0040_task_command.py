"""The complete ``phoenix task`` command with a listed program, a real file, and the test executor.

Only the model is scripted. A program path starts with a drive letter, so a program is never ready
outside Windows, and the tests that reach the review run there.
"""

from __future__ import annotations

import contextlib
import getpass
import hashlib
import json
import os
import sqlite3
import sys
from collections.abc import Callable
from datetime import timedelta
from functools import partial
from pathlib import Path
from typing import Any

import pytest

import phoenix_os.agent.checkout_patch_durable as durable_module
import phoenix_os.inference.ollama as ollama_module
import test_rfc0039_native_tool_task_end_to_end as native
from phoenix_os.agent.durable_attempts import StoreBackedDurableExecutionAttemptRecorder
from phoenix_os.agent.durable_contracts import (
    CheckpointEnvelope,
    DurableRunStatus,
    IndeterminateReason,
)
from phoenix_os.agent.errors import AgentStateConflictError
from phoenix_os.control_plane import authority_cli as cli
from phoenix_os.control_plane import task_runtime_bootstrap as bootstrap
from phoenix_os.control_plane.operator_bootstrap import run_operator_bootstrap
from phoenix_os.control_plane.task_http import ServerOwnedControlPlaneTaskHttpAdministration
from phoenix_os.host_automation import executor_session
from phoenix_os.host_automation.executor_session import (
    ExecutorNotEndedError,
    ExecutorSession,
    ExecutorTimes,
)
from phoenix_os.host_automation.governed_launch import GovernedLaunchHost, LaunchTimes
from test_rfc0039_native_tool_task_end_to_end import (
    _CREDENTIAL,
    _FILE,
    _SOURCE,
    _TARGET,
    _call,
    _checkpoints,
    _ModelConnection,
    _source,
)
from test_rfc0039_task_resume_from_text import _Stopped, _Terminal
from test_rfc0040_application_readiness import _link
from test_rfc0040_executor_session import _executor, _executors_of, _notes

Script = Callable[[list[dict[str, Any]]], dict[str, Any]]

_TASK = "Abra o bloco de notas."
_NOT_CONFIRMED = "phoenix: opening not confirmed, check the screen: notepad\n"
_QUICK = LaunchTimes(
    executor=ExecutorTimes(
        start=timedelta(seconds=10), order=timedelta(seconds=2), shutdown=timedelta(seconds=3)
    ),
    reading=timedelta(seconds=20),
    settling=timedelta(seconds=5),
    observation=timedelta(seconds=0.2),
)

windows = pytest.mark.skipif(sys.platform != "win32", reason="programs are opened only on Windows")


def _opens(*names: str) -> Script:
    """A model that asks for each program in turn and then answers."""

    def model(messages: list[dict[str, Any]]) -> dict[str, Any]:
        done = sum(message["role"] == "tool" for message in messages)
        if done < len(names):
            return _call("host_app_launch", application_id=names[done])
        return {"content": "Pronto."}

    return model


class _Shown:
    def __init__(self, code: int, out: str, err: str) -> None:
        self.code, self.out, self.err = code, out, err

    @property
    def document(self) -> dict[str, Any]:
        document: dict[str, Any] = json.loads(self.out)
        return document

    @property
    def last_lines(self) -> str:
        return self.err[self.err.rindex("\nphoenix: files changed") + 1 :]


class _Desk:
    """One operator, one configuration file, and everything the command shows."""

    def __init__(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        self.tmp_path, self.monkeypatch, self.capsys = tmp_path, monkeypatch, capsys
        self.path = tmp_path / "phoenix.toml"
        self.programs = tmp_path / "programs"
        self.seen: list[dict[str, Any]] = []
        self.script: Script = _opens("notepad")
        monkeypatch.setattr(executor_session, "process_is_elevated", lambda: False)
        monkeypatch.setattr(
            bootstrap, "GovernedLaunchHost", partial(GovernedLaunchHost, times=_QUICK)
        )
        desk = self

        class Connector:
            async def connect(self, *_: object, read_limit: int, **__: object) -> _ModelConnection:
                return _ModelConnection(
                    lambda messages: desk.script(messages), read_limit, desk.seen
                )

        monkeypatch.setattr(ollama_module, "_AsyncioOllamaConnector", Connector)
        monkeypatch.setattr(
            getpass, "getpass", lambda prompt="": _TASK if prompt == "Task: " else _CREDENTIAL
        )

    def set_up(
        self,
        behavior: str = "",
        *,
        listed: tuple[str, ...] | None = ("notepad", "calc"),
        patch: bool = False,
        pinned: str | None = None,
        operator: bool = True,
    ) -> _Desk:
        native._config(self.tmp_path, patch=patch)
        self.programs.mkdir()
        for name in ("notepad", "calc"):
            (self.programs / f"{name}.exe").write_bytes(name.encode())
        self.executor = _executor(self.tmp_path, behavior)
        self.without_applications = self.path.read_text(encoding="utf-8")
        text = self.without_applications
        if listed is not None:
            text += f"applications = {json.dumps(listed)}\n"
        folder = self.programs.as_posix() if sys.platform == "win32" else "C:/programs"
        pin = "" if pinned is None else f'expected_digest = "{pinned}"\n'
        text += f"""[executors.local-hands]
kind = "governed-external-executor"
interpreter = {json.dumps(Path(self.executor.interpreter).as_posix())}
package_root = {json.dumps(Path(self.executor.package_root).as_posix())}
expected_digest = "{self.executor.expected_digest}"
[applications.notepad]
executor = "local-hands"
executable = "{folder}/notepad.exe"
{pin}[applications.calc]
executor = "local-hands"
executable = "{folder}/calc.exe"
"""
        self.path.write_text(text, encoding="utf-8")
        if operator:
            assert run_operator_bootstrap(self.path) == 0
        self.capsys.readouterr()
        return self

    def command(
        self, *arguments: str, answers: str = "", before: Callable[[int], None] = lambda _: None
    ) -> _Shown:
        self.monkeypatch.setattr(sys, "stdin", _Terminal(answers, before))
        self.capsys.readouterr()
        code = cli.main(["task", *arguments, "--config", str(self.path)])
        return _Shown(code, *self.capsys.readouterr())

    def run(self, answers: str = "OPEN\n", **options: Any) -> _Shown:
        return self.command(
            "run", "--profile", "development", "--workspace", "project", answers=answers, **options
        )

    @property
    def orders(self) -> list[str]:
        return [note for note in _notes(self.tmp_path) if note.startswith("order")]

    @property
    def history(self) -> tuple[CheckpointEnvelope, ...]:
        return _checkpoints(self.tmp_path)

    @property
    def tool_attempts(self) -> list[str]:
        """The last known state of each program order, as the durable record keeps it."""

        attempts = {}
        for checkpoint in self.history:
            attempt = checkpoint.metadata.active_attempt
            if attempt is not None and attempt.tool_call_id is not None:
                attempts[attempt.attempt_id] = attempt.status.value
        return list(attempts.values())

    def stored(self) -> str:
        """Everything the durable file holds, as text."""

        with contextlib.closing(sqlite3.connect(self.tmp_path / "state.sqlite3")) as connection:
            names = [row[0] for row in connection.execute("SELECT name FROM sqlite_master")]
            tables = [
                name
                for name in names
                if connection.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)
                ).fetchone()
            ]
            return "".join(
                str(value.decode("utf-8", "replace") if isinstance(value, bytes) else value)
                for table in tables
                for row in connection.execute(f'SELECT * FROM "{table}"')
                for value in row
            )


@pytest.fixture
def desk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> _Desk:
    return _Desk(tmp_path, monkeypatch, capsys)


# --- What the operator, the model, and the record receive


@windows
def test_approved_program_is_opened_once_and_the_task_completes(desk: _Desk) -> None:
    shown = desk.set_up().run()

    assert (shown.code, shown.document["status"]) == (0, "completed")
    sha256 = hashlib.sha256(b"notepad").hexdigest()
    assert desk.orders == [f"order 1 notepad {sha256}"]
    assert _notes(desk.tmp_path)[-1] == "closed"
    assert _executors_of(desk.executor) == []
    for line in (
        f"  run_id:       {shown.document['run_id']}\n",
        "  asked by:     model dev, in this task\n",
        f"  program:      {desk.programs / 'notepad.exe'}\n",
        f"  sha256:       {sha256}\n",
        "Pronto.",
    ):
        assert line in shown.err
    assert shown.last_lines == (
        "phoenix: files changed: none\n\n"
        "phoenix: programs opened: notepad (started; Phoenix did not see it stay open)\n"
    )
    assert desk.tool_attempts == ["succeeded"]
    assert desk.history[-1].status is DurableRunStatus.COMPLETED


@windows
def test_model_and_records_receive_only_names(desk: _Desk) -> None:
    shown = desk.set_up().run()
    status = desk.command("status", shown.document["run_id"])
    assert status.err == "" and "unconfirmed_application" not in status.document

    names = [tool["function"]["name"] for tool in desk.seen[0]["tools"]]
    assert names == ["workspace_list", "workspace_read", "host_app_launch"]
    offered = desk.seen[0]["tools"][-1]["function"]["parameters"]
    assert offered["properties"] == {
        "application_id": {**offered["properties"]["application_id"], "enum": ["calc", "notepad"]}
    }
    answer = json.loads(desk.seen[1]["messages"][-1]["content"])
    assert answer["application_id"] == "notepad"

    secrets = [
        desk.programs.name + "\\",
        desk.programs.name + "/",
        "notepad.exe",
        hashlib.sha256(b"notepad").hexdigest(),
        desk.executor.expected_digest or "",
        Path(desk.executor.package_root).name + "\\",
        "OPEN",
        "creation_time",
        str(os.getpid()),
    ]
    for text in (json.dumps(desk.seen), desk.stored(), status.out, shown.out):
        assert [secret for secret in secrets if secret in text] == []
    assert "notepad" in desk.stored()


@windows
def test_one_task_may_open_a_program_and_change_a_file(desk: _Desk) -> None:
    def model(messages: list[dict[str, Any]]) -> dict[str, Any]:
        last = messages[-1]
        if last["role"] == "user":
            return _call("host_app_launch", application_id="calc")
        if last["tool_name"] == "host_app_launch":
            return _call("workspace_read", logical_path=_FILE)
        if last["tool_name"] == "workspace_read":
            return _call(
                "workspace_patch", logical_path=_FILE, old_text="return 41", new_text="return 7"
            )
        return {"content": "Pronto."}

    desk.script = model
    shown = desk.set_up(patch=True).run("OPEN\nPREPARE\nAPPLY\n")
    assert shown.document["status"] == "completed"
    assert _source(desk.tmp_path) == _TARGET
    assert shown.last_lines.startswith(
        f"phoenix: files changed: {_FILE}\n\nphoenix: programs opened: calc ("
    )


@windows
def test_word_for_one_review_never_answers_the_other(desk: _Desk) -> None:
    shown = desk.set_up(patch=True).run("PREPARE\nAPPLY\n")
    assert shown.document["status"] == "failed"
    assert desk.orders == [] and _source(desk.tmp_path) == _SOURCE


@windows
def test_at_most_three_programs_are_opened_in_one_task(desk: _Desk) -> None:
    desk.script = _opens("notepad", "calc", "notepad", "calc", "calc")
    shown = desk.set_up().run("OPEN\n" * 5)

    assert [order.split()[:3] for order in desk.orders] == [
        ["order", "1", "notepad"],
        ["order", "2", "calc"],
        ["order", "3", "notepad"],
    ]
    assert shown.err.count("Type OPEN") == 3
    assert shown.document["status"] == "failed"
    assert "it reached the limit of model calls, tool calls, or size" in shown.err
    # One executor for the whole task.
    assert _notes(desk.tmp_path).count("closed") == 1


# --- Each way in which a task ends


@windows
@pytest.mark.parametrize(
    ("case", "sentence", "attempts", "asked"),
    [
        ("refused", "the program was not approved, so nothing was opened", [], True),
        ("no answer", "the program was not approved, so nothing was opened", [], True),
        (
            "changed",
            "the program file changed after the review, so it was not opened",
            ["failed"],
            True,
        ),
        ("missing", "the program is not ready; run `phoenix doctor`", [], False),
        ("other digest", "the program is not ready; run `phoenix doctor`", [], False),
        ("inside a checkout", "the program is not ready; run `phoenix doctor`", [], False),
        ("other executor", "the executor is not ready; run `phoenix doctor`", [], False),
        ("not governed", "the executor is not ready; run `phoenix doctor`", [], False),
        ("elevated", "the executor is not ready; run `phoenix doctor`", [], False),
        ("not created", "the program was not opened", ["failed"], True),
    ],
)
def test_nothing_is_opened(
    desk: _Desk, case: str, sentence: str, attempts: list[str], asked: bool
) -> None:
    program = desk.programs / "notepad.exe"
    refusal = {"outcome": "not_created", "process": None, "reason": "start_failed"}
    desk.set_up(
        {"not governed": "not-governed", "not created": "order:set " + json.dumps(refusal)}.get(
            case, ""
        ),
        pinned="0" * 64 if case == "other digest" else None,
    )
    if case == "missing":
        program.unlink()
    if case == "inside a checkout":
        # The file only names an alias, so no path in it shows that both are the same folder.
        _link(desk.tmp_path / "alias", desk.programs)
        with desk.path.open("a", encoding="utf-8") as file:
            root = (desk.tmp_path / "alias").as_posix()
            file.write(
                f'[workspaces.other]\nkind = "development-checkout"\nroot = "{root}"\n'
                'read_prefixes = ["src"]\npatch_prefixes = []\n'
            )
    if case == "other executor":
        (Path(desk.executor.package_root) / "added.py").write_text("", encoding="utf-8")
    if case == "elevated":
        desk.monkeypatch.setattr(executor_session, "process_is_elevated", lambda: True)

    def meanwhile(_: int) -> None:
        if case == "changed":
            program.write_bytes(b"another program")

    shown = desk.run({"refused": "no\n", "no answer": ""}.get(case, "OPEN\n"), before=meanwhile)
    # An attempt that started and failed pauses the task, as it does for the other tools.
    status = "paused_operator" if attempts else "failed"
    assert (shown.code, shown.document["status"]) == (0, status)
    assert f"phoenix: task did not complete: {sentence}\n" in shown.err
    assert ("Phoenix application launch review" in shown.err) is asked
    assert shown.last_lines == "phoenix: files changed: none\n\nphoenix: programs opened: none\n"
    assert desk.tool_attempts == attempts
    assert len(desk.orders) == (case == "not created")
    assert _executors_of(desk.executor) == []
    # The model is not given a second attempt, and neither is the task.
    assert len(desk.seen) == 1
    assert desk.command("resume", shown.document["run_id"], answers="OPEN\n").code == 4


@windows
@pytest.mark.parametrize("behavior", ["order:exit", "order:not-json", "order:hang"])
def test_doubt_is_said_and_recorded_as_doubt(desk: _Desk, behavior: str) -> None:
    shown = desk.set_up(behavior).run()

    assert shown.document["status"] == "indeterminate_tool"
    assert "does not know whether the program opened; check the screen" in shown.err
    assert shown.last_lines == "phoenix: files changed: none\n\n" + _NOT_CONFIRMED
    assert desk.tool_attempts == ["indeterminate"]
    assert len(desk.orders) == 1 and len(desk.seen) == 1
    assert _executors_of(desk.executor) == []

    status = desk.command("status", shown.document["run_id"])
    assert status.document["unconfirmed_application"] == "notepad"
    assert status.err == "\n" + _NOT_CONFIRMED  # Already recorded: there is nothing to close.


@windows
def test_profile_without_native_calls_also_opens_programs(desk: _Desk) -> None:
    """The structured answers of a profile that does not turn on ``native_tool_calling``."""

    def model(messages: list[dict[str, Any]]) -> dict[str, Any]:
        opened = any("host.app.launch" in message["content"] for message in messages[1:])
        answer: dict[str, Any] = {"version": 1, "kind": "final", "content": "Pronto."}
        if not opened:
            arguments = {"application_id": "notepad"}
            answer = {"version": 1, "kind": "tool", "tool": "host.app.launch"}
            answer["arguments"] = arguments
        return {"content": json.dumps(answer)}

    desk.script = model
    desk.set_up()
    text = desk.path.read_text(encoding="utf-8")
    assert text.count("native_tool_calling = true\n") == 1
    desk.path.write_text(text.replace("native_tool_calling = true\n", ""), encoding="utf-8")
    shown = desk.run()
    assert shown.document["status"] == "completed"
    assert len(desk.orders) == 1 and len(desk.seen) == 2
    assert "tools" not in desk.seen[0]


def test_name_outside_the_list_never_starts_the_executor(desk: _Desk) -> None:
    desk.script = _opens("powershell")
    shown = desk.set_up().run()
    assert shown.document["status"] == "failed"
    assert "review" not in shown.err
    assert _notes(desk.tmp_path) == [] and desk.tool_attempts == []
    assert shown.last_lines.endswith("phoenix: programs opened: none\n")


def test_operator_without_the_permission_learns_the_command(desk: _Desk) -> None:
    desk.set_up(operator=False)
    configured = desk.path.read_text(encoding="utf-8")
    desk.path.write_text(desk.without_applications, encoding="utf-8")
    assert run_operator_bootstrap(desk.path) == 0
    desk.path.write_text(configured, encoding="utf-8")

    shown = desk.run()
    assert shown.document["status"] == "failed"
    assert "run `phoenix operator permissions`" in shown.err
    assert "review" not in shown.err and _notes(desk.tmp_path) == []

    # The other tools of the same task still work without it.
    def reader(messages: list[dict[str, Any]]) -> dict[str, Any]:
        if messages[-1]["role"] == "user":
            return _call("workspace_read", logical_path=_FILE)
        return {"content": "41"}

    desk.script = reader
    assert desk.run().document["status"] == "completed"


def test_task_that_never_began_shows_no_list(desk: _Desk) -> None:
    desk.set_up()
    desk.monkeypatch.setattr(getpass, "getpass", lambda prompt="": "not the credential")
    shown = desk.run()
    assert shown.code != 0
    assert "programs opened" not in shown.err and desk.seen == []


def test_operator_who_cannot_change_files_is_still_refused_at_once(desk: _Desk) -> None:
    desk.set_up(patch=True, operator=False)
    configured = desk.path.read_text(encoding="utf-8")
    readonly = configured.replace("allow_workspace_patch = true\n", "")
    assert readonly != configured
    desk.path.write_text(readonly, encoding="utf-8")
    assert run_operator_bootstrap(desk.path) == 0
    desk.path.write_text(configured, encoding="utf-8")
    shown = desk.run()
    assert shown.err.endswith("\nphoenix: task operation rejected\n") and desk.seen == []


@windows
def test_executor_that_does_not_end_is_reported(desk: _Desk) -> None:
    close = GovernedLaunchHost.close

    async def stuck(host: GovernedLaunchHost) -> None:
        await close(host)
        raise ExecutorNotEndedError

    desk.monkeypatch.setattr(GovernedLaunchHost, "close", stuck)
    shown = desk.set_up().run()
    assert (shown.code, shown.out) == (6, "")
    assert "phoenix: programs opened: notepad (" in shown.last_lines
    assert shown.err.endswith(
        "\nphoenix: the executor was not seen to end; close it before the next task\n"
    )
    # The operator session ended all the same, and nothing holds the task.
    with contextlib.closing(sqlite3.connect(desk.tmp_path / "state.sqlite3")) as connection:
        assert connection.execute("SELECT active FROM durable_leases").fetchall() == [(0,)]


def test_run_that_breaks_still_ends_with_the_list(desk: _Desk) -> None:
    async def broken(*_: Any, **__: Any) -> Any:
        raise AgentStateConflictError

    desk.monkeypatch.setattr(ServerOwnedControlPlaneTaskHttpAdministration, "run", broken)
    shown = desk.set_up().run()
    assert shown.code == 4
    assert shown.err.endswith("\nphoenix: programs opened: none\nphoenix: task state conflict\n")


# --- Without applications


@pytest.mark.parametrize("tables", [True, False], ids=["configured-but-not-listed", "absent"])
def test_profile_without_applications_is_as_before(desk: _Desk, tables: bool) -> None:
    desk.script = _opens()
    desk.set_up(listed=None)
    if not tables:
        desk.path.write_text(desk.without_applications, encoding="utf-8")
    desk.monkeypatch.setattr(bootstrap, "GovernedLaunchHost", None)
    shown = desk.run()

    assert shown.document["status"] == "completed"
    assert shown.last_lines == "phoenix: files changed: none\n"
    assert [tool["function"]["name"] for tool in desk.seen[0]["tools"]] == [
        "workspace_list",
        "workspace_read",
    ]
    status = desk.command("status", shown.document["run_id"])
    assert status.err == ""
    assert not {"unconfirmed_application", "recover_expected_version"} & set(status.document)
    assert _notes(desk.tmp_path) == []


# --- Phoenix stopped in the middle


class _Cut(_Stopped):
    """Keep the durable files of one moment, and put them back after the run ended."""

    def __init__(self, desk: _Desk) -> None:
        super().__init__(desk.tmp_path, desk.monkeypatch)
        self.desk = desk

    def restore(self) -> None:
        self.put_back()
        self.expire_lease()
        self.desk.seen.clear()


@windows
@pytest.mark.parametrize("moment", ["before the order", "after the order"])
def test_interrupted_launch_is_closed_and_never_ordered_again(desk: _Desk, moment: str) -> None:
    cut = _Cut(desk)
    order = ExecutorSession.launch

    async def launch(session: ExecutorSession, *arguments: Any) -> Any:
        if moment == "before the order":
            cut.kill()
        answer = await order(session, *arguments)
        cut.kill()
        return answer

    desk.monkeypatch.setattr(ExecutorSession, "launch", launch)
    run_id = desk.set_up().run().document["run_id"]
    cut.put_back()
    orders = desk.orders
    assert len(orders) == 1
    assert desk.tool_attempts == ["started"]

    status = desk.command("status", run_id)
    assert status.document["unconfirmed_application"] == "notepad"
    version = status.document["recover_expected_version"]
    assert status.err == (
        f"\n{_NOT_CONFIRMED}phoenix: if this task was stopped, close it with: "
        f"phoenix task recover {run_id} --expected-version {version} --config <the same file>\n"
    )
    recover = ("recover", run_id, "--expected-version")
    # The interrupted process may still be alive while its lease is.
    assert desk.command(*recover, str(version)).code == 4
    cut.expire_lease()

    resumed = desk.command("resume", run_id, answers="OPEN\n")
    assert resumed.code == 4 and "task not resumed" in resumed.err
    assert desk.command(*recover, str(version + 1)).code == 4
    assert desk.tool_attempts == ["started"]

    recovered = desk.command(*recover, str(version))
    assert (recovered.code, recovered.document["status"]) == (0, "indeterminate_tool")
    assert recovered.err == "\n" + _NOT_CONFIRMED
    assert desk.tool_attempts == ["indeterminate"]
    attempt = desk.history[-1].metadata.active_attempt
    assert attempt is not None
    assert attempt.indeterminate_reason is IndeterminateReason.TOOL_STATUS_UNKNOWN

    after = desk.command("status", run_id)
    assert after.document["unconfirmed_application"] == "notepad"
    assert "recover_expected_version" not in after.document
    assert after.err == "\n" + _NOT_CONFIRMED
    assert desk.command(*recover, str(version + 1)).code == 4
    assert desk.command("resume", run_id, answers="OPEN\n").code == 4
    assert desk.orders == orders


@windows
def test_task_stopped_during_the_review_asks_again(desk: _Desk) -> None:
    cut = _Cut(desk)
    run_id = desk.set_up().run("no\n", before=lambda _: cut.kill()).document["run_id"]
    cut.restore()
    assert desk.orders == [] and desk.tool_attempts == []
    status = desk.command("status", run_id)
    assert status.err == "" and "unconfirmed_application" not in status.document

    refused = desk.command("resume", run_id, answers="no\n", before=lambda _: cut.kill())
    assert refused.document["status"] == "failed" and desk.orders == []
    cut.restore()

    (desk.programs / "notepad.exe").write_bytes(b"updated")
    shown = desk.command("resume", run_id, answers="OPEN\n")
    assert shown.document["status"] == "completed"
    sha256 = hashlib.sha256(b"updated").hexdigest()
    assert desk.orders == [f"order 1 notepad {sha256}"]
    assert f"  sha256:       {sha256}\n" in shown.err
    assert "phoenix: programs opened since the task was resumed: notepad" in shown.err
    # Each part of the task had its own executor.
    assert _notes(desk.tmp_path).count("closed") == 3


@windows
def test_stop_before_the_attempt_started_is_not_a_doubt(desk: _Desk) -> None:
    cut = _Cut(desk)
    mark = StoreBackedDurableExecutionAttemptRecorder.mark_started

    answered: list[int] = []

    async def started(recorder: Any, *arguments: Any, **options: Any) -> Any:
        if answered:
            cut.kill()
        return await mark(recorder, *arguments, **options)

    desk.monkeypatch.setattr(StoreBackedDurableExecutionAttemptRecorder, "mark_started", started)
    run_id = desk.set_up().run(before=answered.append).document["run_id"]
    cut.restore()
    status = desk.command("status", run_id)
    assert status.err == "" and "unconfirmed_application" not in status.document
    assert desk.command("recover", run_id, "--expected-version", "1").code == 4
    orders = desk.orders
    assert desk.command("resume", run_id, answers="OPEN\n").code in {0, 4}
    assert desk.orders[: len(orders)] == orders


@windows
def test_recovery_never_closes_another_kind_of_change(desk: _Desk) -> None:
    """A file replacement has its own reviewed recovery, also when programs are listed."""

    cut = _Cut(desk)
    commit = durable_module.commit_checkout_patch_physical  # type: ignore[attr-defined]

    def stopped(*arguments: Any, **options: Any) -> Any:
        cut.kill()
        return commit(*arguments, **options)

    desk.monkeypatch.setattr(durable_module, "commit_checkout_patch_physical", stopped)

    def model(messages: list[dict[str, Any]]) -> dict[str, Any]:
        if messages[-1]["role"] == "user":
            return _call("host_app_launch", application_id="calc")
        if messages[-1]["tool_name"] == "host_app_launch":
            return _call("workspace_read", logical_path=_FILE)
        return native._patching_model(messages)

    desk.script = model
    shown = desk.set_up(patch=True).run("OPEN\nPREPARE\nAPPLY\n")
    assert shown.document["status"] == "completed"
    run_id = shown.document["run_id"]
    cut.restore()
    assert desk.tool_attempts[-1] == "started"
    status = desk.command("status", run_id)
    assert status.err == "" and "unconfirmed_application" not in status.document
    version = desk.history[-1].run_version.value
    assert desk.command("recover", run_id, "--expected-version", str(version)).code == 4
    assert desk.tool_attempts[-1] == "started"
