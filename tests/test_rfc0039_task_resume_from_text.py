"""A stopped standalone task continues after the operator types its exact text again."""

from __future__ import annotations

import contextlib
import getpass
import io
import json
import sqlite3
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from phoenix_os.agent.durable_codec import decode_checkpoint_envelope
from phoenix_os.agent.durable_contracts import CheckpointEnvelope
from phoenix_os.control_plane import authority_cli as cli
from phoenix_os.control_plane import task_http
from phoenix_os.control_plane.operator_configuration import load_operator_configuration
from phoenix_os.control_plane.task_resume_refusal import (
    TaskResumeRefusal,
    TaskResumeRefusedError,
)
from phoenix_os.control_plane.task_runtime_bootstrap import StandaloneTaskRuntimeBridge
from test_rfc0039_native_tool_task_end_to_end import (
    _CREDENTIAL,
    _SOURCE,
    _TARGET,
    _call,
    _checkpoints,
    _patching_model,
    _run,
    _source,
)

_TASK = "Faça a função fixture devolver 7 em src/example.py."


class _Terminal(io.StringIO):
    """Answer the operator prompts, calling a hook before each answer."""

    def __init__(self, answers: str, before: Callable[[int], None] = lambda _: None) -> None:
        super().__init__(answers)
        self._before, self._asked = before, 0

    def isatty(self) -> bool:
        return True

    def readline(self, size: int | None = -1, /) -> str:  # type: ignore[override]
        self._asked += 1
        self._before(self._asked)
        return super().readline(-1 if size is None else size)


class _Stopped:
    """One run whose durable state is put back to what a killed process leaves behind."""

    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.tmp_path, self.monkeypatch = tmp_path, monkeypatch
        self.state = tmp_path / "state.sqlite3"
        # The witness detects a database put back alone, so both files are kept together.
        self.witness = tmp_path / "state.sqlite3.freshness"
        self.copies: dict[Path, bytes] = {}
        self.script: Callable[[list[dict[str, Any]]], dict[str, Any]] = _patching_model
        self.calls: list[list[dict[str, Any]]] = []

    def model(self, messages: list[dict[str, Any]]) -> dict[str, Any]:
        self.calls.append(messages)
        return self.script(messages)

    def kill(self) -> None:
        if self.copies:
            return
        with (
            contextlib.closing(sqlite3.connect(self.state)) as source,
            contextlib.closing(sqlite3.connect(":memory:")) as target,
        ):
            source.backup(target)
            self.copies[self.state] = target.serialize()
        self.copies[self.witness] = self.witness.read_bytes()

    def put_back(self) -> None:
        assert set(self.copies) == {self.state, self.witness}
        for path, data in self.copies.items():
            for suffix in ("-wal", "-shm"):
                path.with_name(path.name + suffix).unlink(missing_ok=True)
            path.write_bytes(data)
        self.copies.clear()

    def run_until(self, *, prompt: int = 0, model_call: int = 0, patch: bool = True) -> None:
        def script(messages: list[dict[str, Any]]) -> dict[str, Any]:
            if len(self.calls) == model_call:
                self.kill()
            return _patching_model(messages)

        def asked(number: int) -> None:
            if number == prompt:
                self.kill()

        self.script = script
        answers = "PREPARE\nNO\n" if model_call < 3 else "PREPARE\nAPPLY\n"
        _run(
            self.tmp_path,
            self.monkeypatch,
            self.model,
            patch=patch,
            answers=_Terminal(answers, asked),
        )
        self.put_back()
        self.script = _patching_model
        self.calls.clear()

    def expire_lease(self) -> None:
        with contextlib.closing(sqlite3.connect(self.state)) as connection:
            ((acquired,),) = connection.execute("SELECT acquired_at FROM durable_leases")
            expired = datetime.fromisoformat(acquired) + timedelta(microseconds=1)
            connection.execute(
                "UPDATE durable_leases SET expires_at = ?",
                (expired.isoformat(timespec="microseconds"),),
            )
            connection.commit()

    def resume(self, text: str = _TASK, *, answers: str = "PREPARE\nAPPLY\n") -> str:
        self.monkeypatch.setattr("sys.stdin", _Terminal(answers))
        return (
            StandaloneTaskRuntimeBridge()
            .resume(
                configuration=load_operator_configuration(self.tmp_path / "phoenix.toml"),
                run_id=self.run_id,
                task_text=text,
            )
            .status
        )

    def refused(self, text: str = _TASK) -> TaskResumeRefusal:
        before = self.history()
        with pytest.raises(TaskResumeRefusedError) as refusal:
            self.resume(text)
        assert self.history() == before
        assert self.calls == []
        return refusal.value.reason

    @property
    def run_id(self) -> str:
        return str(self.history()[-1].agent_run_id)

    def history(self) -> tuple[CheckpointEnvelope, ...]:
        with contextlib.closing(sqlite3.connect(self.state)) as connection:
            return tuple(
                decode_checkpoint_envelope(payload)
                for (payload,) in connection.execute(
                    "SELECT payload FROM durable_checkpoints ORDER BY sequence"
                )
            )


@pytest.fixture
def stopped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> _Stopped:
    return _Stopped(tmp_path, monkeypatch)


@pytest.mark.parametrize("prompt", [1, 2], ids=["at-prepare", "at-apply"])
def test_task_stopped_during_review_resumes_and_needs_a_new_review(
    stopped: _Stopped, prompt: int
) -> None:
    stopped.run_until(prompt=prompt)
    stopped.expire_lease()
    before = stopped.history()[-1]
    assert before.metadata.next_operation.value == "validate_proposal"
    assert _source(stopped.tmp_path) == _SOURCE

    assert stopped.resume() == "completed"

    assert _source(stopped.tmp_path) == _TARGET
    assert [message["role"] for message in stopped.calls[0]] == ["system", "user"]
    history = _checkpoints(stopped.tmp_path)
    assert {item.durable_run_id for item in history} == {before.durable_run_id}
    budget = history[-1].metadata.budget
    assert (budget.started_at, budget.deadline) == (
        before.metadata.budget.started_at,
        before.metadata.budget.deadline,
    )
    # Two model turns and one read before the stop; three turns, a read, and a patch after it.
    assert (budget.model_turns, budget.tool_calls) == (5, 3)
    with contextlib.closing(sqlite3.connect(stopped.state)) as connection:
        assert connection.execute("SELECT active FROM durable_leases").fetchall() == [(0,)]
    assert history[-1].metadata.metadata["rfc0036.budget.workspace_operations"] == "3"


@pytest.mark.parametrize("answers", ["", "PREPARE\nNO\n"])
def test_an_earlier_review_never_approves_after_resume(stopped: _Stopped, answers: str) -> None:
    stopped.run_until(prompt=2)
    stopped.expire_lease()
    assert stopped.resume(answers=answers) == "failed"
    assert _source(stopped.tmp_path) == _SOURCE


def test_a_file_changed_while_stopped_is_read_again(stopped: _Stopped) -> None:
    stopped.run_until(prompt=2)
    stopped.expire_lease()
    path = stopped.tmp_path / "project/src/example.py"
    changed = _SOURCE + "# outra pessoa\n"
    path.write_bytes(changed.encode())

    def model(messages: list[dict[str, Any]]) -> dict[str, Any]:
        last = messages[-1]
        if last["role"] == "user":
            return _call("workspace_read", logical_path="src/example.py")
        if last["tool_name"] == "workspace_read":
            assert last["content"] == changed
            return _call(
                "workspace_patch",
                logical_path="src/example.py",
                old_text="return 41",
                new_text="return 7",
            )
        return {"content": "Pronto."}

    stopped.script = model
    assert stopped.resume() == "completed"
    assert _source(stopped.tmp_path) == changed.replace("41", "7")


def test_resume_can_itself_be_stopped_and_resumed(stopped: _Stopped) -> None:
    stopped.run_until(prompt=1)
    stopped.expire_lease()
    stopped.monkeypatch.setattr("sys.stdin", _Terminal("NO\n", lambda _: stopped.kill()))
    StandaloneTaskRuntimeBridge().resume(
        configuration=load_operator_configuration(stopped.tmp_path / "phoenix.toml"),
        run_id=stopped.run_id,
        task_text=_TASK,
    )
    stopped.put_back()
    stopped.expire_lease()

    assert stopped.resume() == "completed"
    assert _source(stopped.tmp_path) == _TARGET
    assert _checkpoints(stopped.tmp_path)[-1].metadata.budget.model_turns == 7


@pytest.mark.parametrize(
    "text",
    [_TASK + " ", _TASK.lower(), "outra tarefa", " " + _TASK, "x" * 60_000],
    ids=["extra-space", "other-case", "other-task", "leading-space", "long"],
)
def test_only_the_exact_task_text_resumes(stopped: _Stopped, text: str) -> None:
    stopped.run_until(prompt=1)
    stopped.expire_lease()
    assert stopped.refused(text) is TaskResumeRefusal.DIFFERENT_TASK
    assert stopped.resume() == "completed"


@pytest.mark.parametrize("model_call", [1, 2, 3])
def test_an_interrupted_model_call_is_never_repeated(stopped: _Stopped, model_call: int) -> None:
    stopped.run_until(model_call=model_call)
    stopped.expire_lease()
    assert stopped.refused() is TaskResumeRefusal.UNKNOWN_RESULT


def test_a_run_still_in_use_is_refused(stopped: _Stopped) -> None:
    stopped.run_until(prompt=1)
    assert stopped.refused() is TaskResumeRefusal.STILL_HELD


def test_an_ended_run_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    stopped = _Stopped(tmp_path, monkeypatch)
    status, _ = _run(tmp_path, monkeypatch, lambda _: {"content": "ok"}, patch=False)
    assert status == "completed"
    assert stopped.refused() is TaskResumeRefusal.FINISHED


def test_the_original_time_limit_is_not_extended(
    stopped: _Stopped, monkeypatch: pytest.MonkeyPatch
) -> None:
    stopped.run_until(prompt=1)
    stopped.expire_lease()
    deadline = stopped.history()[-1].metadata.budget.deadline
    assert deadline - datetime.now(UTC) <= timedelta(minutes=20)
    monkeypatch.setattr(
        task_http.ServerOwnedControlPlaneTaskHttpAdministration, "_now", lambda _: deadline
    )
    assert stopped.refused() is TaskResumeRefusal.EXPIRED


def test_command_asks_for_the_task_and_explains_a_refusal(
    stopped: _Stopped, capsys: pytest.CaptureFixture[str]
) -> None:
    stopped.run_until(prompt=1)
    stopped.expire_lease()
    assert f"\nrun_id={stopped.run_id}\n" in capsys.readouterr().err
    command = ["task", "resume", stopped.run_id, "--config", str(stopped.tmp_path / "phoenix.toml")]

    def typed(text: str) -> None:
        stopped.monkeypatch.setattr("sys.stdin", _Terminal("PREPARE\nAPPLY\n"))
        answers = iter([text, _CREDENTIAL])
        stopped.monkeypatch.setattr(getpass, "getpass", lambda _="": next(answers))

    typed("outra tarefa")
    capsys.readouterr()
    assert cli.main(command) == 4
    shown = capsys.readouterr()
    assert shown.out == ""
    assert shown.err.endswith(
        "phoenix: task not resumed: the text is not the exact task of this run\n"
    )

    typed(_TASK)
    assert cli.main(command) == 0
    shown = capsys.readouterr()
    assert json.loads(shown.out)["run_id"] == stopped.run_id
    assert json.loads(shown.out)["status"] == "completed"
    assert "Pronto." in shown.err
    assert _source(stopped.tmp_path) == _TARGET
