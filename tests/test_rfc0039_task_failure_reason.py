"""A task that ends without completing tells the local operator why, without any content."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest

from phoenix_os.agent.contracts import AgentRunId, AgentRunResult, AgentRunStatus
from phoenix_os.control_plane.task_failure_reason import TaskFailureReason, task_failure_reason
from phoenix_os.inference.errors import InferenceTimeoutError, ModelProviderExecutionError
from test_rfc0039_native_tool_task_end_to_end import _call, _run
from test_rfc0039_task_resume_from_text import _Terminal

_PATH = "src/example.py"
_READ = _call("workspace_read", logical_path=_PATH)


def _patch(path: str = _PATH, old: str = "return 41", new: str = "return 7") -> dict[str, Any]:
    return _call("workspace_patch", logical_path=path, old_text=old, new_text=new)


def _raise(error: Exception) -> Callable[[], dict[str, Any]]:
    def fail() -> dict[str, Any]:
        raise error

    return fail


_BOTH = "PREPARE\nAPPLY\n"


@pytest.mark.parametrize(
    ("steps", "answers", "change", "status", "reason"),
    [
        ([_READ, _patch()], "NO\n", None, "failed", "NOT_APPROVED"),
        ([_READ, _patch()], "PREPARE\nNO\n", None, "failed", "NOT_APPROVED"),
        ([_patch()], _BOTH, None, "indeterminate_model", "PATCH_FILE_NOT_READ"),
        ([_READ, _patch("../x")], _BOTH, None, "indeterminate_model", "PATCH_FILE_NOT_READ"),
        ([_READ, *[_patch(old="secret-text")] * 50], _BOTH, None, "failed", "RUN_LIMIT"),
        ([_READ, _patch(new="return 41")], _BOTH, None, "failed", "TOOL_FAILED"),
        ([_READ, _patch()], _BOTH, 1, "failed", "PATCH_TARGET_CHANGED"),
        ([_READ, _patch()], _BOTH, 2, "failed", "PATCH_TARGET_CHANGED"),
        ([_READ, _patch()], _BOTH, -2, "failed", "TARGET_UNAVAILABLE"),
        ([_READ] * 50, "", None, "failed", "RUN_LIMIT"),
        ([_call("erase_all")], "", None, "indeterminate_model", "UNKNOWN_TOOL"),
        ([{"content": " "}], "", None, "indeterminate_model", "EMPTY_ANSWER"),
        ([{"content": 7}], "", None, "indeterminate_model", "INVALID_ANSWER"),
        (
            [_raise(ModelProviderExecutionError())],
            "",
            None,
            "indeterminate_model",
            "MODEL_UNREACHABLE",
        ),
        ([_raise(InferenceTimeoutError())], "", None, "indeterminate_model", "MODEL_TIMEOUT"),
    ],
)
def test_ended_task_explains_itself(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    steps: list[Any],
    answers: str,
    change: int | None,
    status: str,
    reason: str,
) -> None:
    remaining = iter(steps)
    target = tmp_path / "project" / _PATH

    def model(_: list[dict[str, Any]]) -> dict[str, Any]:
        step = next(remaining)
        return step() if callable(step) else step  # type: ignore[no-any-return]

    def before(asked: int) -> None:
        if change is not None and asked == abs(change):
            if change < 0:
                target.unlink()
            else:
                target.write_text("def fixture():\n    return 41 + 1\n", encoding="utf-8")

    ended, _ = _run(tmp_path, monkeypatch, model, patch=True, answers=_Terminal(answers, before))

    assert ended == status
    shown = capsys.readouterr()
    message = f"phoenix: task did not complete: {TaskFailureReason[reason].value}\n"
    assert shown.err.endswith(message + "\nphoenix: files changed: none\n")
    assert shown.err.count("task did not complete") == 1
    assert "did not complete" not in shown.out
    assert "secret-text" not in shown.err


def test_completed_task_prints_no_failure_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    status, _ = _run(tmp_path, monkeypatch, lambda _: {"content": "Pronto."}, patch=False)
    assert status == "completed"
    assert "did not complete" not in capsys.readouterr().err


def test_reason_is_never_stored(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _run(tmp_path, monkeypatch, lambda _: {"content": " "}, patch=False)
    state = tmp_path / "state.sqlite3"
    with sqlite3.connect(state) as connection:
        connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    connection.close()
    stored = b"".join(path.read_bytes() for path in tmp_path.glob("state.sqlite3*"))
    assert b"failure_reason" not in stored
    assert b"empty_answer" not in stored


def _result(status: AgentRunStatus, **fields: Any) -> AgentRunResult:
    run_id = AgentRunId(UUID("11111111-1111-1111-1111-111111111111"))
    return AgentRunResult(run_id, status, 1, 0, **fields)


def test_unknown_words_are_never_echoed() -> None:
    failed = _result(
        AgentRunStatus.FAILED,
        error_code="something_new",
        metadata={"failure_reason": "private words"},
    )
    assert task_failure_reason(failed) is TaskFailureReason.UNKNOWN
    cancelled = _result(AgentRunStatus.CANCELLED, error_code="cancelled")
    assert task_failure_reason(cancelled) is TaskFailureReason.CANCELLED
    assert task_failure_reason(_result(AgentRunStatus.COMPLETED, final_output="ok")) is None
