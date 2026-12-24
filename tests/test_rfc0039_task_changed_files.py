"""Every task ends by naming the files Phoenix changed, whatever the model claims."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

import phoenix_os.agent.checkout_patch_durable as durable_module
from phoenix_os.agent.checkout_patch_physical import CheckoutPatchCommitIndeterminateError
from phoenix_os.agent.errors import AgentStateConflictError
from phoenix_os.inference.errors import ModelProviderExecutionError
from test_rfc0039_native_tool_task_end_to_end import _SOURCE, _call, _run, _source
from test_rfc0039_task_resume_from_text import _Stopped

_PATH = "src/example.py"
_READ = _call("workspace_read", logical_path=_PATH)
_BOTH = "PREPARE\nAPPLY\n"


def _patch(old: str = "return 41", new: str = "return 7") -> dict[str, Any]:
    return _call("workspace_patch", logical_path=_PATH, old_text=old, new_text=new)


def _script(*steps: dict[str, Any] | Exception) -> Callable[[object], dict[str, Any]]:
    remaining = iter(steps)

    def model(_: object) -> dict[str, Any]:
        step = next(remaining)
        if isinstance(step, Exception):
            raise step
        return step

    return model


def _ending(capsys: pytest.CaptureFixture[str]) -> str:
    shown = capsys.readouterr()
    assert "files changed" not in shown.out
    lines = shown.err.splitlines(keepends=True)
    notices = [line for line in lines if line.startswith(("phoenix: files", "phoenix: change not"))]
    assert notices and lines[-len(notices) :] == notices
    return "".join(notices)


def test_model_that_claims_a_change_is_contradicted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    model = _script(_READ, {"content": "Alterei src/example.py com sucesso."})
    status, _ = _run(tmp_path, monkeypatch, model, patch=True)
    assert status == "completed"
    assert _source(tmp_path) == _SOURCE
    assert _ending(capsys) == "phoenix: files changed: none\n"


@pytest.mark.parametrize("last", [{"content": "Pronto."}, ModelProviderExecutionError()])
def test_changed_file_is_named_once_even_if_the_task_fails_later(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    last: dict[str, Any] | Exception,
) -> None:
    model = _script(_READ, _patch(), _READ, _patch("return 7", "return 8"), last)
    _run(tmp_path, monkeypatch, model, patch=True, answers=_BOTH * 2)
    assert _source(tmp_path) == _SOURCE.replace("41", "8")
    assert _ending(capsys) == f"phoenix: files changed: {_PATH}\n"


def test_refused_second_change_keeps_the_first_one_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    model = _script(_READ, _patch(), _READ, _patch("return 7", "return 8"))
    status, _ = _run(tmp_path, monkeypatch, model, patch=True, answers=_BOTH + "PREPARE\nNO\n")
    assert status == "failed"
    assert _source(tmp_path) == _SOURCE.replace("41", "7")
    assert _ending(capsys) == f"phoenix: files changed: {_PATH}\n"


@pytest.mark.parametrize("applied", [False, True])
def test_uncertain_commit_asks_for_a_manual_check(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    applied: bool,
) -> None:
    real = durable_module.commit_checkout_patch_physical  # type: ignore[attr-defined]

    def uncertain(*arguments: Any, **options: Any) -> None:
        if applied:
            real(*arguments, **options)
        raise CheckoutPatchCommitIndeterminateError(
            logical_path=_PATH,
            before_content_digest="sha256:" + "a" * 64,
            after_content_digest="sha256:" + "b" * 64,
            preparation_digest="sha256:" + "c" * 64,
        )

    monkeypatch.setattr(durable_module, "commit_checkout_patch_physical", uncertain)
    status, _ = _run(tmp_path, monkeypatch, _script(_READ, _patch()), patch=True, answers=_BOTH)
    assert status == "indeterminate_tool"
    assert (_source(tmp_path) != _SOURCE) is applied
    assert _ending(capsys) == f"phoenix: change not confirmed, check this file: {_PATH}\n"


def test_commit_that_failed_before_any_effect_changed_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def refused(*_: Any, **__: Any) -> None:
        raise AgentStateConflictError()

    monkeypatch.setattr(durable_module, "commit_checkout_patch_physical", refused)
    status, _ = _run(tmp_path, monkeypatch, _script(_READ, _patch()), patch=True, answers=_BOTH)
    assert status == "paused_operator"
    assert _source(tmp_path) == _SOURCE
    assert _ending(capsys) == "phoenix: files changed: none\n"


def test_applied_change_that_could_not_be_recorded_is_not_confirmed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def lost(*_: Any) -> None:
        raise AgentStateConflictError()

    # The file is already replaced when the recorded result is prepared.
    monkeypatch.setattr(durable_module, "_tool_attempt_budget", lost)
    with pytest.raises(AgentStateConflictError):
        _run(tmp_path, monkeypatch, _script(_READ, _patch()), patch=True, answers=_BOTH)
    assert _source(tmp_path) != _SOURCE
    assert _ending(capsys) == f"phoenix: change not confirmed, check this file: {_PATH}\n"


def test_read_only_task_changed_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _run(tmp_path, monkeypatch, _script(_READ, {"content": "Pronto."}), patch=False)
    assert _ending(capsys) == "phoenix: files changed: none\n"


def test_resumed_task_speaks_only_about_the_time_after_the_resume(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    stopped = _Stopped(tmp_path, monkeypatch)
    stopped.run_until(prompt=1)
    stopped.expire_lease()
    capsys.readouterr()
    assert stopped.resume() == "completed"
    expected = f"phoenix: files changed since the task was resumed: {_PATH}\n"
    assert _ending(capsys) == expected
