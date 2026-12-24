"""The durable lease must outlive slow people and many quick model turns."""

from __future__ import annotations

import asyncio
import functools
import getpass
import io
import json
import sys
import threading
import time
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

import phoenix_os.control_plane.task_runtime_composition as composition_module
from phoenix_os.agent.durable_contracts import DurableRunLimits
from phoenix_os.agent.durable_sqlite import SQLiteDurableRunStore
from phoenix_os.control_plane import task_cli
from phoenix_os.control_plane.task_runtime_bootstrap import _await_operator_confirmation
from test_rfc0039_native_tool_task_end_to_end import (
    _SOURCE,
    _TARGET,
    _call,
    _patching_model,
    _run,
    _source,
)

_LEASE = timedelta(seconds=3)
_RENEWAL = timedelta(seconds=1)


class _SlowPerson(io.StringIO):
    """Answer each confirmation only after the original lease would have expired."""

    def __init__(self, answers: str, seconds: float) -> None:
        super().__init__(answers)
        self._seconds = seconds

    def readline(self, size: int | None = -1, /) -> str:  # type: ignore[override]
        time.sleep(self._seconds)
        return super().readline(-1 if size is None else size)


@pytest.fixture
def short_lease(monkeypatch: pytest.MonkeyPatch) -> None:
    limits = DurableRunLimits(lease_duration=_LEASE, lease_renewal_interval=_RENEWAL)
    monkeypatch.setattr(
        SQLiteDurableRunStore,
        "__init__",
        functools.partialmethod(SQLiteDurableRunStore.__init__, limits=limits),
    )
    coordinator = composition_module.IntegratedDurableRunCoordinator  # type: ignore[attr-defined]

    def build(**arguments: Any) -> Any:
        return coordinator(**{**arguments, "lease_renewal_interval": _RENEWAL})

    monkeypatch.setattr(composition_module, "IntegratedDurableRunCoordinator", build)


@pytest.mark.usefixtures("short_lease")
def test_slow_review_still_applies_the_approved_patch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    person = _SlowPerson("PREPARE\nAPPLY\n", seconds=4)
    status, _ = _run(tmp_path, monkeypatch, _patching_model, patch=True, answers=person)
    assert status == "completed"
    assert _source(tmp_path) == _TARGET


@pytest.mark.usefixtures("short_lease")
def test_slow_refusal_changes_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    person = _SlowPerson("PREPARE\nNO\n", seconds=4)
    status, _ = _run(tmp_path, monkeypatch, _patching_model, patch=True, answers=person)
    assert status == "failed"
    assert _source(tmp_path) == _SOURCE


@pytest.mark.usefixtures("short_lease")
def test_many_quick_turns_outlive_one_lease(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def model(messages: list[dict[str, Any]]) -> dict[str, Any]:
        time.sleep(0.8)  # Always shorter than one renewal interval.
        if sum(message["role"] == "tool" for message in messages) < 5:
            return _call("workspace_read", logical_path="src/example.py")
        return {"content": json.dumps("41")}

    status, seen = _run(tmp_path, monkeypatch, model, patch=False)
    assert status == "completed"
    assert len(seen) == 6


@pytest.mark.asyncio
async def test_unanswered_confirmation_ends_unapproved_without_blocking(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    release = threading.Event()

    class Silent(io.StringIO):
        def readline(self, size: int | None = -1, /) -> str:  # type: ignore[override]
            release.wait(30)
            return "APPLY\n"

    monkeypatch.setattr(sys, "stdin", Silent())
    ticks = 0

    async def tick() -> None:
        nonlocal ticks
        while True:
            await asyncio.sleep(0.02)
            ticks += 1

    ticker = asyncio.create_task(tick())
    try:
        confirmed = await _await_operator_confirmation(
            "Type APPLY: ", "APPLY", window=timedelta(seconds=0.5)
        )
    finally:
        release.set()
        ticker.cancel()
    assert confirmed is False
    assert ticks > 3
    assert "nothing was approved" in capsys.readouterr().err


class _Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True


@pytest.mark.parametrize("typed", ["\x16", "leia src\x16", "a\x1b[Ab", "\x7f"])
def test_hidden_task_text_with_control_characters_is_refused(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], typed: str
) -> None:
    monkeypatch.setattr(sys, "stdin", _Terminal())
    monkeypatch.setattr(getpass, "getpass", lambda *_: typed)
    with pytest.raises(task_cli.TaskCliError):
        task_cli._read_task_input()
    assert "type it instead of pasting" in capsys.readouterr().err


def test_hidden_task_text_reports_only_its_size(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    text = "faça a função fixture devolver 7"
    monkeypatch.setattr(sys, "stdin", _Terminal())
    monkeypatch.setattr(getpass, "getpass", lambda *_: text)
    assert task_cli._read_task_input() == text
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == f"Task text received: {len(text)} characters\n"
