"""A task never reads or changes the code or environment that enforces it."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest

import phoenix_os
from phoenix_os.control_plane import task_runtime_bootstrap as bootstrap
from test_rfc0039_native_tool_task_end_to_end import _SOURCE, _call, _run, _source


def test_running_package_and_environment_are_protected(monkeypatch: pytest.MonkeyPatch) -> None:
    package = Path(phoenix_os.__file__).resolve().parent
    monkeypatch.setattr(sys, "prefix", "/environment")
    monkeypatch.setattr(sys, "base_prefix", "/python")
    assert bootstrap._running_installation_roots() == (package, Path("/environment"))
    # Without a virtual environment, the prefix is the whole Python (or system) folder.
    monkeypatch.setattr(sys, "base_prefix", "/environment")
    assert bootstrap._running_installation_roots() == (package,)


@pytest.mark.parametrize("overlap", ["package", "environment"])
def test_checkout_that_contains_the_running_phoenix_is_refused(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    overlap: str,
) -> None:
    source = tmp_path / "project" / "src"
    if overlap == "package":
        # Phoenix itself runs from inside the registered checkout.
        monkeypatch.setattr(bootstrap, "__file__", str(source / "control_plane" / "module.py"))
    else:
        monkeypatch.setattr(sys, "prefix", str(source))
        monkeypatch.setattr(sys, "base_prefix", str(tmp_path))

    def insistent_model(messages: list[dict[str, Any]]) -> dict[str, Any]:
        if messages[-1]["role"] == "user":
            return _call("workspace_read", logical_path="src/example.py")
        # The read is refused, and the model asks for the change anyway.
        if messages[-1]["tool_name"] == "workspace_patch":
            return {"content": "Pronto."}
        return _call(
            "workspace_patch",
            logical_path="src/example.py",
            old_text="return 41",
            new_text="return 7",
        )

    _, seen = _run(tmp_path, monkeypatch, insistent_model, patch=True, answers="PREPARE\nAPPLY\n")

    assert _source(tmp_path) == _SOURCE
    assert seen[1]["messages"][-1]["content"] != _SOURCE
    shown = capsys.readouterr().err
    assert "a file it had not read in this task" in shown
    assert "phoenix: files changed: none\n" in shown
