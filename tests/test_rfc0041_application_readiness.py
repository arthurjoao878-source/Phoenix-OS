"""The doctor learns whether the companion closes windows, and it neither reads nor asks one."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from phoenix_os.control_plane.operator_cli import _DOCTOR_FAILURE_STATUSES
from phoenix_os.host_automation.file_identity import executor_package_digest
from phoenix_os.host_automation.window_view import NativeWindowDesktop
from test_rfc0040_application_readiness import (  # noqa: F401  (``supported`` is a fixture)
    _config,
    _real_executor,
    _status,
    supported,
)
from test_rfc0041_executor_session import _SOURCE

pytestmark = pytest.mark.usefixtures("supported")

_OUTDATED = ("outdated", "install_executor_that_closes_windows")
# The Hands of the previous release leaves without a word when it does not know the version.
_LEAVES = """import json, runpy, sys
size = int.from_bytes(sys.stdin.buffer.peek()[:4], "big")
if json.loads(sys.stdin.buffer.peek()[4 : 4 + size])["protocol"].endswith(".v1"):
    runpy.run_path(__file__.replace("governed_executor", "previous"), run_name="__main__")
"""


def _executor(tmp_path: Path, behavior: str = "") -> tuple[str, str]:
    """Install the companion that also closes windows."""

    interpreter, _previous = _real_executor(tmp_path, behavior)
    root = tmp_path / "hands" / "src"
    shutil.copy(_SOURCE, root / "governed_executor.py")
    return interpreter, executor_package_digest(str(root))


def _closing(config: Path, *names: str) -> Path:
    text = config.read_text(encoding="utf-8")
    line = 'applications = ["tool"]'
    assert text.count(line) == 1
    listed = ", ".join(f'"{name}"' for name in names or ("tool",))
    config.write_text(
        text.replace(line, f"{line}\nclosable_applications = [{listed}]"), encoding="utf-8"
    )
    return config


def _notes(tmp_path: Path) -> list[str]:
    notes = tmp_path / "hands" / "effects.txt"
    return notes.read_text(encoding="utf-8").splitlines() if notes.exists() else []


def test_a_companion_that_closes_windows_is_ready(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def never(*_: object) -> None:
        raise AssertionError("the doctor reads no window")

    monkeypatch.setattr(NativeWindowDesktop, "windows", never)
    monkeypatch.setattr(NativeWindowDesktop, "sight", never)
    interpreter, digest = _executor(tmp_path)
    config = _config(tmp_path, interpreter=interpreter, executor_digest=digest)

    assert _status(_closing(config), "executor") == ("ready", None)
    assert _notes(tmp_path) == ["closed"]  # One greeting, one goodbye, and no order.


@pytest.mark.parametrize("behavior", ["", "not-governed"])
@pytest.mark.parametrize("leaves", [False, True])
def test_a_companion_that_only_opens_is_named_as_outdated(
    tmp_path: Path, behavior: str, leaves: bool
) -> None:
    interpreter, digest = _real_executor(tmp_path, behavior)
    if leaves:
        root = tmp_path / "hands" / "src"
        (root / "governed_executor.py").rename(root / "previous.py")
        (root / "governed_executor.py").write_text(_LEAVES, encoding="utf-8")
        digest = executor_package_digest(str(root))
    config = _config(tmp_path, interpreter=interpreter, executor_digest=digest)
    only_opens = ("ungoverned", "turn_on_governed_mode") if behavior else ("ready", None)

    assert _status(config, "executor") == only_opens
    assert _status(_closing(config), "executor") == _OUTDATED
    assert "outdated" in _DOCTOR_FAILURE_STATUSES


@pytest.mark.parametrize(
    ("behavior", "expected"),
    [
        ("not-governed", ("ungoverned", "turn_on_governed_mode")),
        ("ready:exit", ("unavailable", "inspect_executor_and_retry")),
        ('ready:set {"session": "other"}', ("invalid", "install_executor_for_this_phoenix")),
    ],
)
def test_a_companion_with_another_problem_is_not_called_outdated(
    tmp_path: Path, behavior: str, expected: tuple[str, str]
) -> None:
    interpreter, digest = _executor(tmp_path, behavior)
    config = _config(tmp_path, interpreter=interpreter, executor_digest=digest)

    assert _status(_closing(config), "executor") == expected


def test_a_closable_program_is_checked_even_after_sixteen_others(tmp_path: Path) -> None:
    interpreter, digest = _real_executor(tmp_path)
    config = _config(tmp_path, interpreter=interpreter, executor_digest=digest)
    text = config.read_text(encoding="utf-8")
    table = text[text.index("[applications.tool]") :]
    others = "".join(
        table.replace("[applications.tool]", f"[applications.app{number:02}]")
        for number in range(17)
    )
    config.write_text(text + others, encoding="utf-8")

    assert _status(config, "executor") == ("ready", None)
    assert _status(_closing(config), "executor") == _OUTDATED
