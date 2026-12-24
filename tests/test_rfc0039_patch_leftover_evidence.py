"""A file left by an interrupted patch must be attributable to one durable attempt."""

from __future__ import annotations

import asyncio
import contextlib
import os
import sqlite3
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest

import phoenix_os.agent.checkout_patch_physical as physical_module
from phoenix_os.agent.checkout_patch_durable import (
    CHECKOUT_PATCH_CLEANUP_FAILED,
    checkout_patch_leftover_name,
)
from phoenix_os.agent.checkout_workspace import (
    CheckoutTargetUnavailableError,
    RegisteredDevelopmentCheckoutAdapter,
    checkout_patch_temp_name,
)
from phoenix_os.agent.contracts import AgentRunId, AgentStepId, ToolCallId
from phoenix_os.agent.durable_codec import decode_checkpoint_envelope
from phoenix_os.agent.durable_contracts import (
    CheckpointEnvelope,
    ExecutionAttempt,
    ExecutionAttemptId,
    ExecutionAttemptKind,
    ExecutionAttemptStatus,
    IndeterminateReason,
)
from phoenix_os.agent.errors import AgentCodecError
from phoenix_os.agent.tools import ToolEffect  # type: ignore[attr-defined]
from phoenix_os.control_plane.operator_configuration import load_operator_configuration
from phoenix_os.control_plane.task_runtime_bootstrap import StandaloneTaskRuntimeBridge
from test_rfc0039_native_tool_task_end_to_end import (
    _SOURCE,
    _TARGET,
    _patching_model,
    _run,
    _source,
)
from test_rfc0039_patch_runtime_end_to_end_effect import _FakePhysicalBackend

_TOKEN = UUID("50000000-0000-4000-8000-000000000005")
_NAME = ".phoenix-patch-50000000000040008000000000000005.tmp"
_NOW = datetime(2026, 12, 24, tzinfo=UTC)


def _backend() -> type[Any]:
    return (
        physical_module._WindowsPhysicalCommitBackend if os.name == "nt" else (_FakePhysicalBackend)
    )


def crash_during_patch(directory: str, moment: str) -> None:
    """Run in a child process and lose it, without any cleanup, around the replacement."""
    replace_file = _backend().replace_file

    def lose_process(self: Any, target: Path, replacement: Path) -> None:
        if moment == "after":
            replace_file(self, target, replacement)
        os._exit(9)

    with pytest.MonkeyPatch.context() as patcher:
        patcher.setattr(_backend(), "replace_file", lose_process)
        _run(Path(directory), patcher, _patching_model, patch=True, answers="PREPARE\nAPPLY\n")


def _last_checkpoint(tmp_path: Path) -> CheckpointEnvelope:
    with contextlib.closing(sqlite3.connect(tmp_path / "state.sqlite3")) as connection:
        (payload,) = connection.execute(
            "SELECT payload FROM durable_checkpoints ORDER BY sequence DESC LIMIT 1"
        ).fetchone()
    return decode_checkpoint_envelope(payload)


def _reported_name(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str | None:
    import getpass

    from test_rfc0039_native_tool_task_end_to_end import _CREDENTIAL

    monkeypatch.setattr(getpass, "getpass", lambda *_: _CREDENTIAL)
    summary = StandaloneTaskRuntimeBridge().status(
        configuration=load_operator_configuration(tmp_path / "phoenix.toml"),
        run_id=str(_last_checkpoint(tmp_path).agent_run_id),
    )
    return summary.workspace_patch_leftover_name


@pytest.mark.parametrize("moment", ["before", "after"])
def test_process_loss_leaves_only_a_file_named_by_the_durable_attempt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, moment: str
) -> None:
    child = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys; sys.path.insert(0, sys.argv[1]); "
            "import test_rfc0039_patch_leftover_evidence as t; "
            "t.crash_during_patch(sys.argv[2], sys.argv[3])",
            str(Path(__file__).parent),
            str(tmp_path),
            moment,
        ],
        capture_output=True,
        timeout=100,
        check=False,
    )
    assert child.returncode == 9, child.stderr[-2000:]

    attempt = _last_checkpoint(tmp_path).metadata.active_attempt
    assert attempt is not None and attempt.status is ExecutionAttemptStatus.STARTED
    expected = checkout_patch_temp_name(attempt.attempt_id.value)
    leftovers = [item.name for item in (tmp_path / "project/src").glob(".phoenix-patch-*")]
    assert leftovers == ([expected] if moment == "before" else [])
    assert _source(tmp_path) == (_SOURCE if moment == "before" else _TARGET)

    # Reading the status names the file; it neither removes it nor touches the project.
    assert _reported_name(tmp_path, monkeypatch) == expected
    assert [item.name for item in (tmp_path / "project/src").glob(".phoenix-patch-*")] == leftovers


def test_failed_cleanup_is_recorded_and_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    unlink = Path.unlink

    def locked(self: Path, missing_ok: bool = False) -> None:
        if self.name.startswith(".phoenix-patch-"):
            raise PermissionError("in use")
        unlink(self, missing_ok=missing_ok)

    validate = physical_module._validate_live_target
    calls = 0

    def changed_after_temp(*args: Any, **kwargs: Any) -> None:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise AgentCodecError("changed")
        validate(*args, **kwargs)

    monkeypatch.setattr(Path, "unlink", locked)
    monkeypatch.setattr(physical_module, "_validate_live_target", changed_after_temp)
    status, _ = _run(tmp_path, monkeypatch, _patching_model, patch=True, answers="PREPARE\nAPPLY\n")
    assert status != "completed"
    assert _source(tmp_path) == _SOURCE
    (leftover,) = (tmp_path / "project/src").glob(".phoenix-patch-*")
    attempt = _last_checkpoint(tmp_path).metadata.active_attempt
    assert attempt is not None and attempt.error_code == CHECKOUT_PATCH_CLEANUP_FAILED
    assert _reported_name(tmp_path, monkeypatch) == leftover.name


def test_completed_patch_reports_no_leftover(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    status, _ = _run(tmp_path, monkeypatch, _patching_model, patch=True, answers="PREPARE\nAPPLY\n")
    assert status == "completed"
    assert _reported_name(tmp_path, monkeypatch) is None


@pytest.mark.parametrize(
    ("effect", "status", "error_code", "expected"),
    [
        (ToolEffect.REVERSIBLE_WRITE, ExecutionAttemptStatus.STARTED, None, _NAME),
        (ToolEffect.REVERSIBLE_WRITE, ExecutionAttemptStatus.INDETERMINATE, None, _NAME),
        (ToolEffect.REVERSIBLE_WRITE, ExecutionAttemptStatus.PREPARED, None, None),
        (ToolEffect.REVERSIBLE_WRITE, ExecutionAttemptStatus.SUCCEEDED, None, None),
        (ToolEffect.REVERSIBLE_WRITE, ExecutionAttemptStatus.FAILED, "other", None),
        (
            ToolEffect.REVERSIBLE_WRITE,
            ExecutionAttemptStatus.FAILED,
            CHECKOUT_PATCH_CLEANUP_FAILED,
            _NAME,
        ),
        (ToolEffect.READ_ONLY, ExecutionAttemptStatus.STARTED, None, None),
    ],
)
def test_leftover_name_comes_only_from_an_unresolved_patch_attempt(
    effect: ToolEffect,
    status: ExecutionAttemptStatus,
    error_code: str | None,
    expected: str | None,
) -> None:
    attempt = ExecutionAttempt(
        attempt_id=ExecutionAttemptId(_TOKEN),
        kind=ExecutionAttemptKind.TOOL_INVOCATION,
        status=status,
        agent_run_id=AgentRunId(),
        step_id=AgentStepId(),
        prepared_at=_NOW,
        tool_call_id=ToolCallId(),
        tool_effect=effect,
        started_at=None if status is ExecutionAttemptStatus.PREPARED else _NOW,
        completed_at=_NOW if status.terminal else None,
        indeterminate_reason=(
            IndeterminateReason.PROCESS_LOSS
            if status is ExecutionAttemptStatus.INDETERMINATE
            else None
        ),
        error_code=error_code,
    )
    assert checkout_patch_leftover_name(attempt) == expected
    assert checkout_patch_leftover_name(None) is None


def test_existing_leftover_is_never_reused_or_overwritten(tmp_path: Path) -> None:
    target = tmp_path / "example.py"
    target.write_bytes(b"old")
    leftover = tmp_path / _NAME
    leftover.write_bytes(b"evidence")
    with pytest.raises(AgentCodecError):
        physical_module._write_same_directory_temp(target, b"new", _NAME)
    assert leftover.read_bytes() == b"evidence"


def test_leftover_is_hidden_from_list_and_read(tmp_path: Path) -> None:
    root = tmp_path / "project"
    (root / "src").mkdir(parents=True)
    (root / "src/example.py").write_bytes(b"x = 1\n")
    (root / "src" / _NAME).write_bytes(b"x = 2\n")
    checkout = RegisteredDevelopmentCheckoutAdapter(
        workspace_id=UUID("10000000-0000-4000-8000-000000000001"),
        workspace_name="project",
        generation=1,
        root=root,
        read_prefixes=("src",),
        patch_prefixes=("src",),
    )
    listing = asyncio.run(checkout.list("src"))
    assert [entry.logical_path for entry in listing.entries] == ["src/example.py"]
    assert listing.excluded_count == 1
    with pytest.raises((CheckoutTargetUnavailableError, ValueError)):
        asyncio.run(checkout.read(f"src/{_NAME}", run_id=AgentRunId()))
