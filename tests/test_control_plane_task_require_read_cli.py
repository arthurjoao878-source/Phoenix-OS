"""Explicit CLI required-read fail-closed gate, no actual model run."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from phoenix_os.control_plane import authority_cli, task_cli, task_runtime_bootstrap
from phoenix_os.control_plane.operator_configuration import (
    OperatorConfiguration,
    OperatorProfileConfiguration,
    OperatorWorkspaceConfiguration,
)
from phoenix_os.control_plane.task_cli import TaskRunSummary
from phoenix_os.control_plane.task_runtime_bridge import (
    TaskRuntimeBridgeValidationError,
)
from test_rfc0039_task_cli import _FakeBridge, _stdin, _write_config
from test_rfc0039_task_runtime_bootstrap import _configuration, _workspace


class _CapturingOptInBridge(_FakeBridge):
    def __init__(self) -> None:
        super().__init__()
        self.requested_path: str | None = None

    def run(
        self,
        *,
        configuration: OperatorConfiguration,
        profile: OperatorProfileConfiguration,
        workspace: OperatorWorkspaceConfiguration,
        task_text: str,
        require_read: str | None = None,
    ) -> TaskRunSummary:
        self.requested_path = require_read
        return super().run(
            configuration=configuration,
            profile=profile,
            workspace=workspace,
            task_text=task_text,
        )


def _argv(config: Path, *extras: str) -> list[str]:
    return [
        "task",
        "run",
        "--config",
        str(config),
        "--profile",
        "development",
        "--workspace",
        "project",
        *extras,
    ]


def test_01_required_read_is_forwarded_to_explicitly_capable_bridge(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = _write_config(tmp_path)
    bridge = _CapturingOptInBridge()
    monkeypatch.setattr(task_cli, "_task_runtime_bridge", lambda: bridge)
    monkeypatch.setattr(sys, "stdin", _stdin(b"inspect the project"))
    assert authority_cli.main(_argv(config, "--require-read", "src/a.py")) == 0
    assert bridge.requested_path == "src/a.py"


@pytest.mark.parametrize(
    "unsafe",
    [
        "../private.txt",
        "/src/secret.py",
        "src\\file.py",
        "src/../tests/a.py",
        "SRC/a.py",
        "src-other/a.py",
        "private/a.py",
    ],
)
def test_02_invalid_or_unauthorized_logical_path_fails_before_bridge(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    unsafe: str,
) -> None:
    config = _write_config(tmp_path)
    bridge = _CapturingOptInBridge()
    monkeypatch.setattr(task_cli, "_task_runtime_bridge", lambda: bridge)
    monkeypatch.setattr(sys, "stdin", _stdin(b"inspect the project"))
    assert authority_cli.main(_argv(config, "--require-read", unsafe)) == 3
    assert bridge.task_text is None
    assert "phoenix: task request invalid" in capsys.readouterr().err


def test_03_no_required_read_passes_no_new_keyword(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = _write_config(tmp_path)
    bridge = _FakeBridge()
    monkeypatch.setattr(task_cli, "_task_runtime_bridge", lambda: bridge)
    monkeypatch.setattr(sys, "stdin", _stdin(b"old-style task"))
    assert authority_cli.main(_argv(config)) == 0
    assert bridge.task_text == "old-style task"


@pytest.mark.asyncio
async def test_04_actual_bootstrap_refuses_unimplemented_requirement_before_auth(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def no_auth() -> None:
        raise AssertionError("credential must not be requested")

    monkeypatch.setattr(task_runtime_bootstrap, "_read_operator_credential", no_auth)
    bridge = task_runtime_bootstrap.StandaloneTaskRuntimeBridge()
    profile = OperatorProfileConfiguration(
        profile_name="dev",
        model_name="dev",
        workspace_name="project",
        context_paths=(),
        allow_workspace_patch=False,
    )
    with pytest.raises(TaskRuntimeBridgeValidationError):
        await bridge._run(
            configuration=_configuration(),
            profile=profile,
            workspace=_workspace(),
            task_text="required read task",
            require_read="src/a.py",
        )


def test_05_bootstrap_protocol_declares_optional_keyword() -> None:
    import inspect

    run_parameters = inspect.signature(
        task_runtime_bootstrap.StandaloneTaskRuntimeBridge.run
    ).parameters
    assert "require_read" in run_parameters
    assert run_parameters["require_read"].default is None
