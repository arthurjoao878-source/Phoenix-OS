"""RFC-0039 operator-facing task command surface.

This module owns only CLI admission and content-free projection. It deliberately
does not implement a second task runtime or durable state machine. Production
runtime composition is supplied through the reviewed bridge seam and must reuse
the existing integrated/durable services.
"""

from __future__ import annotations

import argparse
import getpass
import json
import re
import sys
import unicodedata
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, BinaryIO, Protocol, TextIO, cast, runtime_checkable
from uuid import UUID

from phoenix_os.agent.checkout_workspace import canonical_checkout_logical_path
from phoenix_os.agent.errors import (
    AgentAdministrationAccessDeniedError,
    AgentAuthorizationRejectedError,
    AgentError,
    AgentServiceUnavailableError,
    AgentStateConflictError,
)
from phoenix_os.control_plane.operator_configuration import (
    OperatorConfiguration,
    OperatorConfigurationAbsentError,
    OperatorConfigurationError,
    OperatorProfileConfiguration,
    OperatorWorkspaceConfiguration,
    load_operator_configuration,
)
from phoenix_os.control_plane.task_readiness import TaskConfigurationProblemError
from phoenix_os.control_plane.task_resume_context_resupply import (
    MAX_TASK_RESUME_CONTEXT_DOCUMENT_BYTES,
    TaskResumeContextCodecError,
    TaskResumeContextResupply,
    decode_task_resume_context_resupply,
)
from phoenix_os.control_plane.task_resume_refusal import TaskResumeRefusedError
from phoenix_os.control_plane.task_runtime_bridge import (
    TaskRuntimeBridgeValidationError,
    TaskStatusSummary,
    task_status_document,
)
from phoenix_os.control_plane.workspace_path_spelling import (
    differently_spelled_workspace_paths,
)
from phoenix_os.host_automation.executor_session import ExecutorNotEndedError

MAX_TASK_INPUT_BYTES = 65_536
MAX_TASK_RUN_ID_LENGTH = 128

_REFERENCE_PATTERN = re.compile(r"^[a-z0-9](?:[a-z0-9._-]{0,127})$")


class TaskCliError(ValueError):
    """Content-free RFC-0039 task CLI boundary error."""


class TaskRuntimeUnavailableError(TaskCliError):
    """The reviewed production task-runtime bridge is not composed yet."""


@dataclass(frozen=True, slots=True)
class TaskRunSummary:
    schema_version: int
    task_id: str
    run_id: str
    status: str


@runtime_checkable
class TaskRuntimeBridge(Protocol):
    """Reviewed bridge to the existing integrated/durable runtime services."""

    def run(
        self,
        *,
        configuration: OperatorConfiguration,
        profile: OperatorProfileConfiguration,
        workspace: OperatorWorkspaceConfiguration,
        task_text: str,
        require_read: str | None = None,
    ) -> TaskRunSummary: ...

    def status(
        self,
        *,
        configuration: OperatorConfiguration,
        run_id: str,
    ) -> TaskStatusSummary: ...

    def cancel(
        self,
        *,
        configuration: OperatorConfiguration,
        run_id: str,
    ) -> TaskRunSummary: ...

    def resume(
        self,
        *,
        configuration: OperatorConfiguration,
        run_id: str,
        context_resupply: TaskResumeContextResupply | None = None,
    ) -> TaskRunSummary: ...


@runtime_checkable
class InterruptedTaskRecoveryBridge(Protocol):
    def recover(
        self, *, configuration: OperatorConfiguration, run_id: str, expected_version: int
    ) -> TaskRunSummary: ...


@runtime_checkable
class TaskReadinessBridge(Protocol):
    """Bridge that can refuse a configuration before anything is typed."""

    def require_ready(
        self, *, configuration: OperatorConfiguration, profile: OperatorProfileConfiguration
    ) -> None: ...


@runtime_checkable
class TaskTextResumeBridge(Protocol):
    """Resume bridge that rebuilds the reviewed context from the exact task text."""

    @property
    def accepts_resume_task_text(self) -> bool: ...

    def resume(
        self,
        *,
        configuration: OperatorConfiguration,
        run_id: str,
        context_resupply: TaskResumeContextResupply | None = None,
        task_text: str | None = None,
    ) -> TaskRunSummary: ...


class _UnavailableTaskRuntimeBridge:
    """Fail closed until the reviewed integrated-runtime composition is bound."""

    def run(
        self,
        *,
        configuration: OperatorConfiguration,
        profile: OperatorProfileConfiguration,
        workspace: OperatorWorkspaceConfiguration,
        task_text: str,
        require_read: str | None = None,
    ) -> TaskRunSummary:
        del configuration, profile, workspace, task_text, require_read
        raise TaskRuntimeUnavailableError()

    def status(
        self,
        *,
        configuration: OperatorConfiguration,
        run_id: str,
    ) -> TaskStatusSummary:
        del configuration, run_id
        raise TaskRuntimeUnavailableError()

    def cancel(
        self,
        *,
        configuration: OperatorConfiguration,
        run_id: str,
    ) -> TaskRunSummary:
        del configuration, run_id
        raise TaskRuntimeUnavailableError()

    def resume(
        self,
        *,
        configuration: OperatorConfiguration,
        run_id: str,
        context_resupply: TaskResumeContextResupply | None = None,
    ) -> TaskRunSummary:
        del configuration, run_id, context_resupply
        raise TaskRuntimeUnavailableError()


_TASK_RUNTIME_BRIDGE: TaskRuntimeBridge | None = None


def _task_runtime_bridge() -> TaskRuntimeBridge:
    global _TASK_RUNTIME_BRIDGE
    if _TASK_RUNTIME_BRIDGE is None:
        from phoenix_os.control_plane.task_runtime_bootstrap import (
            StandaloneTaskRuntimeBridge,
        )

        _TASK_RUNTIME_BRIDGE = cast(TaskRuntimeBridge, StandaloneTaskRuntimeBridge())
    return _TASK_RUNTIME_BRIDGE


def add_task_commands(commands: Any) -> None:
    task = commands.add_parser("task", help="run and inspect durable integrated tasks")
    task_commands = task.add_subparsers(dest="task_command", required=True)

    run = task_commands.add_parser("run", help="run one task from hidden/piped stdin")
    run.add_argument("--config", required=True, help="explicit TOML configuration path")
    run.add_argument("--profile", required=True, help="configured execution profile")
    run.add_argument("--workspace", required=True, help="configured workspace")
    run.add_argument(
        "--require-read",
        metavar="LOGICAL_PATH",
        # Always refused: no durable enforcement exists yet, so it is not advertised.
        help=argparse.SUPPRESS,
    )

    status = task_commands.add_parser("status", help="show bounded content-free task status")
    status.add_argument("run_id")
    status.add_argument("--config", required=True, help="explicit TOML configuration path")

    cancel = task_commands.add_parser("cancel", help="cancel through durable control")
    cancel.add_argument("run_id")
    cancel.add_argument("--config", required=True, help="explicit TOML configuration path")

    recover = task_commands.add_parser(
        "recover",
        help="mark an interrupted model call, launch, or close request unknown; never resume",
    )
    recover.add_argument("run_id")
    recover.add_argument("--expected-version", required=True, type=int)
    recover.add_argument("--config", required=True, help="explicit TOML configuration path")

    resume = task_commands.add_parser(
        "resume", help="resume a stopped task after typing its exact text again"
    )
    resume.add_argument("run_id")
    resume.add_argument("--config", required=True, help="explicit TOML configuration path")


def run_task_command(arguments: argparse.Namespace) -> int:
    try:
        configuration = load_operator_configuration(Path(arguments.config))

        if arguments.task_command == "run":
            profile_name = _trusted_reference(arguments.profile)
            workspace_name = _trusted_reference(arguments.workspace)
            profile = _profile(configuration, profile_name)
            workspace = configuration.workspace(workspace_name)
            if profile.workspace_name != workspace.workspace_name:
                raise TaskCliError()
            configuration.model(profile.model_name)
            require_read = getattr(arguments, "require_read", None)
            if require_read is not None:
                try:
                    canonical = canonical_checkout_logical_path(require_read)
                except (TypeError, ValueError) as exception:
                    raise TaskCliError() from exception
                if canonical != require_read or not any(
                    canonical == prefix or canonical.startswith(prefix + "/")
                    for prefix in workspace.read_prefixes
                ):
                    raise TaskCliError()
            bridge = _task_runtime_bridge()
            if isinstance(bridge, TaskReadinessBridge):
                bridge.require_ready(configuration=configuration, profile=profile)
            _warn_differently_spelled_paths(workspace)
            task_text = _read_task_input()
            if require_read is None:
                summary = bridge.run(
                    configuration=configuration,
                    profile=profile,
                    workspace=workspace,
                    task_text=task_text,
                )
            else:
                summary = bridge.run(
                    configuration=configuration,
                    profile=profile,
                    workspace=workspace,
                    task_text=task_text,
                    require_read=require_read,
                )
            _print_summary(summary)
            return 0

        run_id = _trusted_run_id(arguments.run_id)
        if arguments.task_command == "status":
            _print_summary(
                _task_runtime_bridge().status(
                    configuration=configuration,
                    run_id=run_id,
                )
            )
            return 0
        if arguments.task_command == "cancel":
            _print_summary(
                _task_runtime_bridge().cancel(
                    configuration=configuration,
                    run_id=run_id,
                )
            )
            return 0
        if arguments.task_command == "recover":
            version = arguments.expected_version
            if not 1 <= version <= 2**63 - 1:
                raise TaskCliError()
            bridge = _task_runtime_bridge()
            if not isinstance(bridge, InterruptedTaskRecoveryBridge):
                raise TaskRuntimeUnavailableError()
            _print_summary(
                bridge.recover(configuration=configuration, run_id=run_id, expected_version=version)
            )
            return 0
        if arguments.task_command == "resume":
            bridge = _task_runtime_bridge()
            if (
                sys.stdin.isatty()
                and isinstance(bridge, TaskTextResumeBridge)
                and bridge.accepts_resume_task_text
            ):
                summary = bridge.resume(
                    configuration=configuration,
                    run_id=run_id,
                    task_text=_read_task_input(),
                )
            elif getattr(bridge, "requires_resume_context_resupply", False):
                context_resupply = _read_resume_context_resupply()
                summary = bridge.resume(
                    configuration=configuration,
                    run_id=run_id,
                    context_resupply=context_resupply,
                )
            else:
                summary = bridge.resume(
                    configuration=configuration,
                    run_id=run_id,
                )
            _print_summary(summary)
            return 0

    except TaskRuntimeUnavailableError:
        print("phoenix: task runtime unavailable", file=sys.stderr)
        return 6
    except TaskConfigurationProblemError as exception:
        print(f"phoenix: configuration not ready: {exception}", file=sys.stderr)
        return 3
    except OperatorConfigurationAbsentError:
        print("phoenix: configuration absent", file=sys.stderr)
        return 3
    except OperatorConfigurationError as exception:
        print(f"phoenix: configuration invalid: {exception}", file=sys.stderr)
        return 3
    except (
        KeyError,
        TaskCliError,
        TaskResumeContextCodecError,
        TaskRuntimeBridgeValidationError,
        UnicodeError,
    ):
        print("phoenix: task request invalid", file=sys.stderr)
        return 3
    except (
        PermissionError,
        AgentAuthorizationRejectedError,
        AgentAdministrationAccessDeniedError,
    ):
        print("phoenix: task authorization rejected", file=sys.stderr)
        return 4
    except TaskResumeRefusedError as exception:
        print(f"phoenix: task not resumed: {exception.reason.value}", file=sys.stderr)
        return 4
    except AgentStateConflictError:
        print("phoenix: task state conflict", file=sys.stderr)
        return 4
    except AgentServiceUnavailableError:
        print("phoenix: task runtime unavailable", file=sys.stderr)
        return 6
    except AgentError:
        print("phoenix: task operation rejected", file=sys.stderr)
        return 4
    except ExecutorNotEndedError:
        print(
            "phoenix: the executor was not seen to end; close it before the next task",
            file=sys.stderr,
        )
        return 6
    except (EOFError, KeyboardInterrupt):
        print("phoenix: task input cancelled", file=sys.stderr)
        return 3

    raise RuntimeError("unreachable task command")


def _warn_differently_spelled_paths(workspace: OperatorWorkspaceConfiguration) -> None:
    """Say before the task is typed that a configured path cannot be used as written."""

    for path in differently_spelled_workspace_paths(workspace):
        if path.stored is None:
            detail = (
                "but its stored name has characters that Phoenix does not accept; "
                "rename it on disk to use it"
            )
        else:
            detail = f'but its stored name is "{path.stored}"; make both equal to use it'
        print(
            f'phoenix: warning: the configuration says "{path.configured}", {detail}',
            file=sys.stderr,
        )


def _profile(
    configuration: OperatorConfiguration,
    profile_name: str,
) -> OperatorProfileConfiguration:
    for profile in configuration.profiles:
        if profile.profile_name == profile_name:
            return profile
    raise KeyError(profile_name)


def _trusted_reference(value: object) -> str:
    if not isinstance(value, str):
        raise TaskCliError()
    if value != value.strip() or _REFERENCE_PATTERN.fullmatch(value) is None:
        raise TaskCliError()
    return value


def _trusted_run_id(value: object) -> str:
    if not isinstance(value, str):
        raise TaskCliError()
    if value != value.strip() or not value or len(value) > MAX_TASK_RUN_ID_LENGTH:
        raise TaskCliError()
    try:
        canonical = str(UUID(value))
    except (ValueError, AttributeError):
        raise TaskCliError() from None
    if value != canonical:
        raise TaskCliError()
    return canonical


def _read_task_input() -> str:
    stream = sys.stdin
    if stream.isatty():
        text = getpass.getpass("Task: ")
        encoded = text.encode("utf-8")
        if len(encoded) > MAX_TASK_INPUT_BYTES:
            raise TaskCliError()
        if any(unicodedata.category(character) == "Cc" and character != "\t" for character in text):
            # Hidden input shows nothing, so a failed Ctrl+V would otherwise go unnoticed.
            print(
                "phoenix: the task text has control characters; type it instead of pasting",
                file=sys.stderr,
            )
            raise TaskCliError()
        print(f"Task text received: {len(text)} characters", file=sys.stderr)
    else:
        text = _read_bounded_text(stream)

    if "\x00" in text or text.startswith("\ufeff") or not text.strip():
        raise TaskCliError()
    return text


def _read_bounded_text(stream: TextIO) -> str:
    binary = getattr(stream, "buffer", None)
    if binary is not None:
        payload = cast(BinaryIO, binary).read(MAX_TASK_INPUT_BYTES + 1)
        if len(payload) > MAX_TASK_INPUT_BYTES:
            raise TaskCliError()
        return payload.decode("utf-8", errors="strict")

    text = stream.read(MAX_TASK_INPUT_BYTES + 1)
    if len(text.encode("utf-8")) > MAX_TASK_INPUT_BYTES:
        raise TaskCliError()
    return text


def _read_resume_context_resupply() -> TaskResumeContextResupply:
    stream = sys.stdin
    if stream.isatty():
        raise TaskCliError()
    binary = getattr(stream, "buffer", None)
    if binary is not None:
        payload = cast(BinaryIO, binary).read(MAX_TASK_RESUME_CONTEXT_DOCUMENT_BYTES + 1)
    else:
        text = stream.read(MAX_TASK_RESUME_CONTEXT_DOCUMENT_BYTES + 1)
        payload = text.encode("utf-8")
    if len(payload) > MAX_TASK_RESUME_CONTEXT_DOCUMENT_BYTES:
        raise TaskCliError()
    return decode_task_resume_context_resupply(payload)


def _print_summary(summary: TaskRunSummary | TaskStatusSummary) -> None:
    print(
        json.dumps(
            task_status_document(summary)
            if isinstance(summary, TaskStatusSummary)
            else asdict(summary),
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        )
    )
