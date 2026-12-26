"""Standalone authenticated RFC-0039 task runtime bootstrap.

The CLI remains a thin boundary. This module composes the already-reviewed
Phoenix owners in-process, authenticates an existing persisted operator, issues
one temporary durable session, delegates to the canonical task administration,
and revokes the session before returning.
"""

from __future__ import annotations

import asyncio
import getpass
import hashlib
import json
import sys
import threading
from collections.abc import Callable, Coroutine
from dataclasses import dataclass, replace
from datetime import timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast
from uuid import UUID

from phoenix_os import (
    AllowAllAuthorizer,
    CapabilityRegistry,
    ConfigLoader,
    ConfigSchema,
    EventBus,
    Kernel,
    MappingConfigSource,
    Router,
    RuntimeAssembler,
)
from phoenix_os.agent.approval import (
    InMemoryToolApprovalService,
    ToolApprovalChallenge,
    ToolApprovalEvidence,
)
from phoenix_os.agent.checkout_agent_tools import (
    CHECKOUT_LIST_TOOL_ID,
    CHECKOUT_READ_TOOL_ID,
    checkout_integrated_binding_id,
)
from phoenix_os.agent.checkout_authorization import PolicyEngineCheckoutWorkspaceAuthorizer
from phoenix_os.agent.checkout_patch_agent_tool import CHECKOUT_PATCH_TOOL_ID
from phoenix_os.agent.checkout_patch_preparation import MAX_CHECKOUT_PATCH_DIFF_BYTES
from phoenix_os.agent.checkout_read_context import (
    CONTEXT_TRANSFORM_METADATA_KEY,
    CONTEXT_TRANSFORM_VERSION,
)
from phoenix_os.agent.checkout_workspace import RegisteredDevelopmentCheckoutAdapter
from phoenix_os.agent.configuration import AgentServiceConfiguration, AgentToolConfiguration
from phoenix_os.agent.contracts import AgentId, AgentLimits, AgentRunId, ToolId
from phoenix_os.agent.durable_compatibility import (
    StaticDurableCompatibilityValidator,
    create_ollama_metadata_only_durable_compatibility_policy,
)
from phoenix_os.agent.durable_contracts import DurableRunStatus
from phoenix_os.agent.durable_sqlite import CheckoutRegistrationIdentity, SQLiteDurableRunStore
from phoenix_os.agent.errors import AgentApprovalRejectedError
from phoenix_os.agent.registry import ToolRegistry
from phoenix_os.agent.workspace_authorization import WORKSPACE_PATCH_ACTION
from phoenix_os.control_plane.application_readiness import (
    executor_definition,
    launchable_application,
    registered_checkouts,
)
from phoenix_os.control_plane.authority_integration import (
    ControlPlaneDurableAuthorityFreshnessValidator,
    control_plane_authority_security_context,
)
from phoenix_os.control_plane.durable_session_access import (
    ControlPlaneDurableSessionAccessService,
    ControlPlaneDurableSessionAuthentication,
)
from phoenix_os.control_plane.durable_session_contracts import ControlPlaneDurableSessionRepository
from phoenix_os.control_plane.operator_authentication import ControlPlaneOperatorAuthenticator
from phoenix_os.control_plane.operator_configuration import (
    OperatorConfiguration,
    OperatorModelConfiguration,
    OperatorProfileConfiguration,
    OperatorRuntimeConfiguration,
    OperatorWorkspaceConfiguration,
)
from phoenix_os.control_plane.operator_contracts import ControlPlaneOperatorRegistry
from phoenix_os.control_plane.operator_state import StateControlPlaneOperatorRegistry
from phoenix_os.control_plane.task_failure_reason import TaskFailureReason
from phoenix_os.control_plane.task_http import ServerOwnedControlPlaneTaskHttpAdministration
from phoenix_os.control_plane.task_interrupted_recovery import mark_interrupted_model
from phoenix_os.control_plane.task_readiness import (
    TaskConfigurationProblem,
    TaskConfigurationProblemError,
    require_task_configuration,
)
from phoenix_os.control_plane.task_resume_context_resupply import TaskResumeContextResupply
from phoenix_os.control_plane.task_runtime_bridge import (
    TaskExecutionAuthority,
    TaskRuntimeBridgeValidationError,
    TaskStatusSummary,
    project_authorized_durable_task_status,
)
from phoenix_os.control_plane.task_runtime_composition import (
    ServerOwnedDurableIntegratedTaskRuntime,
    task_patch_prefixes,
)
from phoenix_os.control_plane.window_close_review import (
    chosen_window,
    window_choice_text,
    window_close_result_line,
    window_close_review_text,
)
from phoenix_os.host_automation.agent_control_tools import HOST_APPLICATION_LAUNCH_TOOL_ID
from phoenix_os.host_automation.authorization import PolicyEngineHostAutomationAuthorizer
from phoenix_os.host_automation.contracts import HostId, HostWindowCloseState
from phoenix_os.host_automation.executor_protocol import LaunchOutcome
from phoenix_os.host_automation.governed_close import (
    GOVERNED_CLOSE_TOOL_ADAPTER_ID,
    HOST_WINDOW_CLOSE_TOOL_ID,
    CloseTimes,
    GovernedWindowHost,
    PreparedClose,
    WindowChoice,
)
from phoenix_os.host_automation.governed_launch import (
    GOVERNED_LAUNCH_TOOL_ADAPTER_ID,
    GovernedApplication,
    GovernedLaunchHost,
    LaunchTimes,
    PreparedLaunch,
)
from phoenix_os.host_automation.service import HostAutomationService
from phoenix_os.inference.configuration import (
    InferenceProviderConfiguration,
    InferenceServiceConfiguration,
)
from phoenix_os.inference.ollama import (
    OllamaModelBinding,
    OllamaModelProvider,
    OllamaNativeToolBinding,
    OllamaTransportLimits,
)
from phoenix_os.integrated_agent.checkout_durable_history import (
    create_integrated_checkout_durable_history_validator,
)
from phoenix_os.integrated_agent.composition import (
    IntegratedAgentToolComposition,
    integrated_checkout_patch_tool_registration,
    integrated_checkout_tool_registrations,
    integrated_development_checkout_dogfood_profile,
    integrated_governed_close_registration,
    integrated_governed_launch_registration,
    integrated_plan_update_registration,
)
from phoenix_os.integrated_agent.contracts import (
    IntegratedBudgetExtension,
    IntegratedDataFlowDisposition,
    IntegratedDataFlowPolicy,
    IntegratedDataFlowRoute,
    IntegratedDataSink,
    IntegratedDataSourceKind,
    IntegratedExecutionProfileGeneration,
    IntegratedExecutionProfileId,
)
from phoenix_os.integrated_agent.durable_run import integrated_durable_run_id
from phoenix_os.integrated_agent.durable_transitions import (
    IntegratedDurableCheckpointMetadataProjector,
)
from phoenix_os.integrated_agent.execution_guard import IntegratedAgentExecutionGuard
from phoenix_os.integrated_agent.planning import IntegratedPlanner
from phoenix_os.integrated_agent.profiles import (
    INTEGRATED_PLAN_UPDATE_TOOL_ID,
    IntegratedDownstreamBridgeBinding,
    IntegratedExecutionProfile,
    IntegratedLocalTransformBinding,
)
from phoenix_os.policy import PolicyEngine, SecurityContext
from phoenix_os.state.sqlite import SQLiteStateStore

if TYPE_CHECKING:
    from phoenix_os.control_plane.task_cli import TaskRunSummary

_ACTOR_ID = "rfc0039-task"
_OWNER_ID = "rfc0039-task-runtime"
_DURABILITY_PROFILE = "rfc0039-development-checkout"
_CREDENTIAL_PROMPT = "Operator credential: "
_LAUNCH_HOST_ID = HostId("local")
_MAX_HOST_OPERATIONS_PER_TASK = 3
_LAUNCH_NOT_CONFIRMED = "phoenix: opening not confirmed, check the screen: {}\n"
_CLOSE_NOT_CONFIRMED = "phoenix: closing not confirmed, check the screen: {}\n"


def _read_operator_confirmation(prompt: str, expected: str) -> bool:
    if not isinstance(expected, str) or not expected or expected != expected.strip():
        raise ValueError("approval confirmation token must be canonical")
    return _read_operator_line(prompt) == expected


def _read_operator_line(prompt: str) -> str | None:
    """Return the line typed after one question, or nothing when it cannot be an answer."""

    if not isinstance(prompt, str) or not prompt:
        raise ValueError("approval prompt must be a non-empty string")
    sys.stderr.write(prompt)
    sys.stderr.flush()
    stream = sys.stdin
    try:
        # A terminal gets its own reader, so an abandoned wait cannot lock the process stdin.
        if stream.isatty():
            stream = open(stream.fileno(), encoding="utf-8", errors="replace", closefd=False)
    except (AttributeError, OSError, ValueError):
        stream = sys.stdin
    supplied = stream.readline()
    if not supplied or len(supplied) > 64:
        return None
    return supplied.rstrip("\r\n")


async def _await_operator_confirmation(prompt: str, expected: str, *, window: timedelta) -> bool:
    """Wait for one typed confirmation without stopping the runtime around it."""

    confirmed = await _await_operator(
        lambda: _read_operator_confirmation(prompt, expected), window=window
    )
    return confirmed is True


async def _await_operator[T](ask: Callable[[], T], *, window: timedelta) -> T | None:
    """Return what the operator typed, or nothing when no answer came in time."""

    loop = asyncio.get_running_loop()
    answer: asyncio.Future[T | None] = loop.create_future()

    def deliver(typed: T | None) -> None:
        if not answer.done():
            answer.set_result(typed)

    def read() -> None:
        typed: T | None = None
        try:
            typed = ask()
        except Exception:
            pass
        try:
            loop.call_soon_threadsafe(deliver, typed)
        except RuntimeError:
            pass  # The run already ended, so nobody is waiting for this answer.

    seconds = max(window.total_seconds(), 0)
    sys.stderr.write(f"\nPhoenix waits up to {int(seconds)} seconds for this answer.\n")
    sys.stderr.flush()
    threading.Thread(target=read, name="phoenix-operator-confirmation", daemon=True).start()
    try:
        return await asyncio.wait_for(answer, timeout=seconds)
    except TimeoutError:
        sys.stderr.write("\nphoenix: no answer in time; nothing was approved\n")
        sys.stderr.flush()
        return None


def _discard_typed_ahead() -> None:
    """Forget the keys pressed before a review appeared, because they cannot be an answer to it."""

    if not sys.stdin.isatty():
        return
    if sys.platform == "win32":
        import msvcrt

        while msvcrt.kbhit():
            msvcrt.getwch()
    else:
        import termios

        termios.tcflush(sys.stdin.fileno(), termios.TCIFLUSH)


def _terminal_safe_review_text(value: str) -> str:
    """Escape terminal controls while retaining a complete bounded review rendering."""

    if not isinstance(value, str):
        raise TypeError("review text must be a string")
    rendered: list[str] = []
    for character in value:
        if character == "\n":
            rendered.append(character)
            continue
        if character.isprintable():
            rendered.append(character)
            continue
        codepoint = ord(character)
        if codepoint <= 0xFF:
            rendered.append(f"\\x{codepoint:02x}")
        elif codepoint <= 0xFFFF:
            rendered.append(f"\\u{codepoint:04x}")
        else:
            rendered.append(f"\\U{codepoint:08x}")
    return "".join(rendered)


def _show_model_answer(answer: str) -> None:
    """Show untrusted model text on stderr; stdout keeps only the content-free summary."""

    # The per-line prefix keeps model text from imitating Phoenix markers or prompts.
    lines = _terminal_safe_review_text(answer.replace("\r\n", "\n")).split("\n")
    sys.stderr.write("\n--- BEGIN MODEL ANSWER (UNTRUSTED) ---\n")
    sys.stderr.write("".join(f"| {line}\n" for line in lines))
    sys.stderr.write("--- END MODEL ANSWER ---\n")
    sys.stderr.flush()


def _show_failure_reason(reason: TaskFailureReason) -> None:
    """Tell the local operator why the task has no answer; the task itself is already recorded."""

    try:
        sys.stderr.write(f"\nphoenix: task did not complete: {reason.value}\n")
        sys.stderr.flush()
    except (OSError, ValueError):
        pass  # A lost terminal must not hide the recorded status.


def _show_changed_files(
    resolver: _StandalonePatchApprovalResolver | None, *, run_state: str | None, resumed: bool
) -> None:
    """Tell the operator which files Phoenix changed, whatever the model says about it.

    ``run_state`` is None when the task stopped without a recorded result.
    """

    applied = () if resolver is None else resolver.applied_paths
    unconfirmed = None if resolver is None else resolver.unconfirmed_path
    # A recorded result other than this one proves that an unreported patch had no effect.
    if run_state not in {None, DurableRunStatus.INDETERMINATE_TOOL.value}:
        unconfirmed = None
    if run_state is None and not applied and unconfirmed is None:
        return
    label = "files changed since the task was resumed" if resumed else "files changed"
    lines = []
    if applied or unconfirmed is None:
        lines.append(f"phoenix: {label}: {', '.join(applied) or 'none'}\n")
    if unconfirmed is not None:
        lines.append(f"phoenix: change not confirmed, check this file: {unconfirmed}\n")
    try:
        sys.stderr.write("\n" + "".join(lines))
        sys.stderr.flush()
    except (OSError, ValueError):
        pass  # A lost terminal must not hide the recorded status.


def _show_opened_programs(
    resolver: _StandalonePatchApprovalResolver, *, finished: bool, resumed: bool
) -> None:
    """Tell the operator which programs Phoenix opened, whatever the model says about it."""

    _show_programs(
        "programs opened" + _resumed(resumed),
        resolver.opened_programs,
        _LAUNCH_NOT_CONFIRMED,
        resolver.unconfirmed_program,
        finished=finished,
    )


def _show_closed_windows(
    resolver: _StandalonePatchApprovalResolver, *, finished: bool, resumed: bool
) -> None:
    """Tell the operator of which programs a window closed, whatever the model says about it."""

    _show_programs(
        "windows closed" + _resumed(resumed),
        resolver.closed_windows,
        _CLOSE_NOT_CONFIRMED,
        resolver.unconfirmed_window,
        finished=finished,
    )


def _resumed(resumed: bool) -> str:
    return " since the task was resumed" if resumed else ""


def _show_programs(
    label: str, done: tuple[str, ...], doubt: str, unconfirmed: str | None, *, finished: bool
) -> None:
    if not finished and not done and unconfirmed is None:
        return
    lines = []
    if done or unconfirmed is None:
        lines.append(f"phoenix: {label}: {', '.join(done) or 'none'}\n")
    if unconfirmed is not None:
        lines.append(doubt.format(unconfirmed))
    _tell_operator(lines)


def _show_unconfirmed_result(summary: TaskStatusSummary) -> None:
    """Repeat what the operator would have seen if Phoenix had not stopped in the middle."""

    lines = []
    if summary.unconfirmed_application is not None:
        lines.append(_LAUNCH_NOT_CONFIRMED.format(summary.unconfirmed_application))
    if summary.unconfirmed_window_close is not None:
        lines.append(_CLOSE_NOT_CONFIRMED.format(summary.unconfirmed_window_close))
    if summary.recover_expected_version is not None:
        lines.append(
            "phoenix: if this task was stopped, close it with: phoenix task recover "
            f"{summary.run_id} --expected-version {summary.recover_expected_version} "
            "--config <the same file>\n"
        )
    if lines:
        _tell_operator(lines)


def _tell_operator(lines: list[str]) -> None:
    try:
        sys.stderr.write("\n" + "".join(lines))
        sys.stderr.flush()
    except (OSError, ValueError):
        pass  # A lost terminal must not hide the recorded status.


def _launch_review_text(
    challenge: ToolApprovalChallenge, prepared: PreparedLaunch, *, asked_by: str
) -> str:
    """Render one launch from what Phoenix prepared. Each value stays on its own line."""

    fields = {
        "run_id": str(challenge.run_id),
        "asked by": f"model {asked_by}, in this task",
        "application": str(prepared.application_id),
        "program": prepared.program,
        "starts in": prepared.working_directory,
        "arguments": "none",
        "sha256": prepared.sha256,
    }
    if not all(fields.values()):
        raise AgentApprovalRejectedError()
    text = "\nPhoenix application launch review\n"
    for name, value in fields.items():
        shown = _terminal_safe_review_text(value).replace("\n", "\\x0a")
        text += f"  {name + ':':<14}{shown}\n"
    return text


class _StandalonePatchApprovalResolver:
    """Ask the operator at this terminal about each effect of one task."""

    def __init__(
        self,
        approval_service: InMemoryToolApprovalService,
        *,
        patches: bool = True,
        launches_asked_by: str | None = None,
        closes_asked_by: str | None = None,
    ) -> None:
        if not isinstance(approval_service, InMemoryToolApprovalService):
            raise TypeError("approval_service must be InMemoryToolApprovalService")
        self._approval_service = approval_service
        self._patches = patches
        self._launches_asked_by = launches_asked_by
        self._opened_programs: list[str] = []
        self._unconfirmed_program: str | None = None
        self._closes_asked_by = closes_asked_by
        self._closed_windows: list[str] = []
        self._unconfirmed_window: str | None = None
        self._approver: SecurityContext | None = None
        self._applied_paths: list[str] = []
        self._unconfirmed_path: str | None = None

    @property
    def applied_paths(self) -> tuple[str, ...]:
        """Return each file changed by an applied and recorded patch, in order."""

        return tuple(dict.fromkeys(self._applied_paths))

    @property
    def unconfirmed_path(self) -> str | None:
        """Return the file of an approved patch that was not reported as applied."""

        return self._unconfirmed_path

    @property
    def reviews_launches(self) -> bool:
        return self._launches_asked_by is not None

    @property
    def opened_programs(self) -> tuple[str, ...]:
        """Return each launch that created a process, in order."""

        return tuple(self._opened_programs)

    @property
    def unconfirmed_program(self) -> str | None:
        """Return the application of an approved launch whose result is not known."""

        return self._unconfirmed_program

    @property
    def reviews_closes(self) -> bool:
        return self._closes_asked_by is not None

    @property
    def closed_windows(self) -> tuple[str, ...]:
        """Return the application of each window that Phoenix saw disappear, in order."""

        return tuple(self._closed_windows)

    @property
    def unconfirmed_window(self) -> str | None:
        """Return the application of a close request whose result is not known."""

        return self._unconfirmed_window

    @property
    def approval_service(self) -> InMemoryToolApprovalService:
        return self._approval_service

    def bind(self, authentication: ControlPlaneDurableSessionAuthentication) -> None:
        if self._approver is not None:
            raise RuntimeError("standalone patch approval resolver is already bound")
        context = control_plane_authority_security_context(authentication)
        # A missing launch permission refuses only the launch, and the refusal names the command.
        if self._patches and WORKSPACE_PATCH_ACTION not in context.permissions:
            raise AgentApprovalRejectedError()
        self._approver = context

    def unbind(self) -> None:
        self._approver = None

    async def resolve(self, challenge: ToolApprovalChallenge) -> ToolApprovalEvidence:
        """Approve only zero-effect patch preparation after explicit operator confirmation."""

        context = self._bound_context(challenge)
        if challenge.tool_id != CHECKOUT_PATCH_TOOL_ID:
            raise AgentApprovalRejectedError()
        # A task stopped from here on can be continued with `phoenix task resume <run_id>`.
        sys.stderr.write(f"\nrun_id={challenge.run_id}\n")
        if not await _await_operator_confirmation(
            "Phoenix workspace.patch preparation gate. "
            "Type PREPARE to build the trusted bounded diff: ",
            "PREPARE",
            window=challenge.expires_at - challenge.requested_at,
        ):
            raise AgentApprovalRejectedError()
        return await self._approval_service.approve(challenge.approval_id, context)

    async def resolve_prepared_patch(
        self,
        challenge: ToolApprovalChallenge,
        *,
        logical_path: str,
        preparation_digest: str,
        unified_diff: str,
    ) -> ToolApprovalEvidence:
        """Render the trusted prepared diff and require exact APPLY confirmation."""

        context = self._bound_context(challenge)
        if challenge.tool_id != CHECKOUT_PATCH_TOOL_ID:
            raise AgentApprovalRejectedError()
        if not logical_path or logical_path != logical_path.strip():
            raise AgentApprovalRejectedError()
        if (
            len(preparation_digest) != 71
            or not preparation_digest.startswith("sha256:")
            or any(character not in "0123456789abcdef" for character in preparation_digest[7:])
        ):
            raise AgentApprovalRejectedError()
        encoded_diff = unified_diff.encode("utf-8")
        if not encoded_diff or len(encoded_diff) > MAX_CHECKOUT_PATCH_DIFF_BYTES:
            raise AgentApprovalRejectedError()

        review_digest = hashlib.sha256(encoded_diff).hexdigest()
        safe_diff = _terminal_safe_review_text(unified_diff)
        sys.stderr.write(
            "\nPhoenix trusted bounded patch review\n"
            f"logical_path={logical_path}\n"
            f"preparation_digest={preparation_digest}\n"
            f"review_diff_sha256={review_digest}\n"
            "--- BEGIN TRUSTED BOUNDED DIFF ---\n"
        )
        sys.stderr.write(safe_diff)
        if not safe_diff.endswith("\n"):
            sys.stderr.write("\n")
        sys.stderr.write("--- END TRUSTED BOUNDED DIFF ---\n")
        sys.stderr.flush()

        if not await _await_operator_confirmation(
            "Type APPLY to approve exactly this prepared patch: ",
            "APPLY",
            window=challenge.expires_at - challenge.requested_at,
        ):
            raise AgentApprovalRejectedError()
        evidence = await self._approval_service.approve(challenge.approval_id, context)
        self._unconfirmed_path = logical_path
        return evidence

    def report_applied_patch(
        self,
        *,
        logical_path: str,
        before_content_digest: str,
        after_content_digest: str,
    ) -> None:
        """Show the operator the digests of the patch that was just applied and recorded."""

        self._applied_paths.append(logical_path)
        self._unconfirmed_path = None
        try:
            sys.stderr.write(
                "\nPhoenix applied the approved patch\n"
                f"logical_path={logical_path}\n"
                f"before_content_digest={before_content_digest}\n"
                f"after_content_digest={after_content_digest}\n"
            )
            sys.stderr.flush()
        except (OSError, ValueError):
            pass  # The patch is already applied and recorded; a lost terminal cannot undo it.

    async def resolve_prepared_launch(
        self, challenge: ToolApprovalChallenge, prepared: PreparedLaunch, *, reading: timedelta
    ) -> ToolApprovalEvidence:
        """Show the whole prepared launch and require exact OPEN confirmation."""

        context = self._bound_context(challenge)
        asked_by = self._launches_asked_by
        if asked_by is None or challenge.adapter_id != GOVERNED_LAUNCH_TOOL_ADAPTER_ID:
            raise AgentApprovalRejectedError()
        # A review that cannot be written whole raises here, and the caller refuses the launch.
        sys.stderr.write(_launch_review_text(challenge, prepared, asked_by=asked_by))
        sys.stderr.flush()
        _discard_typed_ahead()
        if not await _await_operator_confirmation(
            "Type OPEN to open exactly this program once: ", "OPEN", window=reading
        ):
            raise AgentApprovalRejectedError()
        return await self._approval_service.approve(challenge.approval_id, context)

    def report_launch(self, *, application: str, outcome: LaunchOutcome, stays_open: bool) -> None:
        """Keep what is known about one approved launch for the end of the task."""

        if outcome is LaunchOutcome.CREATED:
            seen = "" if stays_open else " (started; Phoenix did not see it stay open)"
            self._opened_programs.append(application + seen)
        elif outcome is LaunchOutcome.UNKNOWN:
            self._unconfirmed_program = application

    async def choose_window(self, choice: WindowChoice, *, waiting: timedelta) -> int:
        """Let the operator pick one of the listed windows. This approves nothing."""

        if self._approver is None or self._closes_asked_by is None:
            raise AgentApprovalRejectedError()
        sys.stderr.write(window_choice_text(choice))
        sys.stderr.flush()
        _discard_typed_ahead()
        number = chosen_window(
            await _await_operator(
                lambda: _read_operator_line("Type the number of one window: "), window=waiting
            ),
            len(choice.windows),
        )
        if number is None:
            raise AgentApprovalRejectedError()
        return number

    async def resolve_prepared_close(
        self, challenge: ToolApprovalChallenge, prepared: PreparedClose, *, reading: timedelta
    ) -> ToolApprovalEvidence:
        """Show the exact window and require exact CLOSE confirmation."""

        context = self._bound_context(challenge)
        asked_by = self._closes_asked_by
        if asked_by is None or challenge.adapter_id != GOVERNED_CLOSE_TOOL_ADAPTER_ID:
            raise AgentApprovalRejectedError()
        # A review that cannot be written whole raises here, and the caller asks nothing.
        sys.stderr.write(window_close_review_text(challenge, prepared, asked_by=asked_by))
        sys.stderr.flush()
        _discard_typed_ahead()
        if not await _await_operator_confirmation(
            "Type CLOSE to ask exactly this window to close, once: ", "CLOSE", window=reading
        ):
            raise AgentApprovalRejectedError()
        return await self._approval_service.approve(challenge.approval_id, context)

    def report_close(self, *, application: str, state: HostWindowCloseState | None) -> None:
        """Say at once why a window is not closed, and keep the others for the end of the task."""

        if state is None:
            self._unconfirmed_window = application
        elif state is HostWindowCloseState.CLOSED:
            self._closed_windows.append(application)
        else:
            _tell_operator([window_close_result_line(application, state)])

    def _bound_context(self, challenge: ToolApprovalChallenge) -> SecurityContext:
        if not isinstance(challenge, ToolApprovalChallenge):
            raise TypeError("challenge must be ToolApprovalChallenge")
        context = self._approver
        if context is None:
            raise AgentApprovalRejectedError()
        if (
            challenge.schema_version != 2
            or challenge.principal_type is not context.principal_type
            or challenge.principal != context.principal
            or challenge.session_id != context.session_id
        ):
            raise AgentApprovalRejectedError()
        return context


@dataclass(frozen=True, slots=True)
class _RuntimeSurface:
    runtime: Any
    policy: PolicyEngine
    profile: OperatorProfileConfiguration
    approval_resolver: _StandalonePatchApprovalResolver | None = None
    launch_host: GovernedLaunchHost | None = None


class StandaloneTaskRuntimeBridge:
    """Synchronous CLI bridge over one-shot authenticated in-process runtimes."""

    requires_resume_context_resupply = True
    accepts_resume_task_text = True

    def require_ready(
        self, *, configuration: OperatorConfiguration, profile: OperatorProfileConfiguration
    ) -> None:
        require_task_configuration(configuration, profile)

    def run(
        self,
        *,
        configuration: OperatorConfiguration,
        profile: OperatorProfileConfiguration,
        workspace: OperatorWorkspaceConfiguration,
        task_text: str,
        require_read: str | None = None,
    ) -> TaskRunSummary:
        return _run_async(
            self._run(
                configuration=configuration,
                profile=profile,
                workspace=workspace,
                task_text=task_text,
                require_read=require_read,
            )
        )

    def status(self, *, configuration: OperatorConfiguration, run_id: str) -> TaskStatusSummary:
        return _run_async(self._status(configuration=configuration, run_id=run_id))

    def cancel(self, *, configuration: OperatorConfiguration, run_id: str) -> TaskRunSummary:
        return _run_async(self._cancel(configuration=configuration, run_id=run_id))

    def resume(
        self,
        *,
        configuration: OperatorConfiguration,
        run_id: str,
        context_resupply: TaskResumeContextResupply | None = None,
        task_text: str | None = None,
    ) -> TaskRunSummary:
        if context_resupply is None and task_text is None:
            raise ValueError("resume context resupply is required")
        if context_resupply is not None and task_text is not None:
            raise ValueError("resume takes the task text or one context resupply, not both")
        return _run_async(
            self._resume(
                configuration=configuration,
                run_id=run_id,
                context_resupply=context_resupply,
                task_text=task_text,
            )
        )

    def recover(
        self, *, configuration: OperatorConfiguration, run_id: str, expected_version: int
    ) -> TaskRunSummary:
        return _run_async(
            self._recover(
                configuration=configuration, run_id=run_id, expected_version=expected_version
            )
        )

    async def _recover(
        self, *, configuration: OperatorConfiguration, run_id: str, expected_version: int
    ) -> TaskRunSummary:
        profile = await _profile_for_existing_run(configuration, run_id)
        return cast(
            "TaskRunSummary",
            await self._invoke(
                configuration=configuration,
                profile=profile,
                action="recover",
                run_id=run_id,
                expected_version=expected_version,
            ),
        )

    async def _run(
        self,
        *,
        configuration: OperatorConfiguration,
        profile: OperatorProfileConfiguration,
        workspace: OperatorWorkspaceConfiguration,
        task_text: str,
        require_read: str | None = None,
    ) -> TaskRunSummary:
        if require_read is not None:
            # Do not run an unfulfilled completion obligation.
            # The trusted task/checkout/root/terminal handoff is not wired yet.
            raise TaskRuntimeBridgeValidationError()
        if profile.workspace_name != workspace.workspace_name:
            raise ValueError("operator profile workspace mismatch")
        return cast(
            "TaskRunSummary",
            await self._invoke(
                configuration=configuration,
                profile=profile,
                action="run",
                task_text=task_text,
            ),
        )

    async def _status(
        self, *, configuration: OperatorConfiguration, run_id: str
    ) -> TaskStatusSummary:
        profile = await _profile_for_existing_run(configuration, run_id)
        return cast(
            TaskStatusSummary,
            await self._invoke(
                configuration=configuration,
                profile=profile,
                action="status",
                run_id=run_id,
            ),
        )

    async def _cancel(self, *, configuration: OperatorConfiguration, run_id: str) -> TaskRunSummary:
        profile = await _profile_for_existing_run(configuration, run_id)
        return cast(
            "TaskRunSummary",
            await self._invoke(
                configuration=configuration,
                profile=profile,
                action="cancel",
                run_id=run_id,
            ),
        )

    async def _resume(
        self,
        *,
        configuration: OperatorConfiguration,
        run_id: str,
        context_resupply: TaskResumeContextResupply | None,
        task_text: str | None,
    ) -> TaskRunSummary:
        profile = await _profile_for_existing_run(configuration, run_id)
        return cast(
            "TaskRunSummary",
            await self._invoke(
                configuration=configuration,
                profile=profile,
                action="resume",
                run_id=run_id,
                context_resupply=context_resupply,
                task_text=task_text,
            ),
        )

    async def _invoke(
        self,
        *,
        configuration: OperatorConfiguration,
        profile: OperatorProfileConfiguration,
        action: str,
        run_id: str | None = None,
        task_text: str | None = None,
        context_resupply: TaskResumeContextResupply | None = None,
        expected_version: int | None = None,
    ) -> TaskRunSummary | TaskStatusSummary:
        if action in {"run", "resume"} and profile.context_paths:
            raise TaskConfigurationProblemError(TaskConfigurationProblem.CONTEXT_PATHS)
        credential = _read_operator_credential()
        surface = await _compose_runtime(configuration, profile)
        runtime = surface.runtime
        try:
            await runtime.start()
        except BaseException:
            # Mirror PhoenixRuntime.__aenter__: reclaim partial initialization.
            try:
                await runtime.stop()
            except BaseException:
                pass
            raise
        access: ControlPlaneDurableSessionAccessService | None = None
        session_token: str | None = None
        approval_resolver = surface.approval_resolver
        outcome: TaskRunSummary | None = None
        try:
            registry = cast(
                ControlPlaneOperatorRegistry, runtime.service("control_plane.operator-registry")
            )
            access_service = runtime.service("control_plane.operator-access")
            sessions = cast(
                ControlPlaneDurableSessionRepository,
                runtime.service("control_plane.operator-sessions"),
            )
            owner = runtime.service("control_plane.task-runtime")
            if not isinstance(access_service, ControlPlaneDurableSessionAccessService):
                raise RuntimeError("durable operator access service is unavailable")
            if not isinstance(owner, ServerOwnedDurableIntegratedTaskRuntime):
                raise RuntimeError("task runtime owner is unavailable")
            access = access_service

            evidence = await ControlPlaneOperatorAuthenticator(registry).authenticate(
                f"Bearer {credential}"
            )
            if evidence is None:
                raise PermissionError("operator authentication rejected")
            grant = await access.issue(evidence)
            session_token = grant.token.value
            authentication = await access.authenticate(session_token)
            if authentication is None:
                raise PermissionError("durable operator session rejected")
            if approval_resolver is not None:
                approval_resolver.bind(authentication)

            freshness = ControlPlaneDurableAuthorityFreshnessValidator(
                repository=sessions,
                registry=registry,
            )
            administration = ServerOwnedControlPlaneTaskHttpAdministration(
                owner=owner,
                policy=surface.policy,
                lease_owner_id=_OWNER_ID,
                authority_freshness=freshness,
                final_output_sink=_show_model_answer,
                failure_reason_sink=_show_failure_reason,
            )
            if action == "run":
                if task_text is None:
                    raise ValueError("task text is required")
                outcome = _task_run_summary(
                    await administration.run(
                        authentication,
                        profile_name=profile.profile_name,
                        workspace_name=profile.workspace_name,
                        task_text=task_text,
                    )
                )
                return outcome
            if run_id is None:
                raise ValueError("run id is required")
            if action == "status":
                status = await administration.status(authentication, run_id=run_id)
                _show_unconfirmed_result(status)
                return status
            if action == "cancel":
                return _task_run_summary(await administration.cancel(authentication, run_id=run_id))
            if action == "recover":
                from datetime import UTC, datetime

                if expected_version is None:
                    raise TaskRuntimeBridgeValidationError()
                checkpoint = await mark_interrupted_model(
                    owner=owner,
                    authority=TaskExecutionAuthority(
                        policy=surface.policy,
                        context=control_plane_authority_security_context(authentication),
                    ),
                    freshness=freshness,
                    run_id=AgentRunId(UUID(run_id)),
                    expected_version=expected_version,
                    lease_owner_id=_OWNER_ID,
                    clock=lambda: datetime.now(UTC),
                )
                status = project_authorized_durable_task_status(
                    configuration=configuration,
                    operator_profile=profile,
                    execution_profile=owner.profile,
                    checkpoint=checkpoint,
                    now=datetime.now(UTC),
                )
                _show_unconfirmed_result(status)
                return _task_run_summary(status)
            if action == "resume":
                if task_text is not None:
                    outcome = _task_run_summary(
                        await administration.resume_from_task_text(
                            authentication, run_id=run_id, task_text=task_text
                        )
                    )
                    return outcome
                if context_resupply is None:
                    raise ValueError("resume context resupply is required")
                outcome = _task_run_summary(
                    await administration.resume(
                        authentication,
                        run_id=run_id,
                        context_resupply=context_resupply,
                    )
                )
                return outcome
            raise RuntimeError("unknown task action")
        finally:
            credential = ""
            try:
                if surface.launch_host is not None:
                    # The task does not end before every process of its executor is gone.
                    await surface.launch_host.close()
            finally:
                if action in {"run", "resume"}:
                    _show_changed_files(
                        approval_resolver,
                        run_state=None if outcome is None else outcome.status,
                        resumed=action == "resume",
                    )
                    started = outcome is not None or (action == "run" and session_token is not None)
                    if approval_resolver is not None and approval_resolver.reviews_launches:
                        _show_opened_programs(
                            approval_resolver, finished=started, resumed=action == "resume"
                        )
                    if approval_resolver is not None and approval_resolver.reviews_closes:
                        _show_closed_windows(
                            approval_resolver, finished=started, resumed=action == "resume"
                        )
                if approval_resolver is not None:
                    approval_resolver.unbind()
                try:
                    if access is not None and session_token is not None:
                        await access.logout(session_token)
                finally:
                    session_token = None
                    await runtime.stop()


def _task_run_summary(summary: TaskStatusSummary) -> TaskRunSummary:
    # Import lazily so task_cli can lazily import this module without a module-init cycle.
    from phoenix_os.control_plane.task_cli import TaskRunSummary

    return TaskRunSummary(
        schema_version=summary.schema_version,
        task_id=summary.task_id,
        run_id=summary.run_id,
        status=summary.run_state,
    )


def _run_async[T](awaitable: Coroutine[Any, Any, T]) -> T:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(awaitable)
    raise RuntimeError("task CLI bridge cannot run inside an active event loop")


def _read_operator_credential() -> str:
    credential = getpass.getpass(_CREDENTIAL_PROMPT)
    if not isinstance(credential, str) or not credential or credential != credential.strip():
        raise PermissionError("operator credential rejected")
    return credential


async def _profile_for_existing_run(
    configuration: OperatorConfiguration,
    run_id: str,
) -> OperatorProfileConfiguration:
    if configuration.runtime is None:
        raise TaskConfigurationProblemError(TaskConfigurationProblem.NO_DURABLE_STATE)
    store = SQLiteDurableRunStore(configuration.runtime.durable_state_path)
    try:
        checkpoint = await store.get_current(integrated_durable_run_id(AgentRunId(UUID(run_id))))
    finally:
        await store.close()
    if checkpoint is None:
        raise KeyError(run_id)
    matches = tuple(
        profile
        for profile in configuration.profiles
        if _agent_id(profile) == checkpoint.metadata.agent_id
    )
    if len(matches) != 1:
        raise TaskConfigurationProblemError(TaskConfigurationProblem.PROFILE_NOT_FOUND)
    return matches[0]


def _standalone_development_data_flow_policy(
    checkout: RegisteredDevelopmentCheckoutAdapter,
    *,
    uses_host: bool = False,
) -> IntegratedDataFlowPolicy:
    """Allow only the provenance routes required by the bounded development task."""

    if not isinstance(checkout, RegisteredDevelopmentCheckoutAdapter):
        raise TypeError("checkout must be RegisteredDevelopmentCheckoutAdapter")

    registration = checkout.registration
    workspace_scope = checkout_integrated_binding_id(registration)
    workspace_freshness = (f"registration-generation:{registration.generation}",)

    source_specs = (
        ("user", IntegratedDataSourceKind.USER_TASK, None, ()),
        ("model", IntegratedDataSourceKind.MODEL_OUTPUT, None, ()),
        (
            "workspace",
            IntegratedDataSourceKind.WORKSPACE,
            workspace_scope,
            workspace_freshness,
        ),
        ("tool", IntegratedDataSourceKind.TOOL_RESULT, None, ()),
    )
    sink_specs: tuple[tuple[str, IntegratedDataSink, bool], ...] = (
        ("model", IntegratedDataSink.MODEL, False),
        ("workspace", IntegratedDataSink.WORKSPACE, False),
        ("orchestration", IntegratedDataSink.ORCHESTRATION_STATE, False),
        ("result", IntegratedDataSink.USER_RESULT, True),
    )
    if uses_host:
        # Any text may lead the model to ask. Only a configured name can pass, and a person decides.
        sink_specs += (("host", IntegratedDataSink.HOST_EFFECT, False),)

    return IntegratedDataFlowPolicy(
        tuple(
            IntegratedDataFlowRoute(
                route_id=f"rfc0039-{source_label}-{sink_label}",
                source_kind=source_kind,
                sink=sink,
                disposition=IntegratedDataFlowDisposition.ALLOW,
                source_scope=source_scope,
                required_freshness_bindings=freshness,
                requires_audience_match=requires_audience_match,
            )
            for source_label, source_kind, source_scope, freshness in source_specs
            for sink_label, sink, requires_audience_match in sink_specs
        )
    )


def _host_times(launch_host: GovernedLaunchHost) -> tuple[LaunchTimes | CloseTimes, ...]:
    if isinstance(launch_host, GovernedWindowHost):
        return launch_host.times, launch_host.close_times
    return (launch_host.times,)


def _standalone_service_limits(launch_host: GovernedLaunchHost | None) -> AgentLimits:
    """Give one tool call the time of a whole review, which includes the time to read."""

    limits = AgentLimits()
    if launch_host is None:
        return limits
    needed = max(times.total for times in _host_times(launch_host))
    return replace(limits, tool_call_timeout=max(limits.tool_call_timeout, needed))


def _standalone_development_agent_limits(
    operator_model: OperatorModelConfiguration,
    defaults: AgentLimits | None = None,
) -> AgentLimits:
    defaults = defaults or AgentLimits()
    return replace(
        defaults,
        max_output_tokens=min(
            defaults.max_output_tokens,
            operator_model.descriptor.limits.max_output_tokens,
        ),
    )


_STANDALONE_TASK_MODEL_TURN_SCHEMA = json.dumps(
    {
        "oneOf": [
            {
                "type": "object",
                "properties": {
                    "version": {"type": "integer", "enum": [1]},
                    "kind": {"type": "string", "enum": ["final"]},
                    "content": {"type": "string"},
                },
                "required": ["version", "kind", "content"],
                "additionalProperties": False,
            },
            {
                "type": "object",
                "properties": {
                    "version": {"type": "integer", "enum": [1]},
                    "kind": {"type": "string", "enum": ["tool"]},
                    "tool": {"type": "string"},
                    "arguments": {"type": "object"},
                },
                "required": ["version", "kind", "tool", "arguments"],
                "additionalProperties": False,
            },
        ]
    },
    separators=(",", ":"),
    sort_keys=True,
)


def _standalone_task_model_binding(
    operator_model: OperatorModelConfiguration,
) -> OllamaModelBinding:
    return replace(
        operator_model.binding,
        structured_json=False,
        structured_json_schema=_STANDALONE_TASK_MODEL_TURN_SCHEMA,
    )


def _native_task_transport_limits() -> OllamaTransportLimits:
    """Let one local model turn use the whole reviewed agent turn, and no more."""
    seconds = AgentLimits().model_turn_timeout.total_seconds()
    return OllamaTransportLimits(read_timeout_seconds=seconds, total_timeout_seconds=seconds)


def _native_task_inference(
    inference: InferenceServiceConfiguration,
) -> InferenceServiceConfiguration:
    limits = inference.execution_limits
    return replace(
        inference,
        execution_limits=replace(
            limits,
            total_timeout=max(limits.total_timeout, AgentLimits().model_turn_timeout),
        ),
    )


def _native_task_model_binding(
    operator_model: OperatorModelConfiguration,
) -> OllamaNativeToolBinding:
    return OllamaNativeToolBinding(
        operator_model.descriptor,
        expected_digest=operator_model.binding.expected_digest,
    )


def _running_installation_roots() -> tuple[Path, ...]:
    """The code and environment enforcing this task are never one of its targets."""

    package = Path(__file__).resolve().parents[1]
    if sys.prefix == sys.base_prefix:
        return (package,)
    return (package, Path(sys.prefix))


def _launch_host(
    configuration: OperatorConfiguration, operator_profile: OperatorProfileConfiguration
) -> GovernedLaunchHost | None:
    """Compose the programs of this profile. No process starts before the model asks for one."""

    opened = [configuration.application(name) for name in operator_profile.applications]
    closed = [configuration.application(name) for name in operator_profile.closable_applications]
    if not (opened or closed):
        return None
    (executor_name,) = {application.executor_name for application in (*opened, *closed)}
    executor = executor_definition(configuration.executor(executor_name))
    applications = [
        GovernedApplication(launchable_application(application), application.expected_digest)
        for application in opened
    ]
    checkouts = registered_checkouts(configuration)
    if not closed:
        return GovernedLaunchHost(
            host_id=_LAUNCH_HOST_ID,
            executor=executor,
            applications=applications,
            checkouts=checkouts,
        )
    return GovernedWindowHost(
        host_id=_LAUNCH_HOST_ID,
        executor=executor,
        applications=applications,
        closable=[launchable_application(application) for application in closed],
        checkouts=checkouts,
    )


async def _compose_runtime(
    configuration: OperatorConfiguration,
    operator_profile: OperatorProfileConfiguration,
) -> _RuntimeSurface:
    require_task_configuration(configuration, operator_profile, starts=False)
    runtime_configuration = _runtime_configuration(configuration)
    if configuration.inference is None:
        raise ValueError("task runtime requires inference configuration")
    operator_model = configuration.model(operator_profile.model_name)
    task_model_binding = _standalone_task_model_binding(operator_model)
    inference_configuration = configuration.inference
    transport_limits: OllamaTransportLimits | None = None
    if operator_profile.native_tool_calling:
        task_model_binding = _native_task_model_binding(operator_model)
        inference_configuration = _native_task_inference(configuration.inference)
        transport_limits = _native_task_transport_limits()
    workspace = configuration.workspace(operator_profile.workspace_name)

    identity = await _checkout_identity(
        runtime_configuration.durable_state_path,
        workspace,
    )
    # The identity above keeps every configured prefix. The task gets only those it may use.
    workspace = replace(workspace, patch_prefixes=task_patch_prefixes(operator_profile, workspace))
    checkout = RegisteredDevelopmentCheckoutAdapter(
        workspace_id=identity.workspace_id,
        workspace_name=workspace.workspace_name,
        generation=identity.generation,
        root=Path(workspace.root),
        read_prefixes=workspace.read_prefixes,
        patch_prefixes=workspace.patch_prefixes,
        protected_paths=(configuration.source, runtime_configuration.durable_state_path),
        protected_roots=_running_installation_roots(),
    )

    launch_host = _launch_host(configuration, operator_profile)
    host_id = None if launch_host is None else launch_host.host_id
    service_limits = _standalone_service_limits(launch_host)
    policy = PolicyEngine()
    execution_profile_id = IntegratedExecutionProfileId(
        f"rfc0039-{_stable_token(operator_profile.profile_name)}"
    )
    execution_profile = integrated_development_checkout_dogfood_profile(
        profile_id=execution_profile_id,
        generation=IntegratedExecutionProfileGeneration(identity.generation),
        agent_id=_agent_id(operator_profile),
        data_flow_policy=_standalone_development_data_flow_policy(
            checkout, uses_host=launch_host is not None
        ),
        registration=checkout.registration,
        limits=_standalone_development_agent_limits(operator_model, service_limits),
        budget_extension=(
            None
            if launch_host is None
            else IntegratedBudgetExtension(max_host_operations=_MAX_HOST_OPERATIONS_PER_TASK)
        ),
        durability_profile=_DURABILITY_PROFILE,
        allow_workspace_patch=operator_profile.allow_workspace_patch,
        launch_host_id=host_id if operator_profile.applications else None,
        close_host_id=host_id if operator_profile.closable_applications else None,
    ).execution_profile
    guard = IntegratedAgentExecutionGuard(execution_profile)
    planner = IntegratedPlanner(execution_profile, provenance_provider=guard)
    authorizer = PolicyEngineCheckoutWorkspaceAuthorizer(policy)
    composition = _tool_composition(
        execution_profile,
        checkout,
        authorizer,
        guard,
        planner,
        policy,
        launch_host,
    )
    service_configuration = AgentServiceConfiguration(
        agent_id=execution_profile.agent_id,
        provider_id=operator_model.descriptor.provider_id,
        model_id=operator_model.descriptor.model_id,
        tools=tuple(AgentToolConfiguration(item) for item in composition.descriptors),
        limits=service_limits,
        metadata={CONTEXT_TRANSFORM_METADATA_KEY: CONTEXT_TRANSFORM_VERSION}
        if operator_profile.read_context_utf8
        else {},
    )

    compatibility_registry = ToolRegistry()
    for registration in composition.registrations:
        compatibility_registry.register_tool(
            registration.descriptor,
            resolver=registration.resolver,
            adapter=registration.adapter,
        )
    compatibility_registry.seal()
    provider_configuration = _provider_configuration(configuration, operator_model)
    compatibility_policy = create_ollama_metadata_only_durable_compatibility_policy(
        configuration=service_configuration,
        registry=compatibility_registry,
        provider_configuration=provider_configuration,
        binding=task_model_binding,
        transport_limits=transport_limits,
    )
    compatibility_validator = StaticDurableCompatibilityValidator((compatibility_policy,))

    generic_configuration = await ConfigLoader(
        ConfigSchema(()),
        (MappingConfigSource({}),),
    ).load()
    events = EventBus()
    kernel = Kernel(
        router=Router(),
        authorizer=AllowAllAuthorizer(),
        events=events,
    )
    capabilities = CapabilityRegistry(events=events)
    state_store = SQLiteStateStore(
        runtime_configuration.durable_state_path,
        events=events,
    )
    operator_registry = StateControlPlaneOperatorRegistry(state_store)
    providers = _ollama_providers(configuration, task_model_binding, transport_limits)
    approval_service: InMemoryToolApprovalService | None = None
    approval_resolver: _StandalonePatchApprovalResolver | None = None
    if launch_host is not None:
        asked_by = operator_profile.model_name
        approval_service = InMemoryToolApprovalService(
            ttl=max(times.reading + times.settling for times in _host_times(launch_host))
        )
        approval_resolver = _StandalonePatchApprovalResolver(
            approval_service,
            patches=operator_profile.allow_workspace_patch,
            launches_asked_by=asked_by if operator_profile.applications else None,
            closes_asked_by=asked_by if operator_profile.closable_applications else None,
        )
    elif operator_profile.allow_workspace_patch:
        approval_service = InMemoryToolApprovalService()
        approval_resolver = _StandalonePatchApprovalResolver(approval_service)

    runtime = await RuntimeAssembler(
        kernel=kernel,
        events=events,
        capabilities=capabilities,
        configuration=generic_configuration,
        policy=policy,
        state=state_store,
        inference_enabled=True,
        inference_configuration=inference_configuration,
        inference_providers=providers,
        agent_enabled=True,
        agent_configuration=service_configuration,
        agent_execution_interceptor=guard,
        agent_tool_resolvers=composition.runtime_resolvers,
        agent_tool_adapters=composition.adapters,
        agent_approval_service=approval_service,
        agent_approval_resolver=approval_resolver,
        agent_durable_enabled=True,
        agent_durable_sqlite_path=runtime_configuration.durable_state_path,
        agent_durable_compatibility_validator=compatibility_validator,
        agent_durable_metadata_projector=IntegratedDurableCheckpointMetadataProjector(
            execution_guard=guard,
            planner=planner,
        ),
        agent_durable_history_validator=create_integrated_checkout_durable_history_validator(),
        agent_integrated_task_runtime_enabled=True,
        agent_integrated_profile=execution_profile,
        agent_integrated_composition=composition,
        agent_integrated_compatibility_policy=compatibility_policy,
        agent_integrated_actor_id=_ACTOR_ID,
        agent_integrated_owner_id=_OWNER_ID,
        agent_integrated_operator_configuration=configuration,
        agent_integrated_operator_profile=operator_profile,
        control_plane_operator_registry=operator_registry,
    ).assemble()
    return _RuntimeSurface(
        runtime=runtime,
        policy=policy,
        profile=operator_profile,
        approval_resolver=approval_resolver,
        launch_host=launch_host,
    )


def _tool_composition(
    execution_profile: IntegratedExecutionProfile,
    checkout: RegisteredDevelopmentCheckoutAdapter,
    authorizer: PolicyEngineCheckoutWorkspaceAuthorizer,
    guard: IntegratedAgentExecutionGuard,
    planner: IntegratedPlanner,
    policy: PolicyEngine,
    launch_host: GovernedLaunchHost | None = None,
) -> IntegratedAgentToolComposition:
    plan_binding = execution_profile.require_tool_binding(INTEGRATED_PLAN_UPDATE_TOOL_ID)
    if not isinstance(plan_binding, IntegratedLocalTransformBinding):
        raise TypeError("plan binding is invalid")
    list_registration, read_registration = integrated_checkout_tool_registrations(
        _bridge(execution_profile, CHECKOUT_LIST_TOOL_ID),
        _bridge(execution_profile, CHECKOUT_READ_TOOL_ID),
        checkout,
        authorizer,
    )
    registrations = [
        integrated_plan_update_registration(plan_binding, planner),
        list_registration,
        read_registration,
    ]
    patch_tool_id = CHECKOUT_PATCH_TOOL_ID
    if patch_tool_id in execution_profile.tool_ids:
        registrations.append(
            integrated_checkout_patch_tool_registration(
                _bridge(execution_profile, patch_tool_id),
                checkout,
                authorizer,
            )
        )
    if launch_host is not None:
        service = HostAutomationService(
            adapter=launch_host, authorizer=PolicyEngineHostAutomationAuthorizer(policy)
        )
        if HOST_APPLICATION_LAUNCH_TOOL_ID in execution_profile.tool_ids:
            registrations.append(
                integrated_governed_launch_registration(
                    _bridge(execution_profile, HOST_APPLICATION_LAUNCH_TOOL_ID),
                    service,
                    launch_host,
                )
            )
        if isinstance(launch_host, GovernedWindowHost):
            registrations.append(
                integrated_governed_close_registration(
                    _bridge(execution_profile, HOST_WINDOW_CLOSE_TOOL_ID), service, launch_host
                )
            )
    return IntegratedAgentToolComposition(execution_profile, tuple(registrations))


def _bridge(
    execution_profile: IntegratedExecutionProfile, tool_id: ToolId
) -> IntegratedDownstreamBridgeBinding:
    binding = execution_profile.require_tool_binding(tool_id)
    if not isinstance(binding, IntegratedDownstreamBridgeBinding):
        raise TypeError("integrated checkout binding is invalid")
    return binding


async def _checkout_identity(
    path: Path, workspace: OperatorWorkspaceConfiguration
) -> CheckoutRegistrationIdentity:
    key = hashlib.sha256(f"rfc0039-workspace:{workspace.workspace_name}".encode()).hexdigest()
    document = json.dumps(
        {
            "workspace_name": workspace.workspace_name,
            "kind": workspace.kind,
            "root": workspace.root,
            "read_prefixes": list(workspace.read_prefixes),
            "patch_prefixes": list(workspace.patch_prefixes),
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    digest = hashlib.sha256(document).hexdigest()
    store = SQLiteDurableRunStore(path)
    try:
        return await store.resolve_checkout_registration_identity(
            registration_key=key,
            registration_digest=digest,
        )
    finally:
        await store.close()


def _provider_configuration(
    configuration: OperatorConfiguration,
    model: OperatorModelConfiguration,
) -> InferenceProviderConfiguration:
    if configuration.inference is None:
        raise ValueError("inference configuration is absent")
    for provider in configuration.inference.providers:
        if provider.provider_id == model.descriptor.provider_id:
            return provider
    raise KeyError(str(model.descriptor.provider_id))


def _ollama_providers(
    configuration: OperatorConfiguration,
    task_model_binding: OllamaModelBinding,
    transport_limits: OllamaTransportLimits | None = None,
) -> tuple[OllamaModelProvider, ...]:
    if configuration.inference is None:
        raise ValueError("inference configuration is absent")
    if not isinstance(task_model_binding, OllamaModelBinding):
        raise TypeError("task_model_binding must be OllamaModelBinding")
    if task_model_binding.descriptor not in tuple(
        model.descriptor for model in configuration.models
    ):
        raise ValueError("task model binding is not configured")

    providers: list[OllamaModelProvider] = []
    for provider_configuration in configuration.inference.providers:
        bindings = tuple(
            (
                task_model_binding
                if model.descriptor == task_model_binding.descriptor
                else model.binding
            )
            for model in configuration.models
            if model.descriptor.provider_id == provider_configuration.provider_id
        )
        if bindings:
            providers.append(
                OllamaModelProvider(
                    provider_configuration,
                    bindings,
                    transport_limits=transport_limits,
                )
            )
    if not providers:
        raise ValueError("no Ollama provider is configured")
    return tuple(providers)


def _runtime_configuration(
    configuration: OperatorConfiguration,
) -> OperatorRuntimeConfiguration:
    if configuration.runtime is None:
        raise ValueError("durable runtime configuration is required")
    return configuration.runtime


def _agent_id(profile: OperatorProfileConfiguration) -> AgentId:
    return AgentId(f"rfc0039-{_stable_token(profile.profile_name)}")


def _stable_token(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:24]
