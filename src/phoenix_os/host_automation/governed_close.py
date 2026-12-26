"""Ask one exact window to close through a governed executor, and see what became of it.

Phoenix reads the windows by itself: before the review, before the order, and after it. The
executor only sends the close command. Nothing here ends a process, answers a question of a program,
or tries again.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

from phoenix_os.agent.contracts import (
    AgentJsonInput,
    AgentRunId,
    ToolEffect,
    ToolId,
    ToolInvocationRequest,
    ToolInvocationResult,
)
from phoenix_os.agent.errors import ToolExecutionError
from phoenix_os.agent.schemas import ToolInputSchema, ToolOutputSchema, ToolSchema, ToolSchemaType
from phoenix_os.agent.tools import ToolDescriptor, ToolFinalAdmissionValidator
from phoenix_os.host_automation.agent_control_tools import (
    MAX_HOST_CONTROL_TOOL_INPUT_BYTES,
    MAX_HOST_CONTROL_TOOL_OUTPUT_BYTES,
    _ApplicationLaunchResourceResolver,
    _configured_applications,
    _ContextRequiredHostToolAdapter,
    _launch_arguments,
    _require_context,
    _require_resolved_resource,
    _require_tool_request,
    _successful_result,
)
from phoenix_os.host_automation.authorization import (
    HOST_WINDOW_CLOSE_ACTION,
    host_application_resource,
)
from phoenix_os.host_automation.contracts import (
    MAX_HOST_IDENTIFIER_LENGTH,
    MAX_HOST_OPERATION_TIMEOUT,
    HostApplicationId,
    HostId,
    HostWindowCloseRequest,
    HostWindowCloseResult,
    HostWindowCloseState,
)
from phoenix_os.host_automation.errors import (
    HostApplicationNotConfiguredError,
    HostAutomationApprovalRejectedError,
    HostAutomationError,
    HostAutomationIndeterminateEffectError,
)
from phoenix_os.host_automation.executor_protocol import CloseAnswer, CloseOutcome, CloseRefusal
from phoenix_os.host_automation.executor_session import (
    ExecutorDefinition,
    ExecutorNotEndedError,
    ExecutorTimes,
    ExecutorUnavailableError,
    finished,
)
from phoenix_os.host_automation.file_identity import HostFileError, require_exact_path
from phoenix_os.host_automation.governed_launch import (
    GovernedApplication,
    GovernedLaunchHost,
    LaunchTimes,
)
from phoenix_os.host_automation.service import HostAutomationService
from phoenix_os.host_automation.window_view import (
    NativeWindowDesktop,
    WindowCondition,
    WindowDesktop,
    WindowSight,
    WindowsUnreadableError,
    WindowTarget,
    WindowView,
)
from phoenix_os.host_automation.windows_effects import WindowsApplicationProfile
from phoenix_os.policy import SecurityContext

GOVERNED_CLOSE_TOOL_ADAPTER_ID = "governed-window-close"
HOST_WINDOW_CLOSE_TOOL_ID = ToolId(HOST_WINDOW_CLOSE_ACTION)
HOST_WINDOW_CLOSE_TOOL_RESOLVER_ID = "host-window-close-resource"
MAX_LISTED_WINDOWS = 9
_LOOK_SECONDS = 0.05

_BLOCKED = {
    WindowCondition.PROTECTED: HostWindowCloseState.PROTECTED,
    WindowCondition.NOT_RESPONDING: HostWindowCloseState.NOT_RESPONDING,
    WindowCondition.QUESTION_OPEN: HostWindowCloseState.QUESTION_OPEN,
}
_REFUSED = {
    CloseRefusal.WINDOW_CHANGED: HostWindowCloseState.CHANGED,
    CloseRefusal.WINDOW_PROTECTED: HostWindowCloseState.PROTECTED,
    CloseRefusal.WINDOW_NOT_RESPONDING: HostWindowCloseState.NOT_RESPONDING,
    CloseRefusal.QUESTION_OPEN: HostWindowCloseState.QUESTION_OPEN,
}
_SEEN = {
    WindowSight.OPEN: HostWindowCloseState.STILL_OPEN,
    WindowSight.QUESTION_OPEN: HostWindowCloseState.QUESTION_OPEN,
    WindowSight.HIDDEN: HostWindowCloseState.HIDDEN,
    WindowSight.GONE: HostWindowCloseState.CLOSED,
}
# What a model is told. It never learns a title, a number, or how many windows there are.
_EXPLAINED = {
    HostWindowCloseState.CLOSED: "That window is closed.",
    HostWindowCloseState.HIDDEN: "The window went away, but the program is still running.",
    HostWindowCloseState.STILL_OPEN: (
        "The window was asked to close and is still open. The program may be asking something on "
        "the screen."
    ),
    HostWindowCloseState.QUESTION_OPEN: (
        "The window is still open. The program is asking something on the screen, and only the "
        "user can answer it."
    ),
    HostWindowCloseState.NO_WINDOW: "This program has no open window.",
    HostWindowCloseState.CHANGED: (
        "The window changed before it was asked to close, so nothing was closed."
    ),
    HostWindowCloseState.NOT_RESPONDING: (
        "The program is not responding, so nothing was asked and nothing was closed."
    ),
    HostWindowCloseState.PROTECTED: "This window may not be closed here, so nothing was closed.",
}
_ANOTHER_WINDOW = (
    " The program still has another open window. If the user asked to close all of them, close the "
    "next one too."
)


@dataclass(frozen=True, slots=True)
class CloseTimes:
    """Separate limits, so that neither the choice nor the reading reduces the time to act."""

    executor: ExecutorTimes = field(default_factory=ExecutorTimes)
    preparation: timedelta = timedelta(seconds=30)
    choice: timedelta = timedelta(seconds=60)
    reading: timedelta = timedelta(seconds=120)
    settling: timedelta = timedelta(seconds=15)
    observation: timedelta = timedelta(seconds=10)
    question_settled: timedelta = timedelta(seconds=1)
    hidden_settled: timedelta = timedelta(seconds=3)

    def __post_init__(self) -> None:
        parts = (self.preparation, self.choice, self.reading, self.settling, self.observation)
        settled = (self.question_settled, self.hidden_settled)
        if (
            any(part <= timedelta(0) for part in (*parts, *settled))
            or self.total > MAX_HOST_OPERATION_TIMEOUT
        ):
            raise ValueError("close times are outside the supported range")

    @property
    def after_review(self) -> timedelta:
        """Everything that must still fit when the review appears on the screen."""

        executor = self.executor
        return self.reading + self.settling + executor.order + executor.shutdown + self.observation

    @property
    def total(self) -> timedelta:
        return self.preparation + self.executor.start + self.choice + self.after_review


@dataclass(frozen=True, slots=True)
class WindowChoice:
    """The windows that a person chooses from, the front one first."""

    run_id: AgentRunId
    application_id: HostApplicationId
    windows: tuple[WindowView, ...] = field(repr=False)
    found: int


@dataclass(frozen=True, slots=True)
class PreparedClose:
    """The exact window that a person is asked about. The review shows exactly these values."""

    application_id: HostApplicationId
    program: str = field(repr=False)
    window: WindowView = field(repr=False)
    executor_sha256: str = field(repr=False)


@dataclass(slots=True, eq=False)
class CloseAttempt:
    """What is known about one close request, also when it is interrupted.

    ``outcome`` is about the order, and it is ``UNKNOWN`` from the moment before the order leaves.
    ``state`` is the answer. Phoenix may know it without an order, because there was nothing to ask.
    """

    application_id: HostApplicationId
    prepared: PreparedClose | None = None
    state: HostWindowCloseState | None = None
    other_window_open: bool | None = None
    outcome: CloseOutcome = CloseOutcome.NOT_REQUESTED

    @property
    def not_done(self) -> bool:
        return self.outcome is CloseOutcome.NOT_REQUESTED

    @property
    def answered(self) -> bool:
        return self.state is not None

    def compare(self, windows: Sequence[WindowView]) -> None:
        """Keep the reason, if this window may not be asked as it is now."""

        if self.prepared is None:
            return
        target = self.prepared.window.target
        self.other_window_open = _has_another(windows, target)
        current = next((view for view in windows if view.target == target), None)
        if current is None:
            self.state = HostWindowCloseState.CHANGED
        else:
            self.state = _BLOCKED.get(current.condition)


class HostWindowNotAskedError(HostAutomationError):
    """There is evidence that no window was asked to close."""

    def __init__(self) -> None:
        super().__init__("no host window was asked to close")


class GovernedWindowHost(GovernedLaunchHost):
    """A governed host that may also ask windows of some programs to close.

    A task that closes nothing uses the class above, which cannot read a window at all.
    """

    def __init__(
        self,
        *,
        host_id: HostId,
        executor: ExecutorDefinition,
        applications: Sequence[GovernedApplication],
        closable: Sequence[WindowsApplicationProfile],
        checkouts: Sequence[str] = (),
        times: LaunchTimes | None = None,
        close_times: CloseTimes | None = None,
        desktop: WindowDesktop | None = None,
    ) -> None:
        super().__init__(
            host_id=host_id,
            executor=executor,
            applications=applications,
            closable=closable,
            checkouts=checkouts,
            times=times,
        )
        self._close_times = close_times or CloseTimes(executor=self._times.executor)
        if self._close_times.executor != self._times.executor:
            raise ValueError("one executor cannot have two sets of times")
        self._desktop: WindowDesktop = desktop or NativeWindowDesktop()
        self._allowed_close: CloseAttempt | None = None

    @property
    def closable_ids(self) -> tuple[HostApplicationId, ...]:
        return tuple(sorted(self._closable))

    @property
    def close_times(self) -> CloseTimes:
        return self._close_times

    def closable_program(self, application_id: HostApplicationId) -> str:
        try:
            return self._closable[application_id].executable
        except KeyError:
            raise HostApplicationNotConfiguredError() from None

    async def look(self, application_id: HostApplicationId) -> tuple[WindowView, ...]:
        """Return the open windows of one program, the front one first, without any effect."""

        program = self.closable_program(application_id)

        def read() -> tuple[WindowView, ...]:
            # Windows names the real file, so an alias would look like a program without a window.
            require_exact_path(Path(program), directory=False)
            return self._desktop.windows(program)

        return await asyncio.to_thread(read)

    async def require_executor(self) -> str:
        """Check the executor without any order, and return the digest that identifies it."""

        async with self._lock:
            await self._require_session()
        digest = self._executor.expected_digest
        assert digest is not None
        return digest

    def allow_close(self, attempt: CloseAttempt) -> None:
        """Let the next close request be this attempt, and only once."""

        self._allowed_close = attempt

    async def close_window(self, request: HostWindowCloseRequest) -> HostWindowCloseResult:
        async with self._lock:
            attempt, self._allowed_close = self._allowed_close, None
            if (
                attempt is None
                or request.host_id != self._host_id
                or request.application_id != attempt.application_id
            ):
                raise HostAutomationApprovalRejectedError()
            if attempt.state is None:
                await self._ask_to_close(attempt)
            if attempt.state is None:
                raise HostAutomationIndeterminateEffectError()
            return HostWindowCloseResult(
                request_id=request.request_id,
                host_id=self._host_id,
                host_epoch=self._host_epoch,
                application_id=attempt.application_id,
                state=attempt.state,
                other_window_open=attempt.other_window_open,
            )

    async def close(self) -> None:
        """End the executor and see that it ended. Every window stays as it is."""

        self._allowed_close = None
        await super().close()

    async def _ask_to_close(self, attempt: CloseAttempt) -> None:
        prepared, session = attempt.prepared, self._session
        if prepared is None or session is None:
            raise HostAutomationApprovalRejectedError()
        try:
            attempt.compare(await self.look(prepared.application_id))
        except (HostFileError, WindowsUnreadableError):
            raise HostWindowNotAskedError() from None
        if attempt.state is not None:
            return

        target = prepared.window.target
        attempt.outcome = CloseOutcome.UNKNOWN
        try:
            try:
                answer = await session.close_window(prepared.application_id, target)
            except ExecutorNotEndedError:
                answer = CloseAnswer(CloseOutcome.UNKNOWN)
            attempt.outcome = answer.outcome
            if answer.outcome is CloseOutcome.NOT_REQUESTED:
                attempt.state = None if answer.refusal is None else _REFUSED.get(answer.refusal)
                if attempt.state is None:
                    raise HostWindowNotAskedError()
                return
            seen = await self._watch(target)
        except ExecutorUnavailableError:
            attempt.outcome = CloseOutcome.NOT_REQUESTED  # No order left Phoenix.
            raise HostWindowNotAskedError() from None
        except asyncio.CancelledError:
            if await finished(self._sight(target)) is WindowSight.GONE:
                attempt.state = HostWindowCloseState.CLOSED
            raise
        # Without an answer, a window that is still there may close at any moment.
        if answer.outcome is CloseOutcome.REQUESTED or seen is WindowSight.GONE:
            attempt.state = _SEEN[seen]
            attempt.other_window_open = await self._another_window(prepared)

    async def _watch(self, target: WindowTarget) -> WindowSight:
        """Look until the window is gone, until its state is settled, or until the time ends."""

        times = self._close_times
        settled = {
            WindowSight.GONE: 0.0,
            WindowSight.QUESTION_OPEN: times.question_settled.total_seconds(),
            WindowSight.HIDDEN: times.hidden_settled.total_seconds(),
        }
        since = started = time.monotonic()
        seen: WindowSight | None = None
        while True:
            sight = await self._sight(target)
            now = time.monotonic()
            if sight is not seen:
                seen, since = sight, now
            if (
                now - since >= settled.get(sight, float("inf"))
                or now - started >= times.observation.total_seconds()
            ):
                return sight
            await asyncio.sleep(_LOOK_SECONDS)

    async def _sight(self, target: WindowTarget) -> WindowSight:
        return await asyncio.to_thread(self._desktop.sight, target)

    async def _another_window(self, prepared: PreparedClose) -> bool | None:
        try:
            windows = await asyncio.to_thread(self._desktop.windows, prepared.program)
        except WindowsUnreadableError:
            return None
        return _has_another(windows, prepared.window.target)


def _has_another(windows: Sequence[WindowView], target: WindowTarget) -> bool:
    """Return whether there is a window besides this one, whatever its title says now."""

    def identity(window: WindowTarget) -> tuple[int, ...]:
        return window.number, window.thread, window.process, window.creation_time

    return any(identity(view.target) != identity(target) for view in windows)


class GovernedWindowCloseToolAdapter(_ContextRequiredHostToolAdapter):
    """The closing tool of a governed host. Its approval always needs a person."""

    adapter_id = GOVERNED_CLOSE_TOOL_ADAPTER_ID
    tool_id = HOST_WINDOW_CLOSE_TOOL_ID

    def __init__(self, service: HostAutomationService, host: GovernedWindowHost) -> None:
        self._service = service
        self._host = host
        self._applications = _configured_applications(host.closable_ids)

    @property
    def host(self) -> GovernedWindowHost:
        return self._host

    @property
    def service(self) -> HostAutomationService:
        return self._service

    def close_request(self, request: ToolInvocationRequest) -> HostWindowCloseRequest:
        _require_tool_request(request, self.tool_id)
        application_id = _launch_arguments(request.arguments, self._applications)
        _require_resolved_resource(
            request, host_application_resource(self._host.host_id, application_id)
        )
        return HostWindowCloseRequest(host_id=self._host.host_id, application_id=application_id)

    async def invoke_with_context(
        self,
        request: ToolInvocationRequest,
        context: SecurityContext,
        *,
        final_admission: ToolFinalAdmissionValidator | None = None,
    ) -> ToolInvocationResult:
        _require_context(context)
        close_request = self.close_request(request)
        result = await self._service.close_window(
            close_request, context, final_admission=final_admission
        )
        return _successful_result(request, _close_output(result, request=close_request))

    async def invoke_with_context_and_final_admission(
        self,
        request: ToolInvocationRequest,
        context: SecurityContext,
        final_admission: ToolFinalAdmissionValidator,
    ) -> ToolInvocationResult:
        return await self.invoke_with_context(request, context, final_admission=final_admission)


def _close_output(
    result: HostWindowCloseResult, *, request: HostWindowCloseRequest
) -> Mapping[str, AgentJsonInput]:
    if (
        not isinstance(result, HostWindowCloseResult)
        or result.request_id != request.request_id
        or result.host_id != request.host_id
        or result.application_id != request.application_id
    ):
        raise ToolExecutionError()
    another = result.other_window_open
    output: dict[str, AgentJsonInput] = {
        "application_id": str(result.application_id),
        "state": result.state.value,
        "result": _EXPLAINED[result.state] + (_ANOTHER_WINDOW if another else ""),
    }
    if another is not None:
        output["other_window_open"] = another
    return output


class _WindowCloseResourceResolver(_ApplicationLaunchResourceResolver):
    resolver_id = HOST_WINDOW_CLOSE_TOOL_RESOLVER_ID


def governed_window_close_tool_resolver(host: GovernedWindowHost) -> _WindowCloseResourceResolver:
    return _WindowCloseResourceResolver(host.host_id, host.closable_ids)


def governed_window_close_tool_descriptor(host: GovernedWindowHost) -> ToolDescriptor:
    """Describe the closing tool with the closed list of names that this task may use."""

    names = ToolSchema(
        kind=ToolSchemaType.STRING, enum=tuple(str(name) for name in host.closable_ids)
    )
    states = ToolSchema(
        kind=ToolSchemaType.STRING, enum=tuple(state.value for state in HostWindowCloseState)
    )
    explained = max(map(len, _EXPLAINED.values())) + len(_ANOTHER_WINDOW)
    return ToolDescriptor(
        tool_id=HOST_WINDOW_CLOSE_TOOL_ID,
        name="Close a window of a configured program",
        description=(
            "Ask one open window of a program of the operator's list to close. A person chooses "
            "the window and must approve it first. It takes no title or other argument."
        ),
        input_schema=ToolInputSchema(
            ToolSchema(
                kind=ToolSchemaType.OBJECT,
                properties={"application_id": names},
                required=frozenset({"application_id"}),
            )
        ),
        output_schema=ToolOutputSchema(
            ToolSchema(
                kind=ToolSchemaType.OBJECT,
                properties={
                    "application_id": ToolSchema(
                        kind=ToolSchemaType.STRING,
                        min_length=1,
                        max_length=MAX_HOST_IDENTIFIER_LENGTH,
                    ),
                    "state": states,
                    "result": ToolSchema(kind=ToolSchemaType.STRING, max_length=explained),
                    "other_window_open": ToolSchema(kind=ToolSchemaType.BOOLEAN),
                },
                required=frozenset({"application_id", "state", "result"}),
            )
        ),
        effect=ToolEffect.IRREVERSIBLE_WRITE,
        approval_may_be_required=True,
        max_input_bytes=MAX_HOST_CONTROL_TOOL_INPUT_BYTES,
        max_output_bytes=MAX_HOST_CONTROL_TOOL_OUTPUT_BYTES,
        timeout=host.close_times.total,
        resolver_id=HOST_WINDOW_CLOSE_TOOL_RESOLVER_ID,
        adapter_id=GOVERNED_CLOSE_TOOL_ADAPTER_ID,
    )
