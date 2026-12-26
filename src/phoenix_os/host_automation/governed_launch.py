"""Launch one configured program through a governed executor, after Phoenix prepared and asked.

This is a second implementation of ``HostAutomationAdapter``. It supports only the launch, and only
for one attempt that was allowed after an approval. Every other operation is disabled, and there is
no fallback to the native adapter.
"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from datetime import timedelta
from pathlib import Path

from phoenix_os.agent.contracts import ToolInvocationRequest
from phoenix_os.agent.schemas import ToolInputSchema, ToolSchema, ToolSchemaType
from phoenix_os.agent.tools import ToolDescriptor
from phoenix_os.host_automation.agent_control_tools import (
    HostApplicationLaunchToolAdapter,
    host_application_launch_tool_descriptor,
)
from phoenix_os.host_automation.contracts import (
    MAX_HOST_OPERATION_TIMEOUT,
    HostApplicationCloseRequest,
    HostApplicationCloseResult,
    HostApplicationId,
    HostApplicationLaunchRequest,
    HostApplicationLaunchResult,
    HostAutomationLimits,
    HostClipboardReadRequest,
    HostClipboardReadResult,
    HostClipboardWriteRequest,
    HostClipboardWriteResult,
    HostEpoch,
    HostId,
    HostProcessId,
    HostProcessListRequest,
    HostProcessListResult,
    HostWindowFocusRequest,
    HostWindowFocusResult,
    HostWindowListRequest,
    HostWindowListResult,
)
from phoenix_os.host_automation.errors import (
    HostApplicationNotConfiguredError,
    HostAutomationApprovalRejectedError,
    HostAutomationError,
    HostAutomationIndeterminateEffectError,
    HostAutomationOperationDisabledError,
)
from phoenix_os.host_automation.executor_process import process_stays_open
from phoenix_os.host_automation.executor_protocol import LaunchOutcome, LaunchRefusal
from phoenix_os.host_automation.executor_session import (
    ExecutorDefinition,
    ExecutorProblem,
    ExecutorSession,
    ExecutorTimes,
    ExecutorUnavailableError,
)
from phoenix_os.host_automation.file_identity import (
    HostFileError,
    HostFileProblem,
    is_inside,
    program_digest,
    require_exact_path,
)
from phoenix_os.host_automation.service import HostAutomationService
from phoenix_os.host_automation.windows_effects import WindowsApplicationProfile

GOVERNED_LAUNCH_TOOL_ADAPTER_ID = "governed-application-launch"


@dataclass(frozen=True, slots=True)
class LaunchTimes:
    """Separate limits, so that the time to read never reduces the time to act."""

    executor: ExecutorTimes = field(default_factory=ExecutorTimes)
    preparation: timedelta = timedelta(seconds=60)
    reading: timedelta = timedelta(seconds=120)
    settling: timedelta = timedelta(seconds=15)
    observation: timedelta = timedelta(seconds=1)

    def __post_init__(self) -> None:
        parts = (self.preparation, self.reading, self.settling, self.observation)
        if any(part <= timedelta(0) for part in parts) or self.total > MAX_HOST_OPERATION_TIMEOUT:
            raise ValueError("launch times are outside the supported range")

    @property
    def after_review(self) -> timedelta:
        """Everything that must still fit when the review appears on the screen."""

        executor = self.executor
        return self.reading + self.settling + executor.order + executor.shutdown + self.observation

    @property
    def total(self) -> timedelta:
        return self.preparation + self.executor.start + self.after_review


@dataclass(frozen=True, slots=True)
class GovernedApplication:
    profile: WindowsApplicationProfile = field(repr=False)
    expected_digest: str | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class PreparedLaunch:
    """What Phoenix found for one application. The operator reviews exactly these values."""

    application_id: HostApplicationId
    program: str = field(repr=False)
    working_directory: str = field(repr=False)
    sha256: str = field(repr=False)
    executor_sha256: str = field(repr=False)


@dataclass(slots=True, eq=False)
class LaunchAttempt:
    """What is known about one approved launch, also when it is interrupted.

    ``outcome`` is ``UNKNOWN`` from the moment before the order leaves until an answer is checked.
    """

    prepared: PreparedLaunch
    outcome: LaunchOutcome = LaunchOutcome.NOT_CREATED
    refusal: LaunchRefusal | None = None
    stays_open: bool = False

    @property
    def not_done(self) -> bool:
        return self.outcome is LaunchOutcome.NOT_CREATED

    @property
    def answered(self) -> bool:
        return self.outcome is LaunchOutcome.CREATED


class HostLaunchNotDoneError(HostAutomationError):
    """There is evidence that nothing was opened."""

    def __init__(self) -> None:
        super().__init__("host application was not launched")


class GovernedLaunchHost:
    """Owns at most one executor session, which belongs to one task and is never restarted."""

    def __init__(
        self,
        *,
        host_id: HostId,
        executor: ExecutorDefinition,
        applications: Sequence[GovernedApplication],
        closable: Sequence[WindowsApplicationProfile] = (),
        checkouts: Sequence[str] = (),
        times: LaunchTimes | None = None,
    ) -> None:
        self._applications = {item.profile.application_id: item for item in applications}
        # This class closes nothing. The session needs the list when it starts.
        self._closable = {profile.application_id: profile for profile in closable}
        if (
            not (applications or closable)
            or len(self._applications) != len(applications)
            or len(self._closable) != len(closable)
        ):
            raise ValueError("governed host must list each application once")
        profiles = (*(item.profile for item in applications), *closable)
        if any(profile.working_directory is None for profile in profiles):
            raise ValueError("governed application needs a working directory")
        self._host_id = host_id
        self._host_epoch = HostEpoch()
        self._executor = executor
        self._checkouts = tuple(checkouts)
        self._times = times or LaunchTimes()
        self._limits = HostAutomationLimits(operation_timeout=self._times.total)
        self._lock = asyncio.Lock()
        self._session: ExecutorSession | None = None
        self._session_requested = False
        self._allowed: LaunchAttempt | None = None

    @property
    def host_id(self) -> HostId:
        return self._host_id

    @property
    def host_epoch(self) -> HostEpoch:
        return self._host_epoch

    @property
    def limits(self) -> HostAutomationLimits:
        return self._limits

    @property
    def times(self) -> LaunchTimes:
        return self._times

    @property
    def application_ids(self) -> tuple[HostApplicationId, ...]:
        return tuple(sorted(self._applications))

    async def prepare(self, application_id: HostApplicationId) -> PreparedLaunch:
        """Identify the program and check the executor. Nothing is opened and no order is sent."""

        application = self._application(application_id)
        sha256 = await asyncio.to_thread(self._identify, application)
        if application.expected_digest not in (None, sha256):
            raise HostFileError(HostFileProblem.INVALID)
        async with self._lock:
            await self._require_session()
        profile, executor_sha256 = application.profile, self._executor.expected_digest
        assert profile.working_directory is not None and executor_sha256 is not None
        return PreparedLaunch(
            application_id=application_id,
            program=profile.executable,
            working_directory=profile.working_directory,
            sha256=sha256,
            executor_sha256=executor_sha256,
        )

    def allow(self, attempt: LaunchAttempt) -> None:
        """Let the next launch be this approved attempt, and only once."""

        self._allowed = attempt

    async def launch_application(
        self, request: HostApplicationLaunchRequest
    ) -> HostApplicationLaunchResult:
        async with self._lock:
            attempt, self._allowed = self._allowed, None
            session = self._session
            if (
                attempt is None
                or session is None
                or request.host_id != self._host_id
                or request.application_id != attempt.prepared.application_id
            ):
                raise HostAutomationApprovalRejectedError()
            prepared = attempt.prepared
            application = self._application(prepared.application_id)
            try:
                unchanged = prepared.sha256 == await asyncio.to_thread(self._identify, application)
            except HostFileError:
                unchanged = False
            if not unchanged:
                attempt.refusal = LaunchRefusal.FILE_CHANGED
                raise HostLaunchNotDoneError()

            attempt.outcome = LaunchOutcome.UNKNOWN
            try:
                answer = await session.launch(prepared.application_id, prepared.sha256)
            except ExecutorUnavailableError:
                attempt.outcome = LaunchOutcome.NOT_CREATED  # No order left Phoenix.
                raise HostLaunchNotDoneError() from None
            attempt.outcome, attempt.refusal = answer.outcome, answer.refusal
            if answer.outcome is LaunchOutcome.NOT_CREATED:
                raise HostLaunchNotDoneError()
            if answer.process is None:
                raise HostAutomationIndeterminateEffectError()
            attempt.stays_open = await asyncio.to_thread(
                process_stays_open,
                answer.process.number,
                answer.process.creation_time,
                seconds=self._times.observation.total_seconds(),
            )
            return HostApplicationLaunchResult(
                request_id=request.request_id,
                host_id=self._host_id,
                host_epoch=self._host_epoch,
                application_id=prepared.application_id,
                process_id=HostProcessId(),
            )

    async def close(self) -> None:
        """End the executor and see that it ended. A program that it opened stays open."""

        async with self._lock:
            self._session_requested = True
            self._allowed = None
            if self._session is not None:
                await self._session.close()

    async def list_processes(self, request: HostProcessListRequest) -> HostProcessListResult:
        raise HostAutomationOperationDisabledError()

    async def list_windows(self, request: HostWindowListRequest) -> HostWindowListResult:
        raise HostAutomationOperationDisabledError()

    async def focus_window(self, request: HostWindowFocusRequest) -> HostWindowFocusResult:
        raise HostAutomationOperationDisabledError()

    async def close_application(
        self, request: HostApplicationCloseRequest
    ) -> HostApplicationCloseResult:
        raise HostAutomationOperationDisabledError()

    async def read_clipboard(self, request: HostClipboardReadRequest) -> HostClipboardReadResult:
        raise HostAutomationOperationDisabledError()

    async def write_clipboard(self, request: HostClipboardWriteRequest) -> HostClipboardWriteResult:
        raise HostAutomationOperationDisabledError()

    def _application(self, application_id: HostApplicationId) -> GovernedApplication:
        try:
            return self._applications[application_id]
        except KeyError:
            raise HostApplicationNotConfiguredError() from None

    def _identify(self, application: GovernedApplication) -> str:
        profile = application.profile
        assert profile.working_directory is not None
        require_exact_path(Path(profile.working_directory), directory=True)
        digest = program_digest(profile.executable)
        for path in (profile.executable, profile.working_directory):
            if is_inside(path, self._checkouts):
                raise HostFileError(HostFileProblem.UNSAFE)
        return digest

    async def _require_session(self) -> None:
        if self._session is None and not self._session_requested:
            self._session_requested = True  # Also after a failure: one start for each task.
            self._require_executor_outside_checkouts()
            self._session = await ExecutorSession.start(
                self._executor,
                tuple(item.profile for item in self._applications.values()),
                tuple(self._closable.values()),
                times=self._times.executor,
            )
        if self._session is None or not self._session.usable:
            raise ExecutorUnavailableError(ExecutorProblem.ENDED)

    def _require_executor_outside_checkouts(self) -> None:
        executor = self._executor
        if any(
            is_inside(path, self._checkouts)
            for path in (executor.interpreter, executor.package_root)
        ) or any(is_inside(folder, (executor.package_root,)) for folder in self._checkouts):
            raise ExecutorUnavailableError(ExecutorProblem.UNAVAILABLE)


class GovernedApplicationLaunchToolAdapter(HostApplicationLaunchToolAdapter):
    """The launch tool of a governed host. Its approval always needs a person."""

    adapter_id = GOVERNED_LAUNCH_TOOL_ADAPTER_ID

    def __init__(self, service: HostAutomationService, host: GovernedLaunchHost) -> None:
        super().__init__(
            service,
            host_id=host.host_id,
            limits=host.limits,
            applications=host.application_ids,
        )
        self._host = host

    @property
    def host(self) -> GovernedLaunchHost:
        return self._host

    @property
    def service(self) -> HostAutomationService:
        return self._service

    def launch_request(self, request: ToolInvocationRequest) -> HostApplicationLaunchRequest:
        return self._launch_request(request)


def governed_application_launch_tool_descriptor(host: GovernedLaunchHost) -> ToolDescriptor:
    """Describe the launch tool with the closed list of names that this task may use."""

    names = ToolSchema(
        kind=ToolSchemaType.STRING, enum=tuple(str(name) for name in host.application_ids)
    )
    return replace(
        host_application_launch_tool_descriptor(host.limits),
        name="Open configured program",
        description=(
            "Open one program of the operator's list. A person must approve it first. "
            "It takes no file, address, or argument."
        ),
        input_schema=ToolInputSchema(
            ToolSchema(
                kind=ToolSchemaType.OBJECT,
                properties={"application_id": names},
                required=frozenset({"application_id"}),
            )
        ),
        approval_may_be_required=True,
        adapter_id=GOVERNED_LAUNCH_TOOL_ADAPTER_ID,
    )
