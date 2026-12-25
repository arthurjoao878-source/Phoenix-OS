"""One governed launch, from the preparation to the record, with the test executor.

Each test drives the real executor process, the real approval service, and the real terminal
review. Only the model and the surrounding loop are absent.
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest

from phoenix_os.agent.approval import InMemoryToolApprovalService
from phoenix_os.agent.authorization import canonical_tool_argument_digest
from phoenix_os.agent.contracts import (
    AgentId,
    AgentLimits,
    ToolEffect,
    ToolId,
    ToolInvocationRequest,
    ToolInvocationResult,
    ToolResultStatus,
)
from phoenix_os.agent.durable_attempts import StoreBackedDurableExecutionAttemptRecorder
from phoenix_os.agent.durable_codec import seal_checkpoint_envelope
from phoenix_os.agent.durable_contracts import (
    DurableLease,
    DurableRunLimits,
    DurableRunStatus,
    ExecutionAttempt,
    ExecutionAttemptStatus,
)
from phoenix_os.agent.durable_lease import InMemoryDurableLeaseManager
from phoenix_os.agent.durable_lease_keepalive import StoreBackedDurableLeaseKeepaliveFactory
from phoenix_os.agent.durable_live_binding import StoreBackedDurableToolInvocationBindingProvider
from phoenix_os.agent.durable_memory import InMemoryDurableRunStore
from phoenix_os.agent.errors import (
    AgentApprovalRejectedError,
    AgentAuthorizationRejectedError,
    AgentCancelledError,
    AgentError,
    AgentStateConflictError,
    AgentTimeoutError,
)
from phoenix_os.agent.execution import BoundedAgentExecutor
from phoenix_os.agent.fake import (
    AgentModelTurnRequest,
    DeterministicModelTurnAdapter,
    DeterministicToolTurn,
)
from phoenix_os.agent.loop import AgentLoop
from phoenix_os.agent.registry import ToolRegistry
from phoenix_os.agent.state import AgentCancellationToken
from phoenix_os.agent.tools import StaticToolResourceResolver, ToolAdapter
from phoenix_os.control_plane import task_runtime_bootstrap as bootstrap
from phoenix_os.control_plane.auth import CONTROL_PLANE_READ_PERMISSION, ControlPlanePrincipal
from phoenix_os.control_plane.authority_integration import control_plane_authority_security_context
from phoenix_os.control_plane.durable_session_access import ControlPlaneDurableSessionAuthentication
from phoenix_os.control_plane.task_failure_reason import (
    _BY_REASON,
    TaskFailureReason,
    task_failure_reason,
)
from phoenix_os.host_automation import executor_session, governed_launch, windows_effects
from phoenix_os.host_automation.authorization import host_application_resource
from phoenix_os.host_automation.contracts import (
    HostApplicationId,
    HostApplicationLaunchRequest,
    HostId,
    HostProcessListRequest,
)
from phoenix_os.host_automation.errors import (
    HostApplicationNotConfiguredError,
    HostAutomationApprovalRejectedError,
    HostAutomationAuthorizationRejectedError,
    HostAutomationOperationDisabledError,
)
from phoenix_os.host_automation.executor_process import process_stays_open
from phoenix_os.host_automation.executor_protocol import LaunchOutcome
from phoenix_os.host_automation.executor_session import ExecutorDefinition, ExecutorTimes
from phoenix_os.host_automation.file_identity import HostFileError
from phoenix_os.host_automation.governed_launch import (
    GovernedApplication,
    GovernedApplicationLaunchToolAdapter,
    GovernedLaunchHost,
    LaunchAttempt,
    LaunchTimes,
    PreparedLaunch,
    governed_application_launch_tool_descriptor,
)
from phoenix_os.host_automation.launch_driver import (
    GovernedLaunchDurableToolExecutionDriver,
    _launch_approval_request,
)
from phoenix_os.host_automation.launch_record import launch_record
from phoenix_os.host_automation.service import HostAutomationService
from phoenix_os.host_automation.windows_effects import WindowsApplicationProfile
from phoenix_os.policy import PrincipalType, SecurityContext
from test_agent_durable_tool_driver import (
    AGENT_RUN_ID,
    CALL_ID,
    DURABLE_RUN_ID,
    STEP_ID,
    _checkpoint,
)
from test_agent_loop import (
    _NOW,
    _context,
    _descriptor,
    _FailingTool,
    _ImmediateApprovalResolver,
    _ModelAuthorizer,
    _request,
    _RunAuthorizer,
    _ToolAuthorizer,
)
from test_rfc0040_application_readiness import _link
from test_rfc0040_executor_session import _executor, _notes, _wait_until

_HOST = HostId("this-computer")
_NOTEPAD, _CALC = HostApplicationId("notepad"), HostApplicationId("calc")
_LAUNCH = "host.app.launch"
_TIMES = LaunchTimes(
    executor=ExecutorTimes(
        start=timedelta(seconds=10), order=timedelta(seconds=2), shutdown=timedelta(seconds=3)
    ),
    reading=timedelta(seconds=20),
    settling=timedelta(seconds=5),
    observation=timedelta(seconds=0.3),
)


@pytest.fixture(autouse=True)
def not_elevated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(executor_session, "process_is_elevated", lambda: False)


@pytest.fixture(autouse=True)
def native_program_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    """A program must have a Windows path. Elsewhere, test the rest with files of that system."""

    if sys.platform != "win32":
        monkeypatch.setattr(
            windows_effects, "_validated_local_windows_path", lambda value, **_rule: value
        )


class _Authorizer:
    """Allow the first launches and refuse the others, as a policy that changed would do."""

    def __init__(self, allowed: int = 99) -> None:
        self.allowed = allowed

    async def authorize_application_launch(
        self, request: HostApplicationLaunchRequest, context: SecurityContext
    ) -> None:
        assert _LAUNCH in context.permissions
        self.allowed -= 1
        if self.allowed < 0:
            raise HostAutomationAuthorizationRejectedError()

    async def _refuse(self, request: object, context: SecurityContext) -> None:
        raise HostAutomationAuthorizationRejectedError()

    authorize_process_list = authorize_window_list = authorize_window_focus = _refuse
    authorize_application_close = authorize_clipboard_write = authorize_clipboard_read = _refuse


class _Fallback:
    """The driver of every other tool."""

    def __init__(self) -> None:
        self.tools: list[ToolId] = []

    async def execute(self, executor: Any, adapter: Any, *arguments: Any, **options: Any) -> Any:
        self.tools.append(arguments[0].tool_id)
        return "fallback result"


def _authentication(*permissions: str) -> ControlPlaneDurableSessionAuthentication:
    now = datetime.now(UTC)
    return ControlPlaneDurableSessionAuthentication(
        session_id=UUID("30000000-0000-4000-8000-000000000001"),
        operator_id=UUID("40000000-0000-4000-8000-000000000001"),
        principal=ControlPlanePrincipal(
            "local-maintainer", frozenset({CONTROL_PLANE_READ_PERMISSION, *permissions})
        ),
        generation=1,
        authenticated_at=now,
        absolute_expires_at=now + timedelta(hours=1),
        idle_expires_at=now + timedelta(minutes=30),
    )


class _World:
    """One task with two configured programs, in real files."""

    def __init__(
        self,
        tmp_path: Path,
        behavior: str = "",
        *,
        times: LaunchTimes = _TIMES,
        authorizer: _Authorizer | None = None,
        permissions: tuple[str, ...] = ("tool.invoke", _LAUNCH),
    ) -> None:
        self.tmp_path = tmp_path
        self.programs = tmp_path / "programs"
        self.programs.mkdir()
        for name in ("notepad", "calc"):
            (self.programs / f"{name}.exe").write_bytes(name.encode())
        self.executor = _executor(tmp_path, behavior)
        self.checkout = tmp_path / "checkout"
        self.checkout.mkdir()
        self.host = self.governed_host(times=times)
        self.service = HostAutomationService(
            adapter=self.host, authorizer=authorizer or _Authorizer()
        )
        self.adapter = GovernedApplicationLaunchToolAdapter(self.service, self.host)
        self.descriptor = governed_application_launch_tool_descriptor(self.host)
        self.approvals = InMemoryToolApprovalService(ttl=timedelta(minutes=5))
        self.resolver = bootstrap._StandalonePatchApprovalResolver(
            self.approvals, patches=False, launches_asked_by="dev"
        )
        authentication = _authentication(*permissions)
        self.resolver.bind(authentication)
        self.context = control_plane_authority_security_context(authentication)
        self.fallback = _Fallback()
        self.token = AgentCancellationToken()
        self.admissions = 0
        self.admission: Callable[[], None] = lambda: None
        self.attempt: ExecutionAttempt | None = None
        self.status: DurableRunStatus | None = None
        self.timeout = timedelta(minutes=4)
        self.recorded = True

    def governed_host(
        self,
        *,
        times: LaunchTimes = _TIMES,
        executor: ExecutorDefinition | None = None,
        checkouts: tuple[str, ...] | None = None,
        pinned: str | None = None,
        folder: Path | None = None,
    ) -> GovernedLaunchHost:
        folder = folder or self.programs
        return GovernedLaunchHost(
            host_id=_HOST,
            executor=executor or self.executor,
            applications=[
                GovernedApplication(
                    WindowsApplicationProfile(
                        HostApplicationId(name), str(folder / f"{name}.exe"), str(folder)
                    ),
                    pinned,
                )
                for name in ("notepad", "calc")
            ],
            checkouts=(str(self.checkout),) if checkouts is None else checkouts,
            times=times,
        )

    def invocation(self, name: str = "notepad", seconds: float = 240) -> ToolInvocationRequest:
        now = datetime.now(UTC)
        return ToolInvocationRequest(
            agent_id=AgentId("assistant"),
            run_id=AGENT_RUN_ID,
            step_id=STEP_ID,
            call_id=CALL_ID,
            tool_id=self.descriptor.tool_id,
            arguments={"application_id": name},
            resolved_resource=host_application_resource(_HOST, HostApplicationId(name)),
            created_at=now,
            deadline=now + timedelta(seconds=seconds),
        )

    def driver(
        self, store: InMemoryDurableRunStore, lease: DurableLease
    ) -> GovernedLaunchDurableToolExecutionDriver:
        return GovernedLaunchDurableToolExecutionDriver(
            fallback=self.fallback,
            binding_provider=StoreBackedDurableToolInvocationBindingProvider(
                store=store,
                lease_manager=store.lease_manager,
                lease=lease,
                invocation_record=launch_record if self.recorded else None,
            ),
            recorder=StoreBackedDurableExecutionAttemptRecorder(store=store),
            lease_keepalive_factory=StoreBackedDurableLeaseKeepaliveFactory(
                lease_manager=store.lease_manager, renewal_interval=timedelta(seconds=1)
            ),
            lease=lease,
            approval_service=self.approvals,
            approval_resolver=self.resolver,
        )

    async def _admit(self, details: object = None) -> None:
        self.admissions += 1
        self.admission()

    async def launch(self, name: str = "notepad", **options: Any) -> ToolInvocationResult:
        """Run the driver as the loop does, and then read what the store kept."""

        now = datetime.now(UTC)
        checkpoint = _checkpoint()
        model = checkpoint.metadata.active_attempt
        assert model is not None
        limits = DurableRunLimits(
            lease_duration=timedelta(seconds=3), lease_renewal_interval=timedelta(seconds=1)
        )
        store = InMemoryDurableRunStore(limits=limits)
        await store.create(
            seal_checkpoint_envelope(
                replace(
                    checkpoint,
                    created_at=now,
                    metadata=replace(
                        checkpoint.metadata,
                        budget=replace(
                            checkpoint.metadata.budget,
                            started_at=now - timedelta(minutes=1),
                            deadline=now + timedelta(minutes=10),
                        ),
                        active_attempt=replace(
                            model,
                            prepared_at=now - timedelta(seconds=3),
                            started_at=now - timedelta(seconds=2),
                            completed_at=now - timedelta(seconds=1),
                        ),
                        retention_deadline=now + timedelta(days=1),
                    ),
                )
            )
        )
        lease = await store.lease_manager.acquire(DURABLE_RUN_ID, owner_id="test", now=now)
        driver = self.driver(store, lease)
        assert driver.owns_approval(self.adapter)
        try:
            return await driver.execute(
                BoundedAgentExecutor(),
                self.adapter,
                self.invocation(name),
                self.descriptor,
                options.pop("context", self.context),
                final_admission=self._admit,
                timeout_seconds=self.timeout.total_seconds(),
                cancellation_grace=0.1,
                cancellation=self.token,
                prepare_time=datetime.now(UTC),
            )
        finally:
            current = await store.get_current(DURABLE_RUN_ID)
            assert current is not None
            self.status, attempt = current.status, current.metadata.active_attempt
            proposed = attempt is not None and attempt.attempt_id == model.attempt_id
            self.attempt = None if proposed else attempt
            await self.host.close()
            await store.close()

    def run(self, name: str = "notepad", **options: Any) -> ToolInvocationResult:
        return asyncio.run(self.launch(name, **options))

    def refused(self, name: str = "notepad", **options: Any) -> AgentError:
        with pytest.raises(AgentError) as caught:
            self.run(name, **options)
        return caught.value

    @property
    def orders(self) -> list[str]:
        return [note for note in _notes(self.tmp_path) if note.startswith("order")]


class _Person(io.StringIO):
    """Someone who reads for a while, and who may see something happen meanwhile."""

    def __init__(
        self, text: str = "OPEN\n", *, seconds: float = 0, meanwhile: Callable[[], object] = bool
    ) -> None:
        super().__init__(text)
        self._seconds, self._meanwhile = seconds, meanwhile

    def readline(self, size: int | None = -1, /) -> str:  # type: ignore[override]
        time.sleep(self._seconds)
        self._meanwhile()
        return super().readline(-1 if size is None else size)


def _answer(monkeypatch: pytest.MonkeyPatch, text: str = "OPEN\n", **options: Any) -> None:
    monkeypatch.setattr(sys, "stdin", _Person(text, **options))


def _reason(error: AgentError) -> TaskFailureReason | None:
    return _BY_REASON.get(error.failure_reason or "")


# --- What the person sees and approves


def test_approved_launch_sends_one_order_and_is_recorded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    world = _World(tmp_path)
    _answer(monkeypatch)
    result = world.run()

    assert result.status is ToolResultStatus.SUCCEEDED
    assert world.attempt is not None and world.status is DurableRunStatus.ACTIVE
    assert world.attempt.status is ExecutionAttemptStatus.SUCCEEDED
    sha256 = hashlib.sha256(b"notepad").hexdigest()
    assert world.orders == [f"order 1 notepad {sha256}"]
    assert world.admissions == 1
    review = capsys.readouterr().err
    assert review == (
        "\nPhoenix application launch review\n"
        f"  run_id:       {AGENT_RUN_ID}\n"
        "  asked by:     model dev, in this task\n"
        "  application:  notepad\n"
        f"  program:      {world.programs / 'notepad.exe'}\n"
        f"  starts in:    {world.programs}\n"
        "  arguments:    none\n"
        f"  sha256:       {sha256}\n"
        "\nPhoenix waits up to 20 seconds for this answer.\n"
        "Type OPEN to open exactly this program once: "
    )
    shown = json.dumps(dict(result.output or {}))
    assert "notepad" in shown and str(world.programs.name) not in shown and sha256 not in shown


@pytest.mark.parametrize("typed", ["", "\n", "open\n", "OPEN it\n", " OPEN\n", "APPLY\n", "yes\n"])
def test_anything_but_the_exact_word_opens_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, typed: str
) -> None:
    world = _World(tmp_path)
    _answer(monkeypatch, typed)
    error = world.refused()
    assert _reason(error) is TaskFailureReason.LAUNCH_NOT_APPROVED
    assert (world.orders, world.attempt, world.status) == ([], None, DurableRunStatus.ACTIVE)
    assert world.resolver.opened_programs == () and world.resolver.unconfirmed_program is None


def test_approval_that_was_already_used_opens_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = _World(tmp_path)
    ask, answer = world.approvals.request, world.resolver.resolve_prepared_launch
    asked: list[Any] = []

    async def request(*arguments: Any) -> Any:
        asked.extend(arguments)
        return await ask(*arguments)

    async def resolve(*arguments: Any, **options: Any) -> Any:
        evidence = await answer(*arguments, **options)
        await world.approvals.verify_and_consume(evidence, *asked)
        return evidence

    monkeypatch.setattr(world.approvals, "request", request)
    monkeypatch.setattr(world.resolver, "resolve_prepared_launch", resolve)
    _answer(monkeypatch)
    assert isinstance(world.refused(), AgentApprovalRejectedError)
    assert world.orders == [] and world.attempt is None


def test_launch_review_accepts_only_the_launch_tool(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    async def run() -> None:
        world = _World(tmp_path)
        prepared = await world.host.prepare(_NOTEPAD)
        await world.host.close()
        other = replace(world.descriptor, adapter_id="other-tool")
        challenge = await world.approvals.request(world.invocation(), other, world.context)
        with pytest.raises(AgentApprovalRejectedError):
            await world.resolver.resolve_prepared_launch(
                challenge, prepared, reading=_TIMES.reading
            )

    asyncio.run(run())
    assert capsys.readouterr().err == ""


def test_broken_terminal_opens_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    world = _World(tmp_path)
    _answer(monkeypatch)
    screen = io.StringIO()
    screen.close()
    monkeypatch.setattr(sys, "stderr", screen)
    assert _reason(world.refused()) is TaskFailureReason.LAUNCH_NOT_APPROVED
    assert world.orders == []


def test_keys_pressed_before_the_review_are_not_an_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class Terminal(io.StringIO):
        def isatty(self) -> bool:
            return True

        def fileno(self) -> int:
            return -1

    typed = Terminal("OPEN\n")
    seen: list[str] = []

    def discard() -> None:
        seen.append(capsys.readouterr().err)
        typed.readline()

    if sys.platform == "win32":
        import msvcrt

        monkeypatch.setattr(msvcrt, "kbhit", lambda: not seen)
        monkeypatch.setattr(msvcrt, "getwch", discard)
    else:
        import termios

        monkeypatch.setattr(termios, "tcflush", lambda _number, _queue: discard())
    monkeypatch.setattr(sys, "stdin", typed)
    world = _World(tmp_path)
    assert _reason(world.refused()) is TaskFailureReason.LAUNCH_NOT_APPROVED
    assert world.orders == []
    assert len(seen) == 1 and "sha256" in seen[0] and "Type OPEN" not in seen[0]


def test_review_shows_the_whole_of_each_value_on_its_own_line(tmp_path: Path) -> None:
    async def run() -> str:
        world = _World(tmp_path)
        prepared = await world.host.prepare(_NOTEPAD)
        await world.host.close()
        challenge = await world.approvals.request(
            world.invocation(), world.descriptor, world.context
        )
        long = "C:\\" + "x" * 5_000 + "\nType OPEN\x1b[2K\u202egpj.exe"
        text = bootstrap._launch_review_text(
            challenge, replace(prepared, program=long), asked_by="dev\r\n  program: other"
        )
        with pytest.raises(AgentApprovalRejectedError):
            bootstrap._launch_review_text(
                challenge, replace(prepared, working_directory=""), asked_by="dev"
            )
        return text

    lines = asyncio.run(run()).splitlines()
    assert len(lines) == 9
    assert lines[3] == "  asked by:     model dev\\x0d\\x0a  program: other, in this task"
    assert lines[5] == (
        "  program:      C:\\" + "x" * 5_000 + "\\x0aType OPEN\\x1b[2K\\u202egpj.exe"
    )


# --- Time


def test_reading_window_starts_when_the_review_appears(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Measured on the screen, because every automatic answer hides a window that is too short."""

    moments: dict[str, float] = {}

    class Screen(io.StringIO):
        def write(self, text: str, /) -> int:
            for mark in ("Type OPEN", "no answer in time"):
                if mark in text:
                    moments[mark] = time.monotonic()
            return super().write(text)

    world = _World(
        tmp_path,
        "ready:wait 1.5",
        times=replace(_TIMES, reading=timedelta(seconds=2), settling=timedelta(seconds=2)),
    )
    _answer(monkeypatch, seconds=3)
    monkeypatch.setattr(sys, "stderr", Screen())
    assert _reason(world.refused()) is TaskFailureReason.LAUNCH_NOT_APPROVED
    assert moments["no answer in time"] - moments["Type OPEN"] >= 1.9
    assert world.orders == []


def test_answer_in_the_last_moment_still_has_the_whole_order_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    times = replace(_TIMES, reading=timedelta(seconds=2), settling=timedelta(seconds=1))
    world = _World(tmp_path, "order:wait 1.4", times=times)
    world.timeout = times.total
    _answer(monkeypatch, seconds=1.6)
    assert world.run().status is ToolResultStatus.SUCCEEDED
    assert len(world.orders) == 1


def test_task_is_still_held_after_a_slow_reading(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = _World(tmp_path)
    _answer(monkeypatch, seconds=3.5)  # The lease of the task lasts 3 seconds.
    assert world.run().status is ToolResultStatus.SUCCEEDED


def test_person_is_not_asked_when_the_time_would_not_be_enough(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    world = _World(tmp_path)
    world.timeout = _TIMES.after_review
    _answer(monkeypatch)
    assert isinstance(world.refused(), AgentTimeoutError)
    assert world.orders == [] and "review" not in capsys.readouterr().err


def test_shorter_approval_than_the_reading_time_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    world = _World(tmp_path)
    world.approvals = InMemoryToolApprovalService(ttl=_TIMES.reading)
    _answer(monkeypatch)
    world.refused()
    assert world.orders == [] and "review" not in capsys.readouterr().err


def test_default_times_follow_the_specification() -> None:
    times = LaunchTimes()
    assert times.reading >= timedelta(seconds=120)
    assert times.executor == ExecutorTimes(
        start=timedelta(seconds=10), order=timedelta(seconds=15), shutdown=timedelta(seconds=5)
    )
    assert times.after_review > times.reading + timedelta(seconds=15 + 5)
    assert times.total >= times.after_review + timedelta(seconds=10)
    for wrong in (
        {"reading": timedelta(0)},
        {"settling": timedelta(seconds=-1)},
        {"reading": timedelta(minutes=5)},
    ):
        with pytest.raises(ValueError):
            replace(times, **wrong)  # type: ignore[arg-type]


# --- Nothing was opened, and Phoenix can say why


@pytest.mark.parametrize("change", ["replaced", "removed"])
def test_file_that_changes_after_the_review_is_not_opened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    world = _World(tmp_path)
    program = world.programs / "notepad.exe"
    if change == "replaced":
        _answer(monkeypatch, meanwhile=lambda: program.write_bytes(b"another"))
    else:
        _answer(monkeypatch, meanwhile=program.unlink)
    assert _reason(world.refused()) is TaskFailureReason.LAUNCH_FILE_CHANGED
    assert world.attempt is not None and world.orders == []
    assert world.attempt.status is ExecutionAttemptStatus.FAILED
    assert world.attempt.error_code == "launch_file_changed"


@pytest.mark.parametrize(("allowed", "recorded"), [(0, False), (1, False), (2, True)])
def test_policy_that_changes_refuses_before_the_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, allowed: int, recorded: bool
) -> None:
    world = _World(tmp_path, authorizer=_Authorizer(allowed))
    _answer(monkeypatch)
    assert isinstance(world.refused(), AgentAuthorizationRejectedError)
    assert world.orders == [] and world.resolver.unconfirmed_program is None
    assert (world.attempt is not None) is recorded
    if world.attempt is not None:
        assert world.attempt.status is ExecutionAttemptStatus.FAILED


@pytest.mark.parametrize(
    ("error", "status"),
    [
        (AgentAuthorizationRejectedError, ExecutionAttemptStatus.FAILED),
        (AgentCancelledError, ExecutionAttemptStatus.CANCELLED),
    ],
)
def test_final_admission_refuses_before_the_order(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    error: type[AgentError],
    status: ExecutionAttemptStatus,
) -> None:
    world = _World(tmp_path)

    def refuse() -> None:
        raise error()

    world.admission = refuse
    _answer(monkeypatch)
    assert isinstance(world.refused(), error)
    assert world.attempt is not None and world.attempt.status is status
    assert world.orders == []


def test_missing_permission_names_the_command_and_starts_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    world = _World(tmp_path, "opened program", permissions=("tool.invoke",))
    _answer(monkeypatch)
    reason = _reason(world.refused())
    assert reason is TaskFailureReason.LAUNCH_PERMISSION_MISSING
    assert "phoenix operator permissions" in reason.value
    assert world.host._session_requested  # Only because the test closed the host.
    assert world.host._session is None and capsys.readouterr().err == ""


@pytest.mark.parametrize("behavior", ["not-governed", "ready:exit", "ready:wrong-key"])
def test_executor_that_is_not_ready_is_found_before_the_review(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    behavior: str,
) -> None:
    world = _World(tmp_path, behavior)
    _answer(monkeypatch)
    assert _reason(world.refused()) is TaskFailureReason.LAUNCH_EXECUTOR_NOT_READY
    assert world.attempt is None and capsys.readouterr().err == ""


@pytest.mark.parametrize("problem", ["missing", "digest", "folder", "checkout"])
def test_program_that_is_not_ready_is_found_before_the_review(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    problem: str,
) -> None:
    world = _World(tmp_path)
    if problem == "missing":
        (world.programs / "notepad.exe").unlink()
    elif problem == "digest":
        world.host._applications = world.governed_host(pinned="0" * 64)._applications
    elif problem == "folder":
        application = world.host._applications[_NOTEPAD]
        elsewhere = replace(application.profile, working_directory=str(tmp_path / "absent"))
        world.host._applications[_NOTEPAD] = replace(application, profile=elsewhere)
    else:
        world.host._checkouts = (str(tmp_path / "programs"),)
    _answer(monkeypatch)
    assert _reason(world.refused()) is TaskFailureReason.LAUNCH_PROGRAM_NOT_READY
    assert world.attempt is None and capsys.readouterr().err == ""
    assert _notes(tmp_path) == []


def test_record_that_cannot_name_the_program_receives_no_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = _World(tmp_path)
    world.recorded = False
    _answer(monkeypatch)
    assert isinstance(world.refused(), AgentStateConflictError)
    assert world.orders == [] and world.attempt is None


def test_executor_that_created_nothing_is_a_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    refusal = {"outcome": "not_created", "process": None, "reason": "start_failed"}
    world = _World(tmp_path, "order:set " + json.dumps(refusal))
    _answer(monkeypatch)
    assert _reason(world.refused()) is TaskFailureReason.LAUNCH_NOT_OPENED
    assert world.attempt is not None
    assert world.attempt.status is ExecutionAttemptStatus.FAILED
    assert world.attempt.error_code == "launch_not_opened"
    assert world.resolver.opened_programs == () and world.resolver.unconfirmed_program is None


def test_executor_that_left_during_the_review_receives_no_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = _World(tmp_path)

    def leave() -> None:
        session = world.host._session
        assert session is not None
        session._process.terminate()
        while session._process.active_processes():
            time.sleep(0.01)

    _answer(monkeypatch, meanwhile=leave)
    assert _reason(world.refused()) is TaskFailureReason.LAUNCH_NOT_OPENED
    assert world.attempt is not None and world.orders == []
    assert world.attempt.status is ExecutionAttemptStatus.FAILED


# --- Phoenix does not know


@pytest.mark.parametrize(
    "behavior",
    ["order:hang", "order:exit", "order:close-pipe", "order:wrong-key", "order:not-json"],
)
def test_doubt_after_the_order_is_never_called_a_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, behavior: str
) -> None:
    world = _World(tmp_path, behavior)
    _answer(monkeypatch)
    result = world.run()
    assert (result.status, result.error_code) == (
        ToolResultStatus.INDETERMINATE,
        "launch_not_confirmed",
    )
    assert world.status is DurableRunStatus.INDETERMINATE_TOOL
    assert world.attempt is not None
    assert world.attempt.status is ExecutionAttemptStatus.INDETERMINATE
    assert world.resolver.unconfirmed_program == "notepad"
    assert world.resolver.opened_programs == ()


@pytest.mark.parametrize(
    ("behavior", "status"),
    [
        ("order:hang", ExecutionAttemptStatus.INDETERMINATE),
        ("", ExecutionAttemptStatus.SUCCEEDED),
    ],
)
def test_stopping_phoenix_records_what_is_known(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    behavior: str,
    status: ExecutionAttemptStatus,
) -> None:
    """Stopped while it waits for the answer, and while it looks at the new process."""

    world = _World(tmp_path, behavior)
    observing = asyncio.Event()
    original = process_stays_open

    async def run() -> None:
        loop = asyncio.get_running_loop()

        def look(*arguments: Any, **options: Any) -> bool:
            loop.call_soon_threadsafe(observing.set)
            time.sleep(0.5)
            return original(*arguments, **options)

        monkeypatch.setattr(governed_launch, "process_stays_open", look)
        task = asyncio.create_task(world.launch())
        await asyncio.to_thread(_wait_until, lambda: bool(world.orders))
        if not behavior:
            await observing.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    _answer(monkeypatch)
    asyncio.run(run())
    assert world.attempt is not None and world.attempt.status is status
    known = status is ExecutionAttemptStatus.SUCCEEDED
    assert (world.resolver.unconfirmed_program is None) is known
    assert (world.resolver.opened_programs != ()) is known


def test_stopping_phoenix_does_not_interrupt_the_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = _World(tmp_path)
    original = StoreBackedDurableExecutionAttemptRecorder.mark_terminal

    async def run() -> None:
        recording = asyncio.Event()

        async def mark(*arguments: Any, **options: Any) -> Any:
            recording.set()
            await asyncio.sleep(0.2)
            return await original(*arguments, **options)

        monkeypatch.setattr(StoreBackedDurableExecutionAttemptRecorder, "mark_terminal", mark)
        task = asyncio.create_task(world.launch())
        await recording.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    _answer(monkeypatch)
    asyncio.run(run())
    assert world.attempt is not None
    assert world.attempt.status is ExecutionAttemptStatus.SUCCEEDED


@pytest.mark.parametrize(
    ("behavior", "status"),
    [
        ("order:wait 1.6", ExecutionAttemptStatus.SUCCEEDED),
        ("order:hang", ExecutionAttemptStatus.INDETERMINATE),
    ],
)
def test_lost_lease_ends_the_task_but_not_the_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, behavior: str, status: ExecutionAttemptStatus
) -> None:
    world = _World(tmp_path, behavior)
    original = InMemoryDurableLeaseManager.renew

    async def renew(manager: InMemoryDurableLeaseManager, *arguments: Any, **options: Any) -> Any:
        if world.orders:
            raise AgentStateConflictError()
        return await original(manager, *arguments, **options)

    monkeypatch.setattr(InMemoryDurableLeaseManager, "renew", renew)
    _answer(monkeypatch)
    assert isinstance(world.refused(), AgentStateConflictError)
    assert world.attempt is not None and world.attempt.status is status


def test_stopping_during_the_review_leaves_no_attempt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = _World(tmp_path)

    async def run() -> None:
        loop = asyncio.get_running_loop()
        _answer(
            monkeypatch,
            seconds=0.3,
            meanwhile=lambda: loop.call_soon_threadsafe(world.token.cancel),
        )
        with pytest.raises(AgentCancelledError):
            await world.launch()

    asyncio.run(run())
    assert world.orders == [] and world.attempt is None


# --- The governed host by itself


def test_host_launches_only_what_was_allowed_and_only_once(tmp_path: Path) -> None:
    world = _World(tmp_path)

    async def run() -> None:
        host = world.host
        notepad = HostApplicationLaunchRequest(host_id=_HOST, application_id=_NOTEPAD)
        calc = HostApplicationLaunchRequest(host_id=_HOST, application_id=_CALC)
        prepared = await host.prepare(_NOTEPAD)
        with pytest.raises(HostAutomationApprovalRejectedError):
            await host.launch_application(notepad)
        host.allow(LaunchAttempt(prepared))
        with pytest.raises(HostAutomationApprovalRejectedError):
            await host.launch_application(calc)
        with pytest.raises(HostAutomationApprovalRejectedError):
            await host.launch_application(notepad)  # The mistake also spent the permission.
        assert world.orders == []

        for request in (notepad, calc):
            attempt = LaunchAttempt(await host.prepare(request.application_id))
            host.allow(attempt)
            await host.launch_application(request)
            assert attempt.outcome is LaunchOutcome.CREATED
        with pytest.raises(HostAutomationApprovalRejectedError):
            await host.launch_application(calc)
        await host.close()

    asyncio.run(run())
    # One executor received both orders.
    assert [order.split()[:3] for order in world.orders] == [
        ["order", "1", "notepad"],
        ["order", "2", "calc"],
    ]
    assert _notes(tmp_path).count("closed") == 1


def test_host_never_starts_a_second_executor(tmp_path: Path) -> None:
    world = _World(tmp_path, "order:exit")

    async def run() -> None:
        host = world.host
        request = HostApplicationLaunchRequest(host_id=_HOST, application_id=_NOTEPAD)
        host.allow(LaunchAttempt(await host.prepare(_NOTEPAD)))
        with pytest.raises(Exception, match="indeterminate"):
            await host.launch_application(request)
        for _ in range(2):
            with pytest.raises(executor_session.ExecutorUnavailableError):
                await host.prepare(_NOTEPAD)
            await host.close()

    asyncio.run(run())
    assert len(world.orders) == 1


def test_host_that_was_closed_starts_nothing(tmp_path: Path) -> None:
    world = _World(tmp_path)

    async def run() -> None:
        await world.host.close()
        with pytest.raises(executor_session.ExecutorUnavailableError):
            await world.host.prepare(_NOTEPAD)

    asyncio.run(run())
    assert _notes(tmp_path) == []


def test_host_supports_nothing_else(tmp_path: Path) -> None:
    host = _World(tmp_path).host

    async def run() -> None:
        with pytest.raises(HostAutomationOperationDisabledError):
            await host.list_processes(HostProcessListRequest(host_id=_HOST))
        for name in (
            "list_windows",
            "focus_window",
            "close_application",
            "read_clipboard",
            "write_clipboard",
        ):
            with pytest.raises(HostAutomationOperationDisabledError):
                await getattr(host, name)(None)
        with pytest.raises(HostApplicationNotConfiguredError):
            await host.prepare(HostApplicationId("powershell"))

    asyncio.run(run())


def test_nothing_that_is_used_may_be_inside_a_checkout(tmp_path: Path) -> None:
    world = _World(tmp_path)
    alias = tmp_path / "alias"
    _link(alias, world.programs)

    async def problem(checkout: Path) -> type[Exception]:
        host = world.governed_host(checkouts=(str(checkout),))
        with pytest.raises(Exception) as caught:
            await host.prepare(_NOTEPAD)
        await host.close()
        return caught.type

    unavailable = executor_session.ExecutorUnavailableError
    assert asyncio.run(problem(world.programs)) is HostFileError
    assert asyncio.run(problem(alias)) is HostFileError
    assert asyncio.run(problem(Path(world.executor.package_root))) is unavailable
    assert asyncio.run(problem(Path(world.executor.package_root) / "inner")) is unavailable
    assert asyncio.run(problem(Path(world.executor.interpreter).parent)) is unavailable
    assert _notes(tmp_path) == []


def test_tool_offers_only_the_configured_names(tmp_path: Path) -> None:
    world = _World(tmp_path)
    schema = world.descriptor.input_schema.root
    assert set(schema.properties) == {"application_id"}
    assert schema.properties["application_id"].enum == ("calc", "notepad")
    public = repr(world.descriptor) + repr(world.host.application_ids) + repr(world.adapter)
    assert "programs" not in public and str(tmp_path) not in public


def test_prepared_values_stay_out_of_records(tmp_path: Path) -> None:
    async def run() -> str:
        world = _World(tmp_path)
        prepared = await world.host.prepare(_NOTEPAD)
        await world.host.close()
        return repr(prepared) + repr(LaunchAttempt(prepared)) + repr(world.host._applications)

    text = asyncio.run(run())
    assert "notepad" in text and tmp_path.name not in text
    assert hashlib.sha256(b"notepad").hexdigest() not in text


def _creation_time(number: int) -> int:
    script = f"(Get-Process -Id {number}).StartTime.ToFileTimeUtc()"
    command = ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script]
    return int(subprocess.run(command, capture_output=True, text=True, check=True).stdout)


@pytest.mark.skipif(sys.platform != "win32", reason="programs are opened only on Windows")
def test_process_is_known_by_its_number_and_creation_time() -> None:
    code = "import sys; sys.stdin.read()"
    with subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE) as process:
        created = _creation_time(process.pid)
        assert process_stays_open(process.pid, created, seconds=0.1)
        assert not process_stays_open(process.pid, created + 1, seconds=0.1)
        assert process.stdin is not None
        process.stdin.close()
        started = time.monotonic()
        assert not process_stays_open(process.pid, created, seconds=20)
        assert time.monotonic() - started < 15
    assert not process_stays_open(0, 1, seconds=0.1)


# --- Who may approve


@pytest.mark.parametrize(
    ("asks", "approves", "accepted"),
    [
        ("user", "same", True),
        ("user", "same without the permission", False),
        ("user", "same in another session", False),
        ("user", "another user", False),
        ("user", "another user in the same session", False),
        ("user", "a service", False),
        ("service", "another user", True),
        ("service", "another user without the permission", False),
        ("service", "same", False),
        ("service", "a person with the name of the service", False),
        ("service", "a service", False),
        ("service", "a plugin", False),
        ("plugin", "another user", True),
        ("plugin", "same", False),
    ],
)
def test_only_a_person_bound_to_the_task_may_approve(
    tmp_path: Path, asks: str, approves: str, accepted: bool
) -> None:
    """The rule belongs to the shared approval service, so this uses no other part of the launch."""

    here, elsewhere = UUID(int=1, version=4), UUID(int=2, version=4)

    def identity(
        name: str,
        kind: PrincipalType,
        session: UUID | None = here,
        permissions: frozenset[str] = frozenset({_LAUNCH}),
    ) -> SecurityContext:
        return SecurityContext(
            principal=name,
            principal_type=kind,
            authenticated=True,
            session_id=session,
            permissions=permissions,
        )

    requester = identity(
        "requester",
        {
            "user": PrincipalType.USER,
            "service": PrincipalType.SERVICE,
            "plugin": PrincipalType.PLUGIN,
        }[asks],
    )
    approver = {
        "same": requester,
        "same without the permission": replace(requester, permissions=frozenset({"tool.invoke"})),
        "same in another session": replace(requester, session_id=elsewhere),
        "another user": identity("someone", PrincipalType.USER, elsewhere),
        "another user in the same session": identity("someone", PrincipalType.USER),
        "another user without the permission": identity(
            "someone", PrincipalType.USER, elsewhere, frozenset()
        ),
        "a person with the name of the service": identity("requester", PrincipalType.USER),
        "a service": identity("helper", PrincipalType.SERVICE),
        "a plugin": identity("helper", PrincipalType.PLUGIN),
    }[approves]

    async def run() -> None:
        world = _World(tmp_path)
        request = world.invocation()
        challenge = await world.approvals.request(request, world.descriptor, requester)
        if not accepted:
            with pytest.raises(AgentApprovalRejectedError):
                await world.approvals.approve(challenge.approval_id, approver)
            return
        evidence = await world.approvals.approve(challenge.approval_id, approver)
        await world.approvals.verify_and_consume(evidence, request, world.descriptor, requester)
        with pytest.raises(AgentApprovalRejectedError):
            await world.approvals.verify_and_consume(evidence, request, world.descriptor, requester)

    asyncio.run(run())


def test_approval_is_bound_to_everything_that_was_reviewed(tmp_path: Path) -> None:
    world = _World(tmp_path)
    prepared = PreparedLaunch(_NOTEPAD, "C:/a.exe", "C:/", "a" * 64, "b" * 64)
    invocation = world.invocation()

    def digest(value: PreparedLaunch, adapter: GovernedApplicationLaunchToolAdapter) -> str:
        request = _launch_approval_request(invocation, adapter, value, deadline=invocation.deadline)
        assert request.run_id == invocation.run_id and request.call_id == invocation.call_id
        return canonical_tool_argument_digest(request.arguments)

    another = GovernedApplicationLaunchToolAdapter(world.service, world.governed_host())
    changed = {
        digest(prepared, world.adapter),
        digest(prepared, another),
        digest(replace(prepared, application_id=_CALC), world.adapter),
        digest(replace(prepared, program="C:/b.exe"), world.adapter),
        digest(replace(prepared, working_directory="C:/b"), world.adapter),
        digest(replace(prepared, sha256="c" * 64), world.adapter),
        digest(replace(prepared, executor_sha256="c" * 64), world.adapter),
    }
    assert len(changed) == 7


# --- What the operator reads at the end


def test_end_of_the_task_lists_what_was_opened(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    resolver = _World(tmp_path).resolver

    def shown(*, finished: bool = True, resumed: bool = False) -> str:
        bootstrap._show_opened_programs(resolver, finished=finished, resumed=resumed)
        return capsys.readouterr().err

    assert shown(finished=False) == ""
    assert shown() == "\nphoenix: programs opened: none\n"
    resolver.report_launch(application="calc", outcome=LaunchOutcome.NOT_CREATED, stays_open=False)
    assert shown() == "\nphoenix: programs opened: none\n"
    resolver.report_launch(application="notepad", outcome=LaunchOutcome.UNKNOWN, stays_open=False)
    assert shown() == "\nphoenix: opening not confirmed, check the screen: notepad\n"
    resolver.report_launch(application="calc", outcome=LaunchOutcome.CREATED, stays_open=True)
    resolver.report_launch(application="paint", outcome=LaunchOutcome.CREATED, stays_open=False)
    assert shown(resumed=True) == (
        "\nphoenix: programs opened since the task was resumed: "
        "calc, paint (started; Phoenix did not see it stay open)\n"
        "phoenix: opening not confirmed, check the screen: notepad\n"
    )
    assert shown(finished=False) == shown()


@pytest.mark.skipif(sys.platform != "win32", reason="programs are opened only on Windows")
@pytest.mark.parametrize("stays", [True, False])
def test_program_that_is_seen_open_is_reported_without_doubt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stays: bool
) -> None:
    """The executor names a process that the test started; the second one has already ended."""

    with subprocess.Popen([sys.executable, "-c", "input()"], stdin=subprocess.PIPE) as process:
        created = _creation_time(process.pid)
        if not stays:
            process.kill()
            process.wait()
        named = {"process": {"number": process.pid, "creation_time": created}}
        world = _World(tmp_path, "order:set " + json.dumps(named))
        _answer(monkeypatch)
        assert world.run().status is ToolResultStatus.SUCCEEDED
        process.kill()
    doubt = "" if stays else " (started; Phoenix did not see it stay open)"
    assert world.resolver.opened_programs == ("notepad" + doubt,)


# --- The loop and the other tools


def test_other_tools_keep_their_driver(tmp_path: Path) -> None:
    world = _World(tmp_path)

    async def run() -> object:
        store = InMemoryDurableRunStore()
        lease = await store.lease_manager.acquire(
            DURABLE_RUN_ID, owner_id="test", now=datetime.now(UTC)
        )
        driver, tool = world.driver(store, lease), _FailingTool()
        assert not driver.owns_approval(tool)
        return await driver.execute(
            BoundedAgentExecutor(),
            tool,
            world.invocation(),
            world.descriptor,
            world.context,
            final_admission=None,
            timeout_seconds=1,
            cancellation_grace=0.1,
            cancellation=world.token,
            prepare_time=datetime.now(UTC),
        )

    assert asyncio.run(run()) == "fallback result"
    assert world.fallback.tools == [world.descriptor.tool_id]


class _AskingDriver:
    """A driver that asks for approvals by itself, and that cannot confirm its result."""

    def __init__(self, *, owns: bool) -> None:
        self.owns = owns
        self.invocations: list[ToolInvocationRequest] = []

    def owns_approval(self, adapter: ToolAdapter) -> bool:
        assert adapter.adapter_id == "failing-tool"
        return self.owns

    async def execute(
        self, executor: Any, adapter: Any, invocation: ToolInvocationRequest, *_: Any, **__: Any
    ) -> ToolInvocationResult:
        self.invocations.append(invocation)
        return ToolInvocationResult(
            run_id=invocation.run_id,
            step_id=invocation.step_id,
            call_id=invocation.call_id,
            tool_id=invocation.tool_id,
            status=ToolResultStatus.INDETERMINATE,
            error_code="launch_not_confirmed",
            started_at=invocation.created_at,
            completed_at=invocation.created_at,
        )


@pytest.mark.parametrize("model_seconds", [40, 61])
@pytest.mark.parametrize("owns", [True, False])
def test_time_of_the_model_never_reduces_the_time_to_read(owns: bool, model_seconds: int) -> None:
    registry = ToolRegistry()
    descriptor = replace(
        _descriptor(effect=ToolEffect.IRREVERSIBLE_WRITE, adapter_id="failing-tool"),
        timeout=timedelta(minutes=4),
    )
    registry.register_tool(
        descriptor,
        resolver=StaticToolResourceResolver("static-resource", "record:1"),
        adapter=_FailingTool(),
    )
    clock = [_NOW]

    class Model(DeterministicModelTurnAdapter):
        async def complete_turn(self, request: AgentModelTurnRequest) -> Any:
            result = await super().complete_turn(request)
            clock[0] += timedelta(seconds=model_seconds)
            return result

    approvals = InMemoryToolApprovalService(ttl=timedelta(minutes=5), clock=lambda: clock[0])
    resolver = _ImmediateApprovalResolver(approvals, _context("service:approver"))
    loop = AgentLoop(
        run_authorizer=_RunAuthorizer(),
        model_authorizer=_ModelAuthorizer(),
        tool_authorizer=_ToolAuthorizer(),
        model_adapter=Model((DeterministicToolTurn(ToolId("lookup"), {"value": "input"}),)),
        registry=registry,
        executor=BoundedAgentExecutor(clock=lambda: clock[0]),
        approval_service=approvals,
        approval_resolver=resolver,
        clock=lambda: clock[0],
    )
    request = replace(
        _request(),
        limits=AgentLimits(
            model_turn_timeout=timedelta(minutes=1), tool_call_timeout=timedelta(minutes=4)
        ),
        deadline=_NOW + timedelta(minutes=10),
    )
    driver = _AskingDriver(owns=owns)
    result = asyncio.run(loop.run(request, _context(), _tool_execution_driver=driver))

    if model_seconds > 60:  # The proposal is already old, whoever asks for the approval.
        assert driver.invocations == [] and resolver.challenges == []
        return
    [invocation] = driver.invocations
    remaining = invocation.deadline - invocation.created_at
    assert remaining == (timedelta(minutes=4) if owns else timedelta(seconds=20))
    assert len(resolver.challenges) == (0 if owns else 1)
    assert result.error_code == "tool_failed"
    reason = task_failure_reason(result)
    assert reason is TaskFailureReason.LAUNCH_NOT_CONFIRMED
