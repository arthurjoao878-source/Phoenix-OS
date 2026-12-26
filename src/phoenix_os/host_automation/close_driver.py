"""Durable dispatch of one close request: look, choose, ask a person, order once, look, record.

Nobody is asked about a request that cannot be done. When there is nothing to ask, the answer is
already known, and it is recorded and returned without any order.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta
from typing import Protocol, runtime_checkable

from phoenix_os.agent.approval import ToolApprovalChallenge, ToolApprovalEvidence
from phoenix_os.agent.contracts import ToolInvocationRequest, ToolInvocationResult
from phoenix_os.agent.errors import (
    AgentApprovalRejectedError,
    AgentAuthorizationRejectedError,
    AgentError,
    AgentTimeoutError,
    ToolExecutionError,
)
from phoenix_os.agent.loop import ToolApprovalResolver
from phoenix_os.agent.state import AgentCancellationToken
from phoenix_os.agent.tools import ToolDescriptor, ToolFinalAdmissionValidator
from phoenix_os.host_automation.authorization import HOST_WINDOW_CLOSE_ACTION
from phoenix_os.host_automation.contracts import HostApplicationId, HostWindowCloseState
from phoenix_os.host_automation.errors import (
    HostAutomationAuthorizationRejectedError,
    HostAutomationError,
)
from phoenix_os.host_automation.executor_session import (
    ExecutorNotEndedError,
    ExecutorUnavailableError,
)
from phoenix_os.host_automation.file_identity import HostFileError
from phoenix_os.host_automation.governed_close import (
    MAX_LISTED_WINDOWS,
    CloseAttempt,
    GovernedWindowCloseToolAdapter,
    GovernedWindowHost,
    PreparedClose,
    WindowChoice,
)
from phoenix_os.host_automation.governed_driver import GovernedAttempt, GovernedEffectDriver
from phoenix_os.host_automation.launch_record import launch_record
from phoenix_os.host_automation.window_view import WindowsUnreadableError, WindowView
from phoenix_os.policy import SecurityContext


class CloseNotApprovedError(AgentApprovalRejectedError):
    failure_reason = "close_not_approved"


class ClosePermissionMissingError(AgentAuthorizationRejectedError):
    failure_reason = "close_permission_missing"


class CloseProgramNotReadyError(ToolExecutionError):
    failure_reason = "close_program_not_ready"


class CloseWindowsUnreadableError(ToolExecutionError):
    failure_reason = "close_windows_unreadable"


class CloseExecutorNotReadyError(ToolExecutionError):
    failure_reason = "close_executor_not_ready"


class CloseNotAskedError(ToolExecutionError):
    failure_reason = "close_not_asked"


@runtime_checkable
class WindowCloseApprovalResolver(ToolApprovalResolver, Protocol):
    """Let a person choose one window, and then ask about exactly that one."""

    async def choose_window(self, choice: WindowChoice, *, waiting: timedelta) -> int:
        """Return the number that the person typed, counted from one. This is not an approval."""
        ...

    async def resolve_prepared_close(
        self, challenge: ToolApprovalChallenge, prepared: PreparedClose, *, reading: timedelta
    ) -> ToolApprovalEvidence: ...


@runtime_checkable
class WindowCloseReporter(Protocol):
    """Receive what became of one window, whatever the model says about it.

    ``state`` is ``None`` when the window may have been asked to close and nobody saw the result.
    """

    def report_close(self, *, application: str, state: HostWindowCloseState | None) -> None: ...


def _close_approval_request(
    invocation: ToolInvocationRequest,
    host: GovernedWindowHost,
    prepared: PreparedClose,
    *,
    deadline: datetime,
) -> ToolInvocationRequest:
    """Bind the approval to the run, to the exact window, and to what the person reads about it."""

    target = prepared.window.target
    return ToolInvocationRequest(
        agent_id=invocation.agent_id,
        run_id=invocation.run_id,
        step_id=invocation.step_id,
        call_id=invocation.call_id,
        tool_id=invocation.tool_id,
        arguments={
            "approval_binding_schema": "rfc0041.host.window.close.prepared-approval.v1",
            "host_id": str(host.host_id),
            "host_epoch": str(host.host_epoch),
            "application_id": str(prepared.application_id),
            "program": prepared.program,
            # As text, because a window number may be larger than a JSON number may be.
            "window_number": str(target.number),
            "window_thread": str(target.thread),
            "window_process": str(target.process),
            "process_creation_time": str(target.creation_time),
            "class_sha256": target.class_sha256,
            "title_sha256": target.title_sha256,
            "executor_sha256": prepared.executor_sha256,
        },
        resolved_resource=invocation.resolved_resource,
        created_at=invocation.created_at,
        deadline=deadline,
    )


class GovernedCloseDurableToolExecutionDriver(GovernedEffectDriver[GovernedWindowCloseToolAdapter]):
    """Own the choice, the approval, and the record of close requests."""

    adapter_type = GovernedWindowCloseToolAdapter
    not_approved = CloseNotApprovedError
    not_done_code = "close_not_asked"
    not_confirmed_code = "close_not_confirmed"

    async def _execute(
        self,
        adapter: GovernedWindowCloseToolAdapter,
        invocation: ToolInvocationRequest,
        descriptor: ToolDescriptor,
        context: SecurityContext,
        *,
        final_admission: ToolFinalAdmissionValidator | None,
        limit: datetime,
        cancellation_grace: float,
        cancellation: AgentCancellationToken,
    ) -> ToolInvocationResult:
        service, resolver = self._approval_service, self._approval_resolver
        if (
            final_admission is None
            or service is None
            or not isinstance(resolver, WindowCloseApprovalResolver)
        ):
            raise CloseNotApprovedError()
        if HOST_WINDOW_CLOSE_ACTION not in context.permissions:
            raise ClosePermissionMissingError()
        cancellation.raise_if_cancelled()

        host, times = adapter.host, adapter.host.close_times
        approval: tuple[ToolInvocationRequest, ToolApprovalEvidence] | None = None
        async with self._keepalives.hold(self._lease, cancellation=cancellation):
            await self._authorize(adapter, invocation, context)
            attempt = await self._prepare(
                host,
                adapter.close_request(invocation).application_id,
                invocation,
                resolver,
                limit=limit,
                cancellation_grace=cancellation_grace,
                cancellation=cancellation,
            )
            cancellation.raise_if_cancelled()
            prepared = attempt.prepared
            if attempt.state is None and prepared is not None:
                approval = await self._ask(
                    service,
                    lambda deadline: _close_approval_request(
                        invocation, host, prepared, deadline=deadline
                    ),
                    lambda challenge: resolver.resolve_prepared_close(
                        challenge, prepared, reading=times.reading
                    ),
                    descriptor,
                    context,
                    times=times,
                    limit=limit,
                    cancellation_grace=cancellation_grace,
                    cancellation=cancellation,
                )

        try:
            cancellation.raise_if_cancelled()
            await self._authorize(adapter, invocation, context)
            binding = await self._bind(invocation, descriptor, launch_record(invocation))
            if approval is not None:
                approval_request, evidence = approval
                await service.verify_and_consume(evidence, approval_request, descriptor, context)
            elif attempt.state is None:
                raise CloseNotApprovedError()  # Only a known answer needs no approval.
            return await self._submit(
                adapter,
                attempt,
                binding,
                context,
                final_admission,
                cancellation,
                allow=lambda: host.allow_close(attempt),
            )
        finally:
            known = attempt.answered or not attempt.not_done
            if known and isinstance(resolver, WindowCloseReporter):
                resolver.report_close(application=str(attempt.application_id), state=attempt.state)

    async def _prepare(
        self,
        host: GovernedWindowHost,
        application_id: HostApplicationId,
        invocation: ToolInvocationRequest,
        resolver: WindowCloseApprovalResolver,
        *,
        limit: datetime,
        cancellation_grace: float,
        cancellation: AgentCancellationToken,
    ) -> CloseAttempt:
        """Find the exact window, or the reason why none can be asked, without any effect."""

        windows = await self._look(host, application_id)
        if not windows:
            return CloseAttempt(
                application_id, state=HostWindowCloseState.NO_WINDOW, other_window_open=False
            )
        try:
            executor_sha256 = await host.require_executor()
        except (ExecutorUnavailableError, ExecutorNotEndedError) as exception:
            raise CloseExecutorNotReadyError() from exception
        cancellation.raise_if_cancelled()

        window = windows[0]
        if len(windows) > 1:
            times, listed = host.close_times, windows[:MAX_LISTED_WINDOWS]
            if self._now() + times.choice + times.after_review > limit:
                raise AgentTimeoutError()  # The choice may not reduce the time to read.
            number = await self._answer(
                resolver.choose_window(
                    WindowChoice(invocation.run_id, application_id, listed, len(windows)),
                    waiting=times.choice,
                ),
                window=times.choice + times.settling,
                cancellation_grace=cancellation_grace,
                cancellation=cancellation,
            )
            if type(number) is not int or not 1 <= number <= len(listed):
                raise CloseNotApprovedError()
            window = listed[number - 1]
            windows = await self._look(host, application_id)  # Choosing takes time.
        attempt = CloseAttempt(
            application_id,
            PreparedClose(
                application_id=application_id,
                program=host.closable_program(application_id),
                window=window,
                executor_sha256=executor_sha256,
            ),
        )
        attempt.compare(windows)
        return attempt

    async def _look(
        self, host: GovernedWindowHost, application_id: HostApplicationId
    ) -> tuple[WindowView, ...]:
        try:
            return await host.look(application_id)
        except HostFileError as exception:
            raise CloseProgramNotReadyError() from exception
        except WindowsUnreadableError as exception:
            raise CloseWindowsUnreadableError() from exception

    async def _authorize(
        self,
        adapter: GovernedWindowCloseToolAdapter,
        invocation: ToolInvocationRequest,
        context: SecurityContext,
    ) -> None:
        try:
            await adapter.service.authorize_window_close(adapter.close_request(invocation), context)
        except HostAutomationAuthorizationRejectedError as exception:
            raise AgentAuthorizationRejectedError() from exception
        except HostAutomationError as exception:
            raise CloseNotAskedError() from exception

    def _not_done_error(
        self, attempt: GovernedAttempt, failure: BaseException | None
    ) -> BaseException:
        if isinstance(failure, (AgentError, asyncio.CancelledError)):
            return failure
        if isinstance(failure, HostAutomationAuthorizationRejectedError):
            return AgentAuthorizationRejectedError()
        return CloseNotAskedError()
