"""Durable dispatch of one governed launch: prepare, ask a person, record, order once, record."""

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
    ToolExecutionError,
)
from phoenix_os.agent.loop import ToolApprovalResolver
from phoenix_os.agent.state import AgentCancellationToken
from phoenix_os.agent.tools import ToolDescriptor, ToolFinalAdmissionValidator
from phoenix_os.host_automation.authorization import HOST_APPLICATION_LAUNCH_ACTION
from phoenix_os.host_automation.errors import (
    HostAutomationAuthorizationRejectedError,
    HostAutomationError,
)
from phoenix_os.host_automation.executor_protocol import LaunchOutcome, LaunchRefusal
from phoenix_os.host_automation.executor_session import (
    ExecutorNotEndedError,
    ExecutorUnavailableError,
)
from phoenix_os.host_automation.file_identity import HostFileError
from phoenix_os.host_automation.governed_driver import GovernedAttempt, GovernedEffectDriver
from phoenix_os.host_automation.governed_launch import (
    GovernedApplicationLaunchToolAdapter,
    LaunchAttempt,
    PreparedLaunch,
)
from phoenix_os.host_automation.launch_record import launch_record
from phoenix_os.policy import SecurityContext


class LaunchNotApprovedError(AgentApprovalRejectedError):
    failure_reason = "launch_not_approved"


class LaunchPermissionMissingError(AgentAuthorizationRejectedError):
    failure_reason = "launch_permission_missing"


class LaunchProgramNotReadyError(ToolExecutionError):
    failure_reason = "launch_program_not_ready"


class LaunchExecutorNotReadyError(ToolExecutionError):
    failure_reason = "launch_executor_not_ready"


class LaunchFileChangedError(ToolExecutionError):
    failure_reason = "launch_file_changed"


class LaunchNotOpenedError(ToolExecutionError):
    failure_reason = "launch_not_opened"


@runtime_checkable
class ApplicationLaunchApprovalResolver(ToolApprovalResolver, Protocol):
    """Ask a person about one prepared launch, after showing the whole of it."""

    async def resolve_prepared_launch(
        self, challenge: ToolApprovalChallenge, prepared: PreparedLaunch, *, reading: timedelta
    ) -> ToolApprovalEvidence: ...


@runtime_checkable
class ApplicationLaunchReporter(Protocol):
    """Receive what is known about one approved launch, whatever the model says about it."""

    def report_launch(
        self, *, application: str, outcome: LaunchOutcome, stays_open: bool
    ) -> None: ...


def _launch_approval_request(
    invocation: ToolInvocationRequest,
    adapter: GovernedApplicationLaunchToolAdapter,
    prepared: PreparedLaunch,
    *,
    deadline: datetime,
) -> ToolInvocationRequest:
    """Bind the approval to the run and to everything that the person is about to read."""

    return ToolInvocationRequest(
        agent_id=invocation.agent_id,
        run_id=invocation.run_id,
        step_id=invocation.step_id,
        call_id=invocation.call_id,
        tool_id=invocation.tool_id,
        arguments={
            "approval_binding_schema": "rfc0040.host.app.launch.prepared-approval.v1",
            "host_id": str(adapter.host.host_id),
            "host_epoch": str(adapter.host.host_epoch),
            "application_id": str(prepared.application_id),
            "program": prepared.program,
            "working_directory": prepared.working_directory,
            "sha256": prepared.sha256,
            "executor_sha256": prepared.executor_sha256,
        },
        resolved_resource=invocation.resolved_resource,
        created_at=invocation.created_at,
        deadline=deadline,
    )


class GovernedLaunchDurableToolExecutionDriver(
    GovernedEffectDriver[GovernedApplicationLaunchToolAdapter]
):
    """Own the approval and the record of governed launches; leave other tools to the fallback."""

    adapter_type = GovernedApplicationLaunchToolAdapter
    not_approved = LaunchNotApprovedError
    not_done_code = "launch_not_opened"
    not_confirmed_code = "launch_not_confirmed"

    async def _execute(
        self,
        adapter: GovernedApplicationLaunchToolAdapter,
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
            or not isinstance(resolver, ApplicationLaunchApprovalResolver)
        ):
            raise LaunchNotApprovedError()
        if HOST_APPLICATION_LAUNCH_ACTION not in context.permissions:
            raise LaunchPermissionMissingError()
        cancellation.raise_if_cancelled()

        times = adapter.host.times
        async with self._keepalives.hold(self._lease, cancellation=cancellation):
            prepared = await self._prepare(adapter, invocation, context)
            cancellation.raise_if_cancelled()
            approval_request, evidence = await self._ask(
                service,
                lambda deadline: _launch_approval_request(
                    invocation, adapter, prepared, deadline=deadline
                ),
                lambda challenge: resolver.resolve_prepared_launch(
                    challenge, prepared, reading=times.reading
                ),
                descriptor,
                context,
                times=times,
                limit=limit,
                cancellation_grace=cancellation_grace,
                cancellation=cancellation,
            )

        attempt = LaunchAttempt(prepared)
        try:
            cancellation.raise_if_cancelled()
            await self._authorize(adapter, invocation, context)
            binding = await self._bind(invocation, descriptor, launch_record(invocation))
            await service.verify_and_consume(evidence, approval_request, descriptor, context)
            return await self._submit(
                adapter,
                attempt,
                binding,
                context,
                final_admission,
                cancellation,
                allow=lambda: adapter.host.allow(attempt),
            )
        finally:
            if isinstance(resolver, ApplicationLaunchReporter):
                resolver.report_launch(
                    application=str(prepared.application_id),
                    outcome=attempt.outcome,
                    stays_open=attempt.stays_open,
                )

    async def _prepare(
        self,
        adapter: GovernedApplicationLaunchToolAdapter,
        invocation: ToolInvocationRequest,
        context: SecurityContext,
    ) -> PreparedLaunch:
        """Do everything that has no effect, so that nobody is asked about an impossible launch."""

        await self._authorize(adapter, invocation, context)
        try:
            return await adapter.host.prepare(adapter.launch_request(invocation).application_id)
        except HostFileError as exception:
            raise LaunchProgramNotReadyError() from exception
        except (ExecutorUnavailableError, ExecutorNotEndedError) as exception:
            raise LaunchExecutorNotReadyError() from exception

    async def _authorize(
        self,
        adapter: GovernedApplicationLaunchToolAdapter,
        invocation: ToolInvocationRequest,
        context: SecurityContext,
    ) -> None:
        try:
            await adapter.service.authorize_application_launch(
                adapter.launch_request(invocation), context
            )
        except HostAutomationAuthorizationRejectedError as exception:
            raise AgentAuthorizationRejectedError() from exception
        except HostAutomationError as exception:
            raise LaunchNotOpenedError() from exception

    def _not_done_error(
        self, attempt: GovernedAttempt, failure: BaseException | None
    ) -> BaseException:
        if isinstance(failure, (AgentError, asyncio.CancelledError)):
            return failure
        if isinstance(attempt, LaunchAttempt) and attempt.refusal is LaunchRefusal.FILE_CHANGED:
            return LaunchFileChangedError()
        if isinstance(failure, HostAutomationAuthorizationRejectedError):
            return AgentAuthorizationRejectedError()
        return LaunchNotOpenedError()
