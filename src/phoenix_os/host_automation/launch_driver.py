"""Durable dispatch of one governed launch: prepare, ask a person, record, order once, record.

The order of these steps is the point of this module. A refusal before the order leaves no doubt,
so it is never recorded as unknown. A doubt after the order is never recorded as a failure.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager, nullcontext
from datetime import UTC, datetime, timedelta
from typing import Protocol, runtime_checkable

from phoenix_os.agent.approval import (
    ToolApprovalChallenge,
    ToolApprovalEvidence,
    ToolApprovalService,
)
from phoenix_os.agent.contracts import (
    AgentMessage,
    ToolInvocationRequest,
    ToolInvocationResult,
    ToolResultStatus,
)
from phoenix_os.agent.durable_attempts import DurableExecutionAttemptRecorder
from phoenix_os.agent.durable_contracts import (
    CheckpointNextOperation,
    DurableLease,
    ExecutionAttemptStatus,
    IndeterminateReason,
)
from phoenix_os.agent.durable_lease_keepalive import (
    DurableLeaseCallKeepalive,
    DurableSubmissionStartedSignal,
    StoreBackedDurableLeaseKeepaliveFactory,
)
from phoenix_os.agent.durable_live_tool import DurableToolBindingProvider
from phoenix_os.agent.durable_tool import (
    DurableToolAttemptBinding,
    DurableToolSubmissionGate,
    prepare_durable_tool_submission,
)
from phoenix_os.agent.durable_tool_execution import _tool_attempt_budget
from phoenix_os.agent.errors import (
    AgentApprovalRejectedError,
    AgentAuthorizationRejectedError,
    AgentCancelledError,
    AgentError,
    AgentServiceUnavailableError,
    AgentStateConflictError,
    AgentTimeoutError,
    ToolExecutionError,
)
from phoenix_os.agent.execution import BoundedAgentExecutor, validate_tool_invocation_result
from phoenix_os.agent.loop import (
    AgentToolApprovalHold,
    AgentToolExecutionDriver,
    AgentToolMessageProjector,
    ToolApprovalResolver,
    _await_approval,
)
from phoenix_os.agent.state import AgentCancellationToken
from phoenix_os.agent.tools import ToolAdapter, ToolDescriptor, ToolFinalAdmissionValidator
from phoenix_os.host_automation.authorization import HOST_APPLICATION_LAUNCH_ACTION
from phoenix_os.host_automation.errors import (
    HostAutomationAuthorizationRejectedError,
    HostAutomationError,
)
from phoenix_os.host_automation.executor_protocol import LaunchOutcome, LaunchRefusal
from phoenix_os.host_automation.executor_session import (
    ExecutorNotEndedError,
    ExecutorUnavailableError,
    finished,
)
from phoenix_os.host_automation.file_identity import HostFileError
from phoenix_os.host_automation.governed_launch import (
    GovernedApplicationLaunchToolAdapter,
    LaunchAttempt,
    PreparedLaunch,
)
from phoenix_os.host_automation.launch_record import launch_record
from phoenix_os.policy import SecurityContext


def _utc_now() -> datetime:
    return datetime.now(UTC)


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


class GovernedLaunchDurableToolExecutionDriver:
    """Own the approval and the record of governed launches; leave other tools to the fallback."""

    def __init__(
        self,
        *,
        fallback: AgentToolExecutionDriver,
        binding_provider: DurableToolBindingProvider,
        recorder: DurableExecutionAttemptRecorder,
        lease_keepalive_factory: StoreBackedDurableLeaseKeepaliveFactory,
        lease: DurableLease,
        approval_service: ToolApprovalService | None = None,
        approval_resolver: ToolApprovalResolver | None = None,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        if not isinstance(fallback, AgentToolExecutionDriver):
            raise TypeError("fallback must implement AgentToolExecutionDriver")
        if not isinstance(binding_provider, DurableToolBindingProvider):
            raise TypeError("binding_provider must implement DurableToolBindingProvider")
        if not isinstance(recorder, DurableExecutionAttemptRecorder):
            raise TypeError("recorder must implement DurableExecutionAttemptRecorder")
        self._fallback = fallback
        self._binding_provider = binding_provider
        self._recorder = recorder
        self._approval_service = approval_service
        self._approval_resolver = approval_resolver
        self._keepalives = lease_keepalive_factory
        self._lease = lease
        self._clock = clock

    def owns_approval(self, adapter: ToolAdapter) -> bool:
        return isinstance(adapter, GovernedApplicationLaunchToolAdapter)

    def hold_approval(
        self, *, cancellation: AgentCancellationToken
    ) -> AbstractAsyncContextManager[None]:
        if isinstance(self._fallback, AgentToolApprovalHold):
            return self._fallback.hold_approval(cancellation=cancellation)
        return nullcontext()

    def clear_tool_message(self) -> None:
        if isinstance(self._fallback, AgentToolMessageProjector):
            self._fallback.clear_tool_message()

    async def project_tool_message(
        self, result: ToolInvocationResult, *, remaining_prompt_bytes: int
    ) -> AgentMessage | None:
        if isinstance(self._fallback, AgentToolMessageProjector):
            return await self._fallback.project_tool_message(
                result, remaining_prompt_bytes=remaining_prompt_bytes
            )
        return None

    async def execute(
        self,
        executor: BoundedAgentExecutor,
        adapter: ToolAdapter,
        invocation: ToolInvocationRequest,
        descriptor: ToolDescriptor,
        context: SecurityContext,
        *,
        final_admission: ToolFinalAdmissionValidator | None,
        timeout_seconds: float,
        cancellation_grace: float,
        cancellation: AgentCancellationToken,
        prepare_time: datetime,
    ) -> ToolInvocationResult:
        if not isinstance(adapter, GovernedApplicationLaunchToolAdapter):
            return await self._fallback.execute(
                executor,
                adapter,
                invocation,
                descriptor,
                context,
                final_admission=final_admission,
                timeout_seconds=timeout_seconds,
                cancellation_grace=cancellation_grace,
                cancellation=cancellation,
                prepare_time=prepare_time,
            )

        self.clear_tool_message()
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
            shown_at = self._now()
            limit = min(invocation.deadline, prepare_time + timedelta(seconds=timeout_seconds))
            if shown_at + times.after_review > limit:
                raise AgentTimeoutError()  # Asking now would leave less than the full time.
            approval_request = _launch_approval_request(
                invocation, adapter, prepared, deadline=shown_at + times.reading + times.settling
            )
            challenge = await service.request(approval_request, descriptor, context)
            if challenge.expires_at != approval_request.deadline:
                raise AgentServiceUnavailableError()  # A shorter approval would cut the reading.
            try:
                evidence = await _await_approval(
                    resolver.resolve_prepared_launch(challenge, prepared, reading=times.reading),
                    timeout_seconds=(times.reading + times.settling).total_seconds(),
                    cancellation_grace=cancellation_grace,
                    cancellation=cancellation,
                )
            except AgentApprovalRejectedError as exception:
                raise LaunchNotApprovedError() from exception

        attempt = LaunchAttempt(prepared)
        try:
            cancellation.raise_if_cancelled()
            await self._authorize(adapter, invocation, context)
            binding = await self._binding_provider.bind(invocation, descriptor, now=self._now())
            if (
                binding.invocation is not invocation
                or binding.descriptor is not descriptor
                # After a stop, the record is the only one that can name the program.
                or not launch_record(invocation).items()
                <= binding.checkpoint.metadata.metadata.items()
            ):
                raise AgentStateConflictError()
            await service.verify_and_consume(evidence, approval_request, descriptor, context)
            return await self._launch(
                adapter, attempt, binding, context, final_admission, cancellation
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

    async def _launch(
        self,
        adapter: GovernedApplicationLaunchToolAdapter,
        attempt: LaunchAttempt,
        binding: DurableToolAttemptBinding,
        context: SecurityContext,
        final_admission: ToolFinalAdmissionValidator,
        cancellation: AgentCancellationToken,
    ) -> ToolInvocationResult:
        keepalive = self._keepalives.create(binding.lease)
        started_signal = DurableSubmissionStartedSignal()
        keepalive.start(started_signal=started_signal, cancellation=cancellation)
        try:
            started_at = self._now()
            gate = await prepare_durable_tool_submission(
                binding,
                self._recorder,
                now=started_at,
                submission_started_signal=started_signal,
                clock=self._clock,
            )
            await gate.before_submit()

            output: ToolInvocationResult | None = None
            failure: BaseException | None = None
            adapter.host.allow(attempt)
            try:
                output = await adapter.invoke_with_context_and_final_admission(
                    binding.invocation, context, final_admission
                )
            except (Exception, asyncio.CancelledError) as exception:
                failure = exception
            return await finished(
                self._record(attempt, binding, gate, keepalive, started_at, output, failure)
            )
        finally:
            await keepalive.stop()

    async def _record(
        self,
        attempt: LaunchAttempt,
        binding: DurableToolAttemptBinding,
        gate: DurableToolSubmissionGate,
        keepalive: DurableLeaseCallKeepalive,
        started_at: datetime,
        output: ToolInvocationResult | None,
        failure: BaseException | None,
    ) -> ToolInvocationResult:
        """Record what the attempt knows, not what the failure looks like, and then report it."""

        await keepalive.stop()
        lost_lease = keepalive.failure
        started = gate.started_checkpoint
        if started is None:
            raise AgentStateConflictError()
        run_id, attempt_id = started.durable_run_id, gate.attempt_id
        version, budget = started.run_version, binding.checkpoint.metadata.budget
        now = max(started_at, self._now())

        if attempt.outcome is LaunchOutcome.NOT_CREATED:
            error = _not_opened_error(attempt, failure)
            cancelled = isinstance(error, (AgentCancelledError, asyncio.CancelledError))
            await self._recorder.mark_terminal(
                run_id,
                attempt_id,
                expected_version=version,
                lease=binding.lease,
                status=(
                    ExecutionAttemptStatus.CANCELLED if cancelled else ExecutionAttemptStatus.FAILED
                ),
                now=now,
                error_code=None if cancelled else _error_code(error),
                budget=_tool_attempt_budget(budget),
            )
            raise lost_lease or error

        # A person who stops the task while Phoenix looks at the new process does not undo it.
        stopped = isinstance(failure, asyncio.CancelledError)
        if attempt.outcome is LaunchOutcome.UNKNOWN or (output is None and not stopped):
            result = _unconfirmed(binding.invocation, started_at, now)
            await self._recorder.mark_indeterminate(
                run_id,
                attempt_id,
                expected_version=version,
                lease=binding.lease,
                reason=IndeterminateReason.TOOL_STATUS_UNKNOWN,
                now=now,
                budget=_tool_attempt_budget(budget, result),
            )
        else:
            result = None
            if output is not None:
                result = validate_tool_invocation_result(
                    binding.invocation,
                    binding.descriptor,
                    output,
                    started_at=started_at,
                    completed_at=now,
                )
            await self._recorder.mark_terminal(
                run_id,
                attempt_id,
                expected_version=version,
                lease=binding.lease,
                status=ExecutionAttemptStatus.SUCCEEDED,
                now=now,
                next_operation=CheckpointNextOperation.VALIDATE_RESULT,
                budget=_tool_attempt_budget(budget, result),
            )
        if lost_lease is not None:
            raise lost_lease
        if stopped or result is None:
            raise failure or AgentStateConflictError()
        return result

    def _now(self) -> datetime:
        return self._clock()


def _not_opened_error(attempt: LaunchAttempt, failure: BaseException | None) -> BaseException:
    if isinstance(failure, (AgentError, asyncio.CancelledError)):
        return failure
    if attempt.refusal is LaunchRefusal.FILE_CHANGED:
        return LaunchFileChangedError()
    if isinstance(failure, HostAutomationAuthorizationRejectedError):
        return AgentAuthorizationRejectedError()
    return LaunchNotOpenedError()


def _error_code(error: BaseException) -> str:
    if not isinstance(error, AgentError):
        return "launch_not_opened"
    return error.failure_reason or error.code.value


def _unconfirmed(
    invocation: ToolInvocationRequest, started_at: datetime, completed_at: datetime
) -> ToolInvocationResult:
    return ToolInvocationResult(
        run_id=invocation.run_id,
        step_id=invocation.step_id,
        call_id=invocation.call_id,
        tool_id=invocation.tool_id,
        status=ToolResultStatus.INDETERMINATE,
        error_code="launch_not_confirmed",
        started_at=started_at,
        completed_at=completed_at,
    )
