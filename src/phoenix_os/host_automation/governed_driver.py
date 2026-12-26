"""What every governed effect shares: prepare, ask a person, record, order once, record.

The order of these steps is the point of this module. A refusal before the order leaves no doubt,
so it is never recorded as unknown. A doubt after the order is never recorded as a failure.
"""

from __future__ import annotations

import asyncio
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable, Mapping
from contextlib import AbstractAsyncContextManager, nullcontext
from datetime import UTC, datetime, timedelta
from typing import ClassVar, Protocol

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
    AgentCancelledError,
    AgentError,
    AgentServiceUnavailableError,
    AgentStateConflictError,
    AgentTimeoutError,
)
from phoenix_os.agent.execution import BoundedAgentExecutor, validate_tool_invocation_result
from phoenix_os.agent.loop import (
    AgentToolApprovalHold,
    AgentToolExecutionDriver,
    AgentToolMessageProjector,
    AgentToolOwnedApproval,
    ToolApprovalResolver,
    _await_approval,
)
from phoenix_os.agent.state import AgentCancellationToken
from phoenix_os.agent.tools import (
    FinalAdmissionContextualToolAdapter,
    ToolAdapter,
    ToolDescriptor,
    ToolFinalAdmissionValidator,
)
from phoenix_os.host_automation.executor_session import finished
from phoenix_os.policy import SecurityContext


def _utc_now() -> datetime:
    return datetime.now(UTC)


class GovernedAttempt(Protocol):
    """What is known about one approved effect, also when it is interrupted."""

    @property
    def not_done(self) -> bool:
        """Whether there is evidence that nothing was done."""
        ...

    @property
    def answered(self) -> bool:
        """Whether Phoenix knows what to answer, which it may know without doing anything."""
        ...


class ReviewTimes(Protocol):
    @property
    def reading(self) -> timedelta: ...

    @property
    def settling(self) -> timedelta: ...

    @property
    def after_review(self) -> timedelta: ...


class GovernedEffectDriver[AdapterT: FinalAdmissionContextualToolAdapter](ABC):
    """Own the approval and the record of one tool; leave every other tool to the fallback."""

    adapter_type: type[AdapterT]
    not_approved: ClassVar[type[AgentApprovalRejectedError]]
    not_done_code: ClassVar[str]
    not_confirmed_code: ClassVar[str]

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
        return isinstance(adapter, self.adapter_type) or (
            isinstance(self._fallback, AgentToolOwnedApproval)
            and self._fallback.owns_approval(adapter)
        )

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
        if not isinstance(adapter, self.adapter_type):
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
        return await self._execute(
            adapter,
            invocation,
            descriptor,
            context,
            final_admission=final_admission,
            limit=min(invocation.deadline, prepare_time + timedelta(seconds=timeout_seconds)),
            cancellation_grace=cancellation_grace,
            cancellation=cancellation,
        )

    @abstractmethod
    async def _execute(
        self,
        adapter: AdapterT,
        invocation: ToolInvocationRequest,
        descriptor: ToolDescriptor,
        context: SecurityContext,
        *,
        final_admission: ToolFinalAdmissionValidator | None,
        limit: datetime,
        cancellation_grace: float,
        cancellation: AgentCancellationToken,
    ) -> ToolInvocationResult: ...

    @abstractmethod
    def _not_done_error(
        self, attempt: GovernedAttempt, failure: BaseException | None
    ) -> BaseException:
        """Return why nothing was done, for the record and for the person."""

    async def _ask(
        self,
        service: ToolApprovalService,
        bound: Callable[[datetime], ToolInvocationRequest],
        show: Callable[[ToolApprovalChallenge], Awaitable[ToolApprovalEvidence]],
        descriptor: ToolDescriptor,
        context: SecurityContext,
        *,
        times: ReviewTimes,
        limit: datetime,
        cancellation_grace: float,
        cancellation: AgentCancellationToken,
    ) -> tuple[ToolInvocationRequest, ToolApprovalEvidence]:
        """Ask a person for an approval that is bound to everything that this person reads."""

        shown_at = self._now()
        if shown_at + times.after_review > limit:
            raise AgentTimeoutError()  # Asking now would leave less than the full time.
        window = times.reading + times.settling
        approval_request = bound(shown_at + window)
        challenge = await service.request(approval_request, descriptor, context)
        if challenge.expires_at != approval_request.deadline:
            raise AgentServiceUnavailableError()  # A shorter approval would cut the reading.
        evidence = await self._answer(
            show(challenge),
            window=window,
            cancellation_grace=cancellation_grace,
            cancellation=cancellation,
        )
        return approval_request, evidence

    async def _answer[T](
        self,
        asked: Awaitable[T],
        *,
        window: timedelta,
        cancellation_grace: float,
        cancellation: AgentCancellationToken,
    ) -> T:
        """Wait for a person, for whom every failure to answer is a refusal."""

        try:
            return await _await_approval(
                asked,
                timeout_seconds=window.total_seconds(),
                cancellation_grace=cancellation_grace,
                cancellation=cancellation,
            )
        except AgentApprovalRejectedError as exception:
            raise self.not_approved() from exception

    async def _bind(
        self,
        invocation: ToolInvocationRequest,
        descriptor: ToolDescriptor,
        record: Mapping[str, str],
    ) -> DurableToolAttemptBinding:
        binding = await self._binding_provider.bind(invocation, descriptor, now=self._now())
        if (
            binding.invocation is not invocation
            or binding.descriptor is not descriptor
            # After a stop, the record is the only one that can name the program.
            or not record.items() <= binding.checkpoint.metadata.metadata.items()
        ):
            raise AgentStateConflictError()
        return binding

    async def _submit(
        self,
        adapter: AdapterT,
        attempt: GovernedAttempt,
        binding: DurableToolAttemptBinding,
        context: SecurityContext,
        final_admission: ToolFinalAdmissionValidator,
        cancellation: AgentCancellationToken,
        *,
        allow: Callable[[], None],
    ) -> ToolInvocationResult:
        """Record the attempt as started, let it happen once, and record what is known."""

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
            allow()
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
        attempt: GovernedAttempt,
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

        if attempt.not_done and (output is None or not attempt.answered):
            error = self._not_done_error(attempt, failure)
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
                error_code=None if cancelled else self._error_code(error),
                budget=_tool_attempt_budget(budget),
            )
            raise lost_lease or error

        # A person who stops the task while Phoenix looks at the result does not undo it.
        stopped = isinstance(failure, asyncio.CancelledError)
        if not attempt.answered or (output is None and not stopped):
            result = _unconfirmed(binding.invocation, self.not_confirmed_code, started_at, now)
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

    def _error_code(self, error: BaseException) -> str:
        if not isinstance(error, AgentError):
            return self.not_done_code
        return error.failure_reason or error.code.value

    def _now(self) -> datetime:
        return self._clock()


def _unconfirmed(
    invocation: ToolInvocationRequest,
    error_code: str,
    started_at: datetime,
    completed_at: datetime,
) -> ToolInvocationResult:
    return ToolInvocationResult(
        run_id=invocation.run_id,
        step_id=invocation.step_id,
        call_id=invocation.call_id,
        tool_id=invocation.tool_id,
        status=ToolResultStatus.INDETERMINATE,
        error_code=error_code,
        started_at=started_at,
        completed_at=completed_at,
    )
