"""Live durable tool execution over the existing AgentLoop seam."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Protocol, runtime_checkable

from phoenix_os.agent.checkout_durable_evidence import (
    is_checkout_read_durable_binding,
    is_checkout_read_unavailable,
)
from phoenix_os.agent.checkout_read_context import ReadContextStore, project_live_checkout_read
from phoenix_os.agent.contracts import (
    AgentMessage,
    AgentRunId,
    ToolInvocationRequest,
    ToolInvocationResult,
    ToolResultStatus,
)
from phoenix_os.agent.durable_attempts import DurableExecutionAttemptRecorder
from phoenix_os.agent.durable_contracts import CheckpointEnvelope
from phoenix_os.agent.durable_lease_keepalive import (
    StoreBackedDurableLeaseKeepaliveFactory,
)
from phoenix_os.agent.durable_tool import (
    DurableToolAttemptBinding,
    DurableToolPreSubmitValidator,
)
from phoenix_os.agent.durable_tool_execution import (
    DurableToolExecutionResult,
    DurableToolResultMetadataProjectorFactory,
    execute_durable_tool,
)
from phoenix_os.agent.errors import AgentStateConflictError
from phoenix_os.agent.execution import BoundedAgentExecutor
from phoenix_os.agent.state import AgentCancellationToken
from phoenix_os.agent.tools import (
    ToolAdapter,
    ToolDescriptor,
    ToolFinalAdmissionValidator,
)
from phoenix_os.policy import SecurityContext


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _require_timezone_aware(value: datetime, *, label: str) -> None:
    if not isinstance(value, datetime):
        raise TypeError(f"{label} must be a datetime")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{label} must be timezone-aware")


@runtime_checkable
class DurableToolBindingProvider(Protocol):
    """Resolve exact durable authority for one already-authorized live tool call."""

    async def bind(
        self,
        invocation: ToolInvocationRequest,
        descriptor: ToolDescriptor,
        *,
        now: datetime,
    ) -> DurableToolAttemptBinding: ...


class DurableAgentToolExecutionDriver:
    """Execute live tool calls through the reviewed RFC-0028 attempt lifecycle."""

    def __init__(
        self,
        *,
        binding_provider: DurableToolBindingProvider,
        recorder: DurableExecutionAttemptRecorder,
        lease_keepalive_factory: StoreBackedDurableLeaseKeepaliveFactory | None = None,
        pre_submit_validator: DurableToolPreSubmitValidator | None = None,
        result_metadata_projector_factory: DurableToolResultMetadataProjectorFactory | None = None,
        read_context_store: ReadContextStore | None = None,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        if not isinstance(binding_provider, DurableToolBindingProvider):
            raise TypeError("binding_provider must implement DurableToolBindingProvider")
        if not isinstance(recorder, DurableExecutionAttemptRecorder):
            raise TypeError("recorder must implement DurableExecutionAttemptRecorder")
        if lease_keepalive_factory is not None and not isinstance(
            lease_keepalive_factory,
            StoreBackedDurableLeaseKeepaliveFactory,
        ):
            raise TypeError(
                "lease_keepalive_factory must be StoreBackedDurableLeaseKeepaliveFactory or None"
            )
        if pre_submit_validator is not None and not isinstance(
            pre_submit_validator,
            DurableToolPreSubmitValidator,
        ):
            raise TypeError(
                "pre_submit_validator must implement DurableToolPreSubmitValidator or None"
            )
        if result_metadata_projector_factory is not None and not isinstance(
            result_metadata_projector_factory,
            DurableToolResultMetadataProjectorFactory,
        ):
            raise TypeError(
                "result_metadata_projector_factory must implement "
                "DurableToolResultMetadataProjectorFactory or be None"
            )
        if not callable(clock):
            raise TypeError("clock must be callable")
        self._binding_provider = binding_provider
        self._recorder = recorder
        self._lease_keepalive_factory = lease_keepalive_factory
        self._pre_submit_validator = pre_submit_validator
        self._result_metadata_projector_factory = result_metadata_projector_factory
        self._clock = clock
        self._read_context_store = read_context_store
        self._pending_context: (
            tuple[DurableToolAttemptBinding, DurableToolExecutionResult] | None
        ) = None
        self._agent_run_id: AgentRunId | None = None
        self._last_checkpoint: CheckpointEnvelope | None = None

    @property
    def last_checkpoint(self) -> CheckpointEnvelope | None:
        return self._last_checkpoint

    def clear_tool_message(self) -> None:
        self._pending_context = None

    async def project_tool_message(
        self, result: ToolInvocationResult, *, remaining_prompt_bytes: int
    ) -> AgentMessage | None:
        pending = self._pending_context
        self.clear_tool_message()
        if self._read_context_store is None or str(result.tool_id) != "workspace.read":
            return None
        if pending is None or pending[1].result is not result:
            raise AgentStateConflictError()
        binding, executed = pending
        if is_checkout_read_unavailable(binding, result):
            return None  # No file content to project; the plain content-free answer is used.
        return await project_live_checkout_read(
            self._read_context_store,
            binding,
            executed,
            remaining_prompt_bytes=remaining_prompt_bytes,
            clock=self._clock,
        )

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
        self.clear_tool_message()
        if not isinstance(executor, BoundedAgentExecutor):
            raise TypeError("executor must be BoundedAgentExecutor")
        if not isinstance(adapter, ToolAdapter):
            raise TypeError("adapter must implement ToolAdapter")
        if not isinstance(invocation, ToolInvocationRequest):
            raise TypeError("invocation must be ToolInvocationRequest")
        if not isinstance(descriptor, ToolDescriptor):
            raise TypeError("descriptor must be ToolDescriptor")
        if not isinstance(context, SecurityContext):
            raise TypeError("context must be SecurityContext")
        if final_admission is not None and not callable(final_admission):
            raise TypeError("final_admission must be callable or None")
        if not isinstance(cancellation, AgentCancellationToken):
            raise TypeError("cancellation must be AgentCancellationToken")
        _require_timezone_aware(prepare_time, label="prepare_time")

        if self._agent_run_id is None:
            self._agent_run_id = invocation.run_id
        elif self._agent_run_id != invocation.run_id:
            raise AgentStateConflictError()

        binding = await self._binding_provider.bind(
            invocation,
            descriptor,
            now=prepare_time,
        )
        if not isinstance(binding, DurableToolAttemptBinding):
            raise TypeError("binding_provider must return DurableToolAttemptBinding")

        if binding.invocation is not invocation or binding.descriptor is not descriptor:
            raise AgentStateConflictError()

        keepalive = (
            None
            if self._lease_keepalive_factory is None
            else self._lease_keepalive_factory.create(binding.lease)
        )
        executed = await execute_durable_tool(
            binding,
            self._recorder,
            executor,
            adapter,
            context=context,
            final_admission=final_admission,
            timeout_seconds=timeout_seconds,
            cancellation_grace=cancellation_grace,
            cancellation=cancellation,
            prepare_time=prepare_time,
            lease_keepalive=keepalive,
            pre_submit_validator=self._pre_submit_validator,
            result_metadata_projector_factory=self._result_metadata_projector_factory,
            clock=self._clock,
        )
        self._last_checkpoint = executed.checkpoint
        if (
            self._read_context_store is not None
            and str(invocation.tool_id) == "workspace.read"
            and executed.result.status is ToolResultStatus.SUCCEEDED
        ):
            if not is_checkout_read_durable_binding(binding):
                raise AgentStateConflictError()
            self._pending_context = (binding, executed)
        return executed.result
