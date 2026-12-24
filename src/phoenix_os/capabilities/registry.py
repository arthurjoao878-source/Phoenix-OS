"""Secure, deterministic registry and invocation boundary for capabilities."""

from __future__ import annotations

import asyncio
import inspect
from collections.abc import Mapping
from dataclasses import dataclass
from uuid import UUID, uuid4

from phoenix_os._core_operation_drain import CoreAdmissionSealedError, CoreOperationDrain
from phoenix_os.capabilities.contracts import (
    CapabilityContext,
    CapabilityDescriptor,
    CapabilityInvocation,
    CapabilityProvider,
    CapabilityRegistration,
    CapabilityResult,
    ConfirmationPolicy,
    ConfirmationStatus,
    PermissionPolicy,
    PermissionStatus,
)
from phoenix_os.capabilities.errors import (
    CapabilityAlreadyRegisteredError,
    CapabilityConfirmationRequiredError,
    CapabilityDeadlineExceededError,
    CapabilityExecutionError,
    CapabilityNotFoundError,
    CapabilityPermissionDeniedError,
    CapabilityPolicyError,
    CapabilityRegistryClosedError,
)
from phoenix_os.capabilities.policies import (
    DescriptorConfirmationPolicy,
    RequiredPermissionsPolicy,
)
from phoenix_os.events import EventBus


@dataclass(slots=True)
class _RegisteredCapability:
    registration: CapabilityRegistration
    descriptor: CapabilityDescriptor
    provider: CapabilityProvider
    sequence: int


class CapabilityRegistry:
    """Own capability discovery, policy evaluation, execution, and observation."""

    def __init__(
        self,
        *,
        permission_policy: PermissionPolicy | None = None,
        confirmation_policy: ConfirmationPolicy | None = None,
        events: EventBus | None = None,
        source: str = "phoenix.capabilities",
    ) -> None:
        self._permission_policy = permission_policy or RequiredPermissionsPolicy()
        self._confirmation_policy = confirmation_policy or DescriptorConfirmationPolicy()
        self._events = events
        self._source = source
        self._by_name: dict[str, _RegisteredCapability] = {}
        self._by_id: dict[UUID, str] = {}
        self._sequence = 0
        self._closed = False
        self._closing = False
        self._invocations_sealed = False
        self._lock = asyncio.Lock()
        self._active_tasks: dict[asyncio.Task[object], int] = {}
        self._core_drain: CoreOperationDrain | None = None
        self._drained = asyncio.Event()
        self._drained.set()

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def closing(self) -> bool:
        return self._closing and not self._closed

    @property
    def invocations_sealed(self) -> bool:
        return self._invocations_sealed or (
            self._core_drain is not None and self._core_drain.sealed
        )

    def _require_drain_bindable(self) -> None:
        if (
            self._core_drain is not None
            or self._active_tasks
            or self._invocations_sealed
            or self._closing
            or self._closed
        ):
            raise RuntimeError("core resource is not available for runtime ownership")

    def _bind_core_drain(self, drain: CoreOperationDrain) -> None:
        self._require_drain_bindable()
        self._core_drain = drain

    def active_in_current_task(self) -> bool:
        return asyncio.current_task() in self._active_tasks

    def _begin_operation(self) -> asyncio.Task[object]:
        self._ensure_open()
        if self._invocations_sealed:
            raise CapabilityRegistryClosedError("capability invocation admission is sealed")
        task = asyncio.current_task()
        if task is None:
            raise RuntimeError("operation requires an asyncio task")
        if self._core_drain is not None:
            try:
                self._core_drain.begin(event=False)
            except CoreAdmissionSealedError as exc:
                raise CapabilityRegistryClosedError("runtime core admission is sealed") from exc
        self._active_tasks[task] = self._active_tasks.get(task, 0) + 1
        self._drained.clear()
        return task

    def _finish_operation(self, task: asyncio.Task[object]) -> None:
        # No await: cancellation cannot interrupt accounting.
        depth = self._active_tasks[task]
        if depth == 1:
            del self._active_tasks[task]
        else:
            self._active_tasks[task] = depth - 1
        if not self._active_tasks:
            self._drained.set()
        if self._core_drain is not None:
            self._core_drain.finish(task)

    async def register(
        self,
        descriptor: CapabilityDescriptor,
        provider: CapabilityProvider,
    ) -> CapabilityRegistration:
        self._ensure_open()
        if not callable(provider):
            raise TypeError("provider must be callable")

        async with self._lock:
            self._ensure_open()
            if descriptor.name in self._by_name:
                raise CapabilityAlreadyRegisteredError(
                    f"capability already registered: {descriptor.name}"
                )
            registration = CapabilityRegistration(id=uuid4(), name=descriptor.name)
            registered = _RegisteredCapability(
                registration=registration,
                descriptor=descriptor,
                provider=provider,
                sequence=self._sequence,
            )
            self._sequence += 1
            self._by_name[descriptor.name] = registered
            self._by_id[registration.id] = descriptor.name
            return registration

    async def unregister(self, registration: CapabilityRegistration) -> bool:
        self._ensure_open()
        async with self._lock:
            self._ensure_open()
            name = self._by_id.get(registration.id)
            if name is None or name != registration.name:
                return False
            current = self._by_name.get(name)
            if current is None or current.registration != registration:
                return False
            del self._by_id[registration.id]
            del self._by_name[name]
            return True

    async def describe(self, name: str) -> CapabilityDescriptor:
        return (await self._resolve(name)).descriptor

    async def list_descriptors(self) -> tuple[CapabilityDescriptor, ...]:
        self._ensure_open()
        async with self._lock:
            self._ensure_open()
            registered = sorted(self._by_name.values(), key=lambda item: item.sequence)
            return tuple(item.descriptor for item in registered)

    async def invoke(
        self,
        name: str,
        arguments: Mapping[str, object] | None = None,
        *,
        context: CapabilityContext | None = None,
        deadline: float | None = None,
    ) -> CapabilityResult:
        self._ensure_open()
        if deadline is not None and deadline <= 0:
            raise ValueError("deadline must be greater than zero")

        if self._invocations_sealed:
            raise CapabilityRegistryClosedError("capability invocation admission is sealed")
        registered = await self._resolve(name)
        owner = self._begin_operation()
        try:
            invocation = CapabilityInvocation(
                capability=registered.descriptor.name,
                arguments={} if arguments is None else arguments,
                context=CapabilityContext() if context is None else context,
            )
            await self._emit("capability.invocation.received", invocation)

            try:
                permission = await self._permission_policy.decide(
                    invocation,
                    registered.descriptor,
                )
            except asyncio.CancelledError:
                await self._emit("capability.invocation.cancelled", invocation)
                raise
            except Exception as exception:
                await self._emit_failure(invocation, CapabilityPolicyError.code)
                raise CapabilityPolicyError("permission policy evaluation failed") from exception

            if permission.status is PermissionStatus.DENY:
                await self._emit(
                    "capability.permission.denied",
                    invocation,
                    {"reason": permission.reason},
                )
                raise CapabilityPermissionDeniedError(
                    permission.reason or "capability permission denied"
                )
            await self._emit("capability.permission.allowed", invocation)

            try:
                confirmation = await self._confirmation_policy.decide(
                    invocation,
                    registered.descriptor,
                )
            except asyncio.CancelledError:
                await self._emit("capability.invocation.cancelled", invocation)
                raise
            except Exception as exception:
                await self._emit_failure(invocation, CapabilityPolicyError.code)
                raise CapabilityPolicyError("confirmation policy evaluation failed") from exception

            if (
                confirmation.status is ConfirmationStatus.REQUIRED
                and not invocation.context.confirmed
            ):
                await self._emit(
                    "capability.confirmation.required",
                    invocation,
                    {"reason": confirmation.reason},
                )
                raise CapabilityConfirmationRequiredError(
                    confirmation.reason or "explicit capability confirmation required"
                )

            effective_timeout = (
                deadline if deadline is not None else registered.descriptor.default_timeout
            )
            await self._emit("capability.invocation.started", invocation)

            try:
                output = await self._execute(
                    registered.provider,
                    invocation,
                    effective_timeout,
                )
            except asyncio.CancelledError:
                await self._emit("capability.invocation.cancelled", invocation)
                raise
            except TimeoutError as exception:
                await self._emit_failure(invocation, CapabilityDeadlineExceededError.code)
                raise CapabilityDeadlineExceededError(
                    "capability execution deadline exceeded"
                ) from exception
            except Exception as exception:
                await self._emit_failure(invocation, CapabilityExecutionError.code)
                raise CapabilityExecutionError("capability execution failed") from exception

            result = CapabilityResult(invocation_id=invocation.id, output=output)
            await self._emit(
                "capability.invocation.completed",
                invocation,
                {"output_keys": tuple(sorted(output))},
            )
            return result
        finally:
            self._finish_operation(owner)

    async def quiesce_invocations(self) -> None:
        if self._core_drain is not None and not self._core_drain.lifecycle_owned_by_current_task():
            raise CapabilityRegistryClosedError("runtime owns core resource shutdown")
        # Keep registration cleanup available to component stop hooks.
        if self.active_in_current_task() or (
            self._core_drain is not None and self._core_drain.active_in_current_task()
        ):
            raise CapabilityRegistryClosedError(
                "cannot drain capability registry from an active invocation"
            )
        async with self._lock:
            self._invocations_sealed = True
        await self._drained.wait()

    async def close(self) -> None:
        if self._closed:
            return
        if self._core_drain is not None and not self._core_drain.lifecycle_owned_by_current_task():
            raise CapabilityRegistryClosedError("runtime owns core resource shutdown")
        # Reject reentrant close rather than awaiting this task's own work.
        if self.active_in_current_task() or (
            self._core_drain is not None and self._core_drain.active_in_current_task()
        ):
            raise CapabilityRegistryClosedError(
                "cannot close capability registry from an active operation"
            )
        async with self._lock:
            if self._closed:
                return
            self._closing = True
            self._invocations_sealed = True
        # Cancellation leaves admission sealed; another caller can retry.
        await self._drained.wait()
        async with self._lock:
            if self._closed:
                return
            self._by_name.clear()
            self._by_id.clear()
            self._closed = True

    async def _resolve(self, name: str) -> _RegisteredCapability:
        self._ensure_open()
        normalized = name.strip()
        if not normalized:
            raise ValueError("capability name must not be blank")
        async with self._lock:
            self._ensure_open()
            try:
                return self._by_name[normalized]
            except KeyError as exception:
                raise CapabilityNotFoundError(f"capability not found: {normalized}") from exception

    async def _execute(
        self,
        provider: CapabilityProvider,
        invocation: CapabilityInvocation,
        deadline: float | None,
    ) -> Mapping[str, object]:
        async def run() -> Mapping[str, object]:
            output = provider(invocation)
            if inspect.isawaitable(output):
                output = await output
            if not isinstance(output, Mapping):
                raise TypeError("capability provider must return a mapping")
            return output

        if deadline is None:
            return await run()
        async with asyncio.timeout(deadline):
            return await run()

    async def _emit_failure(self, invocation: CapabilityInvocation, code: str) -> None:
        await self._emit(
            "capability.invocation.failed",
            invocation,
            {"code": code},
        )

    async def _emit(
        self,
        name: str,
        invocation: CapabilityInvocation,
        extra: Mapping[str, object] | None = None,
    ) -> None:
        if self._events is None:
            return
        payload: dict[str, object] = {
            "invocation_id": str(invocation.id),
            "capability": invocation.capability,
            "principal": invocation.context.principal,
        }
        if invocation.context.request_id is not None:
            payload["request_id"] = str(invocation.context.request_id)
        if extra is not None:
            payload.update(extra)
        await self._events.emit(
            name,
            source=self._source,
            payload=payload,
            correlation_id=invocation.context.correlation_id,
            causation_id=invocation.context.request_id,
        )

    def _ensure_open(self) -> None:
        if self._closing or self._closed:
            raise CapabilityRegistryClosedError("capability registry is closing or closed")
