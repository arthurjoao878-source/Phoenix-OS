"""Deterministic composition and lifecycle ownership for Phoenix OS."""

from __future__ import annotations

import asyncio
import math
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from types import TracebackType

from phoenix_os._core_operation_drain import CoreOperationDrain
from phoenix_os.capabilities import CapabilityRegistry
from phoenix_os.events import EventBus
from phoenix_os.kernel import Kernel, Request, Response
from phoenix_os.runtime.contracts import (
    ComponentFailure,
    ComponentSpec,
    ConstructionResourceOwner,
    PartialStartupOwner,
    RuntimeContext,
    RuntimePhase,
    RuntimeSnapshot,
    RuntimeState,
    ServiceDrainOwner,
    WorkerDrainComponent,
)
from phoenix_os.runtime.errors import (
    RuntimeDeadlineExceededError,
    RuntimeNotRunningError,
    RuntimeServiceNotFoundError,
    RuntimeStartError,
    RuntimeStateError,
    RuntimeStopError,
    ShutdownUnconfirmedError,
)

_RESERVED_SERVICES = frozenset({"kernel", "events", "capabilities", "runtime"})


class PhoenixRuntime:
    """Compose core services and own a deterministic, one-shot lifecycle."""

    def __init__(
        self,
        *,
        kernel: Kernel,
        events: EventBus,
        capabilities: CapabilityRegistry,
        components: Iterable[ComponentSpec] = (),
        services: Mapping[str, object] | None = None,
        metadata: Mapping[str, str] | None = None,
        source: str = "phoenix.runtime",
    ) -> None:
        normalized_source = source.strip()
        if not normalized_source:
            raise ValueError("source must not be blank")

        component_specs = tuple(components)
        component_names = [spec.name for spec in component_specs]
        if len(component_names) != len(set(component_names)):
            raise ValueError("component names must be unique")

        custom_services = {} if services is None else dict(services)
        conflicting = _RESERVED_SERVICES.intersection(name.strip() for name in custom_services)
        if conflicting:
            names = ", ".join(sorted(conflicting))
            raise ValueError(f"reserved service names cannot be replaced: {names}")

        composed_services: dict[str, object] = {
            "kernel": kernel,
            "events": events,
            "capabilities": capabilities,
        }
        composed_services.update(custom_services)
        self._context = RuntimeContext(
            services=composed_services,
            metadata={} if metadata is None else metadata,
        )
        # Expose the runtime itself without weakening the frozen context mapping.
        runtime_services = dict(self._context.services)
        runtime_services["runtime"] = self
        self._context = RuntimeContext(
            services=runtime_services,
            metadata=self._context.metadata,
            id=self._context.id,
            created_at=self._context.created_at,
        )

        events._require_drain_bindable()
        capabilities._require_drain_bindable()
        drains = tuple(
            drain
            for spec in component_specs
            if isinstance(spec.component, ServiceDrainOwner)
            for drain in spec.component.owned_operation_drains()
        )
        if len(set(drains)) != len(drains):
            raise RuntimeStateError("duplicate runtime service ownership")
        for drain in drains:
            drain.require_bindable()
        self._core_drain = CoreOperationDrain()
        for drain in drains:
            drain.bind(self._core_drain)
        events._bind_core_drain(self._core_drain)
        capabilities._bind_core_drain(self._core_drain)
        self._kernel = kernel
        self._events = events
        self._capabilities = capabilities
        self._components = component_specs
        self._active: list[ComponentSpec] = []
        self._source = normalized_source
        self._state = RuntimeState.CREATED
        self._started_at: datetime | None = None
        self._stopped_at: datetime | None = None
        self._in_flight = 0
        self._request_tasks: dict[asyncio.Task[object], int] = {}
        self._transition_owner: asyncio.Task[object] | None = None
        self._current_component = "runtime"
        self._transition_lock = asyncio.Lock()
        self._activity = asyncio.Condition()

    @property
    def state(self) -> RuntimeState:
        return self._state

    @property
    def context(self) -> RuntimeContext:
        return self._context

    @property
    def services(self) -> Mapping[str, object]:
        return self._context.services

    def service(self, name: str) -> object:
        normalized = name.strip()
        if not normalized:
            raise ValueError("service name must not be blank")
        try:
            return self._context.services[normalized]
        except KeyError as exception:
            message = f"runtime service not found: {normalized}"
            raise RuntimeServiceNotFoundError(message) from exception

    async def snapshot(self) -> RuntimeSnapshot:
        async with self._activity:
            return RuntimeSnapshot(
                runtime_id=self._context.id,
                state=self._state,
                components=tuple(spec.name for spec in self._components),
                active_components=tuple(spec.name for spec in self._active),
                in_flight_requests=self._in_flight,
                created_at=self._context.created_at,
                started_at=self._started_at,
                stopped_at=self._stopped_at,
            )

    async def start(self, *, deadline: float | None = None, rollback_deadline: float = 5.0) -> None:
        self._validate_deadline(deadline)
        if (
            isinstance(rollback_deadline, bool)
            or not math.isfinite(rollback_deadline)
            or rollback_deadline <= 0
        ):
            raise ValueError("rollback deadline must be finite and positive")
        caller = asyncio.current_task()
        if (
            caller is self._transition_owner
            or caller in self._request_tasks
            or self._core_drain.has_active_lineage()
            or self._events.active_in_current_task()
            or self._capabilities.active_in_current_task()
        ):
            raise RuntimeStateError("cannot start runtime from an active owned operation")
        async with self._transition_lock:
            self._transition_owner = caller
            try:
                with self._core_drain.lineage_scope():
                    if self._state is RuntimeState.RUNNING:
                        return
                    if self._state is not RuntimeState.CREATED:
                        raise RuntimeStateError(
                            f"cannot start runtime from state {self._state.value}"
                        )

                    await self._set_state(RuntimeState.STARTING)
                    self._started_at = datetime.now(UTC)
                    self._current_component = "runtime"

                    try:
                        async with asyncio.timeout(deadline) as budget:
                            await self._emit("runtime.starting")
                            self._check_transition_budget(budget)
                            await self._start_components(budget)
                            self._current_component = "runtime"
                            await self._emit(
                                "runtime.started", {"startup_confirmation_pending": True}
                            )
                            self._check_transition_budget(budget)
                            async with self._activity:
                                self._check_transition_budget(budget)
                                self._state = RuntimeState.RUNNING
                                self._activity.notify_all()
                    except asyncio.CancelledError:
                        await self._set_state(RuntimeState.FAILED)
                        rollback_failures = await self._bounded_rollback(rollback_deadline)
                        await self._notify_stop_failure(
                            "runtime.start.cancelled",
                            {"rollback_failures": len(rollback_failures)},
                            None,
                        )
                        raise
                    except TimeoutError as exception:
                        await self._set_state(RuntimeState.FAILED)
                        rollback_failures = await self._bounded_rollback(rollback_deadline)
                        await self._notify_stop_failure(
                            "runtime.start.failed",
                            {
                                "code": "deadline_exceeded",
                                "component": self._current_component,
                                "rollback_failures": len(rollback_failures),
                            },
                            None,
                        )
                        raise RuntimeDeadlineExceededError(
                            RuntimePhase.START,
                            rollback_failures,
                        ) from exception
                    except Exception as exception:
                        failure = ComponentFailure(
                            self._current_component, RuntimePhase.START, exception
                        )
                        await self._set_state(RuntimeState.FAILED)
                        rollback_failures = await self._bounded_rollback(rollback_deadline)
                        await self._notify_stop_failure(
                            "runtime.start.failed",
                            {
                                "code": "component_failure",
                                "component": self._current_component,
                                "rollback_failures": len(rollback_failures),
                            },
                            None,
                        )
                        raise RuntimeStartError(failure, rollback_failures) from exception

            finally:
                self._transition_owner = None

    async def stop(self, *, deadline: float | None = None) -> None:
        self._validate_deadline(deadline)
        caller = asyncio.current_task()
        if (
            caller is self._transition_owner
            or caller in self._request_tasks
            or self._core_drain.has_active_lineage()
            or self._events.active_in_current_task()
            or self._capabilities.active_in_current_task()
        ):
            raise RuntimeStateError("cannot stop runtime from an active owned operation")
        loop = asyncio.get_running_loop()
        deadline_at = None if deadline is None else loop.time() + deadline
        try:
            async with asyncio.timeout_at(deadline_at):
                await self._transition_lock.acquire()
        except TimeoutError as exception:
            # A waiting caller does not own the running transition.
            raise RuntimeDeadlineExceededError(RuntimePhase.STOP) from exception
        self._transition_owner = caller
        try:
            with self._core_drain.lineage_scope():
                if self._state is RuntimeState.STOPPED:
                    return
                if self._state not in {
                    RuntimeState.CREATED,
                    RuntimeState.RUNNING,
                    RuntimeState.FAILED,
                }:
                    raise RuntimeStateError(f"cannot stop runtime from state {self._state.value}")

                self._core_drain.begin_lifecycle()
                try:
                    try:
                        async with asyncio.timeout_at(deadline_at) as budget:
                            failures = await self._shutdown(budget)
                    except asyncio.CancelledError:
                        await self._set_state(RuntimeState.FAILED)
                        await self._notify_stop_failure("runtime.stop.cancelled", {}, deadline_at)
                        raise
                    except TimeoutError as exception:
                        await self._set_state(RuntimeState.FAILED)
                        # The timeout context can fire within the loop clock resolution.
                        # Once it has fired, do not start another deadline-bound callback.
                        if deadline_at is None:
                            await self._notify_stop_failure(
                                "runtime.stop.failed", {"code": "deadline_exceeded"}, None
                            )
                        raise RuntimeDeadlineExceededError(RuntimePhase.STOP) from exception
                    except Exception as exception:
                        failures = (ComponentFailure("runtime", RuntimePhase.STOP, exception),)

                    if failures:
                        await self._set_state(RuntimeState.FAILED)
                        await self._notify_stop_failure(
                            "runtime.stop.failed",
                            {"code": "component_failure", "failures": len(failures)},
                            deadline_at,
                        )
                        raise RuntimeStopError(failures)
                finally:
                    self._core_drain.end_lifecycle()
        finally:
            self._transition_owner = None
            self._transition_lock.release()

    async def _notify_stop_failure(
        self, name: str, extra: Mapping[str, object], deadline_at: float | None
    ) -> None:
        # Diagnostics must not replace the primary failure or hold the
        # shutdown transition indefinitely. No detached task is created.
        if self._events.closed or self._events.closing:
            return
        now = asyncio.get_running_loop().time()
        until = now + 1.0 if deadline_at is None else min(now + 1.0, deadline_at)
        if until <= now:
            return
        owned = self._core_drain.lifecycle_owned_by_current_task()
        if not owned:
            self._core_drain.begin_lifecycle()
        try:
            async with asyncio.timeout_at(until):
                await self._emit(name, extra)
        except Exception:
            # Best effort only: the runtime is already FAILED.
            return
        finally:
            if not owned:
                self._core_drain.end_lifecycle()

    async def _shutdown(self, budget: asyncio.Timeout) -> tuple[ComponentFailure, ...]:
        await self._set_state(RuntimeState.STOPPING)
        workers, failures = self._seal_worker_and_core_admission()
        self._check_transition_budget(budget)
        if failures:
            return failures
        if not self._events.closed and not self._events.closing:
            await self._emit("runtime.stopping")
        self._check_transition_budget(budget)
        failures = await self._stop_operation(workers, budget)
        self._check_transition_budget(budget)
        if failures:
            return failures

        component = "capabilities"
        try:
            if not self._capabilities.closed:
                await self._capabilities.close()
            self._check_transition_budget(budget)
            if not self._capabilities.closed:
                raise ShutdownUnconfirmedError("capability registry is still open")
            component = "events"
            if not self._events.closed:
                # Preserve the legacy notification name. The runtime is still
                # STOPPING until the bus itself confirms closure.
                if not self._events.closing:
                    await self._emit("runtime.stopped", {"core_closure_pending": True})
                self._check_transition_budget(budget)
                await self._events.close()
            self._check_transition_budget(budget)
            if not self._events.closed:
                raise ShutdownUnconfirmedError("event bus is still open")
        except asyncio.CancelledError:
            raise
        except TimeoutError:
            raise
        except Exception as exception:
            return (ComponentFailure(component, RuntimePhase.STOP, exception),)
        async with self._activity:
            self._check_transition_budget(budget)
            self._stopped_at = datetime.now(UTC)
            self._state = RuntimeState.STOPPED
            self._activity.notify_all()
        return ()

    async def close(self, *, deadline: float | None = None) -> None:
        await self.stop(deadline=deadline)

    async def handle(self, request: Request, *, deadline: float | None = None) -> Response:
        caller = asyncio.current_task()
        if caller is None:
            raise RuntimeStateError("request requires an asyncio task")
        async with self._activity:
            if self._state is not RuntimeState.RUNNING:
                raise RuntimeNotRunningError(
                    f"runtime is not accepting requests in state {self._state.value}"
                )
            owner = self._core_drain.begin(event=False)
            self._in_flight += 1
            self._request_tasks[caller] = self._request_tasks.get(caller, 0) + 1

        try:
            return await self._kernel.handle(request, deadline=deadline)
        finally:
            self._core_drain.finish(owner)
            async with self._activity:
                self._in_flight -= 1
                depth = self._request_tasks[caller]
                if depth == 1:
                    del self._request_tasks[caller]
                else:
                    self._request_tasks[caller] = depth - 1
                self._activity.notify_all()

    async def __aenter__(self) -> PhoenixRuntime:
        try:
            await self.start()
        except BaseException:
            try:
                await self.stop()
            except BaseException:
                pass
            raise
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        del exc_type, exc, traceback
        await self.stop()

    async def _start_components(self, budget: asyncio.Timeout) -> None:
        for spec in self._components:
            self._current_component = spec.name
            self._check_transition_budget(budget)
            await self._start_component(spec, budget)

    async def _start_component(self, spec: ComponentSpec, budget: asyncio.Timeout) -> None:
        await self._emit(
            "runtime.component.starting",
            {"component": spec.name, "phase": RuntimePhase.START.value},
        )
        self._check_transition_budget(budget)
        try:
            await spec.component.start(self._context)
        except BaseException:
            if (
                isinstance(spec.component, PartialStartupOwner)
                and spec.component.startup_cleanup_pending
            ):
                self._active.append(spec)
            raise
        self._active.append(spec)
        self._check_transition_budget(budget)
        await self._emit(
            "runtime.component.started",
            {"component": spec.name, "phase": RuntimePhase.START.value},
        )
        self._check_transition_budget(budget)

    def _retain_construction_owners(self) -> None:
        # Include opt-in owners whose resources exist even before start.
        # Rebuild in composition order so reverse teardown preserves dependencies.
        self._active = [
            spec
            for spec in self._components
            if spec in self._active
            or (
                isinstance(spec.component, ConstructionResourceOwner)
                and spec.component.construction_cleanup_pending
            )
        ]

    def _seal_worker_and_core_admission(
        self,
    ) -> tuple[list[tuple[str, WorkerDrainComponent]], tuple[ComponentFailure, ...]]:
        self._retain_construction_owners()
        workers: list[tuple[str, WorkerDrainComponent]] = []
        # Seal all opt-in worker admissions before awaiting any of them.
        # Then seal shared root admission; tracked ticks retain continuations.
        for spec in reversed(self._active):
            if isinstance(spec.component, WorkerDrainComponent):
                workers.append((spec.name, spec.component))
        failures: list[ComponentFailure] = []
        for name, worker in workers:
            try:
                worker.request_worker_drain()
            except Exception as exc:
                failures.append(ComponentFailure(name, RuntimePhase.DRAIN, exc))
        self._core_drain.seal()
        return workers, tuple(failures)

    async def _wait_workers_drained(
        self, workers: list[tuple[str, WorkerDrainComponent]], budget: asyncio.Timeout
    ) -> tuple[ComponentFailure, ...]:
        for name, worker in workers:
            self._check_transition_budget(budget)
            try:
                await worker.wait_worker_drained()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                return (ComponentFailure(name, RuntimePhase.DRAIN, exc),)
            self._check_transition_budget(budget)
        return ()

    async def _bounded_rollback(self, deadline: float) -> tuple[ComponentFailure, ...]:
        # Separate cooperative cleanup budget; no detached cleanup task.
        budget = asyncio.timeout(deadline)
        try:
            async with budget:
                failures = await self._rollback(budget=budget)
        except TimeoutError:
            if not self._budget_exhausted(budget):
                raise
            return (
                ComponentFailure(
                    "runtime",
                    RuntimePhase.ROLLBACK,
                    ShutdownUnconfirmedError("startup rollback deadline exceeded"),
                ),
            )
        if self._budget_exhausted(budget):
            return (
                *failures,
                ComponentFailure(
                    "runtime",
                    RuntimePhase.ROLLBACK,
                    ShutdownUnconfirmedError("startup rollback deadline exceeded"),
                ),
            )
        return failures

    async def _rollback(self, *, budget: asyncio.Timeout) -> tuple[ComponentFailure, ...]:
        self._core_drain.begin_lifecycle()
        try:
            workers, pending = self._seal_worker_and_core_admission()
            if pending:
                return pending
            pending = await self._wait_workers_drained(workers, budget)
            if pending or self._budget_exhausted(budget):
                return pending
            await self._core_drain.seal_and_drain()
            if self._budget_exhausted(budget):
                return ()
            await self._capabilities.quiesce_invocations()
            failures: list[ComponentFailure] = []
            for spec in tuple(reversed(self._active)):
                if self._budget_exhausted(budget):
                    break
                await self._emit(
                    "runtime.component.stopping",
                    {"component": spec.name, "phase": RuntimePhase.ROLLBACK.value},
                )
                if self._budget_exhausted(budget):
                    break
                try:
                    await spec.component.stop(self._context)
                except asyncio.CancelledError:
                    raise
                except Exception as exception:
                    failures.append(ComponentFailure(spec.name, RuntimePhase.ROLLBACK, exception))
                    if isinstance(exception, ShutdownUnconfirmedError):
                        break
                else:
                    self._active.remove(spec)
                    if self._budget_exhausted(budget):
                        break
                    await self._emit(
                        "runtime.component.stopped",
                        {"component": spec.name, "phase": RuntimePhase.ROLLBACK.value},
                    )
            return tuple(failures)
        finally:
            self._core_drain.end_lifecycle()

    async def _stop_operation(
        self, workers: list[tuple[str, WorkerDrainComponent]], budget: asyncio.Timeout
    ) -> tuple[ComponentFailure, ...]:
        await self._wait_for_requests()
        self._check_transition_budget(budget)
        pending = await self._wait_workers_drained(workers, budget)
        self._check_transition_budget(budget)
        if pending:
            return pending
        failures: list[ComponentFailure] = []
        await self._core_drain.seal_and_drain()
        self._check_transition_budget(budget)
        await self._capabilities.quiesce_invocations()
        self._check_transition_budget(budget)
        for spec in tuple(reversed(self._active)):
            self._check_transition_budget(budget)
            await self._emit(
                "runtime.component.stopping",
                {"component": spec.name, "phase": RuntimePhase.STOP.value},
            )
            self._check_transition_budget(budget)
            try:
                await spec.component.stop(self._context)
            except asyncio.CancelledError:
                raise
            except Exception as exception:
                failures.append(ComponentFailure(spec.name, RuntimePhase.STOP, exception))
                if isinstance(exception, ShutdownUnconfirmedError):
                    break
            else:
                self._active.remove(spec)
                self._check_transition_budget(budget)
                await self._emit(
                    "runtime.component.stopped",
                    {"component": spec.name, "phase": RuntimePhase.STOP.value},
                )
            self._check_transition_budget(budget)
        return tuple(failures)

    async def _wait_for_requests(self) -> None:
        async with self._activity:
            while self._in_flight:
                await self._activity.wait()

    async def _set_state(self, state: RuntimeState) -> None:
        async with self._activity:
            self._state = state
            self._activity.notify_all()

    async def _emit(
        self,
        name: str,
        extra: Mapping[str, object] | None = None,
    ) -> None:
        payload: dict[str, object] = {
            "runtime_id": str(self._context.id),
            "state": self._state.value,
        }
        if extra is not None:
            payload.update(extra)
        await self._events.emit(
            name,
            source=self._source,
            payload=payload,
            correlation_id=str(self._context.id),
            causation_id=self._context.id,
        )

    @staticmethod
    def _budget_exhausted(budget: asyncio.Timeout) -> bool:
        when = budget.when()
        return budget.expired() or (when is not None and asyncio.get_running_loop().time() >= when)

    def _check_transition_budget(self, budget: asyncio.Timeout) -> None:
        if self._budget_exhausted(budget):
            raise TimeoutError("lifecycle deadline exceeded")

    @staticmethod
    def _validate_deadline(deadline: float | None) -> None:
        if deadline is not None and (
            isinstance(deadline, bool) or not math.isfinite(deadline) or deadline <= 0
        ):
            raise ValueError("deadline must be finite and greater than zero")
