"""Phoenix Runtime ownership for durable signed webhooks."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum

from phoenix_os._service_operation_drain import ServiceOperationDrain, SubsystemServiceDrain
from phoenix_os.audit import AuditLedger
from phoenix_os.events import EventBus
from phoenix_os.observability import ObservabilityHub
from phoenix_os.policy import PrincipalType, SecurityContext
from phoenix_os.runtime.errors import ShutdownUnconfirmedError
from phoenix_os.secrets import SecretsManager
from phoenix_os.webhooks.contracts import (
    WebhookDeliveryRepository,
    WebhookEgressPolicy,
    WebhookPayloadSerializer,
    WebhookSubscriptionRepository,
)
from phoenix_os.webhooks.dispatcher import (
    WebhookDispatchBatch,
    WebhookDispatcher,
    WebhookDispatcherConfig,
)
from phoenix_os.webhooks.manager import WebhookManager
from phoenix_os.webhooks.recovery import (
    DEFAULT_WEBHOOK_RECOVERY_BATCH_SIZE,
    MAX_WEBHOOK_RECOVERY_BATCH_SIZE,
    WebhookDeliveryRecovery,
)
from phoenix_os.webhooks.registry import WebhookEventRegistry
from phoenix_os.webhooks.scheduling import (
    WebhookDeliveryScheduler,
    WebhookEventAdapter,
)
from phoenix_os.webhooks.signing import WebhookSigner
from phoenix_os.webhooks.transport import (
    WebhookTransport,
    WebhookTransportConfig,
)

DEFAULT_WEBHOOK_DISPATCH_POLL_INTERVAL = 1.0


class WebhookRuntimeState(StrEnum):
    """One-shot lifecycle state for Runtime-owned webhook resources."""

    CREATED = "created"
    STARTING = "starting"
    RUNNING = "running"
    STOPPING = "stopping"
    STOPPED = "stopped"
    FAILED = "failed"


class WebhookRuntimeStateError(RuntimeError):
    """Raised for invalid webhook runtime lifecycle transitions."""


@dataclass(frozen=True, slots=True)
class WebhookDispatcherWorkerSnapshot:
    """Safe bounded dispatcher-worker counters."""

    state: WebhookRuntimeState
    ticks: int
    considered: int
    failures: int
    last_error: str | None = None

    def __post_init__(self) -> None:
        counters = (
            self.ticks,
            self.considered,
            self.failures,
        )
        if any(value < 0 for value in counters):
            raise ValueError("webhook dispatcher worker counters cannot be negative")
        error = None if self.last_error is None else self.last_error.strip() or None
        object.__setattr__(self, "state", WebhookRuntimeState(self.state))
        object.__setattr__(self, "last_error", error)


class WebhookDispatcherWorker:
    """Run bounded due-delivery scans under the Phoenix Runtime lifecycle."""

    def __init__(
        self,
        dispatcher: WebhookDispatcher,
        *,
        poll_interval: float = DEFAULT_WEBHOOK_DISPATCH_POLL_INTERVAL,
    ) -> None:
        if not isinstance(dispatcher, WebhookDispatcher):
            raise TypeError("webhook dispatcher worker requires a WebhookDispatcher")
        if poll_interval <= 0:
            raise ValueError("webhook dispatch poll interval must be positive")
        self._dispatcher = dispatcher
        self._poll_interval = poll_interval
        self._state = WebhookRuntimeState.CREATED
        self._ticks = 0
        self._considered = 0
        self._failures = 0
        self._last_error: str | None = None
        self._task: asyncio.Task[None] | None = None
        self._stop_requested = asyncio.Event()
        self._state_lock = asyncio.Lock()
        self._tick_lock = asyncio.Lock()
        self._tick_operations = ServiceOperationDrain(WebhookRuntimeStateError)
        self._stop_lock = asyncio.Lock()
        self._tick_owner: asyncio.Task[object] | None = None

    @property
    def state(self) -> WebhookRuntimeState:
        return self._state

    async def start(self, context: object = None) -> None:
        del context
        async with self._state_lock:
            if self._state is not WebhookRuntimeState.CREATED:
                raise WebhookRuntimeStateError(
                    f"cannot start webhook dispatcher worker from {self._state.value}"
                )
            if self._dispatcher.closed:
                raise WebhookRuntimeStateError("webhook dispatcher is already closed")
            self._state = WebhookRuntimeState.RUNNING
            self._task = asyncio.create_task(
                self._run_loop(),
                name="phoenix-webhook-dispatcher",
            )

    def owned_operation_drains(self) -> tuple[ServiceOperationDrain, ...]:
        return (self._tick_operations,)

    def request_worker_drain(self) -> None:
        """Seal tick admission without closing dependencies."""
        if self.state is WebhookRuntimeState.STOPPED:
            return
        self._tick_operations.require_shutdown_owner()
        caller = asyncio.current_task()
        if caller is self._task or caller is self._tick_owner:
            raise WebhookRuntimeStateError("cannot drain worker from an owned operation")
        if self._state is WebhookRuntimeState.STOPPED:
            return
        self._state = WebhookRuntimeState.STOPPING
        self._stop_requested.set()

    async def wait_worker_drained(self) -> None:
        """Wait for the owned loop and admitted tick, preserving both on cancellation."""
        if self.state is WebhookRuntimeState.STOPPED:
            return
        self._tick_operations.require_shutdown_owner()
        caller = asyncio.current_task()
        if caller is self._task or caller is self._tick_owner:
            raise WebhookRuntimeStateError("cannot wait for own worker drain")
        if self._state is WebhookRuntimeState.STOPPED:
            return
        if self._state is not WebhookRuntimeState.STOPPING:
            raise WebhookRuntimeStateError("worker drain must be requested first")
        task = self._task
        if task is not None:
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError as exc:
                if task.cancelled():
                    raise ShutdownUnconfirmedError(
                        "worker loop cancelled without drain confirmation"
                    ) from exc
                raise
            except Exception as exc:
                raise ShutdownUnconfirmedError(
                    "worker loop failed before drain confirmation"
                ) from exc
        async with self._tick_lock:
            pass

    async def stop(self, context: object = None) -> None:
        del context
        if self.state is WebhookRuntimeState.STOPPED:
            return
        self._tick_operations.require_shutdown_owner()
        caller = asyncio.current_task()
        if caller is self._task or caller is self._tick_owner:
            raise WebhookRuntimeStateError("cannot stop worker from an owned operation")
        async with self._stop_lock:
            async with self._state_lock:
                if self._state is WebhookRuntimeState.STOPPED:
                    return
                self._state = WebhookRuntimeState.STOPPING
                self._stop_requested.set()
                task = self._task
            if task is not None:
                try:
                    await asyncio.shield(task)
                except asyncio.CancelledError as exc:
                    if task.cancelled():
                        raise ShutdownUnconfirmedError(
                            "worker loop cancelled without drain confirmation"
                        ) from exc
                    raise
                except Exception as exc:
                    raise ShutdownUnconfirmedError(
                        "worker loop failed before drain confirmation"
                    ) from exc
            async with self._tick_lock:
                async with self._state_lock:
                    self._task = None
                    self._state = WebhookRuntimeState.STOPPED

    async def run_once(self) -> WebhookDispatchBatch:
        if self._state is not WebhookRuntimeState.RUNNING:
            raise WebhookRuntimeStateError(
                f"cannot run webhook dispatcher from {self._state.value}"
            )
        async with self._tick_lock:
            if self._state is not WebhookRuntimeState.RUNNING:
                if asyncio.current_task() is self._task and self._stop_requested.is_set():
                    return WebhookDispatchBatch(())
                raise WebhookRuntimeStateError("worker tick admission sealed")
            with self._tick_operations.operation():
                self._tick_owner = asyncio.current_task()
                try:
                    self._ticks += 1
                    try:
                        batch = await self._dispatcher.dispatch_due()
                    except asyncio.CancelledError:
                        raise
                    except Exception as exception:
                        self._failures += 1
                        self._last_error = type(exception).__name__
                        return WebhookDispatchBatch(())
                    self._considered += batch.considered
                    self._last_error = None
                    return batch
                finally:
                    self._tick_owner = None

    async def snapshot(self) -> WebhookDispatcherWorkerSnapshot:
        async with self._state_lock:
            return WebhookDispatcherWorkerSnapshot(
                state=self._state,
                ticks=self._ticks,
                considered=self._considered,
                failures=self._failures,
                last_error=self._last_error,
            )

    async def _run_loop(self) -> None:
        while not self._stop_requested.is_set():
            await self.run_once()
            try:
                await asyncio.wait_for(
                    self._stop_requested.wait(),
                    timeout=self._poll_interval,
                )
            except TimeoutError:
                pass


@dataclass(frozen=True, slots=True)
class WebhookRuntimeSnapshot:
    """Safe Runtime-owned registration and recovery facts."""

    state: WebhookRuntimeState
    registered_events: int
    recovered_deliveries: int
    recovery_batches: int

    def __post_init__(self) -> None:
        counters = (
            self.registered_events,
            self.recovered_deliveries,
            self.recovery_batches,
        )
        if any(value < 0 for value in counters):
            raise ValueError("webhook runtime counters cannot be negative")
        object.__setattr__(self, "state", WebhookRuntimeState(self.state))


class WebhookRuntimeOwner:
    """Register serializers, recover interrupted work, and close shared resources."""

    def __init__(
        self,
        *,
        serializers: tuple[WebhookPayloadSerializer, ...],
        subscriptions: WebhookSubscriptionRepository,
        deliveries: WebhookDeliveryRepository,
        registry: WebhookEventRegistry,
        scheduler: WebhookDeliveryScheduler,
        dispatcher: WebhookDispatcher,
        recovery: WebhookDeliveryRecovery,
        manager: WebhookManager,
        transport: WebhookTransport,
        recovery_batch_size: int = DEFAULT_WEBHOOK_RECOVERY_BATCH_SIZE,
    ) -> None:
        if not serializers:
            raise ValueError("webhook runtime requires at least one serializer")
        if not isinstance(registry, WebhookEventRegistry):
            raise TypeError("webhook runtime owner requires a WebhookEventRegistry")
        if not isinstance(scheduler, WebhookDeliveryScheduler):
            raise TypeError("webhook runtime owner requires a WebhookDeliveryScheduler")
        if not isinstance(dispatcher, WebhookDispatcher):
            raise TypeError("webhook runtime owner requires a WebhookDispatcher")
        if not isinstance(recovery, WebhookDeliveryRecovery):
            raise TypeError("webhook runtime owner requires WebhookDeliveryRecovery")
        if not isinstance(manager, WebhookManager):
            raise TypeError("webhook runtime owner requires a WebhookManager")
        if not isinstance(transport, WebhookTransport):
            raise TypeError("webhook runtime owner requires a WebhookTransport")
        if not 1 <= recovery_batch_size <= MAX_WEBHOOK_RECOVERY_BATCH_SIZE:
            raise ValueError("webhook recovery batch size is outside supported bounds")
        self._serializers = serializers
        self._subscriptions = subscriptions
        self._deliveries = deliveries
        self._registry = registry
        self._scheduler = scheduler
        self._dispatcher = dispatcher
        self._recovery = recovery
        self._manager = manager
        self._transport = transport
        self._recovery_batch_size = recovery_batch_size
        self._state = WebhookRuntimeState.CREATED
        self._registered_events = 0
        self._recovered_deliveries = 0
        self._recovery_batches = 0
        self._resources_closed = False
        self._confirmed_closures: set[str] = set()
        self._close_lock = asyncio.Lock()
        self._state_lock = asyncio.Lock()
        self._subsystem_drain = SubsystemServiceDrain(
            self.owned_operation_drains(), WebhookRuntimeStateError
        )

    @property
    def state(self) -> WebhookRuntimeState:
        return self._state

    @property
    def construction_cleanup_pending(self) -> bool:
        return not self._resources_closed

    def owned_operation_drains(self) -> tuple[ServiceOperationDrain, ...]:
        return (
            self._dispatcher._operations,
            self._recovery._operations,
            self._manager._operations,
            self._scheduler._operations,
        )

    @property
    def startup_cleanup_pending(self) -> bool:
        return self._state is WebhookRuntimeState.FAILED and not self._resources_closed

    async def start(self, context: object = None) -> None:
        del context
        self._subsystem_drain.ensure_bound()
        async with self._state_lock:
            if self._state is not WebhookRuntimeState.CREATED:
                raise WebhookRuntimeStateError(
                    f"cannot start webhook runtime owner from {self._state.value}"
                )
            self._state = WebhookRuntimeState.STARTING

        try:
            for serializer in self._serializers:
                await self._registry.register(serializer)
                self._registered_events += 1

            while True:
                batch = await self._recovery.recover_in_flight(limit=self._recovery_batch_size)
                self._recovery_batches += 1
                self._recovered_deliveries += batch.considered
                if batch.considered < self._recovery_batch_size:
                    break
        except asyncio.CancelledError:
            # The caller retains ownership of cleanup; do not detach it.
            self._state = WebhookRuntimeState.FAILED
            raise
        except Exception:
            self._state = WebhookRuntimeState.FAILED
            try:
                await self._close_resources()
            except Exception:
                # Preserve the startup error. Pending cleanup is observable.
                pass
            raise

        async with self._state_lock:
            self._state = WebhookRuntimeState.RUNNING

    async def stop(self, context: object = None) -> None:
        del context
        if not self._resources_closed:
            self._subsystem_drain.require_shutdown_caller()
        async with self._state_lock:
            if self._state is WebhookRuntimeState.STOPPED:
                return
            if self._state not in {
                WebhookRuntimeState.CREATED,
                WebhookRuntimeState.RUNNING,
                WebhookRuntimeState.FAILED,
            }:
                raise WebhookRuntimeStateError(
                    f"cannot stop webhook runtime owner from {self._state.value}"
                )
            self._state = WebhookRuntimeState.STOPPING

        try:
            await self._close_resources()
        except BaseException:
            async with self._state_lock:
                self._state = WebhookRuntimeState.FAILED
            raise

        async with self._state_lock:
            self._state = WebhookRuntimeState.STOPPED

    async def snapshot(self) -> WebhookRuntimeSnapshot:
        async with self._state_lock:
            return WebhookRuntimeSnapshot(
                state=self._state,
                registered_events=self._registered_events,
                recovered_deliveries=self._recovered_deliveries,
                recovery_batches=self._recovery_batches,
            )

    async def _close_resources(self) -> None:
        # Never report closure on entry. Preserve confirmed progress and stop
        # at the first unresolved dependency. A retry resumes at that step.
        async with self._close_lock:
            if self._resources_closed:
                return
            async with self._subsystem_drain.shutdown():
                if "dispatcher" not in self._confirmed_closures:
                    try:
                        await self._dispatcher.close()
                        if not self._dispatcher.closed:
                            raise ShutdownUnconfirmedError("dispatcher closure unconfirmed")
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        raise ShutdownUnconfirmedError("dispatcher closure unconfirmed") from exc
                    self._confirmed_closures.add("dispatcher")
                if "manager" not in self._confirmed_closures:
                    try:
                        await self._manager.close()
                        if not self._manager.closed:
                            raise ShutdownUnconfirmedError("manager closure unconfirmed")
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        raise ShutdownUnconfirmedError("manager closure unconfirmed") from exc
                    self._confirmed_closures.add("manager")
                if "recovery" not in self._confirmed_closures:
                    try:
                        await self._recovery.close()
                        if not self._recovery.closed:
                            raise ShutdownUnconfirmedError("recovery closure unconfirmed")
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        raise ShutdownUnconfirmedError("recovery closure unconfirmed") from exc
                    self._confirmed_closures.add("recovery")
                if "scheduler" not in self._confirmed_closures:
                    try:
                        await self._scheduler.close()
                        if not self._scheduler.closed:
                            raise ShutdownUnconfirmedError("scheduler closure unconfirmed")
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        raise ShutdownUnconfirmedError("scheduler closure unconfirmed") from exc
                    self._confirmed_closures.add("scheduler")
                if "registry" not in self._confirmed_closures:
                    try:
                        await self._registry.close()
                        if not self._registry.closed:
                            raise ShutdownUnconfirmedError("registry closure unconfirmed")
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        raise ShutdownUnconfirmedError("registry closure unconfirmed") from exc
                    self._confirmed_closures.add("registry")
                if "transport" not in self._confirmed_closures:
                    try:
                        self._transport.close()
                        if not self._transport.closed:
                            raise ShutdownUnconfirmedError("transport closure unconfirmed")
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        raise ShutdownUnconfirmedError("transport closure unconfirmed") from exc
                    self._confirmed_closures.add("transport")
                if "deliveries" not in self._confirmed_closures:
                    try:
                        await self._deliveries.close()
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        raise ShutdownUnconfirmedError("deliveries closure unconfirmed") from exc
                    self._confirmed_closures.add("deliveries")
                if "subscriptions" not in self._confirmed_closures:
                    try:
                        await self._subscriptions.close()
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        raise ShutdownUnconfirmedError("subscriptions closure unconfirmed") from exc
                    self._confirmed_closures.add("subscriptions")
                self._resources_closed = True


@dataclass(frozen=True, slots=True)
class WebhookRuntimeBundle:
    """All webhook services sharing one durable state boundary."""

    subscriptions: WebhookSubscriptionRepository
    deliveries: WebhookDeliveryRepository
    registry: WebhookEventRegistry
    scheduler: WebhookDeliveryScheduler
    event_adapter: WebhookEventAdapter
    signer: WebhookSigner
    transport: WebhookTransport
    dispatcher: WebhookDispatcher
    dispatcher_worker: WebhookDispatcherWorker
    recovery: WebhookDeliveryRecovery
    manager: WebhookManager
    owner: WebhookRuntimeOwner


def create_webhook_runtime(
    *,
    events: EventBus,
    subscriptions: WebhookSubscriptionRepository,
    deliveries: WebhookDeliveryRepository,
    secrets: SecretsManager,
    serializers: tuple[WebhookPayloadSerializer, ...],
    egress_policies: Mapping[str, WebhookEgressPolicy],
    signing_context: SecurityContext | None = None,
    dispatcher_config: WebhookDispatcherConfig | None = None,
    transport_config: WebhookTransportConfig | None = None,
    dispatch_poll_interval: float = DEFAULT_WEBHOOK_DISPATCH_POLL_INTERVAL,
    recovery_batch_size: int = DEFAULT_WEBHOOK_RECOVERY_BATCH_SIZE,
    audit: AuditLedger | None = None,
    observability: ObservabilityHub | None = None,
) -> WebhookRuntimeBundle:
    """Compose the optional durable webhook subsystem without starting it."""

    if not isinstance(events, EventBus):
        raise TypeError("webhook runtime requires an EventBus")
    if not isinstance(secrets, SecretsManager):
        raise TypeError("webhook runtime requires a SecretsManager")
    normalized_serializers = tuple(serializers)
    if not normalized_serializers:
        raise ValueError("webhook runtime requires at least one serializer")
    normalized_policies = dict(egress_policies)
    if not normalized_policies:
        raise ValueError("webhook runtime requires at least one egress policy")

    resolved_context = signing_context or SecurityContext(
        principal="phoenix.webhooks",
        principal_type=PrincipalType.SERVICE,
        authenticated=True,
        permissions=frozenset(
            {
                "secret.read",
                "secret.lease.revoke",
            }
        ),
        attributes={"component": "webhooks"},
    )
    if not isinstance(resolved_context, SecurityContext):
        raise TypeError("webhook signing context must be SecurityContext")
    if not resolved_context.authenticated:
        raise ValueError("webhook signing context must be authenticated")

    registry = WebhookEventRegistry()
    scheduler = WebhookDeliveryScheduler(
        registry=registry,
        subscriptions=subscriptions,
        deliveries=deliveries,
    )
    event_adapter = WebhookEventAdapter(
        events=events,
        scheduler=scheduler,
    )
    signer = WebhookSigner(
        secrets=secrets,
        context=resolved_context,
    )
    transport = WebhookTransport(config=transport_config)
    dispatcher = WebhookDispatcher(
        subscriptions=subscriptions,
        deliveries=deliveries,
        signer=signer,
        transport=transport,
        egress_policies=normalized_policies,
        config=dispatcher_config,
        audit=audit,
        observability=observability,
    )
    recovery = WebhookDeliveryRecovery(
        subscriptions=subscriptions,
        deliveries=deliveries,
        audit=audit,
        observability=observability,
    )
    manager = WebhookManager(
        subscriptions=subscriptions,
        deliveries=deliveries,
        recovery=recovery,
        registry=registry,
        audit=audit,
        observability=observability,
    )
    dispatcher_worker = WebhookDispatcherWorker(
        dispatcher,
        poll_interval=dispatch_poll_interval,
    )
    owner = WebhookRuntimeOwner(
        serializers=normalized_serializers,
        subscriptions=subscriptions,
        deliveries=deliveries,
        registry=registry,
        scheduler=scheduler,
        dispatcher=dispatcher,
        recovery=recovery,
        manager=manager,
        transport=transport,
        recovery_batch_size=recovery_batch_size,
    )
    return WebhookRuntimeBundle(
        subscriptions=subscriptions,
        deliveries=deliveries,
        registry=registry,
        scheduler=scheduler,
        event_adapter=event_adapter,
        signer=signer,
        transport=transport,
        dispatcher=dispatcher,
        dispatcher_worker=dispatcher_worker,
        recovery=recovery,
        manager=manager,
        owner=owner,
    )
