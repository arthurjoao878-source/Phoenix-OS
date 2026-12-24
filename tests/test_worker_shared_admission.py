import asyncio
from typing import Any

import pytest

from phoenix_os import ComponentSpec, RuntimeDeadlineExceededError, RuntimeState
from phoenix_os.capabilities import CapabilityDescriptor, CapabilityRegistryClosedError
from phoenix_os.events import BusClosedError, EventBus
from phoenix_os.inbound_events.errors import InboundPublisherStateError, InboundRecoveryStateError
from phoenix_os.inbound_events.publisher import InboundPublicationBatch
from phoenix_os.inbound_events.recovery import InboundMaintenanceBatch, InboundRecoveryBatch
from phoenix_os.secrets import SecretsManager
from phoenix_os.webhooks import (
    InMemoryWebhookDeliveryRepository,
    InMemoryWebhookSubscriptionRepository,
    WebhookEgressPolicy,
)
from phoenix_os.webhooks.dispatcher import WebhookDispatchBatch
from phoenix_os.webhooks.runtime import WebhookRuntimeStateError, create_webhook_runtime
from test_inbound_event_runtime import _bundle
from test_runtime import make_runtime
from test_webhook_runtime_integration import _Serializer


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["publisher", "recovery", "webhook"])
async def test_worker_admission_seals_before_wait(
    monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    if kind == "webhook":
        bundle: Any = create_webhook_runtime(
            events=EventBus(),
            subscriptions=InMemoryWebhookSubscriptionRepository(),
            deliveries=InMemoryWebhookDeliveryRepository(),
            secrets=SecretsManager(),
            serializers=(_Serializer(),),
            egress_policies={"default": WebhookEgressPolicy("default")},
            dispatch_poll_interval=60,
        )
        service: Any = bundle.dispatcher
        worker = bundle.dispatcher_worker
        method = "dispatch_due"
        error: Any = WebhookRuntimeStateError
        empty: Any = WebhookDispatchBatch(())
    else:
        bundle = await _bundle()
        if kind == "publisher":
            service = bundle.publisher
            worker = bundle.publisher_worker
            method = "publish_due"
            error = InboundPublisherStateError
            empty = InboundPublicationBatch(())
        else:
            service = bundle.recovery
            worker = bundle.recovery_worker
            method = "maintain"
            error = InboundRecoveryStateError
            empty = InboundMaintenanceBatch(InboundRecoveryBatch(()), 0)
    runtime, bus, caps = make_runtime(
        components=(ComponentSpec("owner", bundle.owner), ComponentSpec("worker", worker))
    )
    entered = asyncio.Event()
    release = asyncio.Event()
    completed = []

    async def provider(_: Any) -> Any:
        return {"ok": True}

    await caps.register(CapabilityDescriptor("fixture"), provider)

    async def tick(**kwargs: Any) -> Any:
        entered.set()
        await release.wait()
        assert caps.invocations_sealed and bus.publications_sealed
        assert not service.closed
        assert (await caps.invoke("fixture")).output == {"ok": True}
        assert (await bus.emit("fixture", source="worker")).succeeded
        completed.append(True)
        return empty

    monkeypatch.setattr(service, method, tick)
    await runtime.start()
    try:
        await asyncio.wait_for(entered.wait(), 1)
        with pytest.raises(error):
            worker.request_worker_drain()
        with pytest.raises(error):
            await worker.stop()
        assert worker.state.value == "running"
        with pytest.raises(RuntimeDeadlineExceededError):
            await asyncio.wait_for(runtime.stop(deadline=0.05), 1)
        assert runtime.state is RuntimeState.FAILED and worker.state.value == "stopping"
        assert caps.invocations_sealed and bus.publications_sealed
        with pytest.raises(BusClosedError):
            await bus.emit("fixture", source="unadmitted")
        with pytest.raises(CapabilityRegistryClosedError):
            await caps.invoke("fixture")
        release.set()
        await asyncio.wait_for(runtime.stop(), 1)
        assert completed == [True] and service.closed
        assert runtime.state is RuntimeState.STOPPED and bus.closed and caps.closed  # type: ignore[comparison-overlap]
    finally:
        release.set()
        if runtime.state in (RuntimeState.RUNNING, RuntimeState.FAILED):
            await runtime.stop(deadline=1)
