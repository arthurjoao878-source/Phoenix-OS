import asyncio
from typing import Any

import pytest

from phoenix_os.events import EventBus
from phoenix_os.inbound_events.errors import InboundPublisherStateError, InboundRecoveryStateError
from phoenix_os.inbound_events.publisher import InboundPublicationBatch, InboundPublisherWorker
from phoenix_os.inbound_events.recovery import (
    InboundMaintenanceBatch,
    InboundPublicationRecovery,
    InboundRecoveryBatch,
    InboundRecoveryWorker,
)
from phoenix_os.secrets import SecretsManager
from phoenix_os.webhooks import (
    InMemoryWebhookDeliveryRepository,
    InMemoryWebhookSubscriptionRepository,
    WebhookEgressPolicy,
)
from phoenix_os.webhooks.dispatcher import WebhookDispatchBatch
from phoenix_os.webhooks.runtime import WebhookRuntimeStateError, create_webhook_runtime
from test_inbound_event_publisher import _fixture
from test_webhook_runtime_integration import _Serializer


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["publisher", "recovery", "webhook"])
@pytest.mark.parametrize("mode", ["cancel_wait", "manual", "queued", "concurrent", "self_stop"])
async def test_publication_worker_drain(
    monkeypatch: pytest.MonkeyPatch, kind: str, mode: str
) -> None:
    bundle = None
    fixture = None
    if kind == "publisher":
        fixture = await _fixture()
        service: Any = fixture.publisher
        worker: Any = InboundPublisherWorker(service, poll_interval=60)
        method = "publish_due"
        error: Any = InboundPublisherStateError
        empty: Any = InboundPublicationBatch(())
    elif kind == "recovery":
        fixture = await _fixture()
        service = InboundPublicationRecovery(
            sources=fixture.repositories.sources,
            events=fixture.repositories.events,
            replay=fixture.repositories.replay,
        )
        worker = InboundRecoveryWorker(service, poll_interval=60)
        method = "maintain"
        error = InboundRecoveryStateError
        empty = InboundMaintenanceBatch(InboundRecoveryBatch(()), 0)
    else:
        bundle = create_webhook_runtime(
            events=EventBus(),
            subscriptions=InMemoryWebhookSubscriptionRepository(),
            deliveries=InMemoryWebhookDeliveryRepository(),
            secrets=SecretsManager(),
            serializers=(_Serializer(),),
            egress_policies={"default": WebhookEgressPolicy("default")},
            dispatch_poll_interval=60,
        )
        service = bundle.dispatcher
        worker = bundle.dispatcher_worker
        method = "dispatch_due"
        error = WebhookRuntimeStateError
        empty = WebhookDispatchBatch(())
    entered = asyncio.Event()
    first_done = asyncio.Event()
    release = asyncio.Event()
    ticks = 0
    cancelled = False

    async def tick() -> Any:
        nonlocal ticks, cancelled
        ticks += 1
        if mode in ("manual", "queued") and ticks == 1:
            first_done.set()
            return empty
        entered.set()
        if mode == "self_stop":
            with pytest.raises(error):
                await worker.stop()
            return empty
        try:
            await release.wait()
        except asyncio.CancelledError:
            cancelled = True
            raise
        assert not service.closed
        return empty

    monkeypatch.setattr(service, method, tick)
    tasks = []
    await worker.start()
    try:
        if mode in ("manual", "queued"):
            await asyncio.wait_for(first_done.wait(), 1)
            tasks.append(asyncio.create_task(worker.run_once()))
        await asyncio.wait_for(entered.wait(), 1)
        if mode == "self_stop":
            await asyncio.sleep(0)
            assert worker.state.value == "running"
            await asyncio.wait_for(worker.stop(), 1)
        elif mode == "cancel_wait":
            stopping: Any = asyncio.create_task(worker.stop())
            tasks.append(stopping)
            await asyncio.sleep(0)
            stopping.cancel()
            with pytest.raises(asyncio.CancelledError):
                await stopping
            assert not cancelled and worker.state.value == "stopping"
            release.set()
            await asyncio.wait_for(worker.stop(), 1)
        elif mode == "concurrent":
            for _ in range(2):
                tasks.append(asyncio.create_task(worker.stop()))
            await asyncio.sleep(0)
            assert all(not task.done() for task in tasks)
            release.set()
            await asyncio.wait_for(asyncio.gather(*tasks), 1)
        else:
            if mode == "queued":
                queued = asyncio.create_task(worker.run_once())
                tasks.append(queued)
                await asyncio.sleep(0)
            stopping = asyncio.create_task(worker.stop())
            tasks.append(stopping)
            await asyncio.sleep(0)
            assert not stopping.done() and worker.state.value == "stopping"
            release.set()
            await asyncio.wait_for(tasks[0], 1)
            if mode == "queued":
                with pytest.raises(error):
                    await asyncio.wait_for(queued, 1)
            await asyncio.wait_for(stopping, 1)
            assert ticks == 2
        assert worker.state.value == "stopped"
        assert not service.closed
    finally:
        release.set()
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        if worker._task is not None:
            worker._stop_requested.set()
            if not worker._task.done():
                worker._task.cancel()
            await asyncio.gather(worker._task, return_exceptions=True)
        if bundle is not None:
            await bundle.owner.stop()
        else:
            await service.close()
            if kind == "recovery":
                assert fixture is not None
                await fixture.publisher.close()
            assert fixture is not None
            await fixture.bus.close()
