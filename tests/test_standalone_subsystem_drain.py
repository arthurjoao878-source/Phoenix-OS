import asyncio
from typing import Any

import pytest

from phoenix_os.events import Event, EventBus
from phoenix_os.inbound_events import INBOUND_SOURCES_UPDATE_PERMISSION
from phoenix_os.inbound_events.errors import InboundManagerClosedError
from phoenix_os.inbound_events.runtime import InboundRuntimeStateError
from phoenix_os.secrets import SecretsManager
from phoenix_os.webhooks import (
    InMemoryWebhookDeliveryRepository,
    InMemoryWebhookSubscriptionRepository,
    WebhookEgressPolicy,
)
from phoenix_os.webhooks.errors import WebhookDeliverySchedulerClosedError
from phoenix_os.webhooks.runtime import WebhookRuntimeStateError, create_webhook_runtime
from test_inbound_event_runtime import _bundle, _context, _source
from test_webhook_runtime_integration import _Serializer


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["inbound", "webhook"])
@pytest.mark.parametrize("mode", ["normal", "cancel"])
async def test_standalone_owner_drains_cross_service_operations(
    monkeypatch: pytest.MonkeyPatch, kind: str, mode: str
) -> None:
    if kind == "inbound":
        source = _source()
        bundle: Any = await _bundle(source=source)
        service = bundle.manager
        target: Any = bundle.ingress
        method = "_source_changed"
        error: Any = InboundManagerClosedError
        owner_error: Any = InboundRuntimeStateError

        async def work() -> Any:
            return await service.update_source(
                source.id,
                _context(INBOUND_SOURCES_UPDATE_PERMISSION),
                expected_revision=1,
                name="release.new",
            )
    else:
        bundle = create_webhook_runtime(
            events=EventBus(),
            subscriptions=InMemoryWebhookSubscriptionRepository(),
            deliveries=InMemoryWebhookDeliveryRepository(),
            secrets=SecretsManager(),
            serializers=(_Serializer(),),
            egress_policies={"default": WebhookEgressPolicy("default")},
        )
        service = bundle.scheduler
        target = bundle.dispatcher
        method = "_matching_subscriptions"
        error = WebhookDeliverySchedulerClosedError
        owner_error = WebhookRuntimeStateError

        async def work() -> Any:
            return await service.schedule(Event("jobs.completed", "fixture"))

    await bundle.owner.start()
    entered = asyncio.Event()
    release = asyncio.Event()
    original = getattr(service, method)

    async def blocked(*args: Any, **kwargs: Any) -> Any:
        entered.set()
        with pytest.raises(owner_error):
            await asyncio.create_task(bundle.owner.stop())
        await release.wait()
        assert not target.closed and not service.closed
        if kind == "webhook":
            await target.snapshot()
        return await original(*args, **kwargs)

    monkeypatch.setattr(service, method, blocked)
    task = asyncio.create_task(work())
    closing = None
    try:
        await asyncio.wait_for(entered.wait(), 1)
        closing = asyncio.create_task(bundle.owner.stop())
        await asyncio.sleep(0)
        assert bundle.owner.state.value == "stopping"
        assert not closing.done() and not target.closed
        with pytest.raises(error):
            await work()
        if mode == "cancel":
            closing.cancel()
            with pytest.raises(asyncio.CancelledError):
                await closing
            assert bundle.owner.state.value == "failed"
            with pytest.raises(error):
                await work()
            closing = asyncio.create_task(bundle.owner.stop())
        release.set()
        result = await asyncio.wait_for(task, 1)
        assert result is not None
        await asyncio.wait_for(closing, 1)
        assert bundle.owner.state.value == "stopped" and service.closed and target.closed
    finally:
        release.set()
        for t in (task, closing):
            if t is not None and not t.done():
                t.cancel()
        await asyncio.gather(*(t for t in (task, closing) if t is not None), return_exceptions=True)
        if bundle.owner.state.value == "failed":
            await bundle.owner.stop()
