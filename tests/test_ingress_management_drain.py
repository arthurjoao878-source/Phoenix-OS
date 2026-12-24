import asyncio
from http import HTTPStatus
from typing import Any

import pytest

from phoenix_os import ComponentSpec, RuntimeDeadlineExceededError, RuntimeState
from phoenix_os.events import Event, EventBus
from phoenix_os.inbound_events import inbound_http_path
from phoenix_os.inbound_events.errors import InboundManagerClosedError
from phoenix_os.inbound_events.manager import INBOUND_SOURCES_READ_PERMISSION
from phoenix_os.secrets import SecretsManager
from phoenix_os.webhooks import (
    InMemoryWebhookDeliveryRepository,
    InMemoryWebhookSubscriptionRepository,
    WebhookEgressPolicy,
)
from phoenix_os.webhooks.errors import (
    WebhookDeliverySchedulerClosedError,
    WebhookManagerClosedError,
)
from phoenix_os.webhooks.runtime import create_webhook_runtime
from test_inbound_event_runtime import _bundle, _context, _source
from test_runtime import make_runtime
from test_webhook_manager import _context as webhook_context
from test_webhook_runtime_integration import _Serializer


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "kind", ["ingress", "inbound_manager", "webhook_manager", "webhook_scheduler"]
)
async def test_direct_ingress_and_management_drain(
    monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    if kind.startswith("webhook"):
        bundle: Any = create_webhook_runtime(
            events=EventBus(),
            subscriptions=InMemoryWebhookSubscriptionRepository(),
            deliveries=InMemoryWebhookDeliveryRepository(),
            secrets=SecretsManager(),
            serializers=(_Serializer(),),
            egress_policies={"default": WebhookEgressPolicy("default")},
        )
    else:
        source = _source()
        bundle = await _bundle(source=source)
    runtime, bus, caps = make_runtime(components=(ComponentSpec("owner", bundle.owner),))
    await runtime.start()
    entered = asyncio.Event()
    release = asyncio.Event()
    if kind == "ingress":
        service = bundle.ingress
        target = service._adapter
        method = "dispatch"

        async def invoke() -> Any:
            return await service.dispatch(
                method="GET",
                path=inbound_http_path(source),
                query={},
                headers={},
                body=b"",
                transport_context=None,
            )

        error: Any = None
    elif kind == "inbound_manager":
        service = bundle.manager
        target = bundle.sources
        method = "list"

        async def invoke() -> Any:
            return await service.list_sources(_context(INBOUND_SOURCES_READ_PERMISSION))

        error = InboundManagerClosedError
    elif kind == "webhook_manager":
        service = bundle.manager
        target = bundle.subscriptions
        method = "list"

        async def invoke() -> Any:
            return await service.list_subscriptions(webhook_context())

        error = WebhookManagerClosedError
    else:
        service = bundle.scheduler
        target = bundle.subscriptions
        method = "list"

        async def invoke() -> Any:
            return await service.schedule(Event("jobs.completed", "fixture"))

        error = WebhookDeliverySchedulerClosedError
    original = getattr(target, method)

    async def block(*args: Any, **kwargs: Any) -> Any:
        entered.set()
        await release.wait()
        assert not service.closed
        return await original(*args, **kwargs)

    monkeypatch.setattr(target, method, block)
    task = asyncio.create_task(invoke())
    try:
        await asyncio.wait_for(entered.wait(), 1)
        with pytest.raises(RuntimeDeadlineExceededError):
            await asyncio.wait_for(runtime.stop(deadline=0.05), 1)
        assert runtime.state is RuntimeState.FAILED and not service.closed
        if error is None:
            status, payload, headers = await invoke()
            assert (
                status is HTTPStatus.SERVICE_UNAVAILABLE and headers["Cache-Control"] == "no-store"
            )
            assert payload == {"error": "service_unavailable"}
        else:
            with pytest.raises(error):
                await invoke()
        release.set()
        result = await asyncio.wait_for(task, 1)
        if kind == "ingress":
            assert result[0] is HTTPStatus.METHOD_NOT_ALLOWED
        await runtime.stop()
        assert (
            service.closed and runtime.state is RuntimeState.STOPPED and bus.closed and caps.closed  # type: ignore[comparison-overlap]
        )
    finally:
        release.set()
        if not task.done():
            task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        if runtime.state is RuntimeState.FAILED:
            await runtime.stop()
