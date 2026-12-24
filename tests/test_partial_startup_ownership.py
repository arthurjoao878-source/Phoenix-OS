import asyncio
from typing import Any

import pytest

from phoenix_os import ComponentSpec, HookComponent, RuntimeStartError, RuntimeState
from phoenix_os.events import EventBus
from phoenix_os.secrets import SecretsManager
from phoenix_os.webhooks import (
    InMemoryWebhookDeliveryRepository,
    InMemoryWebhookSubscriptionRepository,
    WebhookEgressPolicy,
)
from phoenix_os.webhooks.runtime import create_webhook_runtime
from test_inbound_event_runtime import _bundle
from test_runtime import make_runtime
from test_webhook_runtime_integration import _Serializer


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["inbound", "webhook"])
@pytest.mark.parametrize("mode", ["error", "cancel"])
async def test_partial_start_cleanup_owned(
    monkeypatch: pytest.MonkeyPatch, kind: str, mode: str
) -> None:
    if kind == "inbound":
        bundle: Any = await _bundle()
        method = "recover_publishing"
        target = bundle.publisher
    else:
        bundle = create_webhook_runtime(
            events=EventBus(),
            subscriptions=InMemoryWebhookSubscriptionRepository(),
            deliveries=InMemoryWebhookDeliveryRepository(),
            secrets=SecretsManager(),
            serializers=(_Serializer(),),
            egress_policies={"default": WebhookEgressPolicy("default")},
        )
        method = "recover_in_flight"
        target = bundle.dispatcher
    entered = asyncio.Event()
    lower_stopped = []
    original = target.close

    async def recover(**kwargs: Any) -> None:
        entered.set()
        if mode == "cancel":
            await asyncio.Event().wait()
        raise RuntimeError("fixture startup failure")

    async def fail_close() -> None:
        raise RuntimeError("fixture cleanup failure")

    monkeypatch.setattr(bundle.recovery, method, recover)
    monkeypatch.setattr(target, "close", fail_close)
    runtime, bus, caps = make_runtime(
        components=(
            ComponentSpec("lower", HookComponent(stop=lambda _: lower_stopped.append(True))),
            ComponentSpec("owner", bundle.owner),
        )
    )
    task = asyncio.create_task(runtime.start())
    try:
        await asyncio.wait_for(entered.wait(), 1)
        if mode == "cancel":
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        else:
            with pytest.raises(RuntimeStartError):
                await task
        assert runtime.state is RuntimeState.FAILED
        assert (await runtime.snapshot()).active_components == ("lower", "owner")
        assert not lower_stopped and not target.closed
        assert not bus.closed and not caps.closed
        monkeypatch.setattr(target, "close", original)
        await runtime.stop()
        assert target.closed and lower_stopped == [True]
        assert runtime.state is RuntimeState.STOPPED  # type: ignore[comparison-overlap]
    finally:
        monkeypatch.setattr(target, "close", original)
        if not task.done():
            task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        if bundle.owner.state.value != "stopped":
            await bundle.owner.stop()
        if runtime.state is RuntimeState.FAILED:
            await runtime.stop()


@pytest.mark.asyncio
async def test_cancel_start_notification_can_retry() -> None:
    runtime, bus, caps = make_runtime()
    entered = asyncio.Event()

    async def callback(_: Any) -> None:
        entered.set()
        await asyncio.Event().wait()

    subscription = await bus.subscribe("runtime.starting", callback)
    task = asyncio.create_task(runtime.start())
    await asyncio.wait_for(entered.wait(), 1)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert runtime.state is RuntimeState.FAILED
    await bus.unsubscribe(subscription)
    await runtime.stop()
    assert bus.closed and caps.closed


@pytest.mark.asyncio
async def test_second_cancel_during_rollback_is_retriable() -> None:
    entered = asyncio.Event()
    closing = asyncio.Event()
    proceed = asyncio.Event()

    async def fail(_: Any) -> None:
        entered.set()
        await asyncio.Event().wait()

    async def stop(_: Any) -> None:
        closing.set()
        await proceed.wait()

    runtime, bus, caps = make_runtime(
        components=(
            ComponentSpec("lower", HookComponent(stop=stop)),
            ComponentSpec("upper", HookComponent(start=fail)),
        )
    )
    task = asyncio.create_task(runtime.start())
    await asyncio.wait_for(entered.wait(), 1)
    task.cancel()
    await asyncio.wait_for(closing.wait(), 1)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert runtime.state is RuntimeState.FAILED
    assert (await runtime.snapshot()).active_components == ("lower",)
    proceed.set()
    await runtime.stop()
    assert bus.closed and caps.closed
