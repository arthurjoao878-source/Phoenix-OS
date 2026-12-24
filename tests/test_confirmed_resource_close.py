import asyncio
from typing import Any

import pytest

from phoenix_os.capabilities import CapabilityRegistry
from phoenix_os.events import EventBus
from phoenix_os.jobs import InMemoryJobRepository, JobScheduler, JobSchedulerClosedError
from phoenix_os.runtime.errors import ShutdownUnconfirmedError
from phoenix_os.secrets import SecretsManager
from phoenix_os.webhooks import (
    InMemoryWebhookDeliveryRepository,
    InMemoryWebhookSubscriptionRepository,
    WebhookEgressPolicy,
)
from phoenix_os.webhooks.runtime import create_webhook_runtime
from test_inbound_event_runtime import _bundle
from test_webhook_runtime_integration import _Serializer


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["error", "cancel", "noop", "ack_loss"])
async def test_scheduler_close_confirmation(monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    repository = InMemoryJobRepository()
    scheduler = JobScheduler(repository, CapabilityRegistry())
    original = repository.close
    entered = asyncio.Event()
    calls = 0

    async def close() -> None:
        nonlocal calls
        calls += 1
        entered.set()
        if mode == "cancel":
            await asyncio.Event().wait()
        elif mode == "error":
            raise RuntimeError("fixture")
        elif mode == "ack_loss":
            await original()
            raise RuntimeError("fixture")

    monkeypatch.setattr(repository, "close", close)
    if mode == "cancel":
        task = asyncio.create_task(scheduler.close())
        await asyncio.wait_for(entered.wait(), 1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    else:
        with pytest.raises(JobSchedulerClosedError if mode == "noop" else RuntimeError):
            await scheduler.close()
    assert not scheduler.closed
    with pytest.raises(JobSchedulerClosedError):
        await scheduler.run_due()
    monkeypatch.setattr(repository, "close", original)
    await scheduler.close()
    assert repository.closed and scheduler.closed and calls == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["inbound", "webhook"])
@pytest.mark.parametrize("mode", ["error", "cancel", "noop", "ack_loss"])
async def test_owner_retry_preserves_dependencies(
    monkeypatch: pytest.MonkeyPatch, kind: str, mode: str
) -> None:
    if kind == "inbound":
        bundle: Any = await _bundle()
        first = bundle.ingress
        target: Any = bundle.publisher
        lower: Any = bundle.manager
    else:
        bundle = create_webhook_runtime(
            events=EventBus(),
            subscriptions=InMemoryWebhookSubscriptionRepository(),
            deliveries=InMemoryWebhookDeliveryRepository(),
            secrets=SecretsManager(),
            serializers=(_Serializer(),),
            egress_policies={"default": WebhookEgressPolicy("default")},
        )
        # Dispatcher is the first close step; fail the next one.
        first = bundle.dispatcher
        target = bundle.manager
        lower = bundle.recovery
    await bundle.owner.start()
    original_first = first.close
    original = target.close
    entered = asyncio.Event()
    count = 0

    async def count_first() -> None:
        nonlocal count
        count += 1
        await original_first()

    async def fail() -> None:
        entered.set()
        if mode == "cancel":
            await asyncio.Event().wait()
        elif mode == "error":
            raise RuntimeError("fixture")
        elif mode == "ack_loss":
            await original()
            raise RuntimeError("fixture")

    monkeypatch.setattr(first, "close", count_first)
    monkeypatch.setattr(target, "close", fail)
    if mode == "cancel":
        task = asyncio.create_task(bundle.owner.stop())
        await asyncio.wait_for(entered.wait(), 1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    else:
        with pytest.raises(ShutdownUnconfirmedError):
            await bundle.owner.stop()
    assert bundle.owner.state.value == "failed" and not lower.closed
    assert first.closed and count == 1
    monkeypatch.setattr(target, "close", original)
    await bundle.owner.stop()
    assert bundle.owner.state.value == "stopped"
    assert first.closed and target.closed and lower.closed and count == 1
