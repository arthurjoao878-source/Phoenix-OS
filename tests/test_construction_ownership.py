from typing import Any

import pytest

from phoenix_os import ComponentSpec, HookComponent, RuntimeStartError, RuntimeState
from phoenix_os.capabilities import CapabilityRegistry
from phoenix_os.events import EventBus
from phoenix_os.jobs import InMemoryJobRepository, JobScheduler, JobWorker
from phoenix_os.secrets import SecretsManager
from phoenix_os.webhooks import (
    InMemoryWebhookDeliveryRepository,
    InMemoryWebhookSubscriptionRepository,
    WebhookEgressPolicy,
)
from phoenix_os.webhooks.runtime import create_webhook_runtime
from phoenix_os.workflows import InMemoryWorkflowRepository, WorkflowOrchestrator, WorkflowWorker
from test_inbound_event_runtime import _bundle
from test_runtime import make_runtime
from test_webhook_runtime_integration import _Serializer


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["job", "workflow", "inbound", "webhook"])
@pytest.mark.parametrize("mode", ["created", "failed_start"])
async def test_never_started_owned_resources_closed(kind: str, mode: str) -> None:
    scheduler = JobScheduler(InMemoryJobRepository(), CapabilityRegistry())
    if kind == "job":
        service: Any = scheduler
        owner: Any = JobWorker(service)
    elif kind == "workflow":
        service = WorkflowOrchestrator(InMemoryWorkflowRepository(), scheduler)
        owner = WorkflowWorker(service)
    elif kind == "inbound":
        bundle: Any = await _bundle()
        service = bundle.publisher
        owner = bundle.owner
    else:
        bundle = create_webhook_runtime(
            events=EventBus(),
            subscriptions=InMemoryWebhookSubscriptionRepository(),
            deliveries=InMemoryWebhookDeliveryRepository(),
            secrets=SecretsManager(),
            serializers=(_Serializer(),),
            egress_policies={"default": WebhookEgressPolicy("default")},
        )
        service = bundle.dispatcher
        owner = bundle.owner
    calls = []

    async def fail(_: Any) -> None:
        raise ValueError("fixture")

    def stop_lower(_: Any) -> None:
        assert service.closed
        calls.append("lower")

    specs = (
        ComponentSpec("lower", HookComponent(stop=stop_lower)),
        ComponentSpec("fail", HookComponent(start=fail)),
        ComponentSpec("owner", owner),
        ComponentSpec("legacy", HookComponent(stop=lambda _: calls.append("legacy"))),
    )
    runtime, bus, caps = make_runtime(components=specs)
    assert not (await runtime.snapshot()).active_components
    if mode == "failed_start":
        with pytest.raises(RuntimeStartError):
            await runtime.start()
        assert runtime.state is RuntimeState.FAILED
        assert service.closed and calls == ["lower"]
    await runtime.stop()
    assert runtime.state is RuntimeState.STOPPED
    assert service.closed and owner.state.value == "stopped"
    assert bus.closed and caps.closed
    assert calls == (["lower"] if mode == "failed_start" else [])
    if kind != "job":
        await scheduler.close()
