import asyncio
from typing import Any

import pytest

from phoenix_os import ComponentSpec, RuntimeDeadlineExceededError, RuntimeState
from phoenix_os._core_operation_drain import CoreOperationDrain
from phoenix_os._service_operation_drain import ServiceOperationDrain
from test_inbound_event_publisher import _fixture
from test_runtime import make_runtime
from test_webhook_dispatcher import (
    _Clock,
    _delivery,
    _dispatcher,
    _QueueTransport,
    _RecordingSigner,
    _subscription,
    _success,
)


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["publisher", "dispatcher"])
async def test_real_batch_continues_after_seal(monkeypatch: pytest.MonkeyPatch, kind: str) -> None:
    if kind == "publisher":
        fixture = await _fixture()
        service: Any = fixture.publisher
        bus = fixture.bus
        method = "_due_events"
        run = service.publish_due
        expected = "published"
    else:
        subscription = _subscription()
        delivery = _delivery(subscription)
        _, _, service = await _dispatcher(
            subscriptions=(subscription,),
            deliveries=(delivery,),
            signer=_RecordingSigner(),
            transport=_QueueTransport((_success(),)),
            clock=_Clock(),
        )
        from phoenix_os.events import EventBus

        bus = EventBus()
        method = "_due_deliveries"
        run = service.dispatch_due
        expected = "succeeded"

    class Owner:
        def owned_operation_drains(self) -> Any:
            return (service._operations,)

        async def start(self, context: Any) -> None:
            pass

        async def stop(self, context: Any) -> None:
            await service.close()

    entered = asyncio.Event()
    release = asyncio.Event()
    original = getattr(service, method)

    async def due(*args: Any) -> Any:
        records = await original(*args)
        assert len(records) == 1
        entered.set()
        await release.wait()
        return records

    monkeypatch.setattr(service, method, due)
    runtime, bus, caps = make_runtime(events=bus, components=(ComponentSpec("owner", Owner()),))
    await runtime.start()
    task = asyncio.create_task(run())
    try:
        await asyncio.wait_for(entered.wait(), 1)
        with pytest.raises(RuntimeDeadlineExceededError):
            await asyncio.wait_for(runtime.stop(deadline=0.05), 1)
        assert runtime.state is RuntimeState.FAILED and not service.closed
        assert caps.invocations_sealed and bus.publications_sealed
        with pytest.raises(Exception, match="admission sealed"):
            await run()
        release.set()
        batch = await asyncio.wait_for(task, 1)
        assert len(batch.results) == 1 and batch.results[0].disposition.value == expected
        await runtime.stop()
        assert service.closed and runtime.state is RuntimeState.STOPPED  # type: ignore[comparison-overlap]
    finally:
        release.set()
        if not task.done():
            task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        if runtime.state is RuntimeState.FAILED:
            await runtime.stop()


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["error", "cancel"])
async def test_structured_batch_drains_children(mode: str) -> None:
    core = CoreOperationDrain()
    operations = ServiceOperationDrain(RuntimeError)
    operations.bind(core)
    entered = asyncio.Event()
    released = asyncio.Event()
    cleanup = asyncio.Event()
    finished = asyncio.Event()

    async def child() -> int:
        entered.set()
        try:
            await released.wait()
        finally:
            cleanup.set()
        return 1

    async def fail() -> None:
        await entered.wait()
        raise ValueError("fixture")

    async def parent() -> Any:
        with operations.operation():
            try:
                return await operations.batch((child, fail))
            finally:
                finished.set()

    task = asyncio.create_task(parent())
    await asyncio.wait_for(entered.wait(), 1)
    drain = asyncio.create_task(core.seal_and_drain())
    await asyncio.sleep(0)
    assert not drain.done() and not task.done()
    if mode == "cancel":
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    else:
        released.set()
        with pytest.raises(ValueError, match="fixture"):
            await task
    await asyncio.wait_for(drain, 1)
    assert cleanup.is_set() and finished.is_set()
    with pytest.raises(RuntimeError, match="sealed"):
        with operations.operation():
            pass
