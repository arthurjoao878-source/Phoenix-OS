import asyncio
from typing import Any

import pytest

from phoenix_os.capabilities import (
    CapabilityDescriptor,
    CapabilityRegistry,
    CapabilityRegistryClosedError,
)
from phoenix_os.events import BusClosedError, EventBus


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["events", "capabilities"])
@pytest.mark.parametrize("mode", ["drain", "cancel_close", "cancel_work", "concurrent", "nested"])
async def test_resource_drain(kind: str, mode: str) -> None:
    resource: Any = EventBus() if kind == "events" else CapabilityRegistry()
    entered = asyncio.Event()
    release = asyncio.Event()
    calls = []

    async def callback(_request: Any) -> Any:
        calls.append("enter")
        if mode == "nested":
            with pytest.raises(RuntimeError):
                await resource.close()
        entered.set()
        await release.wait()
        calls.append("exit")
        return {}

    if kind == "events":
        await resource.subscribe("fixture", callback)

        async def invoke() -> Any:
            return await resource.emit("fixture", source="fixture")

        rejected: Any = BusClosedError
    else:
        await resource.register(CapabilityDescriptor("fixture"), callback)

        async def invoke() -> Any:
            return await resource.invoke("fixture")

        rejected = CapabilityRegistryClosedError
    work = asyncio.create_task(invoke())
    closing = None
    other = None
    try:
        await asyncio.wait_for(entered.wait(), 1)
        closing = asyncio.create_task(resource.close())
        await asyncio.sleep(0)
        assert not closing.done() and not resource.closed
        with pytest.raises(rejected):
            await invoke()
        if mode == "cancel_close":
            closing.cancel()
            with pytest.raises(asyncio.CancelledError):
                await closing
            assert not resource.closed
            with pytest.raises(rejected):
                await invoke()
            closing = asyncio.create_task(resource.close())
        if mode == "concurrent":
            other = asyncio.create_task(resource.close())
            await asyncio.sleep(0)
            assert not other.done()
        if mode == "cancel_work":
            work.cancel()
            with pytest.raises(asyncio.CancelledError):
                await work
        else:
            release.set()
            await asyncio.wait_for(work, 1)
        await asyncio.wait_for(closing, 1)
        if other is not None:
            await asyncio.wait_for(other, 1)
        assert resource.closed
        assert calls == (["enter"] if mode == "cancel_work" else ["enter", "exit"])
        await resource.close()
    finally:
        release.set()
        for task in (work, closing, other):
            if task is not None and not task.done():
                task.cancel()
        await asyncio.gather(
            *(task for task in (work, closing, other) if task is not None), return_exceptions=True
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["events", "capabilities"])
async def test_runtime_retry_drains_direct_work(kind: str) -> None:
    from phoenix_os import RuntimeDeadlineExceededError, RuntimeState
    from test_runtime import make_runtime

    runtime, events, caps = make_runtime()
    await runtime.start()
    entered = asyncio.Event()
    release = asyncio.Event()

    async def callback(_: Any) -> Any:
        entered.set()
        await release.wait()
        return {}

    if kind == "events":
        await events.subscribe("fixture", callback)
        work = asyncio.create_task(events.emit("fixture", source="fixture"))
    else:
        await caps.register(CapabilityDescriptor("fixture"), callback)
        work = asyncio.create_task(caps.invoke("fixture"))  # type: ignore[arg-type]
    try:
        await asyncio.wait_for(entered.wait(), 1)
        with pytest.raises(RuntimeDeadlineExceededError):
            await asyncio.wait_for(runtime.stop(deadline=0.05), 1)
        assert runtime.state is RuntimeState.FAILED
        resource = events if kind == "events" else caps
        assert not resource.closed
        if kind == "events":
            assert events.publications_sealed
        else:
            assert caps.invocations_sealed
        assert not events.closed
        release.set()
        await asyncio.wait_for(work, 1)
        await asyncio.wait_for(runtime.stop(), 1)
        assert runtime.state is RuntimeState.STOPPED and events.closed and caps.closed  # type: ignore[comparison-overlap]
    finally:
        release.set()
        if not work.done():
            work.cancel()
        await asyncio.gather(work, return_exceptions=True)


@pytest.mark.asyncio
async def test_quiesce_precedes_component_teardown() -> None:
    from phoenix_os import ComponentSpec, HookComponent, RuntimeDeadlineExceededError, RuntimeState
    from test_runtime import make_runtime

    entered = asyncio.Event()
    release = asyncio.Event()
    component_alive = True
    registration = None

    async def provider(_: Any) -> Any:
        entered.set()
        await release.wait()
        assert component_alive
        return {"ok": True}

    async def start(context: Any) -> None:
        nonlocal registration
        registration = await context.services["capabilities"].register(
            CapabilityDescriptor("fixture"), provider
        )

    async def stop(context: Any) -> None:
        nonlocal component_alive
        assert registration is not None
        registry = context.services["capabilities"]
        assert registry.invocations_sealed and not registry.closed
        assert await registry.unregister(registration)
        component_alive = False

    runtime, events, caps = make_runtime(
        components=(ComponentSpec("fixture", HookComponent(start=start, stop=stop)),)
    )
    await runtime.start()
    work = asyncio.create_task(caps.invoke("fixture"))
    try:
        await asyncio.wait_for(entered.wait(), 1)
        with pytest.raises(RuntimeDeadlineExceededError):
            await asyncio.wait_for(runtime.stop(deadline=0.05), 1)
        assert runtime.state is RuntimeState.FAILED and component_alive
        assert caps.invocations_sealed and not caps.closed and not events.closed
        with pytest.raises(CapabilityRegistryClosedError):
            await caps.invoke("fixture")
        release.set()
        result = await asyncio.wait_for(work, 1)
        assert result.output == {"ok": True}
        await asyncio.wait_for(runtime.stop(), 1)
        assert runtime.state is RuntimeState.STOPPED and not component_alive  # type: ignore[comparison-overlap]
        assert caps.closed and events.closed
    finally:
        release.set()
        if not work.done():
            work.cancel()
        await asyncio.gather(work, return_exceptions=True)


@pytest.mark.asyncio
async def test_nested_invocation_remains_counted_after_inner_returns() -> None:
    registry = CapabilityRegistry()
    entered = asyncio.Event()
    release = asyncio.Event()

    async def inner(_: Any) -> Any:
        return {}

    async def outer(_: Any) -> Any:
        await registry.invoke("inner")
        entered.set()
        await release.wait()
        return {}

    await registry.register(CapabilityDescriptor("inner"), inner)
    await registry.register(CapabilityDescriptor("outer"), outer)
    work = asyncio.create_task(registry.invoke("outer"))
    await asyncio.wait_for(entered.wait(), 1)
    drain = asyncio.create_task(registry.quiesce_invocations())
    try:
        await asyncio.sleep(0)
        assert not drain.done() and registry.invocations_sealed
        release.set()
        await asyncio.wait_for(asyncio.gather(work, drain), 1)
        assert not registry.closed
        await registry.close()
        assert registry.closed
    finally:
        release.set()
        for task in (work, drain):
            if not task.done():
                task.cancel()
        await asyncio.gather(work, drain, return_exceptions=True)
