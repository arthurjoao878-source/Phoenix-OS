import asyncio
from typing import Any

import pytest

from phoenix_os import (
    ComponentSpec,
    HookComponent,
    RuntimeDeadlineExceededError,
    RuntimeState,
)
from test_runtime import make_runtime


@pytest.mark.asyncio
async def test_external_event_must_drain_before_component_stop() -> None:
    entered = asyncio.Event()
    release = asyncio.Event()
    alive = True

    async def callback(event: Any) -> None:
        entered.set()
        await release.wait()
        assert alive

    async def stop(context: Any) -> None:
        nonlocal alive
        alive = False

    runtime, bus, _caps = make_runtime(
        components=(ComponentSpec("fixture", HookComponent(stop=stop)),)
    )
    await runtime.start()
    await bus.subscribe("fixture", callback)
    work = asyncio.create_task(bus.emit("fixture", source="fixture"))
    try:
        await asyncio.wait_for(entered.wait(), 1)
        with pytest.raises(RuntimeDeadlineExceededError):
            await asyncio.wait_for(runtime.stop(deadline=0.05), 1)
        assert runtime.state is RuntimeState.FAILED and alive
        release.set()
        report = await asyncio.wait_for(work, 1)
        assert report.succeeded
        await asyncio.wait_for(runtime.stop(), 1)
        assert not alive and runtime.state is RuntimeState.STOPPED
    finally:
        release.set()
        if not work.done():
            work.cancel()
        await asyncio.gather(work, return_exceptions=True)


@pytest.mark.asyncio
@pytest.mark.parametrize("direction", ["event_to_capability", "capability_to_event"])
async def test_cross_resource_continuation(direction: str) -> None:
    from phoenix_os.capabilities import CapabilityDescriptor, CapabilityRegistryClosedError
    from phoenix_os.events import BusClosedError

    entered = asyncio.Event()
    proceed = asyncio.Event()
    completed = []
    runtime, bus, caps = make_runtime()
    await runtime.start()

    async def provider(_: Any) -> Any:
        if direction == "capability_to_event":
            entered.set()
            await proceed.wait()
            assert (await bus.emit("nested", source="fixture")).succeeded
        completed.append("capability")
        return {"ok": True}

    async def callback(_: Any) -> None:
        if direction == "event_to_capability":
            entered.set()
            await proceed.wait()
            with pytest.raises(BusClosedError):
                await asyncio.create_task(bus.emit("untracked", source="fixture"))
            assert (await caps.invoke("fixture")).output == {"ok": True}
        completed.append("event")

    await caps.register(CapabilityDescriptor("fixture"), provider)
    await bus.subscribe("nested", callback)
    work = asyncio.create_task(
        bus.emit("nested", source="fixture")
        if direction == "event_to_capability"
        else caps.invoke("fixture")
    )
    try:
        await asyncio.wait_for(entered.wait(), 1)
        with pytest.raises(RuntimeDeadlineExceededError):
            await asyncio.wait_for(runtime.stop(deadline=0.05), 1)
        assert runtime.state is RuntimeState.FAILED
        assert bus.publications_sealed and caps.invocations_sealed
        with pytest.raises(BusClosedError):
            await bus.emit("nested", source="unadmitted")
        with pytest.raises(CapabilityRegistryClosedError):
            await caps.invoke("fixture")
        proceed.set()
        result: Any = await asyncio.wait_for(work, 1)
        if direction == "event_to_capability":
            assert result.succeeded
        assert completed == (
            ["capability", "event"]
            if direction == "event_to_capability"
            else ["event", "capability"]
        )
        await asyncio.wait_for(runtime.stop(), 1)
        assert runtime.state is RuntimeState.STOPPED and bus.closed and caps.closed  # type: ignore[comparison-overlap]
    finally:
        proceed.set()
        if not work.done():
            work.cancel()
        await asyncio.gather(work, return_exceptions=True)


@pytest.mark.asyncio
async def test_lifecycle_emission_does_not_admit_capability() -> None:
    from phoenix_os.capabilities import CapabilityDescriptor, CapabilityRegistryClosedError

    observed = []

    async def stop(context: Any) -> None:
        report = await context.services["events"].emit("cleanup", source="fixture")
        assert report.succeeded

    runtime, bus, caps = make_runtime(
        components=(ComponentSpec("fixture", HookComponent(stop=stop)),)
    )

    async def provider(_: Any) -> None:
        pytest.fail("capability ran during teardown")

    async def cleanup(_: Any) -> None:
        with pytest.raises(CapabilityRegistryClosedError):
            await caps.invoke("fixture")
        observed.append("cleanup")

    await runtime.start()
    await caps.register(CapabilityDescriptor("fixture"), provider)  # type: ignore[arg-type]
    await bus.subscribe("cleanup", cleanup)
    await asyncio.wait_for(runtime.stop(), 1)
    assert observed == ["cleanup"] and runtime.state is RuntimeState.STOPPED


@pytest.mark.asyncio
async def test_bound_resources_cannot_be_closed_outside_runtime() -> None:
    from phoenix_os.capabilities import CapabilityDescriptor, CapabilityRegistryClosedError
    from phoenix_os.events import BusClosedError

    runtime, bus, caps = make_runtime()
    await runtime.start()

    async def provider(_: Any) -> Any:
        return {"ok": True}

    await caps.register(CapabilityDescriptor("fixture"), provider)
    with pytest.raises(BusClosedError):
        await bus.close()
    with pytest.raises(CapabilityRegistryClosedError):
        await caps.close()
    with pytest.raises(CapabilityRegistryClosedError):
        await caps.quiesce_invocations()
    assert not bus.publications_sealed and not caps.invocations_sealed
    assert (await caps.invoke("fixture")).output == {"ok": True}
    await runtime.stop()
    await bus.close()
    await caps.close()
    assert bus.closed and caps.closed


@pytest.mark.asyncio
async def test_resource_cannot_be_bound_to_second_runtime() -> None:
    runtime, bus, _caps = make_runtime()
    await runtime.start()
    with pytest.raises(RuntimeError, match="runtime ownership"):
        make_runtime(events=bus)
    assert (await bus.emit("fixture", source="fixture")).succeeded
    await runtime.stop()


@pytest.mark.asyncio
async def test_external_close_rejected_while_cross_resource_work_active() -> None:
    from phoenix_os.capabilities import CapabilityDescriptor
    from phoenix_os.events import BusClosedError

    runtime, bus, caps = make_runtime()
    await runtime.start()
    entered = asyncio.Event()
    proceed = asyncio.Event()

    async def provider(_: Any) -> Any:
        entered.set()
        await proceed.wait()
        assert (await bus.emit("fixture", source="fixture")).succeeded
        return {"ok": True}

    await caps.register(CapabilityDescriptor("fixture"), provider)
    work = asyncio.create_task(caps.invoke("fixture"))
    try:
        await asyncio.wait_for(entered.wait(), 1)
        with pytest.raises(BusClosedError):
            await bus.close()
        assert not bus.closed
        proceed.set()
        assert (await asyncio.wait_for(work, 1)).output == {"ok": True}
        await runtime.stop()
    finally:
        proceed.set()
        if not work.done():
            work.cancel()
        await asyncio.gather(work, return_exceptions=True)
