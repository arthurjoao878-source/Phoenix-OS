import asyncio
from typing import Any

import pytest

from phoenix_os import (
    RuntimeState,
    RuntimeStateError,
)
from test_runtime import make_runtime


@pytest.mark.asyncio
async def test_lifecycle_callback_cannot_reenter_stop() -> None:
    runtime, bus, _caps = make_runtime()
    await runtime.start()
    seen = []

    async def callback(event: Any) -> None:
        with pytest.raises(RuntimeStateError):
            await runtime.stop()
        seen.append(runtime.state)

    await bus.subscribe("runtime.stopping", callback)
    await asyncio.wait_for(runtime.stop(), 0.5)
    assert seen == [RuntimeState.STOPPING]
    assert runtime.state is RuntimeState.STOPPED


@pytest.mark.asyncio
async def test_external_callback_cannot_stop_its_own_runtime() -> None:
    runtime, bus, _caps = make_runtime()
    await runtime.start()
    seen = []

    async def callback(event: Any) -> None:
        with pytest.raises(RuntimeStateError):
            await runtime.stop()
        seen.append(runtime.state)

    await bus.subscribe("fixture", callback)
    report = await asyncio.wait_for(bus.emit("fixture", source="fixture"), 0.5)
    assert report.succeeded and seen == [RuntimeState.RUNNING]
    await runtime.stop()


@pytest.mark.asyncio
async def test_provider_cannot_stop_own_runtime() -> None:
    from phoenix_os.capabilities import CapabilityDescriptor

    runtime, _bus, caps = make_runtime()
    await runtime.start()

    async def provider(_: Any) -> Any:
        with pytest.raises(RuntimeStateError):
            await runtime.stop()
        assert runtime.state is RuntimeState.RUNNING
        return {"ok": True}

    await caps.register(CapabilityDescriptor("fixture"), provider)
    result = await asyncio.wait_for(caps.invoke("fixture"), 0.5)
    assert result.output == {"ok": True}
    await runtime.stop()


@pytest.mark.asyncio
async def test_component_stop_hook_cannot_reenter() -> None:
    from phoenix_os import ComponentSpec, HookComponent

    seen = []

    async def stop(context: Any) -> None:
        with pytest.raises(RuntimeStateError):
            await context.services["runtime"].stop()
        seen.append(True)

    runtime, _bus, _caps = make_runtime(
        components=(ComponentSpec("fixture", HookComponent(stop=stop)),)
    )
    await runtime.start()
    await asyncio.wait_for(runtime.stop(), 0.5)
    assert seen == [True] and runtime.state is RuntimeState.STOPPED


@pytest.mark.asyncio
async def test_start_hook_cannot_reenter_lifecycle() -> None:
    from phoenix_os import ComponentSpec, HookComponent

    seen = []

    async def start(context: Any) -> None:
        runtime = context.services["runtime"]
        for action in (runtime.start, runtime.stop):
            with pytest.raises(RuntimeStateError):
                await action()
        seen.append(True)

    runtime, _bus, _caps = make_runtime(
        components=(ComponentSpec("fixture", HookComponent(start=start)),)
    )
    await asyncio.wait_for(runtime.start(), 0.5)
    assert seen == [True] and runtime.state is RuntimeState.RUNNING
    await runtime.stop()


@pytest.mark.asyncio
async def test_request_cannot_stop_own_runtime(monkeypatch: pytest.MonkeyPatch) -> None:
    from phoenix_os import Request, Response

    runtime, _bus, _caps = make_runtime()
    await runtime.start()

    async def handle(request: Any, *, deadline: Any = None) -> Response:
        with pytest.raises(RuntimeStateError):
            await runtime.stop()
        assert runtime.state is RuntimeState.RUNNING
        return Response(status=200)

    monkeypatch.setattr(runtime.service("kernel"), "handle", handle)
    result = await asyncio.wait_for(runtime.handle(Request(action="system.echo")), 0.5)
    assert result.status == 200
    assert (await runtime.snapshot()).in_flight_requests == 0
    await runtime.stop()
