import asyncio
from typing import Any

import pytest

from phoenix_os import (
    ComponentSpec,
    HookComponent,
    Request,
    Response,
    RuntimeState,
    RuntimeStateError,
)
from phoenix_os.capabilities import CapabilityDescriptor
from test_runtime import make_runtime


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["event", "provider", "request", "start_hook", "stop_hook"])
async def test_descendant_lifecycle_reentry(kind: str, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[Any] = []

    async def callback(_: Any) -> Any:
        for action in (runtime.stop, runtime.start):
            with pytest.raises(RuntimeStateError):
                await asyncio.create_task(action())
        seen.append(kind)
        return {"ok": True}

    components: Any = ()
    if kind == "start_hook":
        components = (ComponentSpec("fixture", HookComponent(start=callback)),)
    elif kind == "stop_hook":
        components = (ComponentSpec("fixture", HookComponent(stop=callback)),)
    runtime, bus, caps = make_runtime(components=components)
    try:
        await asyncio.wait_for(runtime.start(), 0.5)
        if kind == "event":
            await bus.subscribe("fixture", callback)
            assert (await asyncio.wait_for(bus.emit("fixture", source="fixture"), 0.5)).succeeded
        elif kind == "provider":
            await caps.register(CapabilityDescriptor("fixture"), callback)
            assert (await asyncio.wait_for(caps.invoke("fixture"), 0.5)).output == {"ok": True}
        elif kind == "request":

            async def handle(request: Any, *, deadline: Any = None) -> Response:
                await callback(request)
                return Response(status=200)

            monkeypatch.setattr(runtime.service("kernel"), "handle", handle)
            assert (
                await asyncio.wait_for(runtime.handle(Request(action="system.echo")), 0.5)
            ).status == 200
        if kind != "stop_hook":
            assert seen == [kind] and runtime.state is RuntimeState.RUNNING
        await asyncio.wait_for(runtime.stop(), 0.5)
        assert seen == [kind] and runtime.state is RuntimeState.STOPPED
    finally:
        if runtime.state in (RuntimeState.RUNNING, RuntimeState.FAILED):
            if kind != "stop_hook":
                await asyncio.wait_for(runtime.stop(deadline=0.5), 1)


@pytest.mark.asyncio
async def test_finished_parent_does_not_poison_child_lifecycle() -> None:
    runtime, bus, _caps = make_runtime()
    await runtime.start()
    released = asyncio.Event()
    child = None

    async def later() -> None:
        await released.wait()
        await runtime.stop()

    async def callback(_: Any) -> None:
        nonlocal child
        child = asyncio.create_task(later())

    await bus.subscribe("fixture", callback)
    assert (await bus.emit("fixture", source="fixture")).succeeded
    assert child is not None
    released.set()
    await asyncio.wait_for(child, 1)
    assert runtime.state is RuntimeState.STOPPED
