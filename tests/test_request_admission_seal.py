import asyncio
from typing import Any

import pytest

from phoenix_os import (
    Request,
    Response,
    RuntimeDeadlineExceededError,
    RuntimeNotRunningError,
    RuntimeState,
    RuntimeStateError,
)
from phoenix_os.capabilities import CapabilityDescriptor, CapabilityRegistryClosedError
from phoenix_os.events import BusClosedError
from test_runtime import make_runtime


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["request", "notification"])
async def test_new_core_roots_denied_at_stop_entry(
    monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    runtime, bus, caps = make_runtime()
    await runtime.start()
    entered = asyncio.Event()
    stopping = asyncio.Event()
    release = asyncio.Event()
    notified = asyncio.Event()
    calls = []
    shutdown_budget = None
    original_shutdown = runtime._shutdown

    async def capture_budget(budget: Any) -> Any:
        nonlocal shutdown_budget
        shutdown_budget = budget
        return await original_shutdown(budget)

    monkeypatch.setattr(runtime, "_shutdown", capture_budget)

    async def provider(_: Any) -> Any:
        calls.append("capability")
        return {"ok": True}

    async def handle(request: Any, *, deadline: Any = None) -> Response:
        entered.set()
        await release.wait()
        with pytest.raises(RuntimeStateError):
            await asyncio.create_task(runtime.stop())
        assert (await caps.invoke("fixture")).output == {"ok": True}
        assert (await bus.emit("fixture", source="request")).succeeded
        return Response(status=200)

    async def observer(_: Any) -> None:
        stopping.set()
        assert bus.publications_sealed and caps.invocations_sealed
        with pytest.raises(CapabilityRegistryClosedError):
            await caps.invoke("fixture")
        if mode == "notification":
            await notified.wait()

    await caps.register(CapabilityDescriptor("fixture"), provider)
    await bus.subscribe("runtime.stopping", observer)
    monkeypatch.setattr(runtime.service("kernel"), "handle", handle)
    task = asyncio.create_task(runtime.handle(Request("system.echo")))
    close = None
    try:
        await asyncio.wait_for(entered.wait(), 1)
        # Trigger the deadline after observing the sealed admission boundary,
        # rather than racing the scheduler with a 60 ms startup budget.
        close = asyncio.create_task(runtime.stop(deadline=5))
        await asyncio.wait_for(stopping.wait(), 1)
        assert runtime.state is RuntimeState.STOPPING
        with pytest.raises(BusClosedError):
            await bus.emit("fixture", source="external")
        with pytest.raises(CapabilityRegistryClosedError):
            await caps.invoke("fixture")
        with pytest.raises(RuntimeNotRunningError):
            await runtime.handle(Request("system.echo"))
        assert shutdown_budget is not None
        shutdown_budget.reschedule(asyncio.get_running_loop().time())
        with pytest.raises(RuntimeDeadlineExceededError):
            await asyncio.wait_for(close, 1)
        assert runtime.state is RuntimeState.FAILED  # type: ignore[comparison-overlap]
        assert not bus.closed and not caps.closed
        release.set()
        notified.set()
        assert (await asyncio.wait_for(task, 1)).status == 200
        assert calls == ["capability"]
        await runtime.stop()
        assert runtime.state is RuntimeState.STOPPED
        assert bus.closed and caps.closed
    finally:
        release.set()
        notified.set()
        for t in (task, close):
            if t is not None and not t.done():
                t.cancel()
        await asyncio.gather(*(t for t in (task, close) if t is not None), return_exceptions=True)
        if runtime.state is RuntimeState.FAILED:
            await runtime.stop(deadline=1)
