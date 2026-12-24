import asyncio
from typing import Any

import pytest

from phoenix_os import ComponentSpec, HookComponent, RuntimeDeadlineExceededError, RuntimeState
from test_runtime import make_runtime


@pytest.mark.asyncio
@pytest.mark.parametrize("phase", ["start", "stop"])
async def test_suppressed_timeout_does_not_continue_lifecycle(phase: str) -> None:
    called = []

    async def swallow(_: Any) -> None:
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            return

    if phase == "start":
        components = (
            ComponentSpec("blocked", HookComponent(start=swallow)),
            ComponentSpec("next", HookComponent(start=lambda _: called.append("next"))),
        )
    else:
        components = (
            ComponentSpec("next", HookComponent(stop=lambda _: called.append("next"))),
            ComponentSpec("blocked", HookComponent(stop=swallow)),
        )
    runtime, bus, caps = make_runtime(components=components)
    if phase == "stop":
        await runtime.start()
    with pytest.raises(RuntimeDeadlineExceededError):
        await asyncio.wait_for(getattr(runtime, phase)(deadline=0.03), 1)
    assert runtime.state is RuntimeState.FAILED and not called
    assert not bus.closed and not caps.closed
    if phase == "stop":
        assert (await runtime.snapshot()).active_components == ("next",)
    await runtime.stop()
    assert runtime.state is RuntimeState.STOPPED  # type: ignore[comparison-overlap]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "name", ["runtime.starting", "runtime.started", "runtime.stopping", "runtime.stopped"]
)
async def test_suppressed_notification_timeout_does_not_confirm(name: str) -> None:
    runtime, bus, caps = make_runtime()

    async def swallow(_: Any) -> None:
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            return

    token = await bus.subscribe(name, swallow)
    action = (
        runtime.start
        if name.startswith("runtime.start") and name not in ("runtime.stopping", "runtime.stopped")
        else runtime.stop
    )
    if action == runtime.stop:
        await runtime.start()
    with pytest.raises(RuntimeDeadlineExceededError):
        await asyncio.wait_for(action(deadline=0.03), 1)
    assert runtime.state is RuntimeState.FAILED and not bus.closed
    await bus.unsubscribe(token)
    await runtime.stop()
    assert runtime.state is RuntimeState.STOPPED and caps.closed  # type: ignore[comparison-overlap]


@pytest.mark.asyncio
@pytest.mark.parametrize("value", [True, float("nan"), float("inf")])
async def test_invalid_transition_deadline(value: Any) -> None:
    runtime, _, _ = make_runtime()
    with pytest.raises(ValueError):
        await runtime.start(deadline=value)
    with pytest.raises(ValueError):
        await runtime.stop(deadline=value)
    assert runtime.state is RuntimeState.CREATED
    await runtime.stop()
