import asyncio
from typing import Any

import pytest

from phoenix_os import (
    ComponentSpec,
    HookComponent,
    RuntimeDeadlineExceededError,
    RuntimeStartError,
    RuntimeState,
)
from phoenix_os.runtime.errors import ShutdownUnconfirmedError
from test_runtime import make_runtime


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["error", "cancel", "timeout"])
async def test_startup_rollback_has_independent_budget(mode: str) -> None:
    failing = asyncio.Event()
    closing = asyncio.Event()
    release = asyncio.Event()
    lower = []

    async def fail(_: Any) -> None:
        failing.set()
        if mode == "error":
            raise ValueError("fixture")
        await asyncio.Event().wait()

    async def stop(_: Any) -> None:
        closing.set()
        await release.wait()

    runtime, bus, caps = make_runtime(
        components=(
            ComponentSpec("lower", HookComponent(stop=lambda _: lower.append(True))),
            ComponentSpec("upper", HookComponent(stop=stop)),
            ComponentSpec("failure", HookComponent(start=fail)),
        )
    )
    task = asyncio.create_task(
        runtime.start(deadline=0.03 if mode == "timeout" else None, rollback_deadline=0.04)
    )
    try:
        await asyncio.wait_for(failing.wait(), 1)
        if mode == "cancel":
            task.cancel()
        expected = {
            "error": RuntimeStartError,
            "cancel": asyncio.CancelledError,
            "timeout": RuntimeDeadlineExceededError,
        }[mode]
        with pytest.raises(expected) as exc:
            await asyncio.wait_for(task, 1)
        if mode != "cancel":
            assert len(exc.value.rollback_failures) == 1  # type: ignore[attr-defined]
            assert isinstance(exc.value.rollback_failures[0].exception, ShutdownUnconfirmedError)  # type: ignore[attr-defined]
        assert closing.is_set() and runtime.state is RuntimeState.FAILED
        assert (await runtime.snapshot()).active_components == ("lower", "upper")
        assert not lower and not bus.closed and not caps.closed
        release.set()
        await asyncio.wait_for(runtime.stop(), 1)
        assert lower == [True] and runtime.state is RuntimeState.STOPPED  # type: ignore[comparison-overlap]
    finally:
        release.set()
        if not task.done():
            task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        if runtime.state is RuntimeState.FAILED:
            await runtime.stop(deadline=1)


@pytest.mark.asyncio
async def test_rollback_budget_does_not_continue_after_suppressed_cancellation() -> None:
    lower = []

    async def fail(_: Any) -> None:
        raise ValueError("fixture")

    async def suppress(_: Any) -> None:
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            return

    runtime, bus, caps = make_runtime(
        components=(
            ComponentSpec("lower", HookComponent(stop=lambda _: lower.append(True))),
            ComponentSpec("upper", HookComponent(stop=suppress)),
            ComponentSpec("failure", HookComponent(start=fail)),
        )
    )
    with pytest.raises(RuntimeStartError) as exc:
        await asyncio.wait_for(runtime.start(rollback_deadline=0.04), 1)
    assert isinstance(exc.value.rollback_failures[0].exception, ShutdownUnconfirmedError)
    assert not lower and (await runtime.snapshot()).active_components == ("lower",)
    await runtime.stop()
    assert lower == [True] and bus.closed and caps.closed


@pytest.mark.asyncio
@pytest.mark.parametrize("value", [0, -1, float("inf"), float("nan"), True])
async def test_invalid_rollback_budget(value: Any) -> None:
    runtime, _, _ = make_runtime()
    with pytest.raises(ValueError, match="rollback deadline"):
        await runtime.start(rollback_deadline=value)
    assert runtime.state is RuntimeState.CREATED
    await runtime.stop()
