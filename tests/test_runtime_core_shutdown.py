import asyncio
from pathlib import Path
from typing import Any

import pytest

from phoenix_os import RuntimeDeadlineExceededError, RuntimeState, RuntimeStopError
from test_runtime import make_runtime


@pytest.mark.asyncio
@pytest.mark.parametrize("target", ["capabilities", "events"])
@pytest.mark.parametrize("mode", ["error", "cancel", "deadline"])
async def test_core_close_is_confirmed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target: str, mode: str
) -> None:
    runtime, events, caps = make_runtime()
    await runtime.start()
    service = caps if target == "capabilities" else events
    original = service.close
    entered = asyncio.Event()
    release = asyncio.Event()

    async def fail() -> None:
        entered.set()
        if mode == "error":
            raise RuntimeError("fixture close")
        await release.wait()
        await original()

    monkeypatch.setattr(service, "close", fail)
    if mode == "error":
        with pytest.raises(RuntimeStopError):
            await runtime.stop()
    elif mode == "cancel":
        task = asyncio.create_task(runtime.stop())
        await asyncio.wait_for(entered.wait(), 1)
        assert runtime.state is RuntimeState.STOPPING
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    else:
        with pytest.raises(RuntimeDeadlineExceededError):
            await asyncio.wait_for(runtime.stop(deadline=0.05), 1)
    assert runtime.state is RuntimeState.FAILED
    assert (await runtime.snapshot()).stopped_at is None
    assert not service.closed
    if target == "capabilities":
        assert not events.closed
    monkeypatch.setattr(service, "close", original)
    await runtime.stop()
    assert runtime.state is RuntimeState.STOPPED and caps.closed and events.closed  # type: ignore[comparison-overlap]


@pytest.mark.asyncio
async def test_event_close_ack_loss_can_retry(monkeypatch: pytest.MonkeyPatch) -> None:
    runtime, events, caps = make_runtime()
    await runtime.start()
    original = events.close

    async def close_then_raise() -> None:
        await original()
        raise RuntimeError("fixture acknowledgement lost")

    monkeypatch.setattr(events, "close", close_then_raise)
    with pytest.raises(RuntimeStopError):
        await runtime.stop()
    assert runtime.state is RuntimeState.FAILED
    assert events.closed and caps.closed
    monkeypatch.setattr(events, "close", original)
    await runtime.stop()
    assert runtime.state is RuntimeState.STOPPED  # type: ignore[comparison-overlap]


@pytest.mark.asyncio
async def test_stop_notification_cancellation_is_retriable() -> None:
    runtime, events, caps = make_runtime()
    await runtime.start()
    entered = asyncio.Event()

    async def wait(event: Any) -> None:
        entered.set()
        await asyncio.Event().wait()

    subscription = await events.subscribe("runtime.stopping", wait)
    task = asyncio.create_task(runtime.stop())
    await asyncio.wait_for(entered.wait(), 1)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert runtime.state is RuntimeState.FAILED
    await events.unsubscribe(subscription)
    await runtime.stop()
    assert runtime.state is RuntimeState.STOPPED and caps.closed and events.closed  # type: ignore[comparison-overlap]


@pytest.mark.asyncio
@pytest.mark.parametrize("target", ["capabilities", "events"])
async def test_return_without_closing_rejected(
    monkeypatch: pytest.MonkeyPatch, target: str
) -> None:
    runtime, events, caps = make_runtime()
    await runtime.start()
    service = caps if target == "capabilities" else events
    original = service.close

    async def no_op() -> None:
        pass

    monkeypatch.setattr(service, "close", no_op)
    with pytest.raises(RuntimeStopError) as exc:
        await runtime.stop()
    assert exc.value.failures[0].component == target
    assert runtime.state is RuntimeState.FAILED
    assert (await runtime.snapshot()).stopped_at is None
    assert not service.closed
    monkeypatch.setattr(service, "close", original)
    await runtime.stop()
    assert runtime.state is RuntimeState.STOPPED  # type: ignore[comparison-overlap]


@pytest.mark.asyncio
async def test_capability_close_ack_loss_keeps_event_bus(monkeypatch: pytest.MonkeyPatch) -> None:
    runtime, events, caps = make_runtime()
    await runtime.start()
    original = caps.close

    async def close_then_raise() -> None:
        await original()
        raise RuntimeError("fixture acknowledgement lost")

    monkeypatch.setattr(caps, "close", close_then_raise)
    with pytest.raises(RuntimeStopError):
        await runtime.stop()
    assert runtime.state is RuntimeState.FAILED
    assert caps.closed and not events.closed
    await runtime.stop()
    assert runtime.state is RuntimeState.STOPPED and events.closed  # type: ignore[comparison-overlap]


@pytest.mark.asyncio
async def test_concurrent_stop_waits_for_core_close(monkeypatch: pytest.MonkeyPatch) -> None:
    runtime, events, caps = make_runtime()
    await runtime.start()
    original = events.close
    entered = asyncio.Event()
    release = asyncio.Event()
    calls = 0

    async def close() -> None:
        nonlocal calls
        calls += 1
        entered.set()
        await release.wait()
        await original()

    monkeypatch.setattr(events, "close", close)
    first = asyncio.create_task(runtime.stop())
    await asyncio.wait_for(entered.wait(), 1)
    second = asyncio.create_task(runtime.stop())
    await asyncio.sleep(0)
    assert not first.done() and not second.done()
    assert runtime.state is RuntimeState.STOPPING and not events.closed
    release.set()
    await asyncio.wait_for(asyncio.gather(first, second), 1)
    assert calls == 1 and runtime.state is RuntimeState.STOPPED  # type: ignore[comparison-overlap]
    assert events.closed and caps.closed


@pytest.mark.asyncio
async def test_legacy_notification_is_not_confirmation() -> None:
    runtime, events, _caps = make_runtime()
    observations = []

    async def observe(event: Any) -> None:
        observations.append((event.payload["core_closure_pending"], runtime.state, events.closed))

    await events.subscribe("runtime.stopped", observe)
    await runtime.start()
    await runtime.stop()
    assert observations == [(True, RuntimeState.STOPPING, False)]
    assert runtime.state is RuntimeState.STOPPED and events.closed


@pytest.mark.asyncio
async def test_failure_notification_respects_remaining_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime, events, caps = make_runtime()
    await runtime.start()
    original = caps.close

    async def fail() -> None:
        raise RuntimeError("fixture")

    entered = asyncio.Event()

    async def notify(event: Any) -> None:
        entered.set()
        await asyncio.Event().wait()

    subscription = await events.subscribe("runtime.stop.failed", notify)
    monkeypatch.setattr(caps, "close", fail)
    with pytest.raises(RuntimeStopError):
        await asyncio.wait_for(runtime.stop(deadline=0.2), 2)
    assert entered.is_set()
    assert runtime.state is RuntimeState.FAILED
    await events.unsubscribe(subscription)
    monkeypatch.setattr(caps, "close", original)
    await runtime.stop()
    assert runtime.state is RuntimeState.STOPPED  # type: ignore[comparison-overlap]


@pytest.mark.asyncio
async def test_expired_deadline_does_not_wait_on_failure_observer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime, events, caps = make_runtime()
    await runtime.start()
    original = caps.close

    async def blocked() -> None:
        await asyncio.Event().wait()

    entered = asyncio.Event()

    async def notify(event: Any) -> None:
        entered.set()
        await asyncio.Event().wait()

    subscription = await events.subscribe("runtime.stop.failed", notify)
    monkeypatch.setattr(caps, "close", blocked)
    with pytest.raises(RuntimeDeadlineExceededError):
        await asyncio.wait_for(runtime.stop(deadline=0.05), 2)
    assert not entered.is_set()
    assert runtime.state is RuntimeState.FAILED
    await events.unsubscribe(subscription)
    monkeypatch.setattr(caps, "close", original)
    await runtime.stop()
    assert runtime.state is RuntimeState.STOPPED  # type: ignore[comparison-overlap]


@pytest.mark.asyncio
async def test_notification_fault_cannot_hide_runtime_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime, events, caps = make_runtime()
    await runtime.start()
    original = events.emit

    async def broken(name: Any, **kwargs: Any) -> Any:
        if name.startswith("runtime.stop"):
            raise RuntimeError("fixture")
        return await original(name, **kwargs)

    monkeypatch.setattr(events, "emit", broken)
    with pytest.raises(RuntimeStopError):
        await runtime.stop()
    assert runtime.state is RuntimeState.FAILED
    assert not caps.closed and not events.closed
    monkeypatch.setattr(events, "emit", original)
    await runtime.stop()
    assert runtime.state is RuntimeState.STOPPED  # type: ignore[comparison-overlap]


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["timeout", "cancel"])
async def test_waiting_stop_does_not_change_owner_state(
    monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    runtime, events, caps = make_runtime()
    await runtime.start()
    original = events.close
    entered = asyncio.Event()
    release = asyncio.Event()
    calls = 0

    async def close() -> None:
        nonlocal calls
        calls += 1
        entered.set()
        await release.wait()
        await original()

    monkeypatch.setattr(events, "close", close)
    first = asyncio.create_task(runtime.stop())
    try:
        await asyncio.wait_for(entered.wait(), 1)
        if mode == "timeout":
            with pytest.raises(RuntimeDeadlineExceededError):
                await asyncio.wait_for(runtime.stop(deadline=0.05), 1)
        else:
            second = asyncio.create_task(runtime.stop())
            await asyncio.sleep(0)
            second.cancel()
            with pytest.raises(asyncio.CancelledError):
                await second
        assert runtime.state is RuntimeState.STOPPING
        assert not first.done() and calls == 1 and caps.closed and not events.closed
    finally:
        release.set()
        await asyncio.wait_for(first, 1)
    assert runtime.state is RuntimeState.STOPPED and events.closed  # type: ignore[comparison-overlap]
