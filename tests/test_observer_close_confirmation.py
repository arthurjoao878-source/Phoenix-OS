import asyncio
from datetime import timedelta
from typing import Any

import pytest

from phoenix_os import ComponentSpec, HookComponent, RuntimeState, RuntimeStopError
from phoenix_os.agent import (
    AgentWorkspaceOperation,
    AgentWorkspaceOperationObservation,
    AgentWorkspaceOperationOutcome,
    ContentFreeAgentWorkspaceObserver,
)
from phoenix_os.agent import workspace_observer as module
from phoenix_os.events import EventBus
from phoenix_os.runtime import RuntimeContext
from phoenix_os.runtime.errors import ShutdownUnconfirmedError
from test_agent_workspace_observer import _ARTIFACT_ID, _context, _scope
from test_runtime import make_runtime


def observation() -> AgentWorkspaceOperationObservation:
    return AgentWorkspaceOperationObservation(
        operation=AgentWorkspaceOperation.READ,
        outcome=AgentWorkspaceOperationOutcome.SUCCEEDED,
        namespace=_scope().namespace,
        scope=_scope(),
        artifact_id=_ARTIFACT_ID,
        duration_ms=1,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["timeout", "cancel", "concurrent", "runtime"])
async def test_observer_does_not_confirm_pending_worker(
    monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    monkeypatch.setattr(module, "WORKSPACE_OBSERVER_SHUTDOWN_TIMEOUT", timedelta(milliseconds=30))
    events = EventBus()
    observer = ContentFreeAgentWorkspaceObserver(events=events)
    entered = asyncio.Event()
    cancelled = asyncio.Event()
    release = asyncio.Event()
    lower: list[Any] = []
    runtime = None

    async def deliver(_: Any) -> None:
        entered.set()
        try:
            await release.wait()
        except asyncio.CancelledError:
            cancelled.set()
            await release.wait()
        assert not lower

    monkeypatch.setattr(observer, "_deliver", deliver)
    if mode == "runtime":
        runtime, bus, caps = make_runtime(
            events=events,
            components=(
                ComponentSpec("dependency", HookComponent(stop=lambda _: lower.append(True))),
                ComponentSpec("observer", observer),
            ),
        )
        await runtime.start()
    else:
        await observer.start(RuntimeContext(services={}))
    observer.record(observation(), _context())
    await asyncio.wait_for(entered.wait(), 1)
    worker = observer._worker
    assert worker is not None
    tasks = []
    try:
        if mode == "runtime":
            with pytest.raises(RuntimeStopError) as exc:
                assert runtime is not None
                await asyncio.wait_for(runtime.stop(), 1)
            assert isinstance(exc.value.failures[0].exception, ShutdownUnconfirmedError)
            assert runtime is not None
            assert runtime.state is RuntimeState.FAILED and not lower
            assert not bus.closed and not caps.closed
        elif mode == "cancel":
            task = asyncio.create_task(observer.close())
            tasks.append(task)
            await asyncio.sleep(0)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        elif mode == "concurrent":
            tasks = [asyncio.create_task(observer.close()) for _ in range(2)]
            results = await asyncio.wait_for(asyncio.gather(*tasks, return_exceptions=True), 1)
            assert all(isinstance(result, ShutdownUnconfirmedError) for result in results)
        else:
            with pytest.raises(ShutdownUnconfirmedError):
                await asyncio.wait_for(observer.close(), 1)
        await asyncio.wait_for(cancelled.wait(), 1)
        assert not observer.closed and not observer.running
        assert observer._worker is worker and not worker.done()
        observer.record(observation(), _context())
        assert observer.queued_observations == 0
        release.set()
        await asyncio.wait_for(asyncio.shield(worker), 1)
        if runtime is not None:
            await runtime.stop()
            assert runtime.state is RuntimeState.STOPPED and lower == [True]
        else:
            await observer.close()
        assert observer.closed and observer._worker is None
    finally:
        release.set()
        await asyncio.gather(*tasks, worker, return_exceptions=True)
        if runtime is not None and runtime.state is RuntimeState.FAILED:
            await runtime.stop()
        elif not observer.closed:
            await observer.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("child", [False, True])
async def test_observer_cannot_close_from_delivery(
    monkeypatch: pytest.MonkeyPatch, child: bool
) -> None:
    monkeypatch.setattr(module, "WORKSPACE_OBSERVER_SHUTDOWN_TIMEOUT", timedelta(milliseconds=30))
    observer = ContentFreeAgentWorkspaceObserver(events=EventBus())
    completed = asyncio.Event()
    rejected = []

    async def deliver(_: Any) -> None:
        try:
            if child:
                await asyncio.create_task(observer.close())
            else:
                await observer.close()
        except ShutdownUnconfirmedError:
            rejected.append(True)
        finally:
            completed.set()

    monkeypatch.setattr(observer, "_deliver", deliver)
    await observer.start(RuntimeContext(services={}))
    worker = observer._worker
    observer.record(observation(), _context())
    try:
        await asyncio.wait_for(completed.wait(), 1)
        assert rejected == [True] and observer.running and not observer.closed
    finally:
        await observer.close()
        if worker is not None:
            await asyncio.gather(worker, return_exceptions=True)
