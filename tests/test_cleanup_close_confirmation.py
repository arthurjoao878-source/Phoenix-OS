import asyncio
from datetime import timedelta
from typing import Any

import pytest

from phoenix_os import ComponentSpec, HookComponent, RuntimeState, RuntimeStopError
from phoenix_os.agent import (
    AgentServiceUnavailableError,
    AgentWorkspaceCleanupRuntime,
    AgentWorkspaceCleanupRuntimeConfiguration,
)
from phoenix_os.runtime import RuntimeContext
from phoenix_os.runtime.errors import ShutdownUnconfirmedError
from test_agent_workspace_cleanup_runtime import _CancellationSuppressingOwner
from test_runtime import make_runtime


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["timeout", "cancel", "concurrent", "runtime"])
async def test_cleanup_retains_pending_worker(mode: str) -> None:
    owner = _CancellationSuppressingOwner()
    cleanup = AgentWorkspaceCleanupRuntime(
        configuration=AgentWorkspaceCleanupRuntimeConfiguration(
            interval=timedelta(milliseconds=10), shutdown_timeout=timedelta(milliseconds=30)
        ),
        owner=owner,
    )
    lower = []
    runtime = None
    context = RuntimeContext(services={})
    if mode == "runtime":
        runtime, bus, caps = make_runtime(
            components=(
                ComponentSpec("dependency", HookComponent(stop=lambda _: lower.append(True))),
                ComponentSpec("cleanup", cleanup),
            )
        )
        await runtime.start()
    else:
        await cleanup.start(context)
    await asyncio.wait_for(owner.started.wait(), 1)
    worker = cleanup._worker
    scheduler = cleanup._scheduler
    assert worker is not None and scheduler is not None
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
            task = asyncio.create_task(cleanup.close())
            tasks.append(task)
            await asyncio.wait_for(owner.cancelled.wait(), 1)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        elif mode == "concurrent":
            tasks = [asyncio.create_task(cleanup.close()) for _ in range(2)]
            results = await asyncio.wait_for(asyncio.gather(*tasks, return_exceptions=True), 1)
            assert all(isinstance(result, ShutdownUnconfirmedError) for result in results)
        else:
            with pytest.raises(ShutdownUnconfirmedError):
                await asyncio.wait_for(cleanup.close(), 1)
        await asyncio.wait_for(owner.cancelled.wait(), 1)
        assert not cleanup.closed and not cleanup.running
        assert cleanup._worker is worker and not worker.done()
        assert scheduler.done() and cleanup.queued_cycles == 0
        with pytest.raises(AgentServiceUnavailableError):
            await cleanup.start(context)
        owner.release.set()
        await asyncio.wait_for(worker, 1)
        if runtime is not None:
            await runtime.stop()
            assert lower == [True] and runtime.state is RuntimeState.STOPPED
        else:
            await cleanup.close()
        assert cleanup.closed and cleanup._worker is None and cleanup._scheduler is None
    finally:
        owner.release.set()
        await asyncio.gather(*tasks, worker, scheduler, return_exceptions=True)
        if runtime is not None and runtime.state is RuntimeState.FAILED:
            await runtime.stop()
        elif not cleanup.closed:
            await cleanup.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("child", [False, True])
async def test_cleanup_reentrant_close_denied(monkeypatch: pytest.MonkeyPatch, child: bool) -> None:
    owner = _CancellationSuppressingOwner()
    cleanup = AgentWorkspaceCleanupRuntime(
        configuration=AgentWorkspaceCleanupRuntimeConfiguration(
            interval=timedelta(milliseconds=10), shutdown_timeout=timedelta(milliseconds=30)
        ),
        owner=owner,
    )
    complete = asyncio.Event()
    rejected = []

    async def work() -> int:
        try:
            if child:
                await asyncio.create_task(cleanup.close())
            else:
                await cleanup.close()
        except ShutdownUnconfirmedError:
            rejected.append(True)
        finally:
            complete.set()
        return 0

    monkeypatch.setattr(owner, "cleanup_once", work)
    await cleanup.start(RuntimeContext(services={}))
    worker: Any = cleanup._worker
    scheduler: Any = cleanup._scheduler
    try:
        await asyncio.wait_for(complete.wait(), 1)
        assert rejected == [True] and cleanup.running and not cleanup.closed
    finally:
        await cleanup.close()
        await asyncio.gather(worker, scheduler, return_exceptions=True)
