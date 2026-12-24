import asyncio
from typing import Any

import pytest

from phoenix_os.capabilities import CapabilityRegistry
from phoenix_os.jobs import InMemoryJobRepository, JobScheduler, JobWorker, JobWorkerStateError
from phoenix_os.workflows import (
    InMemoryWorkflowRepository,
    WorkflowOrchestrator,
    WorkflowWorker,
    WorkflowWorkerStateError,
)


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["job", "workflow"])
@pytest.mark.parametrize("mode", ["cancel_wait", "manual", "queued", "concurrent", "self_stop"])
async def test_worker_stop_boundary(monkeypatch: pytest.MonkeyPatch, kind: str, mode: str) -> None:
    scheduler = JobScheduler(InMemoryJobRepository(), CapabilityRegistry())
    if kind == "job":
        service: Any = scheduler
        worker: Any = JobWorker(service, poll_interval=60)
        method = "run_due"
        error: Any = JobWorkerStateError
    else:
        service = WorkflowOrchestrator(InMemoryWorkflowRepository(), scheduler)
        worker = WorkflowWorker(service, poll_interval=60)
        method = "recover"
        error = WorkflowWorkerStateError
    entered = asyncio.Event()
    first_done = asyncio.Event()
    release = asyncio.Event()
    close_entered = asyncio.Event()
    close_release = asyncio.Event()
    ticks = 0
    closes = 0
    cancelled = False
    original_close = service.close

    async def tick(**kwargs: Any) -> Any:
        nonlocal ticks, cancelled
        ticks += 1
        if mode in ("manual", "queued") and ticks == 1:
            first_done.set()
            return ()
        entered.set()
        if mode == "self_stop":
            with pytest.raises(error):
                await worker.stop(None)
            return ()
        if mode == "concurrent":
            return ()
        try:
            await release.wait()
        except asyncio.CancelledError:
            cancelled = True
            raise
        assert not service.closed
        return ()

    async def close() -> None:
        nonlocal closes
        closes += 1
        close_entered.set()
        if mode == "concurrent":
            await close_release.wait()
        await original_close()

    monkeypatch.setattr(service, method, tick)
    monkeypatch.setattr(service, "close", close)
    tasks = []
    await worker.start(None)
    try:
        if mode in ("manual", "queued"):
            await asyncio.wait_for(first_done.wait(), 1)
            tasks.append(asyncio.create_task(worker.run_once()))
        await asyncio.wait_for(entered.wait(), 1)
        if mode == "self_stop":
            await asyncio.sleep(0)
            assert worker.state.value == "running"
            await asyncio.wait_for(worker.stop(None), 1)
        elif mode == "cancel_wait":
            stopping: Any = asyncio.create_task(worker.stop(None))
            tasks.append(stopping)
            await asyncio.sleep(0)
            stopping.cancel()
            with pytest.raises(asyncio.CancelledError):
                await stopping
            assert not cancelled and not service.closed
            assert worker.state.value == "stopping"
            release.set()
            await asyncio.wait_for(worker.stop(None), 1)
        elif mode == "concurrent":
            first: Any = asyncio.create_task(worker.stop(None))
            tasks.append(first)
            await asyncio.wait_for(close_entered.wait(), 1)
            second: Any = asyncio.create_task(worker.stop(None))
            tasks.append(second)
            await asyncio.sleep(0)
            assert closes == 1 and not second.done()
            close_release.set()
            await asyncio.wait_for(asyncio.gather(first, second), 1)
        else:
            if mode == "queued":
                queued = asyncio.create_task(worker.run_once())
                tasks.append(queued)
                await asyncio.sleep(0)
            stopping = asyncio.create_task(worker.stop(None))
            tasks.append(stopping)
            await asyncio.sleep(0)
            assert not stopping.done() and not service.closed
            release.set()
            await asyncio.wait_for(tasks[0], 1)
            if mode == "queued":
                with pytest.raises(error):
                    await asyncio.wait_for(queued, 1)
            await asyncio.wait_for(stopping, 1)
            assert ticks == 2
        assert worker.state.value == "stopped" and service.closed and closes == 1
    finally:
        release.set()
        close_release.set()
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        # Drain fixture tasks even on baseline failure.
        if worker._task is not None:
            worker._stop_requested.set()
            if not worker._task.done():
                worker._task.cancel()
            await asyncio.gather(worker._task, return_exceptions=True)
        await original_close()
        await scheduler.close()
