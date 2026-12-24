import asyncio
from datetime import UTC, datetime
from typing import Any

import pytest

from phoenix_os.capabilities import CapabilityRegistry
from phoenix_os.jobs import (
    InMemoryJobRepository,
    JobSchedule,
    JobScheduler,
    JobSchedulerClosedError,
    JobSpec,
)
from phoenix_os.workflows import (
    InMemoryWorkflowRepository,
    WorkflowDefinition,
    WorkflowOrchestrator,
    WorkflowOrchestratorClosedError,
    WorkflowStep,
)


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["job", "workflow"])
@pytest.mark.parametrize("mode", ["normal", "cancel_close", "cancel_work", "self_close"])
async def test_direct_service_drain(monkeypatch: pytest.MonkeyPatch, kind: str, mode: str) -> None:
    now = datetime.now(UTC)
    jobs_repo = InMemoryJobRepository()
    jobs = JobScheduler(jobs_repo, CapabilityRegistry())
    if kind == "job":
        repo: Any = jobs_repo
        service: Any = jobs
        error: Any = JobSchedulerClosedError

        async def start() -> Any:
            return await jobs.schedule(
                JobSpec(capability="fixture", schedule=JobSchedule(now)), now=now
            )

        async def read() -> Any:
            return await jobs.snapshot()
    else:
        repo = InMemoryWorkflowRepository()
        service = WorkflowOrchestrator(repo, jobs)
        error = WorkflowOrchestratorClosedError

        async def start() -> Any:
            return await service.start(
                WorkflowDefinition("fixture", (WorkflowStep("step", "fixture"),)), now=now
            )

        async def read() -> Any:
            return await service.list_all()

    entered = asyncio.Event()
    release = asyncio.Event()
    original = repo.add

    async def add(record: Any) -> None:
        entered.set()
        if mode == "self_close":
            with pytest.raises(error):
                await service.close()
        await release.wait()
        assert not service.closed
        await original(record)

    monkeypatch.setattr(repo, "add", add)
    work = asyncio.create_task(start())
    closer = None
    try:
        await asyncio.wait_for(entered.wait(), 1)
        closer = asyncio.create_task(service.close())
        await asyncio.sleep(0)
        assert not closer.done() and not service.closed
        with pytest.raises(error):
            await read()
        if mode == "cancel_close":
            closer.cancel()
            with pytest.raises(asyncio.CancelledError):
                await closer
            assert not service.closed
            with pytest.raises(error):
                await read()
            closer = asyncio.create_task(service.close())
        if mode == "cancel_work":
            work.cancel()
            with pytest.raises(asyncio.CancelledError):
                await work
        else:
            release.set()
            assert await asyncio.wait_for(work, 1) is not None
        await asyncio.wait_for(closer, 1)
        assert service.closed
        await service.close()
        if kind == "workflow":
            assert not jobs.closed
    finally:
        release.set()
        for task in (work, closer):
            if task is not None and not task.done():
                task.cancel()
        await asyncio.gather(
            *(task for task in (work, closer) if task is not None), return_exceptions=True
        )
        await service.close()
        await jobs.close()
