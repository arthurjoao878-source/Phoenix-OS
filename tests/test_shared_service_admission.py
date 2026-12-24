import asyncio
from datetime import UTC, datetime
from typing import Any

import pytest

from phoenix_os import ComponentSpec, RuntimeDeadlineExceededError, RuntimeState, RuntimeStateError
from phoenix_os.capabilities import CapabilityRegistry
from phoenix_os.jobs import (
    InMemoryJobRepository,
    JobSchedule,
    JobScheduler,
    JobSchedulerClosedError,
    JobSpec,
    JobWorker,
)
from phoenix_os.workflows import (
    InMemoryWorkflowRepository,
    WorkflowDefinition,
    WorkflowOrchestrator,
    WorkflowOrchestratorClosedError,
    WorkflowStep,
    WorkflowWorker,
)
from test_runtime import make_runtime


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["job", "workflow"])
async def test_runtime_drain_tracks_direct_operations(
    monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    now = datetime.now(UTC)
    job_repo = InMemoryJobRepository()
    runtime, bus, caps = make_runtime()
    # Build the actual owning runtime with the same service dependencies.
    await runtime.stop()
    from phoenix_os.events import EventBus

    bus = EventBus()
    jobs = JobScheduler(job_repo, CapabilityRegistry(), events=bus)
    workflow_repo = InMemoryWorkflowRepository()
    workflows: Any = WorkflowOrchestrator(workflow_repo, jobs, events=bus)
    jw = JobWorker(jobs, poll_interval=60)
    ww = WorkflowWorker(workflows, poll_interval=60)
    runtime, bus, caps = make_runtime(
        events=bus, components=(ComponentSpec("jobs", jw), ComponentSpec("workflows", ww))
    )
    repo = job_repo if kind == "job" else workflow_repo
    service = jobs if kind == "job" else workflows
    error = JobSchedulerClosedError if kind == "job" else WorkflowOrchestratorClosedError
    entered = asyncio.Event()
    release = asyncio.Event()
    original = repo.add

    async def add(record: Any) -> None:
        entered.set()
        with pytest.raises(RuntimeStateError):
            await asyncio.create_task(runtime.stop())
        await release.wait()
        assert not jobs.closed and not workflows.closed
        await original(record)

    monkeypatch.setattr(repo, "add", add)
    await runtime.start()
    work = None
    try:
        with pytest.raises(error):
            await service.close()
        if kind == "job":
            work = asyncio.create_task(
                jobs.schedule(JobSpec(capability="fixture", schedule=JobSchedule(now)), now=now)
            )
        else:
            work = asyncio.create_task(
                workflows.start(
                    WorkflowDefinition("fixture", (WorkflowStep("step", "fixture"),)), now=now
                )
            )
        await asyncio.wait_for(entered.wait(), 1)
        with pytest.raises(RuntimeDeadlineExceededError):
            await asyncio.wait_for(runtime.stop(deadline=0.08), 1)
        assert runtime.state is RuntimeState.FAILED
        assert bus.publications_sealed and caps.invocations_sealed
        assert not jobs.closed and not workflows.closed
        with pytest.raises(JobSchedulerClosedError):
            await jobs.snapshot()
        with pytest.raises(WorkflowOrchestratorClosedError):
            await workflows.list_all()
        release.set()
        assert await asyncio.wait_for(work, 1) is not None
        await asyncio.wait_for(runtime.stop(), 1)
        assert jobs.closed and workflows.closed and runtime.state is RuntimeState.STOPPED
    finally:
        release.set()
        if work is not None:
            if not work.done():
                work.cancel()
            await asyncio.gather(work, return_exceptions=True)
        if runtime.state in (RuntimeState.RUNNING, RuntimeState.FAILED):
            await runtime.stop(deadline=1)
