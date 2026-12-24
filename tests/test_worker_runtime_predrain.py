import asyncio
from typing import Any

import pytest

from phoenix_os import ComponentSpec, HookComponent, RuntimeDeadlineExceededError, RuntimeState
from phoenix_os.capabilities import CapabilityDescriptor, CapabilityRegistry
from phoenix_os.jobs import InMemoryJobRepository, JobScheduler, JobWorker
from phoenix_os.workflows import InMemoryWorkflowRepository, WorkflowOrchestrator, WorkflowWorker
from test_runtime import make_runtime


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["success", "timeout_retry"])
async def test_workers_drain_before_core_seal(monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    scheduler = JobScheduler(InMemoryJobRepository(), CapabilityRegistry())
    orchestration = WorkflowOrchestrator(InMemoryWorkflowRepository(), scheduler)
    jobs = JobWorker(scheduler, poll_interval=60)
    workflows = WorkflowWorker(orchestration, poll_interval=60)
    started = [asyncio.Event(), asyncio.Event()]
    release = asyncio.Event()
    completed: list[Any] = []
    stopped = []

    async def stop_dependency(_: Any) -> None:
        assert completed == ["job", "workflow"] or completed == ["workflow", "job"]
        assert scheduler.closed and orchestration.closed
        stopped.append(True)

    runtime, bus, caps = make_runtime(
        components=(
            ComponentSpec("dependency", HookComponent(stop=stop_dependency)),
            ComponentSpec("jobs", jobs),
            ComponentSpec("workflows", workflows),
        )
    )

    async def provider(_: Any) -> Any:
        return {"ok": True}

    await caps.register(CapabilityDescriptor("fixture"), provider)

    async def work(index: Any, **kwargs: Any) -> Any:
        started[index].set()
        await release.wait()
        assert caps.invocations_sealed and bus.publications_sealed
        assert not scheduler.closed and not orchestration.closed
        assert (await caps.invoke("fixture")).output == {"ok": True}
        assert (await bus.emit("fixture", source="worker")).succeeded
        completed.append(("job", "workflow")[index])
        return ()

    async def job(**kwargs: Any) -> Any:
        return await work(0, **kwargs)

    async def workflow(**kwargs: Any) -> Any:
        return await work(1, **kwargs)

    monkeypatch.setattr(scheduler, "run_due", job)
    monkeypatch.setattr(orchestration, "recover", workflow)
    task = None
    await runtime.start()
    try:
        await asyncio.wait_for(asyncio.gather(*(x.wait() for x in started)), 1)
        task = asyncio.create_task(runtime.stop(deadline=0.05 if mode == "timeout_retry" else None))
        for _ in range(100):
            if jobs.state.value == workflows.state.value == "stopping":
                break
            await asyncio.sleep(0.005)
        else:
            pytest.fail("both worker admissions must seal before waiting")
        assert caps.invocations_sealed and bus.publications_sealed
        assert not scheduler.closed and not orchestration.closed
        if mode == "timeout_retry":
            with pytest.raises(RuntimeDeadlineExceededError):
                await task
            assert runtime.state is RuntimeState.FAILED
            assert not stopped and not scheduler.closed
            assert jobs is not None
            assert not jobs._task.done() and not workflows._task.done()  # type: ignore[union-attr]
            release.set()
            await asyncio.wait_for(runtime.stop(), 1)
        else:
            release.set()
            await asyncio.wait_for(task, 1)
        assert sorted(completed) == ["job", "workflow"]
        assert stopped == [True] and runtime.state is RuntimeState.STOPPED
        assert caps.closed and bus.closed
    finally:
        release.set()
        if task is not None and not task.done():
            task.cancel()
        if task is not None:
            await asyncio.gather(task, return_exceptions=True)
        if runtime.state in (RuntimeState.RUNNING, RuntimeState.FAILED):
            await asyncio.wait_for(runtime.stop(deadline=0.5), 1)
