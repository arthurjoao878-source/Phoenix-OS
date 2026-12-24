import asyncio
from typing import Any

import pytest

from phoenix_os import (
    ComponentSpec,
    HookComponent,
    Request,
    RuntimeDeadlineExceededError,
    RuntimeNotRunningError,
    RuntimeStartError,
    RuntimeState,
)
from phoenix_os.capabilities import CapabilityRegistry
from phoenix_os.jobs import InMemoryJobRepository, JobScheduler, JobWorker
from phoenix_os.workflows import InMemoryWorkflowRepository, WorkflowOrchestrator, WorkflowWorker
from test_runtime import make_runtime


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["error", "cancel", "timeout"])
async def test_worker_rollback_drains_all_before_close(
    monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    scheduler = JobScheduler(InMemoryJobRepository(), CapabilityRegistry())
    orchestrator = WorkflowOrchestrator(InMemoryWorkflowRepository(), scheduler)
    jobs = JobWorker(scheduler, poll_interval=60)
    workflows = WorkflowWorker(orchestrator, poll_interval=60)
    entered = [asyncio.Event(), asyncio.Event()]
    failing = asyncio.Event()
    release = asyncio.Event()
    completed = []

    async def tick(i: Any, **kwargs: Any) -> Any:
        entered[i].set()
        await release.wait()
        assert not scheduler.closed and not orchestrator.closed
        completed.append(i)
        return ()

    async def job(**kwargs: Any) -> Any:
        return await tick(0, **kwargs)

    async def workflow(**kwargs: Any) -> Any:
        return await tick(1, **kwargs)

    async def fail(_: Any) -> None:
        await asyncio.gather(*(item.wait() for item in entered))
        failing.set()
        if mode == "error":
            raise RuntimeError("fixture")
        await asyncio.Event().wait()

    monkeypatch.setattr(scheduler, "run_due", job)
    monkeypatch.setattr(orchestrator, "recover", workflow)
    runtime, bus, caps = make_runtime(
        components=(
            ComponentSpec("jobs", jobs),
            ComponentSpec("workflows", workflows),
            ComponentSpec("failure", HookComponent(start=fail)),
        )
    )
    task = asyncio.create_task(runtime.start(deadline=0.15 if mode == "timeout" else None))
    try:
        await asyncio.wait_for(failing.wait(), 1)
        if mode == "cancel":
            task.cancel()
        for _ in range(100):
            if jobs.state.value == workflows.state.value == "stopping":
                break
            await asyncio.sleep(0.01)
        else:
            pytest.fail("all worker admissions must close before waiting")
        assert runtime.state is RuntimeState.FAILED
        assert not scheduler.closed and not orchestrator.closed
        release.set()
        expected = {
            "error": RuntimeStartError,
            "cancel": asyncio.CancelledError,
            "timeout": RuntimeDeadlineExceededError,
        }[mode]
        with pytest.raises(expected):
            await asyncio.wait_for(task, 1)
        assert sorted(completed) == [0, 1] and scheduler.closed and orchestrator.closed
        assert not (await runtime.snapshot()).active_components
        await runtime.stop()
        assert runtime.state is RuntimeState.STOPPED and bus.closed and caps.closed
    finally:
        release.set()
        if not task.done():
            task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        if runtime.state is RuntimeState.FAILED:
            await runtime.stop()


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["cancel", "timeout"])
async def test_start_notification_is_not_confirmation(mode: str) -> None:
    stopped = []
    runtime, bus, caps = make_runtime(
        components=(ComponentSpec("fixture", HookComponent(stop=lambda _: stopped.append(True))),)
    )
    entered = asyncio.Event()

    async def callback(event: Any) -> None:
        assert event.payload["startup_confirmation_pending"] is True
        assert runtime.state is RuntimeState.STARTING
        entered.set()
        await asyncio.Event().wait()

    subscription = await bus.subscribe("runtime.started", callback)
    task = asyncio.create_task(runtime.start(deadline=0.1 if mode == "timeout" else None))
    await asyncio.wait_for(entered.wait(), 1)
    with pytest.raises(RuntimeNotRunningError):
        await runtime.handle(Request("system.echo"))
    if mode == "cancel":
        task.cancel()
    with pytest.raises(
        asyncio.CancelledError if mode == "cancel" else RuntimeDeadlineExceededError
    ):
        await asyncio.wait_for(task, 1)
    assert runtime.state is RuntimeState.FAILED and stopped == [True]
    await bus.unsubscribe(subscription)
    await runtime.stop()
    assert bus.closed and caps.closed
