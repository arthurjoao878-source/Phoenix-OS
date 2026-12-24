import asyncio
from typing import Any

import pytest

from phoenix_os import (
    ComponentSpec,
    HookComponent,
    RuntimeDeadlineExceededError,
    RuntimeState,
    RuntimeStateError,
)
from phoenix_os.control_plane import (
    InMemoryControlPlaneCommandJournalRepository,
    InMemoryControlPlaneDurableSessionRepository,
    InMemoryControlPlaneOperatorRegistry,
)
from phoenix_os.control_plane import durable_session_recovery as sr
from phoenix_os.control_plane import durable_session_retention as st
from phoenix_os.control_plane import journal_recovery as jr
from phoenix_os.control_plane import journal_retention as jt
from test_runtime import make_runtime


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["sr", "st", "jr", "jt"])
async def test_direct_maintenance_service_drains_before_dependencies(
    monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    if kind.startswith("s"):
        repo: Any = InMemoryControlPlaneDurableSessionRepository()
    else:
        repo = InMemoryControlPlaneCommandJournalRepository()
    if kind == "sr":
        service: Any = sr.ControlPlaneDurableSessionRecoveryService(
            repository=repo, registry=InMemoryControlPlaneOperatorRegistry()
        )
        worker: Any = sr.ControlPlaneDurableSessionRecoveryWorker(service, poll_interval=60)
        invoke = service.recover
    elif kind == "jr":
        service = jr.ControlPlaneCommandRecoveryService(repo, object())  # type: ignore[arg-type]
        worker = jr.ControlPlaneCommandRecoveryWorker(service, poll_interval=60)
        invoke = service.recover
    elif kind == "st":
        service = st.ControlPlaneDurableSessionRetentionService(repo)
        policy: Any = st.ControlPlaneDurableSessionRetentionPolicy()
        worker = st.ControlPlaneDurableSessionRetentionWorker(service, policy, poll_interval=60)

        async def invoke() -> Any:
            return await service.run(policy)
    else:
        service = jt.ControlPlaneCommandRetentionService(repo)
        policy = jt.ControlPlaneCommandRetentionPolicy()
        worker = jt.ControlPlaneCommandRetentionWorker(service, policy, poll_interval=60)

        async def invoke() -> Any:
            return await service.run(policy)

    lower = []
    runtime, bus, caps = make_runtime(
        components=(
            ComponentSpec("dependency", HookComponent(stop=lambda _: lower.append(True))),
            ComponentSpec("worker", worker),
        )
    )
    await runtime.start()
    await worker.run_once()
    entered = asyncio.Event()
    release = asyncio.Event()
    original = repo.list_page

    async def block(*args: Any, **kwargs: Any) -> Any:
        entered.set()
        with pytest.raises(RuntimeStateError):
            await asyncio.create_task(runtime.stop())
        await release.wait()
        assert not lower
        return await original(*args, **kwargs)

    monkeypatch.setattr(repo, "list_page", block)
    task = asyncio.create_task(invoke())
    try:
        await asyncio.wait_for(entered.wait(), 1)
        with pytest.raises(RuntimeDeadlineExceededError):
            await runtime.stop(deadline=0.05)
        assert runtime.state is RuntimeState.FAILED and not lower
        with pytest.raises(RuntimeStateError):
            await invoke()
        release.set()
        assert await asyncio.wait_for(task, 1) is not None
        await runtime.stop()
        assert (
            runtime.state is RuntimeState.STOPPED and lower == [True] and bus.closed and caps.closed  # type: ignore[comparison-overlap]
        )
    finally:
        release.set()
        if not task.done():
            task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        if runtime.state is RuntimeState.FAILED:
            await runtime.stop(deadline=1)
