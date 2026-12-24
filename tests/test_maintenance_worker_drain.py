import asyncio
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import pytest

from phoenix_os import ComponentSpec, RuntimeDeadlineExceededError, RuntimeState, RuntimeStateError
from phoenix_os._service_operation_drain import ServiceOperationDrain
from phoenix_os.capabilities import CapabilityDescriptor, CapabilityRegistryClosedError
from phoenix_os.control_plane import durable_session_recovery as sr
from phoenix_os.control_plane import durable_session_retention as st
from phoenix_os.control_plane import journal_recovery as jr
from phoenix_os.control_plane import journal_retention as jt
from test_runtime import make_runtime


def build(kind: Any, callback: Any) -> Any:
    now = datetime.now(UTC)
    if kind == "sr":
        return (
            sr.ControlPlaneDurableSessionRecoveryWorker(
                SimpleNamespace(  # type: ignore[arg-type]
                    recover=callback, _operations=ServiceOperationDrain(RuntimeStateError)
                ),
                poll_interval=60,
            ),
            sr.ControlPlaneDurableSessionRecoveryWorkerStateError,  # type: ignore[attr-defined]
            sr.ControlPlaneDurableSessionRecoveryBatch(0, 0, 0, 0, 0, 0),
        )
    if kind == "jr":
        return (
            jr.ControlPlaneCommandRecoveryWorker(
                SimpleNamespace(  # type: ignore[arg-type]
                    recover=callback, _operations=ServiceOperationDrain(RuntimeStateError)
                ),
                poll_interval=60,
            ),
            jr.ControlPlaneCommandRecoveryWorkerStateError,  # type: ignore[attr-defined]
            jr.ControlPlaneCommandRecoveryBatch(0, 0, 0, 0, 0, 0),
        )
    if kind == "st":
        return (
            st.ControlPlaneDurableSessionRetentionWorker(
                SimpleNamespace(run=callback, _operations=ServiceOperationDrain(RuntimeStateError)),  # type: ignore[arg-type]
                object(),  # type: ignore[arg-type]
                poll_interval=60,
            ),
            st.ControlPlaneDurableSessionRetentionWorkerStateError,  # type: ignore[attr-defined]
            st.ControlPlaneDurableSessionRetentionResult(
                planned=0, deleted=0, conflicts=0, failures=0, protected_lineage=0, completed_at=now
            ),
        )
    return (
        jt.ControlPlaneCommandRetentionWorker(
            SimpleNamespace(run=callback, _operations=ServiceOperationDrain(RuntimeStateError)),  # type: ignore[arg-type]
            object(),  # type: ignore[arg-type]
            poll_interval=60,
        ),
        jt.ControlPlaneCommandRetentionWorkerStateError,  # type: ignore[attr-defined]
        jt.ControlPlaneCommandRetentionResult(
            planned=0, deleted=0, conflicts=0, failures=0, completed_at=now
        ),
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["sr", "jr", "st", "jt"])
@pytest.mark.parametrize("mode", ["cancel", "queued", "self_stop", "runtime"])
async def test_maintenance_worker_drain(kind: str, mode: str) -> None:
    entered = asyncio.Event()
    first = asyncio.Event()
    release = asyncio.Event()
    ticks = 0
    cancelled = False
    runtime: Any = None

    async def callback(*args: Any, **kwargs: Any) -> Any:
        nonlocal ticks, cancelled
        ticks += 1
        if mode == "queued" and ticks == 1:
            first.set()
            return empty
        entered.set()
        if mode == "self_stop":
            with pytest.raises(error):
                await worker.stop(None)
            return empty
        try:
            await release.wait()
        except asyncio.CancelledError:
            cancelled = True
            raise
        if mode == "runtime":
            assert (await caps.invoke("fixture")).output == {"ok": True}
            assert (await bus.emit("fixture", source="worker")).succeeded
            with pytest.raises(RuntimeStateError):
                await asyncio.create_task(runtime.stop())
        return empty

    worker, error, empty = build(kind, callback)
    tasks = []
    if mode == "runtime":
        runtime, bus, caps = make_runtime(components=(ComponentSpec("worker", worker),))

        async def provider(_: Any) -> Any:
            return {"ok": True}

        await caps.register(CapabilityDescriptor("fixture"), provider)
        await runtime.start()
    else:
        await worker.start(None)
    try:
        if mode == "queued":
            await asyncio.wait_for(first.wait(), 1)
            tasks.append(asyncio.create_task(worker.run_once()))
        await asyncio.wait_for(entered.wait(), 1)
        if mode == "runtime":
            with pytest.raises(error):
                await worker.stop(None)
            with pytest.raises(RuntimeDeadlineExceededError):
                await runtime.stop(deadline=0.04)
            assert runtime.state is RuntimeState.FAILED and worker.state.value == "stopping"
            assert not cancelled and caps.invocations_sealed
            with pytest.raises(CapabilityRegistryClosedError):
                await caps.invoke("fixture")
            release.set()
            await runtime.stop()
            assert runtime.state is RuntimeState.STOPPED  # type: ignore[comparison-overlap]
        elif mode == "self_stop":
            await worker.stop(None)
        else:
            if mode == "queued":
                queued = asyncio.create_task(worker.run_once())
                tasks.append(queued)
                await asyncio.sleep(0)
            stopping = asyncio.create_task(worker.stop(None))
            tasks.append(stopping)
            await asyncio.sleep(0)
            assert not stopping.done()
            if mode == "cancel":
                stopping.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await stopping
                assert not cancelled and worker.state.value == "stopping"
                stopping = asyncio.create_task(worker.stop(None))
                tasks.append(stopping)
            release.set()
            if mode == "queued":
                await asyncio.wait_for(tasks[0], 1)
                with pytest.raises(error):
                    await queued
                assert ticks == 2
            await asyncio.wait_for(stopping, 1)
        assert worker.state.value == "stopped" and not cancelled
        await worker.stop(None)
    finally:
        release.set()
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        if runtime is not None:
            if runtime.state in (RuntimeState.RUNNING, RuntimeState.FAILED):
                await runtime.stop(deadline=1)
        elif worker.state.value != "stopped":
            await worker.stop(None)
