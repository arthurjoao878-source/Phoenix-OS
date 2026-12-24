import asyncio
from datetime import timedelta
from typing import Any

import pytest

from phoenix_os.agent import (
    AgentServiceUnavailableError,
    AgentWorkspaceTransferRuntime,
    AgentWorkspaceTransferRuntimeConfiguration,
)
from phoenix_os.runtime import RuntimeContext
from phoenix_os.runtime.errors import ShutdownUnconfirmedError
from test_agent_workspace_transfer_runtime import (
    _CONTEXT,
    _CancellationSuppressingImportService,
    _ImmediateTransferService,
    _import_request,
)


def configuration(workers: Any = 1) -> AgentWorkspaceTransferRuntimeConfiguration:
    return AgentWorkspaceTransferRuntimeConfiguration(
        operation_timeout=timedelta(milliseconds=150),
        settlement_timeout=timedelta(milliseconds=50),
        worker_count=workers,
        queue_capacity=2,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("workers", [1, 2])
async def test_unexpected_idle_worker_exit_seals_admission(workers: int) -> None:
    service = _ImmediateTransferService()
    transfer = AgentWorkspaceTransferRuntime(configuration=configuration(workers), service=service)
    context = RuntimeContext(services={})
    await transfer.start(context)
    try:
        worker = transfer._workers[0]
        worker.cancel()
        await asyncio.gather(worker, return_exceptions=True)
        assert not transfer.running, "dead worker pool reports healthy"
        with pytest.raises(AgentServiceUnavailableError):
            await transfer.start(context)
        with pytest.raises(AgentServiceUnavailableError):
            await transfer.import_artifact(_import_request(), _CONTEXT)
        assert service.import_calls == 0 and transfer.queued_transfers == 0
    finally:
        await transfer.close()
    assert transfer.closed


@pytest.mark.asyncio
async def test_unexpected_active_worker_exit_rejects_queued_work_and_retains_operation() -> None:
    service = _CancellationSuppressingImportService()
    transfer = AgentWorkspaceTransferRuntime(configuration=configuration(), service=service)
    await transfer.start(RuntimeContext(services={}))
    entered = asyncio.Event()
    original_import = service.import_artifact

    async def marked_import(*args: Any, **kwargs: Any) -> Any:
        entered.set()
        return await original_import(*args, **kwargs)

    service.import_artifact = marked_import  # type: ignore[method-assign]
    first = asyncio.create_task(transfer.import_artifact(_import_request(), _CONTEXT))
    queued = None
    try:
        await asyncio.wait_for(entered.wait(), 1)
        queued = asyncio.create_task(transfer.import_artifact(_import_request(), _CONTEXT))
        await asyncio.sleep(0)
        assert transfer.queued_transfers == 1
        worker = transfer._workers[0]
        worker.cancel()
        await asyncio.gather(worker, return_exceptions=True)
        await asyncio.wait_for(service.cancelled.wait(), 1)
        assert not transfer.running
        assert transfer.queued_transfers == 0
        for call in (first, queued):
            with pytest.raises(AgentServiceUnavailableError):
                await call
        assert service.started == 1
        with pytest.raises(ShutdownUnconfirmedError):
            await transfer.close()
        assert not transfer.closed
        service.release.set()
        await transfer.close()
        assert transfer.closed
    finally:
        service.release.set()
        await asyncio.gather(first, *([] if queued is None else [queued]), return_exceptions=True)
        await transfer.close()
