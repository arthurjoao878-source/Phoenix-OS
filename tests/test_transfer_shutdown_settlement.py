import asyncio
from datetime import timedelta
from typing import Any

import pytest

from phoenix_os.agent import (
    AgentServiceUnavailableError,
    AgentWorkspaceTransferRuntime,
    AgentWorkspaceTransferRuntimeConfiguration,
    ArtifactTransferDirection,
)
from phoenix_os.runtime import RuntimeContext
from test_agent_workspace_transfer_runtime import (
    _CONTEXT,
    _EXPORT_ID,
    _export_request,
    _PostCommitExportService,
    _PreCommitExportService,
    _receipt,
)


@pytest.mark.asyncio
@pytest.mark.parametrize("committed", [True, False])
async def test_shutdown_preserves_settled_receipt(committed: bool) -> None:
    service: Any = _PostCommitExportService() if committed else _PreCommitExportService()
    transfer = AgentWorkspaceTransferRuntime(
        configuration=AgentWorkspaceTransferRuntimeConfiguration(
            operation_timeout=timedelta(seconds=1),
            settlement_timeout=timedelta(milliseconds=100),
            worker_count=1,
            queue_capacity=1,
        ),
        service=service,
    )
    await transfer.start(RuntimeContext(services={}))
    task = asyncio.create_task(transfer.export_artifact(_export_request(), _CONTEXT))
    try:
        await asyncio.wait_for(service.started.wait(), 1)
        await asyncio.wait_for(transfer.close(), 1)
        if committed:
            receipt = await asyncio.wait_for(task, 1)
            assert (
                receipt.direction is ArtifactTransferDirection.EXPORT
                and receipt.artifact_id == _EXPORT_ID
            )
            assert service.cancelled_after_commit.is_set()
        else:
            with pytest.raises(AgentServiceUnavailableError):
                await task
        assert transfer.closed
    finally:
        await asyncio.gather(task, return_exceptions=True)
        await transfer.close()


@pytest.mark.asyncio
async def test_cancelled_closer_preserves_settling_receipt() -> None:
    service = _PostCommitExportService()
    released = asyncio.Event()
    cancelled = asyncio.Event()

    async def export(request: Any, context: Any) -> Any:
        service.started.set()
        try:
            await asyncio.Future()
        except asyncio.CancelledError:
            cancelled.set()
            await released.wait()
            return _receipt(ArtifactTransferDirection.EXPORT, request.artifact_id)

    service.export_artifact = export  # type: ignore[method-assign]
    transfer = AgentWorkspaceTransferRuntime(
        configuration=AgentWorkspaceTransferRuntimeConfiguration(
            operation_timeout=timedelta(seconds=1),
            settlement_timeout=timedelta(milliseconds=100),
            worker_count=1,
            queue_capacity=1,
        ),
        service=service,
    )
    await transfer.start(RuntimeContext(services={}))
    task = asyncio.create_task(transfer.export_artifact(_export_request(), _CONTEXT))
    closer = None
    try:
        await asyncio.wait_for(service.started.wait(), 1)
        closer = asyncio.create_task(transfer.close())
        await asyncio.wait_for(cancelled.wait(), 1)
        closer.cancel()
        with pytest.raises(asyncio.CancelledError):
            await closer
        assert not transfer.closed and not transfer.running
        released.set()
        receipt = await asyncio.wait_for(task, 1)
        assert receipt.artifact_id == _EXPORT_ID
        await transfer.close()
        assert transfer.closed
    finally:
        released.set()
        await asyncio.gather(task, *([] if closer is None else [closer]), return_exceptions=True)
        await transfer.close()
