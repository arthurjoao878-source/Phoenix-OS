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
from phoenix_os.runtime.errors import ShutdownUnconfirmedError
from test_agent_workspace_transfer_runtime import (
    _CONTEXT,
    _CancellationSuppressingExportService,
    _export_request,
    _PostCommitExportService,
    _PreCommitExportService,
)


@pytest.mark.asyncio
@pytest.mark.parametrize("phase", ["postcommit", "already_settling", "precommit", "unsettled"])
async def test_worker_loss_preserves_bounded_export_settlement(phase: str) -> None:
    service: Any = (
        _PreCommitExportService()
        if phase == "precommit"
        else _PostCommitExportService()
        if phase == "postcommit"
        else _CancellationSuppressingExportService()
    )
    entered = asyncio.Event()
    original = service.export_artifact

    async def marked(*args: Any, **kwargs: Any) -> Any:
        entered.set()
        return await original(*args, **kwargs)

    service.export_artifact = marked
    transfer = AgentWorkspaceTransferRuntime(
        configuration=AgentWorkspaceTransferRuntimeConfiguration(
            operation_timeout=timedelta(seconds=1),
            settlement_timeout=timedelta(milliseconds=120),
            worker_count=1,
            queue_capacity=1,
        ),
        service=service,
    )
    await transfer.start(RuntimeContext(services={}))
    request = _export_request()
    caller = asyncio.create_task(transfer.export_artifact(request, _CONTEXT))
    try:
        await asyncio.wait_for(entered.wait(), 1)
        if phase == "already_settling":
            caller.cancel()
            await asyncio.wait_for(service.cancelled.wait(), 1)
        worker = transfer._workers[0]
        worker.cancel()
        if phase == "already_settling":
            await asyncio.sleep(0)
            assert not transfer.running
            service.release.set()
        if phase in {"postcommit", "already_settling"}:
            receipt = await asyncio.wait_for(caller, 2)
            assert receipt.direction is ArtifactTransferDirection.EXPORT
            assert receipt.artifact_id == request.artifact_id
        else:
            with pytest.raises(AgentServiceUnavailableError):
                await asyncio.wait_for(caller, 2)
        await asyncio.gather(worker, return_exceptions=True)
        assert not transfer.running
        if phase == "unsettled":
            assert not transfer.closed
            with pytest.raises(ShutdownUnconfirmedError):
                await transfer.close()
            service.release.set()
        await transfer.close()
        assert transfer.closed
    finally:
        if isinstance(service, _CancellationSuppressingExportService):
            service.release.set()
        await asyncio.gather(caller, return_exceptions=True)
        await transfer.close()
