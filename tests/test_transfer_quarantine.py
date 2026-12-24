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
from test_agent_workspace_transfer_runtime import (
    _CONTEXT,
    _export_request,
    _ImmediateTransferService,
    _import_request,
)


class QuarantinableService(_ImmediateTransferService):
    def __init__(self) -> None:
        super().__init__()
        self.quarantined = False
        self.entered = asyncio.Event()
        self.release = asyncio.Event()

    async def export_artifact(self, request: Any, context: Any) -> Any:
        receipt = await super().export_artifact(request, context)
        self.entered.set()
        await self.release.wait()
        return receipt


def runtime(service: Any) -> AgentWorkspaceTransferRuntime:
    return AgentWorkspaceTransferRuntime(
        configuration=AgentWorkspaceTransferRuntimeConfiguration(
            operation_timeout=timedelta(seconds=2),
            settlement_timeout=timedelta(milliseconds=100),
            worker_count=1,
            queue_capacity=2,
        ),
        service=service,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["import", "export"])
async def test_direct_admission_rejects_quarantine(operation: str) -> None:
    service = QuarantinableService()
    transfer = runtime(service)
    context = RuntimeContext(services={})
    await transfer.start(context)
    service.quarantined = True
    try:
        assert not transfer.running and not transfer.closed
        with pytest.raises(AgentServiceUnavailableError):
            await transfer.start(context)
        with pytest.raises(AgentServiceUnavailableError):
            if operation == "import":
                await transfer.import_artifact(_import_request(), _CONTEXT)
            else:
                await transfer.export_artifact(_export_request(), _CONTEXT)
        assert service.import_calls == service.export_calls == transfer.queued_transfers == 0
    finally:
        service.release.set()
        await transfer.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("quarantine", [True, False])
async def test_queued_work_and_confirmed_receipt_during_quarantine(quarantine: bool) -> None:
    service = QuarantinableService()
    transfer = runtime(service)
    await transfer.start(RuntimeContext(services={}))
    first = asyncio.create_task(transfer.export_artifact(_export_request(), _CONTEXT))
    queued = None
    try:
        await asyncio.wait_for(service.entered.wait(), 1)
        queued = asyncio.create_task(transfer.import_artifact(_import_request(), _CONTEXT))
        await asyncio.sleep(0)
        assert transfer.queued_transfers == 1
        service.quarantined = quarantine
        service.release.set()
        assert (await first).artifact_id == _export_request().artifact_id
        if quarantine:
            with pytest.raises(AgentServiceUnavailableError):
                await queued
            assert service.import_calls == 0
            assert not transfer.running and not transfer.closed
        else:
            assert (await queued).artifact_id == _import_request().artifact_id
            assert service.import_calls == 1 and transfer.running
        assert transfer.queued_transfers == 0 and service.export_calls == 1
    finally:
        service.release.set()
        await asyncio.gather(first, *([] if queued is None else [queued]), return_exceptions=True)
        await transfer.close()


@pytest.mark.asyncio
async def test_dequeued_job_rechecks_quarantine_before_service_entry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service = QuarantinableService()
    transfer = runtime(service)
    await transfer.start(RuntimeContext(services={}))
    original = transfer._invoke_transfer
    entered = asyncio.Event()
    release = asyncio.Event()

    async def delayed(job: Any) -> Any:
        entered.set()
        await release.wait()
        return await original(job)

    monkeypatch.setattr(transfer, "_invoke_transfer", delayed)
    call = asyncio.create_task(transfer.import_artifact(_import_request(), _CONTEXT))
    try:
        await asyncio.wait_for(entered.wait(), 1)
        service.quarantined = True
        release.set()
        with pytest.raises(AgentServiceUnavailableError):
            await call
        assert service.import_calls == 0
    finally:
        release.set()
        await asyncio.gather(call, return_exceptions=True)
        await transfer.close()
