import asyncio
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from phoenix_os import RuntimeAssembler
from phoenix_os.agent import (
    AgentServiceUnavailableError,
    AgentWorkspaceCleanupRuntimeConfiguration,
    AgentWorkspaceRuntimeConfiguration,
    AgentWorkspaceTransferRuntimeConfiguration,
    ArtifactTransferDirection,
    WorkspaceExportResult,
    WorkspaceNamespace,
    WorkspaceTransferReference,
)
from phoenix_os.policy import PolicyEngine
from test_agent_workspace_runtime_assembler import _agent_configuration, _base, _model_adapter
from test_agent_workspace_service import (
    _Adapter,
    _Authorizer,
    _context,
    _direct_write,
    _export_request,
)


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["precommit", "postcommit", "cancel_closer"])
async def test_composed_transfer_shutdown_preserves_settlement(
    monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    configuration, events, kernel, capabilities = await _base()
    adapter = _Adapter()
    entered = asyncio.Event()
    cancelled = asyncio.Event()
    release = asyncio.Event()
    commits = []

    async def export(payload: Any) -> WorkspaceExportResult:
        if mode != "precommit":
            commits.append(payload.content_digest)
        entered.set()
        try:
            await release.wait()
        except asyncio.CancelledError:
            cancelled.set()
            await release.wait()
            if mode == "precommit":
                raise
        return WorkspaceExportResult(
            transfer_reference=WorkspaceTransferReference("composed-receipt")
        )

    monkeypatch.setattr(adapter, "export_artifact", export)
    runtime = await RuntimeAssembler(
        kernel=kernel,
        events=events,
        capabilities=capabilities,
        configuration=configuration,
        policy=PolicyEngine(),
        agent_enabled=True,
        agent_configuration=_agent_configuration(),
        agent_model_adapter=_model_adapter(),
        agent_workspace_configuration=AgentWorkspaceRuntimeConfiguration(
            namespace=WorkspaceNamespace("default"),
            operation_timeout=timedelta(seconds=2),
        ),
        agent_workspace_transfer_adapter=adapter,
        agent_workspace_transfer_configuration=AgentWorkspaceTransferRuntimeConfiguration(
            operation_timeout=timedelta(seconds=2),
            settlement_timeout=timedelta(milliseconds=250),
            worker_count=1,
            queue_capacity=1,
        ),
        agent_workspace_cleanup_configuration=AgentWorkspaceCleanupRuntimeConfiguration(
            interval=timedelta(hours=1)
        ),
    ).assemble()
    service: Any = runtime.service("agent.workspace")
    store: Any = runtime.service("agent.workspace.store")
    observer: Any = runtime.service("agent.workspace.observer")
    transfer: Any = runtime.service("agent.workspace.transfer")
    monkeypatch.setattr(service._core, "_authorizer", _Authorizer(allowed={"export"}))
    await runtime.start()
    now = datetime.now(UTC)
    record = await store.write(_direct_write(created_at=now))
    request = replace(_export_request(record.version), created_at=now)
    work = asyncio.create_task(service.export_artifact(request, _context()))
    closer = None
    try:
        await asyncio.wait_for(entered.wait(), 1)
        closer = asyncio.create_task(service.close() if mode == "cancel_closer" else runtime.stop())
        await asyncio.wait_for(cancelled.wait(), 1)
        assert not closer.done()
        assert not service.closed and not store.closed and not observer.closed
        assert not transfer.closed
        with pytest.raises(AgentServiceUnavailableError):
            await service.export_artifact(request, _context())
        if mode == "cancel_closer":
            closer.cancel()
            with pytest.raises(asyncio.CancelledError):
                await closer
            assert not service.closed and not store.closed
            closer = asyncio.create_task(runtime.stop())
        release.set()
        if mode == "precommit":
            with pytest.raises(AgentServiceUnavailableError):
                await asyncio.wait_for(work, 1)
            assert not commits
        else:
            receipt = await asyncio.wait_for(work, 1)
            assert receipt.direction is ArtifactTransferDirection.EXPORT
            assert receipt.artifact_id == record.artifact_id
            assert receipt.content_digest == record.content_digest
            assert receipt.transfer_reference == WorkspaceTransferReference("composed-receipt")
            assert commits == [record.content_digest]
        await asyncio.wait_for(closer, 2)
        assert service.closed and store.closed and observer.closed and transfer.closed
    finally:
        release.set()
        await asyncio.gather(work, *([] if closer is None else [closer]), return_exceptions=True)
        await runtime.stop()
