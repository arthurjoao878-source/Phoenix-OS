from typing import Any

import pytest

import test_agent_workspace_service as svc
from phoenix_os.agent import AgentCodecError, ArtifactListRequest, ArtifactReadRequest
from phoenix_os.agent.workspace_observer import AgentWorkspaceOperationOutcome
from test_workspace_receipt_version_integrity import RecordingObserver


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["read", "list", "export"])
async def test_expiry_during_final_admission_prevents_disclosure(
    monkeypatch: pytest.MonkeyPatch, operation: str
) -> None:
    clock = svc.FakeClock()
    service, store, adapter, _ = svc._service(allowed={"read", "list", "export"}, clock=clock)
    observer = RecordingObserver()
    monkeypatch.setattr(service, "_observer", observer)
    record = await store.write(svc._direct_write())
    admitted = []

    async def final_admission(details: Any = None) -> None:
        admitted.append(details)
        clock.advance(store.limits.retention.artifact_ttl)

    if operation == "read":
        request: Any = ArtifactReadRequest(
            scope=record.scope,
            artifact_id=record.artifact_id,
            expected_version=record.version,
            created_at=svc._NOW,
        )
        invoke: Any = service.read
    elif operation == "list":
        request = ArtifactListRequest(scope=record.scope, created_at=svc._NOW)
        invoke = service.list
    else:
        request = svc._export_request(record.version)
        invoke = service.export_artifact
    try:
        with pytest.raises(AgentCodecError):
            await invoke(request, svc._context(), final_admission=final_admission)
        assert len(admitted) == 1 and adapter.export_calls == []
        assert len(observer.observations) == 1
        assert observer.observations[0].outcome == AgentWorkspaceOperationOutcome.FAILED
    finally:
        await service.close()
        await store.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["write", "import"])
async def test_expired_after_commit_does_not_erase_valid_receipt(
    monkeypatch: pytest.MonkeyPatch, operation: str
) -> None:
    clock = svc.FakeClock()
    service, store, _, _ = svc._service(allowed={"write", "import"}, clock=clock)
    observer = RecordingObserver()
    monkeypatch.setattr(service, "_observer", observer)
    original = store.write

    async def response(request: Any) -> Any:
        record = await original(request)
        clock.advance(store.limits.retention.artifact_ttl)
        assert record.expires_at == clock.now
        return record

    monkeypatch.setattr(store, "write", response)
    request: Any = svc._direct_write() if operation == "write" else svc._import_request()
    invoke = service.write if operation == "write" else service.import_artifact
    try:
        result = await invoke(request, svc._context())
        assert result.version.value == 1
        assert len(observer.observations) == 1
        assert observer.observations[0].outcome == AgentWorkspaceOperationOutcome.SUCCEEDED
    finally:
        await service.close()
        await store.close()
