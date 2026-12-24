from dataclasses import replace
from datetime import timedelta
from typing import Any

import pytest

import test_agent_workspace_service as svc
from phoenix_os.agent import (
    AgentCodecError,
    ArtifactListRequest,
    ArtifactListResult,
    ArtifactReadRequest,
    ArtifactReadResult,
)
from phoenix_os.agent.workspace_observer import AgentWorkspaceOperationOutcome
from test_workspace_receipt_version_integrity import RecordingObserver


def altered(record: Any, field: Any) -> Any:
    if field == "future":
        return replace(
            record,
            updated_at=record.updated_at + timedelta(seconds=1),
            expires_at=record.expires_at + timedelta(seconds=1),
        )
    if field == "retention":
        return replace(record, expires_at=record.expires_at + timedelta(seconds=1))
    return record


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["write", "import"])
@pytest.mark.parametrize("field", ["future", "retention", "valid"])
async def test_written_record_temporal_bounds(
    monkeypatch: pytest.MonkeyPatch, operation: str, field: str
) -> None:
    service, store, _, _ = svc._service(allowed={"write", "import"})
    observer = RecordingObserver()
    monkeypatch.setattr(service, "_observer", observer)
    original = store.write

    async def response(request: Any) -> Any:
        return altered(await original(request), field)

    monkeypatch.setattr(store, "write", response)
    request: Any = svc._direct_write() if operation == "write" else svc._import_request()
    invoke = service.write if operation == "write" else service.import_artifact
    try:
        if field == "valid":
            await invoke(request, svc._context())
        else:
            with pytest.raises(AgentCodecError):
                await invoke(request, svc._context())
        assert len(observer.observations) == 1
        assert observer.observations[0].outcome == (
            AgentWorkspaceOperationOutcome.SUCCEEDED
            if field == "valid"
            else AgentWorkspaceOperationOutcome.FAILED
        )
    finally:
        await service.close()
        await store.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["read", "list", "export"])
@pytest.mark.parametrize("field", ["future", "retention", "expired", "valid"])
async def test_readable_record_temporal_bounds(
    monkeypatch: pytest.MonkeyPatch, operation: str, field: str
) -> None:
    clock = svc.FakeClock()
    service, store, adapter, _ = svc._service(allowed={"read", "list", "export"}, clock=clock)
    observer = RecordingObserver()
    monkeypatch.setattr(service, "_observer", observer)
    record = await store.write(svc._direct_write())
    request: Any = ArtifactReadRequest(
        scope=record.scope,
        artifact_id=record.artifact_id,
        expected_version=record.version,
        created_at=svc._NOW,
    )
    loaded = await store.read(request)
    assert loaded is not None
    if field == "expired":
        clock.advance(store.limits.retention.artifact_ttl)
    supplied = altered(record, field)
    admitted = []

    async def response(request: Any) -> ArtifactReadResult:
        return ArtifactReadResult(record=supplied, content=loaded.content)

    async def list_response(request: Any) -> ArtifactListResult:
        return ArtifactListResult(scope=record.scope, artifacts=(supplied,), created_at=clock.now)

    async def final_admission(details: Any = None) -> None:
        admitted.append(details)

    monkeypatch.setattr(store, "read", response)
    monkeypatch.setattr(store, "list", list_response)
    if operation == "export":
        invoke: Any = service.export_artifact
        request = svc._export_request(record.version)
    elif operation == "list":
        invoke = service.list
        request = ArtifactListRequest(scope=record.scope, created_at=svc._NOW)
    else:
        invoke = service.read
    try:
        if field == "valid":
            await invoke(request, svc._context(), final_admission=final_admission)
            assert len(admitted) == 1
        else:
            with pytest.raises(AgentCodecError):
                await invoke(request, svc._context(), final_admission=final_admission)
            assert admitted == [] and adapter.export_calls == []
        assert len(observer.observations) == 1
        assert observer.observations[0].outcome == (
            AgentWorkspaceOperationOutcome.SUCCEEDED
            if field == "valid"
            else AgentWorkspaceOperationOutcome.FAILED
        )
    finally:
        await service.close()
        await store.close()
