from dataclasses import replace
from typing import Any

import pytest

import test_agent_workspace_service as svc
from phoenix_os.agent import (
    AgentCodecError,
    AgentStateConflictError,
    ArtifactMediaType,
    ArtifactReadRequest,
)
from phoenix_os.agent.tools import ToolFinalAdmissionGrant
from phoenix_os.agent.workspace_observer import AgentWorkspaceOperationOutcome
from test_workspace_receipt_version_integrity import RecordingObserver


def altered(record: Any, field: Any) -> Any:
    if field == "metadata":
        return replace(record, metadata={"kind": "changed"})
    if field == "media_type":
        return replace(record, media_type=ArtifactMediaType("image/png"))
    if field == "provenance":
        return replace(record, provenance=replace(record.provenance, source_version="changed"))
    if field == "grant":
        return replace(record, provenance=replace(record.provenance, attributes={}))
    return record


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["write", "import"])
@pytest.mark.parametrize("field", ["metadata", "media_type", "provenance", "grant", "valid"])
async def test_write_metadata_matches_admitted_request(
    monkeypatch: pytest.MonkeyPatch, operation: str, field: str
) -> None:
    service, store, _, _ = svc._service(allowed={"write", "import"})
    observer = RecordingObserver()
    monkeypatch.setattr(service, "_observer", observer)
    original = store.write

    async def response(request: Any) -> Any:
        return altered(await original(request), field)

    async def grant(details: Any = None) -> ToolFinalAdmissionGrant:
        return ToolFinalAdmissionGrant(
            provenance_attributes={"rfc0036.provenance.00": "opaque-lineage"}
        )

    monkeypatch.setattr(store, "write", response)
    request: Any = svc._direct_write() if operation == "write" else svc._import_request()
    invoke = service.write if operation == "write" else service.import_artifact
    try:
        if field == "valid":
            await invoke(request, svc._context(), final_admission=grant)
        else:
            with pytest.raises(AgentCodecError):
                await invoke(request, svc._context(), final_admission=grant)
        assert len(observer.observations) == 1
        assert observer.observations[0].outcome == (
            AgentWorkspaceOperationOutcome.SUCCEEDED
            if field == "valid"
            else AgentWorkspaceOperationOutcome.FAILED
        )
        loaded = await store.read(
            ArtifactReadRequest(
                scope=request.scope, artifact_id=request.artifact_id, created_at=svc._NOW
            )
        )
        assert loaded is not None
        assert loaded.record.provenance.attributes["rfc0036.provenance.00"] == "opaque-lineage"  # type: ignore[union-attr]
    finally:
        await service.close()
        await store.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("field", ["metadata", "media_type", "provenance", "valid"])
async def test_export_rejects_same_version_metadata_drift(
    monkeypatch: pytest.MonkeyPatch, field: str
) -> None:
    service, store, adapter, _ = svc._service(allowed={"export"})
    created = await store.write(svc._direct_write())
    original = store.read
    calls = 0

    async def response(request: Any) -> Any:
        nonlocal calls
        calls += 1
        result = await original(request)
        assert result is not None
        return replace(result, record=altered(result.record, field)) if calls == 2 else result

    monkeypatch.setattr(store, "read", response)
    try:
        if field == "valid":
            await service.export_artifact(svc._export_request(created.version), svc._context())
            assert len(adapter.export_calls) == 1
        else:
            with pytest.raises(AgentStateConflictError):
                await service.export_artifact(svc._export_request(created.version), svc._context())
            assert adapter.export_calls == []
        assert calls == 2
    finally:
        await service.close()
        await store.close()
