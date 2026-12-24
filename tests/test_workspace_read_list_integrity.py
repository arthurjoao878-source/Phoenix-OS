from dataclasses import replace
from typing import Any
from uuid import UUID

import pytest

import test_agent_workspace_service as svc
from phoenix_os.agent import (
    AgentCodecError,
    ArtifactId,
    ArtifactListRequest,
    ArtifactListResult,
    ArtifactLogicalPath,
    ArtifactReadRequest,
    ArtifactReadResult,
    ArtifactVersion,
)
from phoenix_os.agent.workspace_observer import AgentWorkspaceOperationOutcome
from test_workspace_receipt_version_integrity import RecordingObserver


@pytest.mark.asyncio
@pytest.mark.parametrize("field", ["scope", "identity", "version", "valid"])
async def test_read_result_is_bound_to_original_authorized_request(
    monkeypatch: pytest.MonkeyPatch, field: str
) -> None:
    service, store, _, authorizer = svc._service(allowed={"read"})
    observer = RecordingObserver()
    monkeypatch.setattr(service, "_observer", observer)
    created = await store.write(svc._direct_write())
    request = ArtifactReadRequest(
        scope=created.scope,
        artifact_id=created.artifact_id,
        expected_version=created.version,
        created_at=svc._NOW,
    )
    loaded = await store.read(request)
    assert loaded is not None
    changes = {
        "scope": {"scope": svc._scope("another-agent")},
        "identity": {"artifact_id": ArtifactId(UUID(int=19))},
        "version": {"version": ArtifactVersion(2)},
        "valid": {},
    }
    supplied = ArtifactReadResult(
        record=replace(loaded.record, **changes[field]),  # type: ignore[arg-type]
        content=loaded.content,
    )
    admitted = []

    async def response(request: Any) -> Any:
        return supplied

    async def final_admission(details: Any = None) -> None:
        admitted.append(details)

    monkeypatch.setattr(store, "read", response)
    try:
        if field == "valid":
            assert (
                await service.read(request, svc._context(), final_admission=final_admission)
                == loaded
            )
            assert len(admitted) == 1 and len(authorizer.read_requests) == 2
        else:
            with pytest.raises(AgentCodecError):
                await service.read(request, svc._context(), final_admission=final_admission)
            assert admitted == [] and len(authorizer.read_requests) == 1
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
@pytest.mark.parametrize("field", ["scope", "prefix", "count", "valid"])
async def test_list_result_respects_authorized_scope_prefix_and_count(
    monkeypatch: pytest.MonkeyPatch, field: str
) -> None:
    service, store, _, _ = svc._service(allowed={"list"})
    observer = RecordingObserver()
    monkeypatch.setattr(service, "_observer", observer)
    record = await store.write(svc._direct_write())
    request = ArtifactListRequest(
        scope=record.scope,
        prefix=ArtifactLogicalPath("reports"),
        max_results=1,
        created_at=svc._NOW,
    )
    scope = record.scope
    records: Any = (record,)
    if field == "scope":
        scope = svc._scope("another-agent")
        records = (replace(record, scope=scope),)
    elif field == "prefix":
        records = (replace(record, logical_path=ArtifactLogicalPath("reports-other/export.txt")),)
    elif field == "count":
        records = (record, replace(record, artifact_id=ArtifactId(UUID(int=19))))
    supplied = ArtifactListResult(scope=scope, artifacts=records, created_at=svc._NOW)
    admitted = []

    async def response(request: Any) -> Any:
        return supplied

    async def final_admission(details: Any = None) -> None:
        admitted.append(details)

    monkeypatch.setattr(store, "list", response)
    try:
        if field == "valid":
            assert (
                await service.list(request, svc._context(), final_admission=final_admission)
                == supplied
            )
            assert len(admitted) == 1
        else:
            with pytest.raises(AgentCodecError):
                await service.list(request, svc._context(), final_admission=final_admission)
            assert admitted == []
        assert len(observer.observations) == 1
        assert observer.observations[0].outcome == (
            AgentWorkspaceOperationOutcome.SUCCEEDED
            if field == "valid"
            else AgentWorkspaceOperationOutcome.FAILED
        )
    finally:
        await service.close()
        await store.close()
