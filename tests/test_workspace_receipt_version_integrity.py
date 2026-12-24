from dataclasses import replace
from typing import Any

import pytest

import test_agent_workspace_service as svc
import test_agent_workspace_transfer_runtime as rt
from phoenix_os.agent import (
    AgentCodecError,
    AgentWorkspaceTransferRuntime,
    AgentWorkspaceTransferRuntimeConfiguration,
    ArtifactReadRequest,
    ArtifactTransferDirection,
    ArtifactVersion,
)
from phoenix_os.agent.workspace_observer import AgentWorkspaceOperationOutcome
from phoenix_os.runtime import RuntimeContext


class RecordingObserver:
    def __init__(self) -> None:
        self.observations = []  # type: ignore[var-annotated]

    def record(self, observation: Any, context: Any = None) -> None:
        self.observations.append(observation)


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["import", "write"])
@pytest.mark.parametrize("update", [False, True])
@pytest.mark.parametrize("valid", [False, True])
async def test_authoritative_write_version_matches_receipt_and_audit(
    monkeypatch: pytest.MonkeyPatch, operation: str, update: bool, valid: bool
) -> None:
    service, store, _, _ = svc._service(allowed={"import", "write"})
    observer = RecordingObserver()
    monkeypatch.setattr(service, "_observer", observer)
    expected = None
    if update:
        initial = await store.write(svc._direct_write())
        expected = initial.version
    version = 2 if update else 1
    original = store.write

    async def response(request: Any) -> Any:
        result = await original(request)
        return result if valid else replace(result, version=ArtifactVersion(version + 1))

    monkeypatch.setattr(store, "write", response)
    request: Any = replace(
        svc._import_request() if operation == "import" else svc._direct_write(),
        expected_version=expected,
    )
    try:
        invoke = service.import_artifact if operation == "import" else service.write
        if valid:
            receipt = await invoke(request, svc._context())
            assert receipt.version.value == version
        else:
            with pytest.raises(AgentCodecError):
                await invoke(request, svc._context())
        assert len(observer.observations) == 1
        expected_outcome = (
            AgentWorkspaceOperationOutcome.SUCCEEDED
            if valid
            else AgentWorkspaceOperationOutcome.FAILED
        )
        assert observer.observations[0].outcome == expected_outcome
        loaded = await store.read(
            ArtifactReadRequest(
                scope=request.scope, artifact_id=request.artifact_id, created_at=svc._NOW
            )
        )
        assert loaded is not None and loaded.record.version.value == version
    finally:
        await service.close()
        await store.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("update", [False, True])
@pytest.mark.parametrize("valid", [False, True])
async def test_import_runtime_rejects_wrong_receipt_version(
    monkeypatch: pytest.MonkeyPatch, update: bool, valid: bool
) -> None:
    service = rt._ImmediateTransferService()
    observer = RecordingObserver()
    transfer = AgentWorkspaceTransferRuntime(
        configuration=AgentWorkspaceTransferRuntimeConfiguration(),
        service=service,
        observer=observer,
    )
    request = replace(rt._import_request(), expected_version=ArtifactVersion(3) if update else None)
    version = 4 if update else 1

    async def result(request: Any, context: Any) -> Any:
        return replace(
            rt._receipt(ArtifactTransferDirection.IMPORT, request.artifact_id),
            version=ArtifactVersion(version if valid else version + 1),
        )

    monkeypatch.setattr(service, "import_artifact", result)
    await transfer.start(RuntimeContext(services={}))
    try:
        if valid:
            receipt = await transfer.import_artifact(request, rt._CONTEXT)
            assert receipt.version.value == version
        else:
            with pytest.raises(AgentCodecError):
                await transfer.import_artifact(request, rt._CONTEXT)
        assert len(observer.observations) == 1
        expected_outcome = (
            AgentWorkspaceOperationOutcome.SUCCEEDED
            if valid
            else AgentWorkspaceOperationOutcome.FAILED
        )
        assert observer.observations[0].outcome == expected_outcome
    finally:
        await transfer.close()
