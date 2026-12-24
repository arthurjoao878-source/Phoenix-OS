from typing import Any

import pytest

import test_agent_workspace_service as svc
import test_agent_workspace_store as st
from phoenix_os.agent import (
    AgentCodecError,
    AgentServiceUnavailableError,
    AgentWorkspaceRuntimeConfiguration,
    AgentWorkspaceRuntimeOwner,
    AgentWorkspaceRuntimeService,
    AgentWorkspaceService,
    ArtifactListRequest,
    ArtifactReadRequest,
    StateStoreWorkspaceStore,
)
from phoenix_os.runtime import RuntimeContext
from phoenix_os.runtime.errors import ShutdownUnconfirmedError
from test_workspace_receipt_version_integrity import RecordingObserver
from test_workspace_rollback_uncertainty import FaultState


async def quarantine_store(state: Any, store: Any, request: Any) -> None:
    state.mode = "indeterminate"
    with pytest.raises(AgentCodecError):
        await store.read(request)
    state.mode = "normal"


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["read", "list", "import", "export"])
@pytest.mark.parametrize("quarantine", [True, False])
async def test_core_quarantine_after_final_admission(operation: str, quarantine: bool) -> None:
    clock = svc.FakeClock()
    state = FaultState(clock)
    backing = st._InspectableBacking()
    store = StateStoreWorkspaceStore(state, backing, clock=clock)
    adapter = svc._Adapter()
    observer = RecordingObserver()
    service = AgentWorkspaceService(
        store=store,
        authorizer=svc._Authorizer(allowed={operation}),
        transfer_adapter=adapter,
        observer=observer,
        clock=clock,
    )
    created = await store.write(svc._direct_write())
    read = ArtifactReadRequest(
        scope=created.scope, artifact_id=created.artifact_id, created_at=clock()
    )
    admitted = []

    async def final_admission(details: Any = None) -> None:
        admitted.append(details)
        if quarantine:
            await quarantine_store(state, store, read)

    request = {
        "read": read,
        "list": ArtifactListRequest(scope=created.scope, created_at=clock()),
        "import": svc._import_request(artifact_id=st._artifact_id(99)),
        "export": svc._export_request(created.version),
    }[operation]
    invoke = getattr(
        service, operation + "_artifact" if operation in {"import", "export"} else operation
    )
    try:
        if quarantine:
            with pytest.raises(AgentServiceUnavailableError):
                await invoke(request, svc._context(), final_admission=final_admission)
            assert adapter.import_calls == adapter.export_calls == []  # type: ignore[comparison-overlap]
            assert len(admitted) == 1
            assert observer.observations[0].outcome.value != "succeeded"
        else:
            assert (
                await invoke(request, svc._context(), final_admission=final_admission) is not None
            )
            assert observer.observations[0].outcome.value == "succeeded"
    finally:
        await service.close()
        await backing.close()
        await state.close()


@pytest.mark.asyncio
async def test_owner_and_facade_publish_unavailable_not_closed() -> None:
    clock = svc.FakeClock()
    state = FaultState(clock)
    backing = st._InspectableBacking()
    store = StateStoreWorkspaceStore(state, backing, clock=clock)
    authorizer = svc._Authorizer(allowed={"read"})
    core = AgentWorkspaceService(store=store, authorizer=authorizer, clock=clock)
    owner = AgentWorkspaceRuntimeOwner(
        configuration=AgentWorkspaceRuntimeConfiguration(namespace=svc._scope().namespace),
        store=store,
    )
    facade = AgentWorkspaceRuntimeService(core=core, owner=owner, transfer=None)
    context = RuntimeContext(services={})
    created = await store.write(svc._direct_write())
    request = ArtifactReadRequest(
        scope=created.scope, artifact_id=created.artifact_id, created_at=clock()
    )
    try:
        await owner.start(context)
        await facade.start(context)
        assert owner.running and facade.running
        await quarantine_store(state, store, request)
        assert not owner.running and not facade.running
        assert not owner.closed and not facade.closed and not store.closed
        count = len(state.transactions)
        for invoke in (
            lambda: owner.start(context),
            owner.recover_once,
            owner.cleanup_once,
            lambda: facade.read(request, svc._context()),
        ):
            with pytest.raises(AgentServiceUnavailableError):
                await invoke()
        assert len(state.transactions) == count and authorizer.read_requests == []
        with pytest.raises(ShutdownUnconfirmedError):
            await owner.close()
    finally:
        await facade.close()
        await backing.close()
        await state.close()
