import asyncio
from datetime import timedelta
from typing import Any

import pytest

from phoenix_os.agent import (
    AgentServiceUnavailableError,
    AgentWorkspaceRuntimeConfiguration,
    AgentWorkspaceRuntimeOwner,
    AgentWorkspaceRuntimeService,
    AgentWorkspaceService,
    InMemoryWorkspaceStore,
    WorkspaceNamespace,
)
from phoenix_os.runtime import RuntimeContext
from phoenix_os.runtime.errors import ShutdownUnconfirmedError
from test_agent_workspace_service import FakeClock, _Authorizer, _context, _direct_write


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["normal", "cancel", "reentrant"])
async def test_service_preserves_admitted_work(monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    clock = FakeClock()
    store = InMemoryWorkspaceStore(clock=clock)
    auth = _Authorizer(allowed={"write"})
    core = AgentWorkspaceService(store=store, authorizer=auth, clock=clock)
    owner = AgentWorkspaceRuntimeOwner(
        configuration=AgentWorkspaceRuntimeConfiguration(
            namespace=WorkspaceNamespace("default"), operation_timeout=timedelta(milliseconds=100)
        ),
        store=store,
    )
    service = AgentWorkspaceRuntimeService(core=core, owner=owner, transfer=None)
    ctx = RuntimeContext(services={})
    await owner.start(ctx)
    await service.start(ctx)
    entered = asyncio.Event()
    release = asyncio.Event()
    original = auth.authorize_write

    async def block(request: Any, context: Any) -> None:
        if mode == "reentrant":
            with pytest.raises(ShutdownUnconfirmedError):
                await asyncio.wait_for(asyncio.create_task(service.close()), 0.3)
        entered.set()
        await release.wait()
        assert not core.closed and not store.closed
        await original(request, context)

    monkeypatch.setattr(auth, "authorize_write", block)
    work = asyncio.create_task(service.write(_direct_write(), _context()))
    closer = None
    try:
        await asyncio.wait_for(entered.wait(), 0.5)
        closer = asyncio.create_task(service.close())
        await asyncio.sleep(0)
        assert not closer.done() and not service.running and not service.closed
        with pytest.raises(AgentServiceUnavailableError):
            await service.write(_direct_write(), _context())
        with pytest.raises(AgentServiceUnavailableError):
            await core.write(_direct_write(), _context())
        if mode == "cancel":
            closer.cancel()
            with pytest.raises(asyncio.CancelledError):
                await closer
            assert not service.closed
            with pytest.raises(AgentServiceUnavailableError):
                await service.start(ctx)
            closer = asyncio.create_task(service.close())
        release.set()
        assert await asyncio.wait_for(work, 1) is not None
        await asyncio.wait_for(closer, 1)
        assert service.closed and core.closed and not store.closed
    finally:
        release.set()
        await asyncio.gather(work, *([] if closer is None else [closer]), return_exceptions=True)
        await service.close()
        await owner.close()
