import asyncio
from datetime import timedelta
from typing import Any

import pytest

from phoenix_os.agent import (
    AgentServiceUnavailableError,
    AgentWorkspaceAdministration,
    AgentWorkspaceCleanupRuntime,
    AgentWorkspaceCleanupRuntimeConfiguration,
    WorkspaceAdministrationScan,
    WorkspaceLimits,
)
from phoenix_os.runtime import RuntimeContext
from test_agent_workspace_administration import (
    _NOW,
    _Authorizer,
    _context,
    _RuntimeGate,
    _ScanStore,
    _scope,
)
from test_agent_workspace_cleanup_runtime import _ImmediateOwner


@pytest.mark.asyncio
@pytest.mark.parametrize("phase", ["before", "authorization", "scan", "valid"])
async def test_administration_respects_direct_store_quarantine(
    monkeypatch: pytest.MonkeyPatch, phase: str
) -> None:
    gate = _RuntimeGate(limits=WorkspaceLimits())
    store: Any = _ScanStore(WorkspaceAdministrationScan(_scope(), 0, 0, 0, 0, 0, False, _NOW))
    store.quarantined = phase == "before"
    auth = _Authorizer()
    original_auth = auth.authorize_admin
    original_scan = store.administration_scan

    async def authorize(*args: Any, **kwargs: Any) -> None:
        await original_auth(*args, **kwargs)
        if phase == "authorization":
            store.quarantined = True

    async def scan(**kwargs: Any) -> Any:
        result = await original_scan(**kwargs)
        if phase == "scan":
            store.quarantined = True
        return result

    monkeypatch.setattr(auth, "authorize_admin", authorize)
    monkeypatch.setattr(store, "administration_scan", scan)
    admin = AgentWorkspaceAdministration(runtime=gate, store=store, authorizer=auth)
    if phase == "valid":
        assert (await admin.snapshot(_scope(), _context())).scanned_records == 0
    else:
        with pytest.raises(AgentServiceUnavailableError):
            await admin.snapshot(_scope(), _context())
    assert auth.admin_calls == (0 if phase == "before" else 1)
    assert store.calls == (1 if phase in {"scan", "valid"} else 0)


class QuarantinableOwner(_ImmediateOwner):
    def __init__(self) -> None:
        super().__init__()
        self.quarantined = False
        self.release = asyncio.Event()

    async def cleanup_once(self) -> int:
        self.calls += 1
        self.called.set()
        await self.release.wait()
        return 0


@pytest.mark.asyncio
@pytest.mark.parametrize("phase", ["idle", "active"])
async def test_cleanup_quarantine_stops_scheduling_and_pending_cycles(phase: str) -> None:
    owner = QuarantinableOwner()
    cleanup: Any = AgentWorkspaceCleanupRuntime(
        configuration=AgentWorkspaceCleanupRuntimeConfiguration(
            interval=timedelta(milliseconds=10)
        ),
        owner=owner,
    )
    await cleanup.start(RuntimeContext(services={}))
    try:
        if phase == "active":
            await asyncio.wait_for(owner.called.wait(), 1)
            cleanup._queue.put_nowait(None)
        owner.quarantined = True
        owner._running = False
        assert not cleanup.running and not cleanup.closed
        owner.release.set()
        await asyncio.wait_for(asyncio.shield(cleanup._scheduler), 1)
        if phase == "active":
            await asyncio.wait_for(asyncio.shield(cleanup._worker), 1)
        assert cleanup.queued_cycles == 0
        assert owner.calls == (1 if phase == "active" else 0)
        with pytest.raises(AgentServiceUnavailableError):
            await cleanup.start(RuntimeContext(services={}))
    finally:
        owner.release.set()
        await cleanup.close()
    assert cleanup.closed
