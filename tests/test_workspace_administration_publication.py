import asyncio
from datetime import timedelta
from typing import Any

import pytest

from phoenix_os.agent import (
    AgentServiceUnavailableError,
    AgentTimeoutError,
    AgentWorkspaceRuntimeConfiguration,
    WorkspaceAdministrationScan,
    WorkspaceNamespace,
    create_agent_workspace_runtime_stack,
)
from phoenix_os.policy import PolicyEngine
from phoenix_os.runtime import RuntimeContext
from phoenix_os.runtime.errors import ShutdownUnconfirmedError
from test_agent_workspace_administration import _NOW, _Authorizer, _context, _scope


@pytest.mark.asyncio
@pytest.mark.parametrize("phase", ["authorization", "scan"])
async def test_administration_close_not_published_until_child_finishes(
    monkeypatch: pytest.MonkeyPatch, phase: str
) -> None:
    stack = create_agent_workspace_runtime_stack(
        configuration=AgentWorkspaceRuntimeConfiguration(
            namespace=WorkspaceNamespace("admin-workspace"),
            operation_timeout=timedelta(seconds=0.15),
        ),
        policy=PolicyEngine(),
        clock=lambda: _NOW,
    )
    ctx = RuntimeContext(services={})
    await stack.owner.start(ctx)
    await stack.observer.start(ctx)
    await stack.service.start(ctx)
    auth = _Authorizer()
    monkeypatch.setattr(stack.administration, "_authorizer", auth)
    entered = asyncio.Event()
    cancelled = asyncio.Event()
    released = asyncio.Event()
    check_reentrant = asyncio.Event()
    reentrant_confirmed = asyncio.Event()

    async def block() -> None:
        entered.set()
        try:
            await released.wait()
        except asyncio.CancelledError:
            cancelled.set()
            await check_reentrant.wait()
            with pytest.raises(ShutdownUnconfirmedError):
                await asyncio.wait_for(asyncio.create_task(stack.service.close()), 0.5)
            reentrant_confirmed.set()
            await released.wait()

    async def authorize(scope: Any, context: Any) -> None:
        await block()

    async def scan(*, scope: Any, max_records: Any) -> WorkspaceAdministrationScan:
        await block()
        return WorkspaceAdministrationScan(scope, 0, 0, 0, 0, 0, False, _NOW)

    if phase == "authorization":
        monkeypatch.setattr(auth, "authorize_admin", authorize)
    else:
        monkeypatch.setattr(stack.store, "administration_scan", scan)

    task = asyncio.create_task(stack.administration.snapshot(_scope(), _context()))
    closer = None
    try:
        await asyncio.wait_for(entered.wait(), 1)
        with pytest.raises(AgentTimeoutError):
            await asyncio.wait_for(task, 1)
        await asyncio.wait_for(cancelled.wait(), 1)
        closer = asyncio.create_task(stack.service.close())
        await asyncio.sleep(0)
        assert not closer.done()
        check_reentrant.set()
        await asyncio.wait_for(reentrant_confirmed.wait(), 1)
        assert not stack.service.running
        assert not stack.service.closed, "closed published while owned child remains active"
        assert not stack.store.closed
        with pytest.raises(AgentServiceUnavailableError):
            await stack.administration.snapshot(_scope(), _context())
        released.set()
        await asyncio.wait_for(closer, 1)
        assert stack.service.closed
    finally:
        check_reentrant.set()
        released.set()
        await asyncio.gather(task, *([] if closer is None else [closer]), return_exceptions=True)
        await stack.service.close()
        await stack.observer.close()
        await stack.owner.close()
