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
from test_agent_workspace_administration import _NOW, _Authorizer, _context, _scope


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["active", "timeout", "cancel"])
async def test_administration_owned_until_scan_settles(
    monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    stack = create_agent_workspace_runtime_stack(
        configuration=AgentWorkspaceRuntimeConfiguration(
            namespace=WorkspaceNamespace("admin-workspace"),
            operation_timeout=timedelta(seconds=0.1),
        ),
        policy=PolicyEngine(),
        clock=lambda: _NOW,
    )
    ctx = RuntimeContext(services={})
    await stack.owner.start(ctx)
    await stack.observer.start(ctx)
    await stack.service.start(ctx)
    monkeypatch.setattr(stack.administration, "_authorizer", _Authorizer())
    entered = asyncio.Event()
    released = asyncio.Event()
    cancelled = asyncio.Event()

    async def scan(*, scope: Any, max_records: Any) -> WorkspaceAdministrationScan:
        entered.set()
        try:
            await released.wait()
        except asyncio.CancelledError:
            cancelled.set()
            await released.wait()
        return WorkspaceAdministrationScan(scope, 0, 0, 0, 0, 0, False, _NOW)

    monkeypatch.setattr(stack.store, "administration_scan", scan)
    task = asyncio.create_task(stack.administration.snapshot(_scope(), _context()))
    closer = None
    try:
        await asyncio.wait_for(entered.wait(), 1)
        if mode == "timeout":
            with pytest.raises(AgentTimeoutError):
                await asyncio.wait_for(task, 1)
            await asyncio.wait_for(cancelled.wait(), 1)
        elif mode == "cancel":
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            await asyncio.wait_for(cancelled.wait(), 1)
        closer = asyncio.create_task(stack.service.close())
        await asyncio.sleep(0)
        assert not closer.done(), "service closed before an owned admin scan settled"
        with pytest.raises(AgentServiceUnavailableError):
            await stack.administration.snapshot(_scope(), _context())
        released.set()
        await asyncio.wait_for(closer, 1)
        assert stack.service.closed
    finally:
        released.set()
        await asyncio.gather(task, *([] if closer is None else [closer]), return_exceptions=True)
        await stack.service.close()
        await stack.observer.close()
        await stack.owner.close()
