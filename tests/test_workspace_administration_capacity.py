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
from phoenix_os.agent import workspace_administration as module
from phoenix_os.policy import PolicyEngine
from phoenix_os.runtime import RuntimeContext
from test_agent_workspace_administration import _NOW, _Authorizer, _context, _scope


@pytest.mark.asyncio
@pytest.mark.parametrize("phase", ["authorization", "scan"])
@pytest.mark.parametrize("mode", ["active", "timeout", "cancel"])
async def test_administration_capacity_retains_slots_until_children_settle(
    monkeypatch: pytest.MonkeyPatch, phase: str, mode: str
) -> None:
    monkeypatch.setattr(module, "MAX_WORKSPACE_ADMINISTRATION_IN_FLIGHT", 2, raising=False)
    stack = create_agent_workspace_runtime_stack(
        configuration=AgentWorkspaceRuntimeConfiguration(
            namespace=WorkspaceNamespace("admin-workspace"),
            operation_timeout=timedelta(seconds=0.2),
        ),
        policy=PolicyEngine(),
        clock=lambda: _NOW,
    )
    ctx = RuntimeContext(services={})
    await stack.owner.start(ctx)
    await stack.service.start(ctx)
    authorizer = _Authorizer()
    monkeypatch.setattr(stack.administration, "_authorizer", authorizer)
    released = asyncio.Event()
    two_entered = asyncio.Event()
    two_settled = asyncio.Event()
    calls = 0
    settled = 0

    async def blocked() -> None:
        nonlocal calls, settled
        calls += 1
        if calls == 2:
            two_entered.set()
        try:
            try:
                await released.wait()
            except asyncio.CancelledError:
                await released.wait()
        finally:
            settled += 1
            if settled >= 2:
                two_settled.set()

    async def authorize(*args: Any, **kwargs: Any) -> None:
        if phase == "authorization":
            await blocked()

    async def scan(*, scope: Any, max_records: Any) -> WorkspaceAdministrationScan:
        if phase == "scan":
            await blocked()
        return WorkspaceAdministrationScan(scope, 0, 0, 0, 0, 0, False, _NOW)

    monkeypatch.setattr(authorizer, "authorize_admin", authorize)
    monkeypatch.setattr(stack.store, "administration_scan", scan)
    tasks = [
        asyncio.create_task(stack.administration.snapshot(_scope(), _context())) for _ in range(2)
    ]
    try:
        await asyncio.wait_for(two_entered.wait(), 1)
        if mode == "timeout":
            for task in tasks:
                with pytest.raises(AgentTimeoutError):
                    await asyncio.wait_for(task, 1)
        elif mode == "cancel":
            for task in tasks:
                task.cancel()
            for task in tasks:
                with pytest.raises(asyncio.CancelledError):
                    await task
        with pytest.raises(AgentServiceUnavailableError):
            await stack.administration.snapshot(_scope(), _context())
        assert calls == 2
        released.set()
        await asyncio.wait_for(two_settled.wait(), 1)
        await asyncio.gather(*tasks, return_exceptions=True)
        await asyncio.sleep(0)
        result = await stack.administration.snapshot(_scope(), _context())
        assert result.scanned_records == 0 and calls == 3
    finally:
        released.set()
        await asyncio.gather(*tasks, return_exceptions=True)
        await stack.service.close()
        await stack.observer.close()
        await stack.owner.close()


@pytest.mark.asyncio
async def test_default_capacity_rejects_seventeenth_without_provider_work(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert module.MAX_WORKSPACE_ADMINISTRATION_IN_FLIGHT == 16
    stack = create_agent_workspace_runtime_stack(
        configuration=AgentWorkspaceRuntimeConfiguration(
            namespace=WorkspaceNamespace("admin-workspace"),
            operation_timeout=timedelta(seconds=2),
        ),
        policy=PolicyEngine(),
        clock=lambda: _NOW,
    )
    ctx = RuntimeContext(services={})
    await stack.owner.start(ctx)
    await stack.service.start(ctx)
    auth = _Authorizer()
    monkeypatch.setattr(stack.administration, "_authorizer", auth)
    full = asyncio.Event()
    release = asyncio.Event()
    calls = 0

    async def authorize(*args: Any, **kwargs: Any) -> None:
        nonlocal calls
        calls += 1
        if calls == 16:
            full.set()
        await release.wait()

    async def scan(*, scope: Any, max_records: Any) -> WorkspaceAdministrationScan:
        return WorkspaceAdministrationScan(scope, 0, 0, 0, 0, 0, False, _NOW)

    monkeypatch.setattr(auth, "authorize_admin", authorize)
    monkeypatch.setattr(stack.store, "administration_scan", scan)
    tasks = [
        asyncio.create_task(stack.administration.snapshot(_scope(), _context())) for _ in range(16)
    ]
    try:
        await asyncio.wait_for(full.wait(), 1)
        for _ in range(20):
            with pytest.raises(AgentServiceUnavailableError):
                await stack.administration.snapshot(_scope(), _context())
        assert calls == 16
        release.set()
        results = await asyncio.gather(*tasks)
        assert len(results) == 16
        await stack.administration.snapshot(_scope(), _context())
        assert calls == 17
    finally:
        release.set()
        await asyncio.gather(*tasks, return_exceptions=True)
        await stack.service.close()
        await stack.observer.close()
        await stack.owner.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("phase", ["authorization", "scan"])
async def test_task_creation_failure_releases_administration_capacity(
    monkeypatch: pytest.MonkeyPatch, phase: str
) -> None:
    monkeypatch.setattr(module, "MAX_WORKSPACE_ADMINISTRATION_IN_FLIGHT", 1)
    stack = create_agent_workspace_runtime_stack(
        configuration=AgentWorkspaceRuntimeConfiguration(
            namespace=WorkspaceNamespace("admin-workspace"),
            operation_timeout=timedelta(seconds=1),
        ),
        policy=PolicyEngine(),
        clock=lambda: _NOW,
    )
    ctx = RuntimeContext(services={})
    await stack.owner.start(ctx)
    await stack.service.start(ctx)
    monkeypatch.setattr(stack.administration, "_authorizer", _Authorizer())

    async def scan(*, scope: Any, max_records: Any) -> WorkspaceAdministrationScan:
        return WorkspaceAdministrationScan(scope, 0, 0, 0, 0, 0, False, _NOW)

    monkeypatch.setattr(stack.store, "administration_scan", scan)
    create = asyncio.create_task
    name_to_fail = (
        "phoenix-agent-workspace-administration-authorization"
        if phase == "authorization"
        else "phoenix-agent-workspace-administration"
    )

    def fail(coro: Any, *, name: Any = None, **kwargs: Any) -> Any:
        if name == name_to_fail:
            raise RuntimeError("injected task creation failure")
        return create(coro, name=name, **kwargs)

    try:
        with monkeypatch.context() as patch:
            patch.setattr(asyncio, "create_task", fail)
            with pytest.raises(AgentServiceUnavailableError):
                await stack.administration.snapshot(_scope(), _context())
        snapshot = await stack.administration.snapshot(_scope(), _context())
        assert snapshot.scanned_records == 0
    finally:
        await stack.service.close()
        await stack.observer.close()
        await stack.owner.close()
