import asyncio
from typing import Any

import pytest

from phoenix_os.agent import (
    AgentServiceUnavailableError,
    create_agent_workspace_runtime_stack,
)
from phoenix_os.policy import PolicyEngine
from phoenix_os.runtime import RuntimeContext
from test_agent_workspace_runtime_assembler import _TransferAdapter, _workspace_configuration


@pytest.mark.asyncio
@pytest.mark.parametrize("component", ["cleanup", "transfer"])
async def test_partial_worker_creation_retains_tasks_until_close(
    monkeypatch: pytest.MonkeyPatch, component: str
) -> None:
    stack = create_agent_workspace_runtime_stack(
        configuration=_workspace_configuration(),
        policy=PolicyEngine(),
        transfer_adapter=_TransferAdapter(),
    )
    ctx = RuntimeContext(services={})
    await stack.owner.start(ctx)
    target = getattr(stack, component)
    prefix = f"phoenix-agent-workspace-{component}-"
    create = asyncio.create_task
    created: list[Any] = []

    def fail_second(coro: Any, *, name: Any = None, **kwargs: Any) -> Any:
        if name is not None and name.startswith(prefix):
            if created:
                coro.close()
                raise RuntimeError("injected second task creation failure")
            task = create(coro, name=name, **kwargs)
            created.append(task)
            return task
        return create(coro, name=name, **kwargs)

    try:
        with monkeypatch.context() as patch:
            patch.setattr(asyncio, "create_task", fail_second)
            with pytest.raises(RuntimeError, match="injected second task creation failure"):
                await target.start(ctx)
        assert len(created) == 1 and not target.running
        await target.close()
        assert target.closed
        assert all(task.done() for task in created), "partial startup task was abandoned"
        with pytest.raises(AgentServiceUnavailableError):
            await target.start(ctx)
    finally:
        for task in created:
            if not task.done():
                task.cancel()
        await asyncio.gather(*created, return_exceptions=True)
        await stack.service.close()
        await stack.cleanup.close()
        await stack.observer.close()
        await stack.owner.close()
