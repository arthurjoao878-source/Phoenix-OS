import asyncio
from datetime import timedelta
from typing import Any

import pytest

from phoenix_os.agent import (
    AgentServiceUnavailableError,
    AgentWorkspaceTransferRuntime,
    AgentWorkspaceTransferRuntimeConfiguration,
)
from phoenix_os.runtime import RuntimeContext
from test_agent_workspace_transfer_runtime import (
    _CONTEXT,
    _export_request,
    _ImmediateTransferService,
    _import_request,
)


@pytest.mark.asyncio
@pytest.mark.parametrize("suffix", ["import-cancel", "export-cancel", "export-start"])
async def test_pending_monitors_have_finite_capacity_and_recover(
    monkeypatch: pytest.MonkeyPatch, suffix: str
) -> None:
    service = _ImmediateTransferService()
    transfer = AgentWorkspaceTransferRuntime(
        configuration=AgentWorkspaceTransferRuntimeConfiguration(
            operation_timeout=timedelta(seconds=1),
            settlement_timeout=timedelta(milliseconds=50),
            worker_count=1,
            queue_capacity=1,
        ),
        service=service,
    )
    await transfer.start(RuntimeContext(services={}))
    create = asyncio.create_task
    release = asyncio.Event()
    monitors = []
    name_to_delay = f"phoenix-agent-workspace-transfer-{suffix}"

    async def delayed(coro: Any) -> bool:
        try:
            await asyncio.Future()
        except asyncio.CancelledError:
            await release.wait()
        finally:
            coro.close()
        return True

    def intercept(coro: Any, *, name: Any = None, **kwargs: Any) -> Any:
        if name == name_to_delay:
            task = create(delayed(coro), name=name, **kwargs)
            monitors.append(task)
            return task
        return create(coro, name=name, **kwargs)

    async def invoke() -> Any:
        if suffix.startswith("import"):
            return await transfer.import_artifact(_import_request(), _CONTEXT)
        return await transfer.export_artifact(_export_request(), _CONTEXT)

    try:
        with monkeypatch.context() as patch:
            patch.setattr(asyncio, "create_task", intercept)
            await invoke()
            await invoke()
            for _ in range(8):
                try:
                    await invoke()
                except AgentServiceUnavailableError:
                    pass
                await asyncio.sleep(0)
                assert sum(not task.done() for task in monitors) <= 3
                assert len(transfer._monitors) <= 3
            before = service.import_calls + service.export_calls
            assert before < 10
        release.set()
        await asyncio.gather(*monitors)
        await asyncio.sleep(0)
        await invoke()
        assert service.import_calls + service.export_calls == before + 1
    finally:
        release.set()
        await asyncio.gather(*monitors, return_exceptions=True)
        await transfer.close()
