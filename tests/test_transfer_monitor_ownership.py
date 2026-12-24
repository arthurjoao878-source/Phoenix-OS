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
from phoenix_os.runtime.errors import ShutdownUnconfirmedError
from test_agent_workspace_transfer_runtime import (
    _CONTEXT,
    _export_request,
    _ImmediateTransferService,
    _import_request,
)


@pytest.mark.asyncio
@pytest.mark.parametrize("suffix", ["import-cancel", "export-cancel", "export-start"])
async def test_close_confirms_auxiliary_monitor_settlement(
    monkeypatch: pytest.MonkeyPatch, suffix: str
) -> None:
    service = _ImmediateTransferService()
    transfer = AgentWorkspaceTransferRuntime(
        configuration=AgentWorkspaceTransferRuntimeConfiguration(
            operation_timeout=timedelta(milliseconds=80),
            settlement_timeout=timedelta(milliseconds=50),
            worker_count=1,
            queue_capacity=2,
        ),
        service=service,
    )
    await transfer.start(RuntimeContext(services={}))
    create = asyncio.create_task
    entered = asyncio.Event()
    cancelled = asyncio.Event()
    release = asyncio.Event()
    monitors = []
    name_to_delay = f"phoenix-agent-workspace-transfer-{suffix}"

    async def delayed(coro: Any) -> bool:
        entered.set()
        try:
            await asyncio.Future()
        except asyncio.CancelledError:
            cancelled.set()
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

    try:
        with monkeypatch.context() as patch:
            patch.setattr(asyncio, "create_task", intercept)
            if suffix.startswith("import"):
                await transfer.import_artifact(_import_request(), _CONTEXT)
            else:
                await transfer.export_artifact(_export_request(), _CONTEXT)
        await asyncio.wait_for(entered.wait(), 1)
        await asyncio.wait_for(cancelled.wait(), 1)
        with pytest.raises(ShutdownUnconfirmedError):
            await transfer.close()
        assert not transfer.closed
        assert not transfer.running
        with pytest.raises(AgentServiceUnavailableError):
            await transfer.import_artifact(_import_request(), _CONTEXT)
        release.set()
        await transfer.close()
        assert transfer.closed and all(task.done() for task in monitors)
    finally:
        release.set()
        await asyncio.gather(*monitors, return_exceptions=True)
        await transfer.close()
