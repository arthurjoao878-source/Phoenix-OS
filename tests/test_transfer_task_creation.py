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
@pytest.mark.parametrize(
    ("kind", "suffix"),
    [
        ("import", "import"),
        ("import", "import-cancel"),
        ("export", "export"),
        ("export", "export-cancel"),
        ("export", "export-start"),
    ],
)
async def test_transfer_creation_failure_never_runs_failed_job_and_preserves_worker(
    monkeypatch: pytest.MonkeyPatch, kind: str, suffix: str
) -> None:
    service = _ImmediateTransferService()
    transfer = AgentWorkspaceTransferRuntime(
        configuration=AgentWorkspaceTransferRuntimeConfiguration(
            operation_timeout=timedelta(milliseconds=100),
            settlement_timeout=timedelta(milliseconds=50),
            worker_count=1,
            queue_capacity=2,
        ),
        service=service,
    )
    await transfer.start(RuntimeContext(services={}))
    create = asyncio.create_task
    failed: list[Any] = []
    name_to_fail = f"phoenix-agent-workspace-transfer-{suffix}"

    def fail_once(coro: Any, *, name: Any = None, **kwargs: Any) -> Any:
        if name == name_to_fail and not failed:
            failed.append(coro)
            raise RuntimeError("injected creation failure")
        return create(coro, name=name, **kwargs)

    async def invoke() -> Any:
        if kind == "import":
            return await transfer.import_artifact(_import_request(), _CONTEXT)
        return await transfer.export_artifact(_export_request(), _CONTEXT)

    try:
        with monkeypatch.context() as patch:
            patch.setattr(asyncio, "create_task", fail_once)
            with pytest.raises(AgentServiceUnavailableError):
                await invoke()
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        assert len(failed) == 1
        # CPython 3.12.0 retains a frame after closing an unstarted coroutine.
        # The closed coroutine must reject a resume without executing its body.
        with pytest.raises(RuntimeError, match="cannot reuse already awaited coroutine"):
            failed[0].send(None)
        assert service.import_calls + service.export_calls == 0
        assert transfer.running and all(not task.done() for task in transfer._workers)
        await invoke()
        assert service.import_calls + service.export_calls == 1
    finally:
        for coro in failed:
            coro.close()
        await transfer.close()
