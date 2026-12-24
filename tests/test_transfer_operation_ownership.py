import asyncio
from datetime import timedelta
from typing import Any

import pytest

from phoenix_os import ComponentSpec, HookComponent, RuntimeState, RuntimeStopError
from phoenix_os.agent import (
    AgentServiceUnavailableError,
    AgentWorkspaceTransferRuntime,
    AgentWorkspaceTransferRuntimeConfiguration,
)
from phoenix_os.runtime import RuntimeContext
from phoenix_os.runtime.errors import ShutdownUnconfirmedError
from test_agent_workspace_transfer_runtime import (
    _CONTEXT,
    _CancellationSuppressingExportService,
    _CancellationSuppressingImportService,
    _export_request,
    _import_request,
)
from test_runtime import make_runtime


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["import", "export"])
@pytest.mark.parametrize("mode", ["timeout", "runtime", "cancel_close"])
async def test_transfer_retains_active_operation(kind: str, mode: str) -> None:
    service = (
        _CancellationSuppressingImportService()
        if kind == "import"
        else _CancellationSuppressingExportService()
    )
    transfer = AgentWorkspaceTransferRuntime(
        configuration=AgentWorkspaceTransferRuntimeConfiguration(
            operation_timeout=timedelta(milliseconds=50),
            settlement_timeout=timedelta(milliseconds=20),
            worker_count=1,
            queue_capacity=1,
        ),
        service=service,
    )
    lower = []
    runtime = None
    context = RuntimeContext(services={})
    if mode == "runtime":
        runtime, bus, caps = make_runtime(
            components=(
                ComponentSpec("dependency", HookComponent(stop=lambda _: lower.append(True))),
                ComponentSpec("transfer", transfer),
            )
        )
        await runtime.start()
    else:
        await transfer.start(context)

    async def invoke() -> Any:
        if kind == "import":
            return await transfer.import_artifact(_import_request(), _CONTEXT)
        return await transfer.export_artifact(_export_request(), _CONTEXT)

    caller = asyncio.create_task(invoke())
    closing = None
    try:
        with pytest.raises(AgentServiceUnavailableError):
            await asyncio.wait_for(caller, 1)
        await asyncio.wait_for(service.cancelled.wait(), 1)
        if mode == "runtime":
            with pytest.raises(RuntimeStopError) as exc:
                assert runtime is not None
                await runtime.stop()
            assert isinstance(exc.value.failures[0].exception, ShutdownUnconfirmedError)
            assert runtime is not None
            assert runtime.state is RuntimeState.FAILED and not lower
            assert not bus.closed and not caps.closed
        elif mode == "cancel_close":
            closing = asyncio.create_task(transfer.close())
            await asyncio.sleep(0)
            closing.cancel()
            with pytest.raises(asyncio.CancelledError):
                await closing
        else:
            with pytest.raises(ShutdownUnconfirmedError):
                await transfer.close()
        assert not transfer.closed and not transfer.running
        with pytest.raises(AgentServiceUnavailableError):
            await invoke()
        with pytest.raises(AgentServiceUnavailableError):
            await transfer.start(context)
        service.release.set()
        if runtime is not None:
            await runtime.stop()
            assert lower == [True] and runtime.state is RuntimeState.STOPPED
        else:
            await transfer.close()
        assert transfer.closed and service.started == 1
    finally:
        service.release.set()
        await asyncio.gather(
            caller, *([] if closing is None else [closing]), return_exceptions=True
        )
        if runtime is not None and runtime.state is RuntimeState.FAILED:
            await runtime.stop()
        elif not transfer.closed:
            await transfer.close()
