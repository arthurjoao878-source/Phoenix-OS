from typing import Any

import pytest

from phoenix_os import RuntimeAssembler
from phoenix_os.agent import AgentServiceUnavailableError
from phoenix_os.policy import PolicyEngine
from phoenix_os.runtime import RuntimeContext
from phoenix_os.runtime.errors import RuntimeStartError
from test_agent_workspace_runtime_assembler import (
    _agent_configuration,
    _base,
    _model_adapter,
    _TransferAdapter,
    _workspace_configuration,
)


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["never_started", "owner_failure"])
async def test_workspace_construction_is_closed_in_reverse_order(
    monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    configuration, events, kernel, capabilities = await _base()
    runtime = await RuntimeAssembler(
        kernel=kernel,
        events=events,
        capabilities=capabilities,
        configuration=configuration,
        policy=PolicyEngine(),
        agent_enabled=True,
        agent_configuration=_agent_configuration(),
        agent_model_adapter=_model_adapter(),
        agent_workspace_configuration=_workspace_configuration(),
        agent_workspace_transfer_adapter=_TransferAdapter(),
    ).assemble()
    service: Any = runtime.service("agent.workspace")
    observer: Any = runtime.service("agent.workspace.observer")
    cleanup: Any = runtime.service("agent.workspace.cleanup")
    transfer: Any = runtime.service("agent.workspace.transfer")
    owner: Any = runtime.service("agent.workspace.owner")
    store = runtime.service("agent.workspace.store")
    if mode == "owner_failure":

        async def fail(context: Any) -> None:
            raise RuntimeError("injected startup failure")

        monkeypatch.setattr(owner, "start", fail)
        with pytest.raises(RuntimeStartError):
            await runtime.start()
    else:
        await runtime.stop()

    try:
        assert all(x.closed for x in (service, observer, cleanup, transfer, owner, store))  # type: ignore[union-attr]
        assert service._core.closed
        with pytest.raises(AgentServiceUnavailableError):
            await observer.start(RuntimeContext(services={}))
        await runtime.stop()
    finally:
        await service.close()
        await transfer.close()
        await cleanup.close()
        await observer.close()
        await owner.close()
