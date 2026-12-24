from datetime import timedelta
from pathlib import Path

import pytest

from phoenix_os.agent.durable_compatibility import StaticDurableCompatibilityValidator
from phoenix_os.agent.durable_memory import InMemoryDurableRunStore
from phoenix_os.agent.durable_runtime import create_durable_agent_runtime_stack
from phoenix_os.agent.errors import AgentStateConflictError
from phoenix_os.control_plane.operator_configuration import load_operator_configuration
from phoenix_os.control_plane.task_runtime_bootstrap import _compose_runtime
from phoenix_os.control_plane.task_runtime_composition import (
    compose_server_owned_durable_integrated_task_resume_support,
)
from phoenix_os.integrated_agent.checkout_durable_history import (
    create_integrated_checkout_durable_history_validator,
)
from phoenix_os.integrated_agent.durable_live_revalidation import (
    IntegratedDurableRecoveryLiveProbes,
)
from phoenix_os.integrated_agent.durable_run import IntegratedDurableRunCoordinator
from phoenix_os.integrated_agent.durable_transitions import (
    IntegratedDurableCheckpointMetadataProjector,
)
from phoenix_os.integrated_agent.errors import IntegratedAgentConfigurationError
from test_integrated_agent_durable_run import (
    ROOT_TIME,
    _binding,
    _Clock,
    _configuration,
    _context,
    _DurableService,
    _prepare_existing_active_run,
    _RootProvider,
)
from test_rfc0039_checkout_read_context_config import config


@pytest.mark.asyncio
@pytest.mark.parametrize("enabled", [False, True])
async def test_composition_recovery_barrier(tmp_path: Path, enabled: bool) -> None:
    c = load_operator_configuration(config(tmp_path, "true" if enabled else "false"))
    surface = await _compose_runtime(c, c.profiles[0])
    try:
        owner = surface.runtime.service("control_plane.task-runtime")
        probes = IntegratedDurableRecoveryLiveProbes(
            cancellation_probe=lambda _: False, context_freshness_probe=lambda _: True
        )
        if enabled:
            with pytest.raises(IntegratedAgentConfigurationError):
                compose_server_owned_durable_integrated_task_resume_support(
                    owner, context=_context(), probes=probes
                )
        else:
            support = compose_server_owned_durable_integrated_task_resume_support(
                owner, context=_context(), probes=probes
            )
            assert support.context_resupply is not None
    finally:
        await surface.runtime.stop()


@pytest.mark.asyncio
async def test_same_lease_rejects_even_valid_live_binding() -> None:
    admitted, provenance = await _binding()
    clock = _Clock(ROOT_TIME)
    store = InMemoryDurableRunStore()
    stack = create_durable_agent_runtime_stack(
        store=store,
        lease_manager=store.lease_manager,
        compatibility_validator=StaticDurableCompatibilityValidator(()),
        metadata_projector=IntegratedDurableCheckpointMetadataProjector(),
        history_validator=create_integrated_checkout_durable_history_validator(),
    )
    service = _DurableService(_configuration(), clock)
    provider = _RootProvider()
    coordinator = IntegratedDurableRunCoordinator(
        service=service,
        durable_stack=stack,
        root_provider=provider,
        owner_id="integrated-live-worker",
        lease_renewal_interval=timedelta(seconds=10),
        clock=clock,
        read_context_utf8=True,
    )
    current, lease = await _prepare_existing_active_run(admitted, provenance, clock, store)
    try:
        with pytest.raises(AgentStateConflictError):
            await coordinator.continue_same_lease(
                admitted.request,
                admitted.binding,
                _context(),
                active_checkpoint=current,
                lease=lease,
                restored_budget=current.metadata.budget,
            )
        assert await store.get_current(current.durable_run_id) == current
        assert await store.list_history(current.durable_run_id, limit=16) == (current,)
        assert (
            service.restored_budget is None
            and service.model_driver is None
            and service.tool_driver is None
        )
        assert provider.calls == 0
        assert (
            await store.lease_manager.get_current(current.durable_run_id, now=clock.value) == lease
        )
    finally:
        await store.lease_manager.release(lease, now=clock.value)
        await admitted.release()
        await stack.close()
