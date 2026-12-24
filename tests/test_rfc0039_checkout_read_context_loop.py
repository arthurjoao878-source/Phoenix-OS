import base64
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest

import test_agent_loop as loop_fixture
from phoenix_os.agent import (
    AgentRunStatus,
    DeterministicFinalTurn,
    DeterministicToolTurn,
    ToolRegistry,
)
from phoenix_os.agent.checkout_agent_tools import (
    CHECKOUT_READ_TOOL_ID,
    CheckoutToolAdapter,
    CheckoutToolResourceResolver,
    checkout_tool_descriptors,
)
from phoenix_os.agent.checkout_authorization import PolicyEngineCheckoutWorkspaceAuthorizer
from phoenix_os.agent.checkout_durable_evidence import (
    CheckoutReadDurableResultMetadataProjectorFactory,
    checkout_read_durable_usage,
)
from phoenix_os.agent.checkout_workspace import checkout_path_resource
from phoenix_os.agent.durable_attempts import StoreBackedDurableExecutionAttemptRecorder
from phoenix_os.agent.durable_codec import seal_checkpoint_envelope
from phoenix_os.agent.durable_contracts import DurableAgentRunId
from phoenix_os.agent.durable_live_tool import DurableAgentToolExecutionDriver
from phoenix_os.agent.durable_sqlite import SQLiteDurableRunStore
from phoenix_os.agent.durable_tool import DurableToolAttemptBinding
from phoenix_os.policy import PolicyEffect, PolicyEngine, PolicyRule, PrincipalType
from test_rfc0039_checkout_agent_tools import _checkout, _context
from test_rfc0039_checkout_durable_evidence import _checkpoint


@pytest.mark.asyncio
@pytest.mark.parametrize("enabled", [False, True])
async def test_loop_with_physical_durable_read(tmp_path: Path, enabled: bool) -> None:
    content = "actual-fixture caf\u00e9 \u65e5\u672c\n".encode()
    checkout, root = _checkout(tmp_path, readme=content)
    desc = checkout_tool_descriptors()[1]
    ctx = _context()
    policy = PolicyEngine(
        (
            PolicyRule(
                rule_id="exact-checkout",
                effect=PolicyEffect.ALLOW,
                actions=frozenset({"workspace.read"}),
                resources=frozenset(
                    {checkout_path_resource(checkout.registration, "src/readme.txt")}
                ),
                principals=frozenset({ctx.principal}),
                principal_types=frozenset({PrincipalType.USER}),
                authenticated=True,
            ),
        )
    )
    store = SQLiteDurableRunStore(tmp_path / "official.sqlite3")
    request = loop_fixture._request()
    rid = DurableAgentRunId(UUID(str(request.run_id)))
    now = loop_fixture._NOW

    class Provider:
        async def bind(
            self, invocation: Any, descriptor: Any, *, now: Any
        ) -> DurableToolAttemptBinding:
            seed = _checkpoint()
            budget = replace(
                seed.metadata.budget, started_at=request.created_at, deadline=request.deadline
            )
            cp = seal_checkpoint_envelope(
                replace(
                    seed,
                    durable_run_id=rid,
                    agent_run_id=invocation.run_id,
                    step_id=invocation.step_id,
                    created_at=now,
                    metadata=replace(
                        seed.metadata, budget=budget, retention_deadline=now + timedelta(days=1)
                    ),
                )
            )
            await store.create(cp)
            lease = await store.lease_manager.acquire(rid, owner_id=cp.metadata.actor_id, now=now)
            self.lease = lease
            return DurableToolAttemptBinding(
                checkpoint=cp, lease=lease, invocation=invocation, descriptor=descriptor
            )

    provider = Provider()
    registry = ToolRegistry()
    registry.register_tool(
        desc,
        resolver=CheckoutToolResourceResolver(checkout.registration),
        adapter=CheckoutToolAdapter(
            checkout, PolicyEngineCheckoutWorkspaceAuthorizer(policy), tool_id=CHECKOUT_READ_TOOL_ID
        ),
    )
    loop, _, model_auth, tool_auth = loop_fixture._loop(
        (
            DeterministicToolTurn(CHECKOUT_READ_TOOL_ID, {"logical_path": "src/readme.txt"}),
            DeterministicFinalTurn("complete"),
        ),
        registry=registry,
    )
    driver = DurableAgentToolExecutionDriver(
        binding_provider=provider,
        recorder=StoreBackedDurableExecutionAttemptRecorder(store=store),
        result_metadata_projector_factory=CheckoutReadDurableResultMetadataProjectorFactory(),
        read_context_store=store if enabled else None,
        clock=lambda: now,
    )
    try:
        result = await loop.run(request, ctx, _tool_execution_driver=driver)
        assert result.status is AgentRunStatus.COMPLETED, (result.status, result.error_code)
        assert result.model_turns == 2 and result.tool_calls == 1
        assert driver._pending_context is None
        messages = model_auth.requests[-1].messages
        serialized = " ".join(m.content for m in messages)
        if enabled:
            assert "content_text" in serialized
            assert "content_base64_chunks" not in serialized
        else:
            assert "content_base64_chunks" in serialized
            assert "content_text" not in serialized
            assert base64.b64encode(content).decode() in serialized
        assert "untrusted_tool_output" in serialized
        assert checkout_read_durable_usage((await store.get_current(rid)).metadata.metadata) == (  # type: ignore[union-attr]
            1,
            len(content),
        )
        assert len(tool_auth.requests) == 2
        await store.lease_manager.release(provider.lease, now=now)
    finally:
        await store.close()
        await policy.close()
    assert (root / "src/readme.txt").read_bytes() == content
    raw = (tmp_path / "official.sqlite3").read_bytes()
    assert content not in raw and base64.b64encode(content) not in raw
