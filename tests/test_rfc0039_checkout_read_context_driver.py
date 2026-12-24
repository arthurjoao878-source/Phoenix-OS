import base64
import json
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

import test_agent_loop as loop_fixture
from phoenix_os.agent import (
    DeterministicFinalTurn,
    DeterministicReadOnlyTool,
    DeterministicToolTurn,
    StaticToolResourceResolver,
    ToolRegistry,
)
from phoenix_os.agent.authorization import (
    TOOL_INVOKE_ACTION,
    PolicyEngineToolAuthorizer,
    tool_invocation_resource,
)
from phoenix_os.agent.checkout_agent_tools import (
    CHECKOUT_READ_TOOL_ID,
    CheckoutToolAdapter,
    checkout_tool_descriptors,
    checkout_tool_surface_resource,
)
from phoenix_os.agent.checkout_authorization import PolicyEngineCheckoutWorkspaceAuthorizer
from phoenix_os.agent.checkout_durable_evidence import (
    CheckoutReadDurableResultMetadataProjectorFactory,
    checkout_read_durable_usage,
)
from phoenix_os.agent.checkout_workspace import checkout_path_resource
from phoenix_os.agent.contracts import (
    AgentId,
    AgentMessage,
    AgentMessageRole,
    AgentRunStatus,
    ToolId,
    ToolInvocationRequest,
    ToolResultStatus,
)
from phoenix_os.agent.durable_attempts import StoreBackedDurableExecutionAttemptRecorder
from phoenix_os.agent.durable_live_tool import DurableAgentToolExecutionDriver
from phoenix_os.agent.durable_sqlite import SQLiteDurableRunStore
from phoenix_os.agent.durable_tool import DurableToolAttemptBinding
from phoenix_os.agent.errors import AgentStateConflictError
from phoenix_os.agent.execution import BoundedAgentExecutor
from phoenix_os.agent.state import AgentCancellationToken
from phoenix_os.policy import PolicyEffect, PolicyEngine, PolicyRule, PrincipalType
from test_rfc0039_checkout_agent_tools import _checkout, _context
from test_rfc0039_checkout_durable_evidence import (
    CALL_ID,
    DURABLE_RUN_ID,
    NOW,
    RUN_ID,
    STEP_ID,
    _checkpoint,
)


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["disabled", "enabled", "wrong_result", "cleared", "expired"])
async def test_durable_driver_projection(tmp_path: Path, mode: str) -> None:
    content = "fixture caf\u00e9 \u65e5\u672c\n".encode()
    checkout, root = _checkout(tmp_path, readme=content)
    descriptor = checkout_tool_descriptors()[1]
    request = ToolInvocationRequest(
        agent_id=AgentId("assistant"),
        run_id=RUN_ID,
        step_id=STEP_ID,
        call_id=CALL_ID,
        tool_id=CHECKOUT_READ_TOOL_ID,
        arguments={"logical_path": "src/readme.txt"},
        resolved_resource=checkout_tool_surface_resource(checkout.registration),
        created_at=NOW,
        deadline=NOW + timedelta(minutes=1),
    )
    ctx = _context()
    policy = PolicyEngine(
        (
            PolicyRule(
                rule_id="exact-generic",
                effect=PolicyEffect.ALLOW,
                actions=frozenset({TOOL_INVOKE_ACTION}),
                resources=frozenset({tool_invocation_resource(request)}),
                principals=frozenset({ctx.principal}),
                principal_types=frozenset({PrincipalType.USER}),
                authenticated=True,
            ),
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
    try:
        cp = _checkpoint()
        await store.create(cp)
        lease = await store.lease_manager.acquire(
            DURABLE_RUN_ID, owner_id=cp.metadata.actor_id, now=NOW
        )
        await PolicyEngineToolAuthorizer(policy).authorize(request, descriptor, ctx)
        now = NOW + timedelta(seconds=1)

        class Provider:
            async def bind(
                self, invocation: Any, desc: Any, *, now: Any
            ) -> DurableToolAttemptBinding:
                return DurableToolAttemptBinding(
                    checkpoint=cp, lease=lease, invocation=invocation, descriptor=desc
                )

        driver = DurableAgentToolExecutionDriver(
            binding_provider=Provider(),
            recorder=StoreBackedDurableExecutionAttemptRecorder(store=store),
            result_metadata_projector_factory=CheckoutReadDurableResultMetadataProjectorFactory(),
            read_context_store=None if mode == "disabled" else store,
            clock=lambda: now,
        )
        adapter = CheckoutToolAdapter(
            checkout, PolicyEngineCheckoutWorkspaceAuthorizer(policy), tool_id=CHECKOUT_READ_TOOL_ID
        )
        result: Any = await driver.execute(
            BoundedAgentExecutor(clock=lambda: now),
            adapter,
            request,
            descriptor,
            ctx,
            final_admission=None,
            timeout_seconds=10,
            cancellation_grace=0.1,
            cancellation=AgentCancellationToken(),
            prepare_time=now,
        )
        assert result.status is ToolResultStatus.SUCCEEDED
        assert base64.b64decode("".join(result.output["content_base64_chunks"])) == content
        assert driver is not None
        assert checkout_read_durable_usage(driver.last_checkpoint.metadata.metadata) == (  # type: ignore[union-attr]
            1,
            len(content),
        )
        if mode == "disabled":
            assert driver._pending_context is None
            assert await driver.project_tool_message(result, remaining_prompt_bytes=65536) is None
        elif mode == "enabled":
            message = await driver.project_tool_message(result, remaining_prompt_bytes=65536)
            assert message is not None
            assert json.loads(message.content)["content_text"].encode() == content
            assert message is not None
            assert message.role is AgentMessageRole.TOOL
            with pytest.raises(AgentStateConflictError):
                await driver.project_tool_message(result, remaining_prompt_bytes=65536)
        else:
            if mode == "wrong_result":
                result = replace(result)
            elif mode == "cleared":
                driver.clear_tool_message()
            else:
                now = lease.expires_at
            with pytest.raises(AgentStateConflictError):
                await driver.project_tool_message(result, remaining_prompt_bytes=65536)
        assert driver._pending_context is None
        assert (root / "src/readme.txt").read_bytes() == content
    finally:
        await store.close()
        await policy.close()
    raw = (tmp_path / "official.sqlite3").read_bytes()
    assert content not in raw and base64.b64encode(content) not in raw


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "mode", ["legacy", "projected", "wrong_role", "wrong_call", "oversize", "failure"]
)
async def test_loop_projection_boundary(mode: str) -> None:
    registry = ToolRegistry()
    desc = loop_fixture._descriptor()
    registry.register_tool(
        desc,
        resolver=StaticToolResourceResolver("static-resource", "record:fixed"),
        adapter=DeterministicReadOnlyTool("lookup", {"value": "fixed"}),
    )
    loop, _, model_auth, _ = loop_fixture._loop(
        (
            DeterministicToolTurn(ToolId("lookup"), {"value": "input"}),
            DeterministicFinalTurn("complete"),
        ),
        registry=registry,
    )

    class Projector(loop_fixture._RecordingToolExecutionDriver):
        calls = 0
        clears = 0

        async def project_tool_message(self, result: Any, *, remaining_prompt_bytes: Any) -> Any:
            self.calls += 1
            if mode == "legacy":
                return None
            if mode == "failure":
                raise AgentStateConflictError()
            if mode == "wrong_role":
                return AgentMessage(AgentMessageRole.USER, "changed")
            from phoenix_os.agent.contracts import ToolCallId

            if mode == "oversize":
                raise AgentStateConflictError()
            return AgentMessage(
                AgentMessageRole.TOOL,
                "projected-content",
                tool_call_id=ToolCallId() if mode == "wrong_call" else result.call_id,
                metadata={"tool_id": str(result.tool_id), "trust": "untrusted_tool_output"},
            )

        def clear_tool_message(self) -> None:
            self.clears += 1

    driver = Projector()
    result = await loop.run(
        loop_fixture._request(), loop_fixture._context(), _tool_execution_driver=driver
    )
    assert driver.calls == 1 and driver.clears == 1
    if mode in ("legacy", "projected"):
        assert result.status is AgentRunStatus.COMPLETED
        assert result.model_turns == 2
        if mode == "projected":
            assert any(
                "projected-content" in str(m.content) for m in model_auth.requests[-1].messages
            )
    else:
        assert result.status is AgentRunStatus.FAILED
        assert result.model_turns == 1
