"""Real coordinator entry fail-closed checks, no task execution."""

from __future__ import annotations

import ast
import inspect
from collections.abc import Callable
from pathlib import Path
from typing import NoReturn, cast

import pytest

from phoenix_os.agent.contracts import AgentRunRequest
from phoenix_os.agent.durable_contracts import CheckpointEnvelope
from phoenix_os.integrated_agent.admission import IntegratedAgentRunBinding
from phoenix_os.integrated_agent.durable_run import IntegratedDurableRunCoordinator
from phoenix_os.integrated_agent.errors import IntegratedAgentValidationError
from phoenix_os.integrated_agent.runtime import IntegratedAgentRuntime
from phoenix_os.policy import SecurityContext


def _empty_coordinator() -> IntegratedDurableRunCoordinator:
    """Object without services/store; an opt-in call must never touch them."""
    obj = object.__new__(IntegratedDurableRunCoordinator)
    assert not vars(obj)
    return obj


def test_01_new_private_capability_defaults_to_absent() -> None:
    sig = inspect.signature(IntegratedDurableRunCoordinator.execute)
    assert "_trusted_root_sealer" in sig.parameters
    assert sig.parameters["_trusted_root_sealer"].default is None


@pytest.mark.asyncio
async def test_02_attempted_optin_rejected_before_request_validation() -> None:
    coord = _empty_coordinator()

    def callback(
        root: CheckpointEnvelope, binding: IntegratedAgentRunBinding
    ) -> CheckpointEnvelope:
        del binding
        return root

    with pytest.raises(IntegratedAgentValidationError, match="terminal and recovery"):
        await coord.execute(
            cast(AgentRunRequest, None),
            cast(IntegratedAgentRunBinding, None),
            None,
            cast(SecurityContext, None),
            _trusted_root_sealer=callback,
        )
    assert not vars(coord)


@pytest.mark.asyncio
async def test_03_noncallable_optin_also_rejected_fail_closed() -> None:
    coord = _empty_coordinator()
    with pytest.raises(IntegratedAgentValidationError, match="terminal and recovery"):
        await coord.execute(
            cast(AgentRunRequest, None),
            cast(IntegratedAgentRunBinding, None),
            None,
            cast(SecurityContext, None),
            _trusted_root_sealer=cast(
                Callable[[CheckpointEnvelope, IntegratedAgentRunBinding], CheckpointEnvelope],
                "unsafe",
            ),
        )
    assert not vars(coord)


@pytest.mark.asyncio
async def test_04_legacy_call_does_not_trigger_interlock() -> None:
    coord = _empty_coordinator()
    with pytest.raises(TypeError, match="request must be AgentRunRequest"):
        await coord.execute(
            cast(AgentRunRequest, None),
            cast(IntegratedAgentRunBinding, None),
            None,
            cast(SecurityContext, None),
        )
    assert not vars(coord)


def test_05_default_integrated_runtime_does_not_expose_optin_argument() -> None:
    signature = inspect.signature(IntegratedAgentRuntime.run)
    assert "_trusted_root_sealer" not in signature.parameters


def test_06_original_service_coordinator_has_no_root_sealer_handoff() -> None:
    source = Path(__file__).resolve().parents[1] / "src/phoenix_os/integrated_agent/durable_run.py"
    tree = ast.parse(source.read_text(encoding="utf-8"))
    cls = next(
        item
        for item in tree.body
        if isinstance(item, ast.ClassDef) and item.name == "IntegratedDurableRunCoordinator"
    )
    execute = next(
        node
        for node in cls.body
        if isinstance(node, ast.AsyncFunctionDef) and node.name == "execute"
    )
    text = ast.unparse(execute)
    assert "if _trusted_root_sealer is not None:" in text
    assert text.index("if _trusted_root_sealer is not None:") < text.index(
        "self._root_provider.build_root"
    )
    assert "trusted_root_sealer=_trusted_root_sealer" not in text


@pytest.mark.asyncio
async def test_07_nonnull_malformed_callback_does_not_access_store() -> None:
    coord = _empty_coordinator()

    def cannot_run(*args: object) -> NoReturn:
        raise AssertionError("callback must not run")

    with pytest.raises(IntegratedAgentValidationError):
        await coord.execute(
            cast(AgentRunRequest, None),
            cast(IntegratedAgentRunBinding, None),
            None,
            cast(SecurityContext, None),
            _trusted_root_sealer=cannot_run,
        )
    assert not vars(coord)
