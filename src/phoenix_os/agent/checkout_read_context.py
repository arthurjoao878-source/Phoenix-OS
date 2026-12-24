"""Candidate live-only checkout read context projection; no execution authority."""

from __future__ import annotations

import base64
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Protocol, cast, runtime_checkable

from phoenix_os.agent.checkout_durable_evidence import (
    CheckoutReadDurableEvidenceHistoryValidator,
    extract_checkout_read_evidence,
    is_checkout_read_durable_binding,
)
from phoenix_os.agent.contracts import (
    MAX_AGENT_MESSAGE_CHARS,
    AgentJsonValue,
    AgentMessage,
    AgentMessageRole,
    canonical_agent_json_bytes,
)
from phoenix_os.agent.durable_contracts import (
    CheckpointNextOperation,
    DurableRunStatus,
    DurableRunStore,
    ExecutionAttemptKind,
    ExecutionAttemptStatus,
)
from phoenix_os.agent.durable_lease import DurableLeaseManager
from phoenix_os.agent.durable_recovery import validate_authoritative_checkpoint_history
from phoenix_os.agent.durable_tool import DurableToolAttemptBinding
from phoenix_os.agent.durable_tool_execution import DurableToolExecutionResult
from phoenix_os.agent.errors import AgentLimitExceededError, AgentStateConflictError

CONTEXT_TRANSFORM_VERSION = "verified-utf8-live-v2"
CONTEXT_TRANSFORM_METADATA_KEY = "checkout_read_context_transform"


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _now(clock: Callable[[], datetime]) -> datetime:
    value = clock()
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise AgentStateConflictError()
    return value


@runtime_checkable
class ReadContextStore(DurableRunStore, Protocol):
    @property
    def lease_manager(self) -> DurableLeaseManager: ...


async def project_live_checkout_read(
    store: ReadContextStore,
    binding: DurableToolAttemptBinding,
    execution: DurableToolExecutionResult,
    *,
    remaining_prompt_bytes: int,
    clock: Callable[[], datetime] = _utc_now,
) -> AgentMessage:
    """Project only a committed exact result under the same live lease.

    Caller still owes ordinary data-flow, structured limits and final prompt checks.
    This function never submits a model request or authorizes task completion.
    """
    if (
        isinstance(remaining_prompt_bytes, bool)
        or not isinstance(remaining_prompt_bytes, int)
        or remaining_prompt_bytes < 0
    ):
        raise ValueError("invalid remaining prompt budget")
    now = _now(clock)
    cp = execution.checkpoint
    result = execution.result
    if not is_checkout_read_durable_binding(binding):
        raise AgentStateConflictError()
    if not cp.created_at <= now < min(cp.metadata.budget.deadline, cp.metadata.retention_deadline):
        raise AgentStateConflictError()
    await store.lease_manager.require_current(binding.lease, now=now)
    if await store.get_current(binding.lease.run_id) != cp:
        raise AgentStateConflictError()
    history = await store.list_history(cp.durable_run_id, limit=cp.sequence.value)
    validate_authoritative_checkpoint_history(cp, history)
    CheckoutReadDurableEvidenceHistoryValidator().validate_history(cp, history)
    if len(history) < 4 or history[-4] != binding.checkpoint:
        raise AgentStateConflictError()
    attempt = cp.metadata.active_attempt
    started = history[-2].metadata.active_attempt
    if (
        cp.status is not DurableRunStatus.ACTIVE
        or cp.metadata.next_operation is not CheckpointNextOperation.VALIDATE_RESULT
        or attempt is None
        or started is None
        or attempt.kind is not ExecutionAttemptKind.TOOL_INVOCATION
        or attempt.status is not ExecutionAttemptStatus.SUCCEEDED
        or started.status is not ExecutionAttemptStatus.STARTED
        or started.attempt_id != attempt.attempt_id
        or attempt.external_request_digest != binding.external_request_digest
        or started.external_request_digest != binding.external_request_digest
    ):
        raise AgentStateConflictError()
    evidence = extract_checkout_read_evidence(binding, result)
    if result.output is None:
        raise AgentStateConflictError()
    if (
        cp.agent_run_id != evidence.run_id
        or cp.step_id != evidence.step_id
        or attempt.tool_call_id != evidence.call_id
    ):
        raise AgentStateConflictError()
    expected = {
        "content_digest": evidence.content_digest,
        "root_identity": evidence.root_identity,
        "file_identity": evidence.file_identity,
        "workspace_id": evidence.workspace_id,
        "registration_generation": str(evidence.registration_generation),
        "byte_length": str(evidence.byte_length),
    }
    if any(
        cp.metadata.metadata.get("rfc0039.checkout.read.last." + k) != v
        for k, v in expected.items()
    ):
        raise AgentStateConflictError()
    try:
        chunks = cast(tuple[str, ...], result.output["content_base64_chunks"])
        payload = base64.b64decode("".join(chunks), validate=True)
        decoded = payload.decode("utf-8", errors="strict")
    except (ValueError, UnicodeError) as exc:
        raise AgentStateConflictError() from exc
    content = canonical_agent_json_bytes(
        {
            "snapshot": dict(cast(Mapping[str, AgentJsonValue], result.output["snapshot"])),
            "content_encoding": "utf-8",
            "content_text": decoded,
        }
    ).decode("utf-8")
    if (
        len(content) > MAX_AGENT_MESSAGE_CHARS
        or len(content.encode("utf-8")) > remaining_prompt_bytes
    ):
        raise AgentLimitExceededError()
    current = _now(clock)
    if not now <= current < min(cp.metadata.budget.deadline, cp.metadata.retention_deadline):
        raise AgentStateConflictError()
    await store.lease_manager.require_current(binding.lease, now=current)
    if await store.get_current(binding.lease.run_id) != cp:
        raise AgentStateConflictError()
    return AgentMessage(
        role=AgentMessageRole.TOOL,
        content=content,
        tool_call_id=result.call_id,
        metadata={"tool_id": str(result.tool_id), "trust": "untrusted_tool_output"},
    )
