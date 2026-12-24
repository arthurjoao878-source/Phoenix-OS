"""Opt-in required-read witness history guard (NOT wired into live runtime).

This validator must run AFTER authoritative durability and the official
CheckoutReadDurableEvidenceHistoryValidator. It never grants terminal
authority; absence of witness may represent an unfinished opt-in run.
"""

from __future__ import annotations

from phoenix_os.agent.checkout_durable_evidence import (
    CheckoutReadDurableEvidenceHistoryValidator,
    checkout_read_durable_usage,
)
from phoenix_os.agent.checkout_required_read_witness import (
    WITNESS_PREFIX,
    witness_fields,
)
from phoenix_os.agent.contracts import ToolEffect
from phoenix_os.agent.durable_contracts import (
    CheckpointEnvelope,
    CheckpointNextOperation,
    DurableRunStatus,
    ExecutionAttemptKind,
    ExecutionAttemptStatus,
)
from phoenix_os.agent.durable_recovery import validate_authoritative_checkpoint_history
from phoenix_os.agent.errors import AgentCodecError, AgentStateConflictError

_ROOT_PREFIX = "rfc0039.completion."
_ROOT_KEYS = frozenset(
    _ROOT_PREFIX + x
    for x in (
        "version",
        "task_id",
        "task_digest",
        "run_id",
        "profile_id",
        "profile_generation",
        "mode",
        "path_sha256",
        "workspace_id",
        "workspace_generation",
        "checkout_root_identity",
    )
)
_LAST = "rfc0039.checkout.read.last."
_READ_COUNT = "rfc0039.checkout.read.count"


def _completion_fields(checkpoint: CheckpointEnvelope) -> dict[str, str]:
    metadata = checkpoint.metadata.metadata
    fields = {k: v for k, v in metadata.items() if k.startswith(_ROOT_PREFIX)}
    if frozenset(fields) != _ROOT_KEYS or any(not isinstance(v, str) for v in fields.values()):
        raise AgentCodecError("required-read root has incomplete completion binding")
    return fields


class RequiredCheckoutReadWitnessHistoryValidator:
    """Opt-in validation of first witness appearance and subsequent continuity."""

    def validate_history(
        self, current: CheckpointEnvelope, history: tuple[CheckpointEnvelope, ...]
    ) -> None:
        if (
            not isinstance(current, CheckpointEnvelope)
            or not isinstance(history, tuple)
            or not history
            or history[-1] != current
        ):
            raise AgentCodecError("required-read history is not authoritative")
        try:
            validate_authoritative_checkpoint_history(current, history)
            CheckoutReadDurableEvidenceHistoryValidator().validate_history(current, history)
        except (AgentCodecError, AgentStateConflictError, ValueError, TypeError) as exc:
            raise AgentCodecError("official read history rejected") from exc

        binding = _completion_fields(history[0])
        if (
            binding[_ROOT_PREFIX + "version"] != "1"
            or binding[_ROOT_PREFIX + "mode"] != "historical_read"
            or binding[_ROOT_PREFIX + "run_id"] != str(history[0].agent_run_id)
        ):
            raise AgentCodecError("not an explicit required-read v1 root")

        first_witness = None
        previous_count = 0
        for index, checkpoint in enumerate(history):
            if _completion_fields(checkpoint) != binding:
                raise AgentCodecError("immutable completion binding changed")
            metadata = checkpoint.metadata.metadata
            try:
                current_count, _total_bytes = checkout_read_durable_usage(metadata)
                recorded = witness_fields(metadata)
            except (AgentStateConflictError, TypeError, ValueError) as exc:
                raise AgentCodecError("invalid required-read witness fields") from exc

            if index == 0 and (recorded or current_count):
                raise AgentCodecError("read evidence cannot be on sequence-one root")

            if first_witness is not None:
                if recorded != first_witness:
                    raise AgentCodecError("recorded required-read witness changed")
            elif recorded:

                def item(key: str, fields: dict[str, str] = recorded) -> str:
                    return fields[WITNESS_PREFIX + key]

                attempted = checkpoint.metadata.active_attempt
                if (
                    index == 0
                    or current_count != previous_count + 1
                    or item("read_count_at_capture") != str(current_count)
                    or item("run_id") != binding[_ROOT_PREFIX + "run_id"]
                    or item("run_id") != str(checkpoint.agent_run_id)
                    or item("path_sha256") != binding[_ROOT_PREFIX + "path_sha256"]
                    or item("workspace_id") != binding[_ROOT_PREFIX + "workspace_id"]
                    or item("registration_generation")
                    != binding[_ROOT_PREFIX + "workspace_generation"]
                    or item("root_identity") != binding[_ROOT_PREFIX + "checkout_root_identity"]
                    or item("workspace_id") != metadata.get(_LAST + "workspace_id")
                    or item("registration_generation")
                    != metadata.get(_LAST + "registration_generation")
                    or item("root_identity") != metadata.get(_LAST + "root_identity")
                    or item("file_identity") != metadata.get(_LAST + "file_identity")
                    or item("content_digest") != metadata.get(_LAST + "content_digest")
                    or item("byte_length") != metadata.get(_LAST + "byte_length")
                    or checkpoint.status is not DurableRunStatus.ACTIVE
                    or checkpoint.metadata.next_operation
                    is not CheckpointNextOperation.VALIDATE_RESULT
                    or checkpoint.step_id is None
                    or item("step_id") != str(checkpoint.step_id)
                    or attempted is None
                    or attempted.kind is not ExecutionAttemptKind.TOOL_INVOCATION
                    or attempted.status is not ExecutionAttemptStatus.SUCCEEDED
                    or attempted.tool_effect is not ToolEffect.READ_ONLY
                    or attempted.agent_run_id != checkpoint.agent_run_id
                    or attempted.step_id != checkpoint.step_id
                    or attempted.tool_call_id is None
                    or item("call_id") != str(attempted.tool_call_id)
                ):
                    raise AgentCodecError("required-read witness not linked to successful read")
                first_witness = recorded
            previous_count = current_count

        # No witness yet is allowed for an INCOMPLETE task only. A separate
        # coordinator terminal gate must REQUIRE first_witness to exist.
