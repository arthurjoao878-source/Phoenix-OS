"""Opt-in candidate matching of one VERIFIED successful checkout.read result.

This is not a durable read witness, a policy grant, a terminal check or a
substitute for official history validation. The result is content-free,
immutable, and must be persisted/validated by the official durable owner in
a separately reviewed follow-up. Legacy tasks are unaffected.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from uuid import UUID

from phoenix_os.agent.checkout_durable_evidence import (
    CheckoutReadDurableResultMetadataProjectorFactory,
)
from phoenix_os.agent.checkout_workspace import canonical_checkout_logical_path
from phoenix_os.agent.contracts import (
    AgentRunId,
    AgentStepId,
    ToolCallId,
    ToolInvocationResult,
)
from phoenix_os.agent.durable_tool import DurableToolAttemptBinding
from phoenix_os.agent.errors import AgentError
from phoenix_os.control_plane.task_completion_requirement import (
    CompletionRequirementMode,
    ServerOwnedCompletionRequirement,
)


class CompletionReadCandidateRejected(ValueError):
    """Unverified or mismatched required-read candidate (never terminal authority)."""


@dataclass(frozen=True, slots=True)
class ContentFreeCompletionReadCandidate:
    run_id: AgentRunId
    step_id: AgentStepId
    call_id: ToolCallId
    path_sha256: str
    workspace_id: UUID
    workspace_generation: int
    root_identity: str
    file_identity: str
    content_digest: str
    byte_length: int

    @property
    def authorizes_terminal(self) -> bool:
        return False


def match_successful_required_checkout_read(
    *,
    requirement: ServerOwnedCompletionRequirement,
    binding: DurableToolAttemptBinding,
    result: ToolInvocationResult,
) -> ContentFreeCompletionReadCandidate:
    """Match task intent to the official successfully validated tool result.

    The caller MUST still persist a trusted path-linked witness and revalidate
    authenticated durable history, lease, state and retry semantics before
    the original coordinator can accept any terminal transition.
    """
    if (
        not isinstance(requirement, ServerOwnedCompletionRequirement)
        or requirement.mode is not CompletionRequirementMode.HISTORICAL_READ
        or not isinstance(binding, DurableToolAttemptBinding)
        or not isinstance(result, ToolInvocationResult)
    ):
        raise CompletionReadCandidateRejected("required typed inputs missing")
    registered = requirement.checkout
    if registered is None or requirement.logical_path is None:
        raise CompletionReadCandidateRejected("reviewed checkout intent missing")
    invocation = binding.invocation
    if invocation.run_id != requirement.run_id:
        raise CompletionReadCandidateRejected("read run differs from admitted task")

    requested_path = invocation.arguments.get("logical_path")
    try:
        if (
            not isinstance(requested_path, str)
            or canonical_checkout_logical_path(requested_path) != requested_path
            or requested_path != requirement.logical_path
        ):
            raise CompletionReadCandidateRejected("required logical path mismatch")
    except (ValueError, TypeError) as exc:
        raise CompletionReadCandidateRejected("required logical path invalid") from exc

    expected_digest = "sha256:" + hashlib.sha256(requested_path.encode("utf-8")).hexdigest()
    if requirement.versioned_fields()["rfc0039.completion.path_sha256"] != expected_digest:
        raise CompletionReadCandidateRejected("required path digest mismatch")

    # Existing factory checks descriptor identity, tool success, run/step/call,
    # workspace resource, snapshot path, content digest and base64 payload.
    # No direct reliance on a caller-generated "success" flag or read count.
    try:
        projector = CheckoutReadDurableResultMetadataProjectorFactory().create_projector(
            binding, result
        )
    except (AgentError, ValueError, TypeError, KeyError) as exc:
        raise CompletionReadCandidateRejected("official read result invalid") from exc
    if projector is None:
        raise CompletionReadCandidateRejected("not an admitted checkout.read result")

    output = result.output
    if not isinstance(output, Mapping):
        raise CompletionReadCandidateRejected("official read result invalid")
    snapshot = output.get("snapshot")
    if not isinstance(snapshot, Mapping):
        raise CompletionReadCandidateRejected("official read snapshot invalid")
    file_identity = snapshot.get("file_identity")
    content_digest = snapshot.get("content_digest")
    byte_length = snapshot.get("byte_length")
    if (
        not isinstance(file_identity, str)
        or not isinstance(content_digest, str)
        or isinstance(byte_length, bool)
        or not isinstance(byte_length, int)
    ):
        raise CompletionReadCandidateRejected("official read snapshot fields invalid")
    if (
        snapshot["workspace_id"] != str(registered.workspace_id)
        or snapshot["registration_generation"] != registered.generation
        or snapshot["root_identity"] != registered.root_identity
    ):
        raise CompletionReadCandidateRejected("registered checkout identity mismatch")
    if result.run_id != requirement.run_id:
        raise CompletionReadCandidateRejected("result run identity mismatch")

    return ContentFreeCompletionReadCandidate(
        run_id=invocation.run_id,
        step_id=invocation.step_id,
        call_id=invocation.call_id,
        path_sha256=expected_digest,
        workspace_id=registered.workspace_id,
        workspace_generation=registered.generation,
        root_identity=registered.root_identity,
        file_identity=file_identity,
        content_digest=content_digest,
        byte_length=byte_length,
    )
