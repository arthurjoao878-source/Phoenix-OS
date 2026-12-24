"""Pure server-owned RFC-0039 completion binding for an integrated sequence-one root.

This function returns a newly sealed checkpoint; it NEVER persists, executes,
authorizes reads, resumes a run, or grants terminal completion. Callers must
first use the official project_integrated_durable_root function, then pass
the resulting checkpoint to the original trusted durable owner. It is not
automatically wired into the runtime; unchanged tasks retain legacy behavior.
"""

from __future__ import annotations

from dataclasses import replace

from phoenix_os.agent.durable_codec import (
    checkpoint_envelope_digest,
    seal_checkpoint_envelope,
)
from phoenix_os.agent.durable_contracts import (
    CheckpointEnvelope,
    CheckpointNextOperation,
    CheckpointSequence,
    DurableRunStatus,
    DurableRunVersion,
)
from phoenix_os.control_plane.task_completion_requirement import (
    COMPLETION_METADATA_PREFIX,
    CompletionRequirementRejected,
    ServerOwnedCompletionRequirement,
)
from phoenix_os.integrated_agent.admission import IntegratedAgentRunBinding
from phoenix_os.integrated_agent.durable_projection import (
    decode_integrated_durable_projection,
)


def seal_server_owned_completion_root(
    projected_root: CheckpointEnvelope,
    binding: IntegratedAgentRunBinding,
    requirement: ServerOwnedCompletionRequirement,
) -> CheckpointEnvelope:
    """Seal an explicitly reviewed task-specific intent before store.create."""
    if not isinstance(projected_root, CheckpointEnvelope) or not isinstance(
        requirement, ServerOwnedCompletionRequirement
    ):
        raise CompletionRequirementRejected("missing root or typed requirement")
    requirement.require_exact_binding(binding)

    if (
        projected_root.sequence != CheckpointSequence(1)
        or projected_root.run_version != DurableRunVersion(1)
        or projected_root.previous_digest is not None
        or projected_root.status not in (DurableRunStatus.ACTIVE, DurableRunStatus.CREATED)
        or projected_root.metadata.next_operation is not CheckpointNextOperation.MODEL_TURN
        or projected_root.metadata.active_attempt is not None
        or projected_root.agent_run_id != binding.run_id
        or projected_root.digest != checkpoint_envelope_digest(projected_root)
    ):
        raise CompletionRequirementRejected("root not fresh and canonically sealed")

    projection = decode_integrated_durable_projection(projected_root)
    if projection is None or (
        projection.task_id != binding.task_id
        or projection.task_digest != binding.task_digest
        or projection.execution_profile_id != binding.profile_id
        or projection.execution_profile_generation != binding.profile_generation
    ):
        raise CompletionRequirementRejected("root lacks admitted RFC-0036 identity")

    current_fields = projected_root.metadata.metadata
    if any(key.startswith(COMPLETION_METADATA_PREFIX) for key in current_fields):
        raise CompletionRequirementRejected("completion intent already present")

    declared = requirement.versioned_fields()
    if not declared or any(key in current_fields for key in declared):
        raise CompletionRequirementRejected("completion namespace collision")

    sealed = seal_checkpoint_envelope(
        replace(
            projected_root,
            metadata=replace(
                projected_root.metadata,
                metadata={**current_fields, **declared},
            ),
        )
    )
    if decode_integrated_durable_projection(
        sealed
    ) != projection or sealed.digest != checkpoint_envelope_digest(sealed):
        raise CompletionRequirementRejected("completion root sealing invalid")
    return sealed
