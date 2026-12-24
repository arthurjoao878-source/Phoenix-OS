"""Pure admission-to-registered-checkout completion contract binding.

No runtime wiring, policy creation, tool invocation, durable append or terminal
grant. Only a trusted server caller that owns an authenticated admitted
IntegratedAgentRunBinding and the official checkout registration may call this.
"""

from __future__ import annotations

from phoenix_os.agent.checkout_workspace import RegisteredDevelopmentCheckout
from phoenix_os.control_plane.task_completion_requirement import (
    CompletionRequirementMode,
    CompletionRequirementRejected,
    ServerOwnedCompletionRequirement,
)
from phoenix_os.control_plane.task_request_mapping import ServerOwnedTaskRequest
from phoenix_os.integrated_agent.admission import IntegratedAgentRunBinding


def bind_admitted_required_read(
    *,
    mapped: ServerOwnedTaskRequest,
    binding: IntegratedAgentRunBinding,
    registered_checkout: RegisteredDevelopmentCheckout,
) -> ServerOwnedCompletionRequirement:
    """Build an unprivileged immutable requirement from exact trusted IDs."""
    if (
        not isinstance(mapped, ServerOwnedTaskRequest)
        or not isinstance(binding, IntegratedAgentRunBinding)
        or not isinstance(registered_checkout, RegisteredDevelopmentCheckout)
    ):
        raise CompletionRequirementRejected("invalid server-owned admission inputs")
    intent = mapped.required_read_intent
    if intent is None:
        raise CompletionRequirementRejected("no explicitly requested read")
    if (
        intent.task_id != mapped.task.task_id
        or intent.task_digest != mapped.task.digest
        or intent.run_id != mapped.run_request.run_id
        or intent.workspace_name != mapped.workspace.workspace_name
        or binding.task_id != intent.task_id
        or binding.task_digest != intent.task_digest
        or binding.run_id != intent.run_id
        or registered_checkout.workspace_name != mapped.workspace.workspace_name
        or registered_checkout.workspace_name != intent.workspace_name
    ):
        raise CompletionRequirementRejected("admission or checkout identity mismatch")
    requirement = ServerOwnedCompletionRequirement(
        task_id=binding.task_id,
        task_digest=binding.task_digest,
        run_id=binding.run_id,
        profile_id=binding.profile_id,
        profile_generation=binding.profile_generation,
        mode=CompletionRequirementMode.HISTORICAL_READ,
        logical_path=intent.logical_path,
        checkout=registered_checkout,
    )
    requirement.require_exact_binding(binding)
    if requirement.versioned_fields()["rfc0039.completion.path_sha256"] != intent.path_sha256:
        raise CompletionRequirementRejected("required path digest mismatch")
    return requirement
