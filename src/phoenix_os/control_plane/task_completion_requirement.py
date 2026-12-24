"""Explicit RFC-0039 per-task completion requirement contract (opt-in only).

This typed, content-free declaration is not a permission, an authenticated
origin proof, or a terminal completion grant. A trusted server owner must
select it at admission and bind it to the official run/profile/checkout.
Legacy tasks have NO declaration: absence must never silently imply TOOL_FREE.
No runtime currently consumes this contract by default.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Final

from phoenix_os.agent.checkout_workspace import (
    RegisteredDevelopmentCheckout,
    canonical_checkout_logical_path,
)
from phoenix_os.agent.contracts import AgentRunId
from phoenix_os.integrated_agent.admission import IntegratedAgentRunBinding
from phoenix_os.integrated_agent.contracts import (
    IntegratedExecutionProfileGeneration,
    IntegratedExecutionProfileId,
    IntegratedTaskDigest,
    IntegratedTaskId,
)

COMPLETION_METADATA_PREFIX: Final = "rfc0039.completion."
COMPLETION_SCHEMA_VERSION: Final = "1"
_UNBOUND_FIELD: Final = "-"


class CompletionRequirementRejected(ValueError):
    """Reject invalid or mismatched per-task completion obligations."""


class CompletionRequirementMode(StrEnum):
    """Explicit options; a legacy task is represented by NO requirement."""

    TOOL_FREE = "tool_free"
    HISTORICAL_READ = "historical_read"


@dataclass(frozen=True, slots=True)
class ServerOwnedCompletionRequirement:
    """One reviewed requirement, not execution authority or a fresh file proof."""

    task_id: IntegratedTaskId
    task_digest: IntegratedTaskDigest
    run_id: AgentRunId
    profile_id: IntegratedExecutionProfileId
    profile_generation: IntegratedExecutionProfileGeneration
    mode: CompletionRequirementMode
    logical_path: str | None = field(default=None, repr=False)
    checkout: RegisteredDevelopmentCheckout | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if (
            not isinstance(self.task_id, IntegratedTaskId)
            or not isinstance(self.task_digest, IntegratedTaskDigest)
            or not isinstance(self.run_id, AgentRunId)
            or not isinstance(self.profile_id, IntegratedExecutionProfileId)
            or not isinstance(self.profile_generation, IntegratedExecutionProfileGeneration)
            or not isinstance(self.mode, CompletionRequirementMode)
        ):
            raise CompletionRequirementRejected("invalid typed completion binding")

        if self.mode is CompletionRequirementMode.TOOL_FREE:
            if self.logical_path is not None or self.checkout is not None:
                raise CompletionRequirementRejected(
                    "tool-free requirement cannot carry checkout read fields"
                )
            return

        if not isinstance(self.logical_path, str):
            raise CompletionRequirementRejected("required logical path missing")
        try:
            canonical = canonical_checkout_logical_path(self.logical_path)
        except (TypeError, ValueError) as exc:
            raise CompletionRequirementRejected("invalid required logical path") from exc
        if self.logical_path != canonical:
            raise CompletionRequirementRejected("noncanonical required logical path")
        if not isinstance(self.checkout, RegisteredDevelopmentCheckout):
            raise CompletionRequirementRejected("reviewed checkout registration missing")
        if not any(
            canonical == prefix or canonical.startswith(prefix + "/")
            for prefix in self.checkout.read_prefixes
        ):
            raise CompletionRequirementRejected("required path outside read prefixes")

    def require_exact_binding(self, binding: IntegratedAgentRunBinding) -> None:
        """Compare identities against official admitted binding, not model text."""
        if not isinstance(binding, IntegratedAgentRunBinding):
            raise CompletionRequirementRejected("official run binding missing")
        if (
            self.task_id != binding.task_id
            or self.task_digest != binding.task_digest
            or self.run_id != binding.run_id
            or self.profile_id != binding.profile_id
            or self.profile_generation != binding.profile_generation
        ):
            raise CompletionRequirementRejected("completion binding identity mismatch")

    def versioned_fields(self) -> dict[str, str]:
        """Produce canonical, content-free metadata for a trusted root owner."""
        path_digest = _UNBOUND_FIELD
        workspace_id = _UNBOUND_FIELD
        workspace_generation = _UNBOUND_FIELD
        root_identity = _UNBOUND_FIELD
        if self.mode is CompletionRequirementMode.HISTORICAL_READ:
            assert self.logical_path is not None
            assert self.checkout is not None
            path_digest = "sha256:" + hashlib.sha256(self.logical_path.encode("utf-8")).hexdigest()
            workspace_id = str(self.checkout.workspace_id)
            workspace_generation = str(self.checkout.generation)
            root_identity = self.checkout.root_identity

        values = {
            "version": COMPLETION_SCHEMA_VERSION,
            "task_id": str(self.task_id),
            "task_digest": str(self.task_digest),
            "run_id": str(self.run_id),
            "profile_id": str(self.profile_id),
            "profile_generation": str(self.profile_generation),
            "mode": self.mode.value,
            "path_sha256": path_digest,
            "workspace_id": workspace_id,
            "workspace_generation": workspace_generation,
            "checkout_root_identity": root_identity,
        }
        return {COMPLETION_METADATA_PREFIX + key: value for key, value in values.items()}
