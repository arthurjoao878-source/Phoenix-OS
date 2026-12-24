"""Optional versioned, sticky exact-path witness for verified checkout.read results.

Internal per-run policy is NOT an operator grant. This helper is invoked only by
the OFFICIAL successful-read result projector. No legacy metadata keys change.
Terminal use requires a separate authoritative history and lease validator.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from uuid import UUID

from phoenix_os.agent.checkout_workspace import canonical_checkout_logical_path
from phoenix_os.agent.contracts import AgentRunId, AgentStepId, ToolCallId
from phoenix_os.agent.errors import AgentStateConflictError

WITNESS_PREFIX = "rfc0039.required_read_witness."
_FIELDS = (
    "version",
    "path_sha256",
    "run_id",
    "step_id",
    "call_id",
    "workspace_id",
    "registration_generation",
    "root_identity",
    "file_identity",
    "content_digest",
    "byte_length",
    "read_count_at_capture",
)
WITNESS_KEYS = frozenset(WITNESS_PREFIX + field_name for field_name in _FIELDS)
_ROOT_PREFIX = "rfc0039.completion."
_ROOT_KEYS = frozenset(
    _ROOT_PREFIX + name
    for name in (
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
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")


def _digest(value: str) -> bool:
    return isinstance(value, str) and _DIGEST.fullmatch(value) is not None


def _canonical_uuid(value: str) -> bool:
    if not isinstance(value, str):
        return False
    try:
        return str(UUID(value)) == value
    except (ValueError, AttributeError):
        return False


@dataclass(frozen=True, slots=True)
class RequiredCheckoutReadWitnessPolicy:
    """Server-owned per-run EXACT requirement, never sourced from tool output."""

    run_id: AgentRunId
    logical_path: str = field(repr=False)
    workspace_id: UUID
    registration_generation: int
    root_identity: str

    def __post_init__(self) -> None:
        if not isinstance(self.run_id, AgentRunId):
            raise TypeError("required read witness run must be typed")
        if not isinstance(self.logical_path, str):
            raise ValueError("required read witness path missing")
        try:
            canonical = canonical_checkout_logical_path(self.logical_path)
        except (ValueError, TypeError) as exc:
            raise ValueError("required read witness path invalid") from exc
        if canonical != self.logical_path:
            raise ValueError("required read witness path not canonical")
        if not isinstance(self.workspace_id, UUID):
            raise TypeError("required read witness workspace id must be UUID")
        if (
            isinstance(self.registration_generation, bool)
            or not isinstance(self.registration_generation, int)
            or self.registration_generation < 1
        ):
            raise ValueError("required read witness registration generation invalid")
        if not _digest(self.root_identity):
            raise ValueError("required read witness checkout root identity invalid")

    @property
    def path_sha256(self) -> str:
        return "sha256:" + hashlib.sha256(self.logical_path.encode("utf-8")).hexdigest()


def witness_fields(metadata: Mapping[str, str]) -> dict[str, str]:
    """Parse only the opt-in namespace, rejecting incomplete/unknown versions."""
    if not isinstance(metadata, Mapping):
        raise AgentStateConflictError()
    selected = {
        key: value
        for key, value in metadata.items()
        if isinstance(key, str) and key.startswith(WITNESS_PREFIX)
    }
    if not selected:
        return {}
    if (
        frozenset(selected) != WITNESS_KEYS
        or any(not isinstance(value, str) for value in selected.values())
        or selected[WITNESS_PREFIX + "version"] != "1"
    ):
        raise AgentStateConflictError()
    if any(
        not _digest(selected[WITNESS_PREFIX + key])
        for key in (
            "path_sha256",
            "root_identity",
            "file_identity",
            "content_digest",
        )
    ):
        raise AgentStateConflictError()
    for key in ("run_id", "step_id", "call_id", "workspace_id"):
        if not _canonical_uuid(selected[WITNESS_PREFIX + key]):
            raise AgentStateConflictError()
    for key in ("registration_generation", "read_count_at_capture"):
        value = selected[WITNESS_PREFIX + key]
        if (
            not value.isascii()
            or not value.isdecimal()
            or (not value or value.startswith("0") or len(value) > 19 or int(value) > 2**63 - 1)
        ):
            raise AgentStateConflictError()
    length = selected[WITNESS_PREFIX + "byte_length"]
    if (
        not length.isascii()
        or not length.isdecimal()
        or (length.startswith("0") and length != "0")
        or len(length) > 19
        or int(length) > 2**63 - 1
    ):
        raise AgentStateConflictError()
    return selected


def _require_root_bound_policy(
    policy: RequiredCheckoutReadWitnessPolicy,
    current: Mapping[str, str],
    proposed: Mapping[str, str],
) -> None:
    fields = {
        key: value
        for key, value in current.items()
        if isinstance(key, str) and key.startswith(_ROOT_PREFIX)
    }
    if (
        frozenset(fields) != _ROOT_KEYS
        or fields[_ROOT_PREFIX + "version"] != "1"
        or fields[_ROOT_PREFIX + "mode"] != "historical_read"
        or fields[_ROOT_PREFIX + "run_id"] != str(policy.run_id)
        or fields[_ROOT_PREFIX + "path_sha256"] != policy.path_sha256
        or fields[_ROOT_PREFIX + "workspace_id"] != str(policy.workspace_id)
        or fields[_ROOT_PREFIX + "workspace_generation"] != str(policy.registration_generation)
        or fields[_ROOT_PREFIX + "checkout_root_identity"] != policy.root_identity
        or any(proposed.get(key) != value for key, value in fields.items())
        or any(
            isinstance(key, str) and key.startswith(_ROOT_PREFIX) and key not in _ROOT_KEYS
            for key in proposed
        )
    ):
        raise AgentStateConflictError()


def project_optional_witness(
    *,
    policy: RequiredCheckoutReadWitnessPolicy,
    current: Mapping[str, str],
    proposed: Mapping[str, str],
    run_id: AgentRunId,
    step_id: AgentStepId,
    call_id: ToolCallId,
    logical_path: str,
    workspace_id: str,
    registration_generation: int,
    root_identity: str,
    file_identity: str,
    content_digest: str,
    byte_length: int,
    read_count: int,
) -> dict[str, str]:
    """Bind to an ALREADY verified official successful read, once, then sticky."""
    if (
        not isinstance(policy, RequiredCheckoutReadWitnessPolicy)
        or run_id != policy.run_id
        or not isinstance(step_id, AgentStepId)
        or not isinstance(call_id, ToolCallId)
    ):
        raise AgentStateConflictError()
    _require_root_bound_policy(policy, current, proposed)
    before = witness_fields(current)
    proposed_fields = witness_fields(proposed)
    if proposed_fields != before:
        raise AgentStateConflictError()  # caller cannot insert, remove or replace
    if before:
        if any(
            (
                before[WITNESS_PREFIX + "run_id"] != str(policy.run_id),
                before[WITNESS_PREFIX + "path_sha256"] != policy.path_sha256,
                before[WITNESS_PREFIX + "workspace_id"] != str(policy.workspace_id),
                before[WITNESS_PREFIX + "registration_generation"]
                != str(policy.registration_generation),
                before[WITNESS_PREFIX + "root_identity"] != policy.root_identity,
            )
        ):
            raise AgentStateConflictError()
        return dict(proposed)  # later unrelated reads cannot overwrite witness

    if (
        logical_path != policy.logical_path
        or workspace_id != str(policy.workspace_id)
        or registration_generation != policy.registration_generation
        or root_identity != policy.root_identity
    ):
        return dict(proposed)  # validated but unrelated checkout.read

    if (
        not _digest(file_identity)
        or not _digest(content_digest)
        or isinstance(byte_length, bool)
        or not isinstance(byte_length, int)
        or byte_length < 0
        or isinstance(read_count, bool)
        or not isinstance(read_count, int)
        or read_count < 1
    ):
        raise AgentStateConflictError()
    selected = {
        WITNESS_PREFIX + "version": "1",
        WITNESS_PREFIX + "path_sha256": policy.path_sha256,
        WITNESS_PREFIX + "run_id": str(run_id),
        WITNESS_PREFIX + "step_id": str(step_id),
        WITNESS_PREFIX + "call_id": str(call_id),
        WITNESS_PREFIX + "workspace_id": workspace_id,
        WITNESS_PREFIX + "registration_generation": str(registration_generation),
        WITNESS_PREFIX + "root_identity": root_identity,
        WITNESS_PREFIX + "file_identity": file_identity,
        WITNESS_PREFIX + "content_digest": content_digest,
        WITNESS_PREFIX + "byte_length": str(byte_length),
        WITNESS_PREFIX + "read_count_at_capture": str(read_count),
    }
    if witness_fields(selected) != selected:
        raise AgentStateConflictError()
    return {**proposed, **selected}
