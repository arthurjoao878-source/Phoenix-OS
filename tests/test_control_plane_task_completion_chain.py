"""Opt-in validator composition, no runtime wiring or terminal commits."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace

import pytest

from phoenix_os.agent.checkout_durable_evidence import (
    CheckoutReadDurableEvidenceHistoryValidator,
)
from phoenix_os.agent.durable_codec import seal_checkpoint_envelope
from phoenix_os.agent.durable_contracts import CheckpointEnvelope
from phoenix_os.agent.durable_metadata import (
    ChainedDurableCheckpointHistoryValidator,
    ChainedDurableCheckpointMetadataProjector,
    DurableCheckpointHistoryValidator,
    validate_durable_checkpoint_history,
)
from phoenix_os.agent.errors import AgentCodecError
from phoenix_os.control_plane.task_completion_history import (
    StrictServerCompletionHistoryValidator,
    StrictServerCompletionMetadataProjector,
)
from phoenix_os.control_plane.task_completion_requirement import (
    COMPLETION_METADATA_PREFIX,
    CompletionRequirementMode,
)
from phoenix_os.control_plane.task_completion_root import (
    seal_server_owned_completion_root,
)
from phoenix_os.integrated_agent.durable_recovery import (
    IntegratedDurableRecoveryHistoryValidator,
)
from phoenix_os.integrated_agent.durable_run import (
    _require_integrated_checkout_history_validator,
    _require_integrated_metadata_projector,
)
from phoenix_os.integrated_agent.durable_transitions import (
    IntegratedDurableCheckpointMetadataProjector,
)
from test_control_plane_task_completion_root import prepared


def validators() -> tuple[
    IntegratedDurableRecoveryHistoryValidator,
    CheckoutReadDurableEvidenceHistoryValidator,
    StrictServerCompletionHistoryValidator,
]:
    return (
        IntegratedDurableRecoveryHistoryValidator(),
        CheckoutReadDurableEvidenceHistoryValidator(),
        StrictServerCompletionHistoryValidator(),
    )


def official_plus_extension() -> ChainedDurableCheckpointHistoryValidator:
    return ChainedDurableCheckpointHistoryValidator(validators())


def _updated(root: CheckpointEnvelope, updates: Mapping[str, str | None]) -> CheckpointEnvelope:
    values = dict(root.metadata.metadata)
    for key, value in updates.items():
        if value is None:
            values.pop(key, None)
        else:
            values[key] = value
    return seal_checkpoint_envelope(replace(root, metadata=replace(root.metadata, metadata=values)))


def test_01_required_official_validator_types_come_before_extension() -> None:
    chain = official_plus_extension()
    _require_integrated_checkout_history_validator(chain)
    assert tuple(type(value) for value in chain.validators) == (
        IntegratedDurableRecoveryHistoryValidator,
        CheckoutReadDurableEvidenceHistoryValidator,
        StrictServerCompletionHistoryValidator,
    )


def test_02_extension_is_never_substituted_for_official_pair() -> None:
    bad = ChainedDurableCheckpointHistoryValidator((StrictServerCompletionHistoryValidator(),))
    with pytest.raises(ValueError):
        _require_integrated_checkout_history_validator(bad)


def test_03_reversed_required_pair_rejected() -> None:
    bad = ChainedDurableCheckpointHistoryValidator(
        (validators()[1], validators()[0], validators()[2])
    )
    with pytest.raises(ValueError):
        _require_integrated_checkout_history_validator(bad)


def test_04_duplicate_integrated_validator_rejected() -> None:
    bad = ChainedDurableCheckpointHistoryValidator(
        (validators()[0], validators()[1], validators()[0], validators()[2])
    )
    with pytest.raises(ValueError):
        _require_integrated_checkout_history_validator(bad)


@pytest.mark.asyncio
async def test_05_explicit_required_root_passes_all_three_validators() -> None:
    async with prepared() as (root, binding, requirement, _lease):
        sealed = seal_server_owned_completion_root(root, binding, requirement)
        validate_durable_checkpoint_history(official_plus_extension(), sealed, (sealed,))


@pytest.mark.asyncio
async def test_06_explicit_tool_free_root_passes_all_three_validators() -> None:
    async with prepared(mode=CompletionRequirementMode.TOOL_FREE) as (
        root,
        binding,
        requirement,
        _lease,
    ):
        sealed = seal_server_owned_completion_root(root, binding, requirement)
        validate_durable_checkpoint_history(official_plus_extension(), sealed, (sealed,))


@pytest.mark.asyncio
async def test_07_legacy_root_fails_strict_optin_not_official_chain() -> None:
    async with prepared() as (root, _binding, _requirement, _lease):
        original_pair = ChainedDurableCheckpointHistoryValidator(validators()[:2])
        validate_durable_checkpoint_history(original_pair, root, (root,))
        with pytest.raises(AgentCodecError):
            validate_durable_checkpoint_history(official_plus_extension(), root, (root,))


@pytest.mark.asyncio
async def test_08_wrong_completion_mode_fails_full_chain() -> None:
    async with prepared() as (root, binding, requirement, _lease):
        sealed = seal_server_owned_completion_root(root, binding, requirement)
        altered = _updated(sealed, {COMPLETION_METADATA_PREFIX + "mode": "tool_free"})
        with pytest.raises(AgentCodecError):
            validate_durable_checkpoint_history(official_plus_extension(), altered, (altered,))


@pytest.mark.asyncio
async def test_09_missing_completion_field_fails_full_chain() -> None:
    async with prepared() as (root, binding, requirement, _lease):
        sealed = seal_server_owned_completion_root(root, binding, requirement)
        altered = _updated(sealed, {COMPLETION_METADATA_PREFIX + "version": None})
        with pytest.raises(AgentCodecError):
            validate_durable_checkpoint_history(official_plus_extension(), altered, (altered,))


@pytest.mark.asyncio
async def test_10_checkout_evidence_at_root_is_rejected_by_official_layer() -> None:
    async with prepared() as (root, binding, requirement, _lease):
        sealed = seal_server_owned_completion_root(root, binding, requirement)
        fields = {
            "rfc0039.checkout.read.count": "1",
            "rfc0039.checkout.read.bytes": "5",
            "rfc0039.checkout.read.last.workspace_id": "invalid",
        }
        altered = _updated(sealed, fields)
        with pytest.raises(AgentCodecError):
            validate_durable_checkpoint_history(official_plus_extension(), altered, (altered,))


def test_11_only_one_integrated_projector_is_preserved() -> None:
    chain = ChainedDurableCheckpointMetadataProjector(
        (
            IntegratedDurableCheckpointMetadataProjector(),
            StrictServerCompletionMetadataProjector(),
        )
    )
    _require_integrated_metadata_projector(chain)
    assert len(chain.projectors) == 2


def test_12_duplicated_integrated_projector_fails_official_gate() -> None:
    chain = ChainedDurableCheckpointMetadataProjector(
        (
            IntegratedDurableCheckpointMetadataProjector(),
            IntegratedDurableCheckpointMetadataProjector(),
            StrictServerCompletionMetadataProjector(),
        )
    )
    with pytest.raises(ValueError):
        _require_integrated_metadata_projector(chain)


def test_13_extension_implements_official_history_protocol() -> None:
    assert isinstance(StrictServerCompletionHistoryValidator(), DurableCheckpointHistoryValidator)


@pytest.mark.asyncio
async def test_14_validated_explicit_root_is_nonterminal() -> None:
    async with prepared() as (root, binding, requirement, _lease):
        sealed = seal_server_owned_completion_root(root, binding, requirement)
        validate_durable_checkpoint_history(official_plus_extension(), sealed, (sealed,))
        assert not sealed.status.terminal
