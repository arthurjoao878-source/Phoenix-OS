"""New opt-in sticky read-witness history and SQLite reopen tests."""

from __future__ import annotations

import tempfile
from collections.abc import Mapping
from dataclasses import replace
from datetime import timedelta
from enum import Enum
from pathlib import Path

import pytest

from phoenix_os.agent.checkout_required_read_history import (
    RequiredCheckoutReadWitnessHistoryValidator,
)
from phoenix_os.agent.checkout_required_read_witness import WITNESS_PREFIX
from phoenix_os.agent.durable_codec import seal_checkpoint_envelope
from phoenix_os.agent.durable_contracts import (
    CheckpointEnvelope,
    CheckpointId,
    CheckpointNextOperation,
    CheckpointSequence,
    DurableRunVersion,
    ExecutionAttempt,
)
from phoenix_os.agent.durable_sqlite import SQLiteDurableRunStore
from phoenix_os.agent.errors import AgentCodecError, AgentStateConflictError
from test_control_plane_completion_read_candidate import fixture
from test_rfc0039_checkout_durable_evidence import NOW, _succeeded_attempt
from test_rfc0039_required_read_witness_optin import (
    _policy,
    _project,
    _root_with_intent,
    _second_read,
)


class _AutoAttempt(Enum):
    DEFAULT = 1


_AUTO_ATTEMPT = _AutoAttempt.DEFAULT


def _advance(
    previous: CheckpointEnvelope,
    metadata: Mapping[str, str],
    *,
    sequence: int,
    attempt: ExecutionAttempt | _AutoAttempt | None = _AUTO_ATTEMPT,
    next_op: CheckpointNextOperation | None = None,
) -> CheckpointEnvelope:
    resolved_attempt = _succeeded_attempt() if isinstance(attempt, _AutoAttempt) else attempt
    return seal_checkpoint_envelope(
        replace(
            previous,
            checkpoint_id=CheckpointId(),
            sequence=CheckpointSequence(sequence),
            run_version=DurableRunVersion(sequence),
            previous_digest=previous.digest,
            created_at=previous.created_at + timedelta(seconds=4),
            metadata=replace(
                previous.metadata,
                metadata=metadata,
                next_operation=(next_op or CheckpointNextOperation.VALIDATE_RESULT),
                active_attempt=resolved_attempt,
            ),
        )
    )


def _tamper(
    checkpoint: CheckpointEnvelope, changes: Mapping[str, str | None]
) -> CheckpointEnvelope:
    values = dict(checkpoint.metadata.metadata)
    for k, v in changes.items():
        if v is None:
            values.pop(k, None)
        else:
            values[k] = v
    return seal_checkpoint_envelope(
        replace(checkpoint, metadata=replace(checkpoint.metadata, metadata=values))
    )


def _validate(history: tuple[CheckpointEnvelope, ...]) -> None:
    RequiredCheckoutReadWitnessHistoryValidator().validate_history(history[-1], history)


@pytest.mark.asyncio
async def test_01_required_root_without_read_remains_valid_but_incomplete() -> None:
    async with fixture() as (binding, _result, requirement):
        root = _root_with_intent(binding, requirement)
        _validate((root,))


@pytest.mark.asyncio
async def test_02_matching_successful_read_is_valid_witness_first_appearance() -> None:
    async with fixture() as (binding, result, requirement):
        root = _root_with_intent(binding, requirement)
        projected = _project(root, binding, result, _policy(requirement))
        after = _advance(root, projected, sequence=2)
        _validate((root, after))


@pytest.mark.asyncio
async def test_03_unrelated_successful_read_may_have_no_required_witness() -> None:
    async with fixture() as (binding, result, requirement):
        root = _root_with_intent(binding, requirement)
        other_binding, other_result, other_attempt = _second_read(binding, result)
        projected = _project(
            root,
            other_binding,
            other_result,
            _policy(requirement),
            attempt=other_attempt,
        )
        after = _advance(root, projected, sequence=2, attempt=other_attempt)
        _validate((root, after))


@pytest.mark.asyncio
async def test_04_witness_at_sequence_one_denied() -> None:
    async with fixture() as (binding, result, requirement):
        root = _root_with_intent(binding, requirement)
        projected = _project(root, binding, result, _policy(requirement))
        with pytest.raises(AgentCodecError):
            _validate(
                (
                    _tamper(
                        root,
                        {k: v for k, v in projected.items() if k.startswith(WITNESS_PREFIX)},
                    ),
                )
            )


@pytest.mark.asyncio
async def test_05_wrong_required_path_digest_denied() -> None:
    async with fixture() as (binding, result, requirement):
        root = _root_with_intent(binding, requirement)
        proof = _advance(root, _project(root, binding, result, _policy(requirement)), sequence=2)
        bad = _tamper(proof, {WITNESS_PREFIX + "path_sha256": "sha256:" + ("f" * 64)})
        with pytest.raises(AgentCodecError):
            _validate((root, bad))


@pytest.mark.asyncio
async def test_06_forged_witness_wrong_call_denied() -> None:
    async with fixture() as (binding, result, requirement):
        root = _root_with_intent(binding, requirement)
        proof = _advance(root, _project(root, binding, result, _policy(requirement)), sequence=2)
        bad = _tamper(proof, {WITNESS_PREFIX + "call_id": "00000000-0000-0000-0000-000000000680"})
        with pytest.raises(AgentCodecError):
            _validate((root, bad))


@pytest.mark.asyncio
async def test_07_first_appearance_without_read_evidence_increment_denied() -> None:
    async with fixture() as (binding, result, requirement):
        root = _root_with_intent(binding, requirement)
        evidence = _project(root, binding, result, _policy(requirement))
        no_count = {k: v for k, v in evidence.items() if not k.startswith("rfc0039.checkout.read.")}
        bad = _advance(root, no_count, sequence=2)
        with pytest.raises(AgentCodecError):
            _validate((root, bad))


@pytest.mark.asyncio
async def test_08_sticky_witness_survives_unrelated_later_read() -> None:
    async with fixture() as (binding, result, requirement):
        root = _root_with_intent(binding, requirement)
        first = _advance(root, _project(root, binding, result, _policy(requirement)), sequence=2)
        stable = _advance(
            first,
            dict(first.metadata.metadata),
            sequence=3,
            next_op=CheckpointNextOperation.TOOL_INVOCATION,
            attempt=None,
        )
        other_binding, other_result, other_attempt = _second_read(binding, result)
        later_fields = _project(
            stable,
            other_binding,
            other_result,
            _policy(requirement),
            attempt=other_attempt,
        )
        later = _advance(stable, later_fields, sequence=4, attempt=other_attempt)
        _validate((root, first, stable, later))
        assert later.metadata.metadata[WITNESS_PREFIX + "read_count_at_capture"] == "1"
        assert later.metadata.metadata["rfc0039.checkout.read.count"] == "2"


@pytest.mark.asyncio
async def test_09_later_sticky_witness_removal_denied() -> None:
    async with fixture() as (binding, result, requirement):
        root = _root_with_intent(binding, requirement)
        first = _advance(root, _project(root, binding, result, _policy(requirement)), sequence=2)
        removed = {
            k: v for k, v in first.metadata.metadata.items() if not k.startswith(WITNESS_PREFIX)
        }
        later = _advance(first, removed, sequence=3)
        with pytest.raises(AgentCodecError):
            _validate((root, first, later))


@pytest.mark.asyncio
async def test_10_unapproved_legacy_root_rejected_by_only_optin_validator() -> None:
    async with fixture() as (binding, _result, _requirement):
        with pytest.raises(AgentCodecError):
            _validate((binding.checkpoint,))


@pytest.mark.asyncio
async def test_11_fresh_disposable_sqlite_reopen_preserves_real_checkpoint_history(
    tmp_path: Path,
) -> None:
    async with fixture() as (binding, result, requirement):
        root = _root_with_intent(binding, requirement)
        proof = _advance(root, _project(root, binding, result, _policy(requirement)), sequence=2)
        with tempfile.TemporaryDirectory(prefix="r680-sqlite-", dir=tmp_path) as tmp:
            path = Path(tmp) / "new-disposable-only.sqlite3"
            store = SQLiteDurableRunStore(path)
            try:
                await store.create(root)
                lease = await store.lease_manager.acquire(
                    root.durable_run_id, owner_id="r680-experimental", now=NOW
                )
                await store.append(
                    proof, expected_version=DurableRunVersion(1), lease=lease, now=NOW
                )
                await store.close()
                store = SQLiteDurableRunStore(path)
                historical = await store.list_history(root.durable_run_id, limit=2)
                assert historical == (root, proof)
                _validate(historical)
            finally:
                await store.close()


@pytest.mark.asyncio
async def test_12_stale_sqlite_expected_version_cannot_duplicate_witness(tmp_path: Path) -> None:
    async with fixture() as (binding, result, requirement):
        root = _root_with_intent(binding, requirement)
        proof = _advance(root, _project(root, binding, result, _policy(requirement)), sequence=2)
        with tempfile.TemporaryDirectory(prefix="r680-cas-", dir=tmp_path) as tmp:
            store = SQLiteDurableRunStore(Path(tmp) / "new-disposable-only.sqlite3")
            try:
                await store.create(root)
                lease = await store.lease_manager.acquire(
                    root.durable_run_id, owner_id="r680-experimental", now=NOW
                )
                await store.append(
                    proof, expected_version=DurableRunVersion(1), lease=lease, now=NOW
                )
                with pytest.raises(AgentStateConflictError):
                    await store.append(
                        proof,
                        expected_version=DurableRunVersion(1),
                        lease=lease,
                        now=NOW,
                    )
                historical = await store.list_history(root.durable_run_id, limit=2)
                assert len(historical) == 2
                _validate(historical)
            finally:
                await store.close()
