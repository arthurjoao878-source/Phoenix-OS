"""The metadata store itself proves whether a journaled write committed."""

import shutil
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest

import test_agent_workspace_store as st
from phoenix_os.agent import (
    AgentCodecError,
    AgentServiceUnavailableError,
    AgentStateConflictError,
    StateStoreWorkspaceStore,
)
from phoenix_os.agent.workspace_backing import workspace_backing_key
from phoenix_os.agent.workspace_contracts import ArtifactVersion
from phoenix_os.agent.workspace_intent_diagnostic import IntentObservation, diagnose_pending_write
from phoenix_os.agent.workspace_intent_journal import (
    LocalWorkspaceWriteJournal,
    WorkspaceWriteIntent,
)
from phoenix_os.agent.workspace_intent_reconciliation import (
    IntentReconciliationDecision,
    IntentResolution,
    reconcile_pending_write,
)
from phoenix_os.agent.workspace_journal_binding import (
    _KEY,
    BindingObservation,
    bind_write_journal,
)
from phoenix_os.state import SQLiteStateStore
from test_workspace_intent_reconciliation import Lab, crash


def first_write_intent() -> WorkspaceWriteIntent:
    request = st._write(b"new bytes")
    key = workspace_backing_key(request.scope, request.artifact_id, ArtifactVersion(1))
    return WorkspaceWriteIntent(uuid4(), key, None, request.provenance.content_digest)


async def refuse(lab: Any, **override: Any) -> Any:
    args = {**lab.args, **override}
    intent = lab.journal.pending()
    result = await diagnose_pending_write(**args)
    assert result.binding is BindingObservation.UNPROVEN
    with pytest.raises(AgentStateConflictError):
        await reconcile_pending_write(
            IntentReconciliationDecision(intent, result.observation), **args
        )
    assert lab.journal.pending() == intent and lab.store.quarantined
    return result.observation


@pytest.mark.asyncio
async def test_unbound_store_never_records_intent_or_bytes(tmp_path: Path) -> None:
    lab = Lab(tmp_path)
    try:
        with pytest.raises(AgentServiceUnavailableError):
            await lab.store.write(st._write(b"new bytes"))
        assert lab.journal.pending() is None and not lab.objects()
        assert not lab.store.quarantined
        await bind_write_journal(lab.state, lab.journal)
        await lab.store.write(st._write(b"new bytes"))
        assert lab.journal.position().confirmed == 1
    finally:
        await lab.close()


@pytest.mark.asyncio
async def test_binding_is_explicit_and_never_replaced(tmp_path: Path) -> None:
    lab = Lab(tmp_path)
    other = LocalWorkspaceWriteJournal(tmp_path / "other.sqlite3", create=True)
    spare = SQLiteStateStore(tmp_path / "spare.sqlite3", clock=lab.clock)
    try:
        await bind_write_journal(lab.state, lab.journal)
        before = await lab.state.get(_KEY)
        for journal in (lab.journal, other):
            with pytest.raises(AgentStateConflictError):
                await bind_write_journal(lab.state, journal)
        assert await lab.state.get(_KEY) == before
        await lab.store.write(st._write(b"new bytes"))
        with pytest.raises(AgentStateConflictError):  # A used journal cannot move.
            await bind_write_journal(spare, lab.journal)
        other.begin(first_write_intent())
        with pytest.raises(AgentStateConflictError):  # Nor can a pending one.
            await bind_write_journal(spare, other)
        assert await spare.get(_KEY) is None
    finally:
        await spare.close()
        await lab.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["unbound", "foreign"])
async def test_first_write_is_not_released_by_another_database(tmp_path: Path, mode: str) -> None:
    lab = Lab(tmp_path)
    wrong = SQLiteStateStore(tmp_path / "wrong.sqlite3", clock=lab.clock)
    try:
        await bind_write_journal(lab.state, lab.journal)
        if mode == "foreign":
            other = LocalWorkspaceWriteJournal(tmp_path / "other.sqlite3", create=True)
            await bind_write_journal(wrong, other)
        lab.journal.begin(first_write_intent())
        # The records look exactly like a rollback; only the binding disagrees.
        assert await refuse(lab, state=wrong) is IntentObservation.ID_NOT_ALLOCATED
        decision = await lab.decide()
        result = await reconcile_pending_write(decision, **lab.args)
        assert result.resolution is IntentResolution.NOT_COMMITTED
        assert lab.journal.position().confirmed == 0 and not lab.store.quarantined
    finally:
        await wrong.close()
        await lab.close()


@pytest.mark.asyncio
async def test_restored_older_database_proves_nothing(tmp_path: Path) -> None:
    lab = Lab(tmp_path)
    old = None
    try:
        await bind_write_journal(lab.state, lab.journal)
        first = await lab.store.write(st._write(b"one"))
        with (
            closing(sqlite3.connect(tmp_path / "metadata.sqlite3")) as source,
            closing(sqlite3.connect(tmp_path / "old.sqlite3")) as copy,
        ):
            source.backup(copy)
        second = await lab.store.write(st._write(b"two", expected_version=first.version))
        old = SQLiteStateStore(tmp_path / "old.sqlite3", clock=lab.clock)
        objects = lab.objects()
        stale = StateStoreWorkspaceStore(
            old, lab.backing, clock=lab.clock, write_journal=lab.journal
        )
        with pytest.raises(AgentServiceUnavailableError):
            await stale.write(st._write(b"lost", expected_version=first.version))
        assert lab.journal.pending() is None and lab.objects() == objects

        await lab.store.write(st._write(b"three", expected_version=second.version))
        lab.journal.begin(first_write_intent())
        await refuse(lab, state=old)
    finally:
        if old is not None:
            await old.close()
        await lab.close()


@pytest.mark.asyncio
async def test_copied_journal_cannot_claim_another_commit(tmp_path: Path) -> None:
    lab = Lab(tmp_path)
    try:
        await bind_write_journal(lab.state, lab.journal)
        shutil.copy(tmp_path / "intent.sqlite3", tmp_path / "copy.sqlite3")
        copied = LocalWorkspaceWriteJournal(tmp_path / "copy.sqlite3")
        await lab.store.write(st._write(b"new bytes"))
        intent = first_write_intent()
        copied.begin(intent)
        # Same identity and one commit ahead, but the commit was not this intent.
        result = await diagnose_pending_write(**{**lab.args, "journal": copied})
        assert result.binding is BindingObservation.UNPROVEN
        for observation in IntentObservation:
            with pytest.raises(AgentStateConflictError):
                await reconcile_pending_write(
                    IntentReconciliationDecision(intent, observation),
                    **{**lab.args, "journal": copied},
                )
        assert copied.pending() == intent
    finally:
        await lab.close()


@pytest.mark.asyncio
async def test_position_survives_repeated_crashes(tmp_path: Path) -> None:
    lab = Lab(tmp_path)
    await bind_write_journal(lab.state, lab.journal)
    await lab.store.close()
    await lab.close()
    for phase, confirmed in [
        ("after_backing", 0),
        ("before_commit", 0),
        ("after_commit", 1),
    ]:
        await crash(tmp_path, phase, "create")
        lab = Lab(tmp_path, create=False)
        try:
            await reconcile_pending_write(await lab.decide(), **lab.args)
            assert lab.journal.position().confirmed == confirmed
            row = await lab.state.get(_KEY)
            assert row is not None
            assert row.value["committed"] == confirmed
            assert not lab.store.quarantined
        finally:
            await lab.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "change",
    [{"committed": -1}, {"committed": True}, {"token": None}, {"schema_version": 2}, {"extra": 1}],
)
async def test_damaged_binding_fails_closed(tmp_path: Path, change: Any) -> None:
    lab = Lab(tmp_path)
    try:
        intent = await lab.update_pending()
        row = await lab.state.get(_KEY)
        assert row is not None
        await lab.state.put(_KEY, {**row.value, **change}, expected_version=row.version)
        with pytest.raises(AgentCodecError):
            await diagnose_pending_write(**lab.args)
        assert lab.journal.pending() == intent
    finally:
        await lab.close()


@pytest.mark.asyncio
async def test_missing_binding_keeps_quarantine(tmp_path: Path) -> None:
    lab = Lab(tmp_path)
    try:
        await lab.update_pending()
        await lab.state.delete(_KEY)
        assert await refuse(lab) is IntentObservation.PREVIOUS_REFERENCED
    finally:
        await lab.close()


@pytest.mark.parametrize("mode", ["version", "identity", "position"])
def test_older_or_damaged_journal_identity_is_rejected(tmp_path: Path, mode: str) -> None:
    path = tmp_path / "intent.sqlite3"
    LocalWorkspaceWriteJournal(path, create=True)
    shutil.copy(path, tmp_path / "keep")
    with closing(sqlite3.connect(path)) as db, db:
        if mode == "version":
            db.execute("PRAGMA user_version=1")
        elif mode == "identity":
            db.execute("UPDATE journal_identity SET journal_id='broken'")
        else:
            db.execute("DELETE FROM journal_identity")
    before = path.read_bytes()
    with pytest.raises(AgentCodecError):
        LocalWorkspaceWriteJournal(path)
    assert path.read_bytes() == before
    assert LocalWorkspaceWriteJournal(tmp_path / "keep").pending() is None
