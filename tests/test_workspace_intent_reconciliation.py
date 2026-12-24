"""Controlled reconciliation: proof settles, doubt keeps the quarantine."""

import asyncio
import os
import sqlite3
import subprocess
import sys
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
from phoenix_os.agent.workspace_backing import (
    LocalFilesystemWorkspaceBackingAdapter,
    WorkspaceBackingKey,
    workspace_backing_key,
)
from phoenix_os.agent.workspace_contracts import WorkspaceLimits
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
from phoenix_os.agent.workspace_journal_binding import bind_write_journal
from phoenix_os.agent.workspace_store import _record_key
from phoenix_os.state import MemoryStateStore, SQLiteStateStore
from test_workspace_durable_crash_matrix import _CHECKOUT, _CHILD


class Lab:
    """One durable deployment on temporary files."""

    def __init__(self, root: Path, *, create: bool = True) -> None:
        self.root = root
        self.clock = st.FakeClock()
        self.state = SQLiteStateStore(root / "metadata.sqlite3", clock=self.clock)
        # Tests that contend for the database should not wait the default 30 s.
        self.state._connection.execute("PRAGMA busy_timeout=50")
        self.backing = LocalFilesystemWorkspaceBackingAdapter(root / "backing", create=create)
        self.journal = LocalWorkspaceWriteJournal(root / "intent.sqlite3", create=create)
        self.store = StateStoreWorkspaceStore(
            self.state, self.backing, clock=self.clock, write_journal=self.journal
        )
        request = st._write(b"new bytes")
        self.args: dict[str, Any] = dict(
            journal=self.journal,
            state=self.state,
            backing=self.backing,
            scope=request.scope,
            artifact_id=request.artifact_id,
            limits=WorkspaceLimits(),
            now=self.clock(),
        )

    async def close(self) -> None:
        await self.backing.close()
        await self.state.close()

    def objects(self) -> dict[Path, bytes]:
        root = self.backing.root
        return {p.relative_to(root): p.read_bytes() for p in root.rglob("*.blob")}

    async def decide(self) -> IntentReconciliationDecision:
        intent = self.journal.pending()
        assert intent is not None
        result = await diagnose_pending_write(**self.args)
        return IntentReconciliationDecision(intent, result.observation)

    async def update_pending(self, *, publish: bool = True) -> WorkspaceWriteIntent:
        """Commit version one, then leave an unconfirmed version-two intent."""
        await bind_write_journal(self.state, self.journal)
        request = st._write(b"new bytes")
        record = await self.store.write(st._write(b"old bytes"))
        row: Any = await self.state.get(_record_key(request.scope, request.artifact_id))
        key = workspace_backing_key(request.scope, request.artifact_id, record.version.next())
        digest = request.provenance.content_digest
        if publish:
            await self.backing.write(key, request.content, expected_digest=digest)
        intent = WorkspaceWriteIntent(
            uuid4(), key, WorkspaceBackingKey(row.value["backing_key"]), digest
        )
        self.journal.begin(intent)
        return intent


async def crash(root: Path, phase: str, operation: str) -> None:
    env = dict(
        os.environ,
        PYTHONPATH=os.pathsep.join((str(_CHECKOUT / "src"), str(_CHECKOUT / "tests"))),
        PYTHONDONTWRITEBYTECODE="1",
    )
    done = await asyncio.to_thread(
        subprocess.run,
        [sys.executable, "-B", "-c", _CHILD, str(root), phase, operation],
        env=env,
        capture_output=True,
        text=True,
        timeout=25,
        check=False,
    )
    assert done.returncode == 73, done.stdout + done.stderr


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["create", "update"])
@pytest.mark.parametrize(
    "phase", ["after_intent", "after_backing", "before_commit", "after_commit"]
)
async def test_real_crash_is_released_with_proof(
    tmp_path: Path, operation: str, phase: str
) -> None:
    first = Lab(tmp_path)
    await bind_write_journal(first.state, first.journal)
    if operation == "update":
        await first.store.write(st._write(b"old bytes"))
    await first.store.close()
    await first.close()
    await crash(tmp_path, phase, operation)

    lab = Lab(tmp_path, create=False)
    try:
        assert lab.store.quarantined
        before = lab.objects()
        records = await lab.state.list(namespace="agent-workspace")
        decision = await lab.decide()
        first_write = phase != "after_commit" and operation == "create"
        if first_write:
            assert decision.expected is IntentObservation.ID_NOT_ALLOCATED
        result = await reconcile_pending_write(decision, **lab.args)
        committed = phase == "after_commit"
        assert result.resolution is (
            IntentResolution.COMMITTED if committed else IntentResolution.NOT_COMMITTED
        )
        if committed:
            assert result.unreferenced == decision.intent.previous
        else:
            published = phase != "after_intent"
            assert result.unreferenced == (decision.intent.candidate if published else None)
        assert lab.journal.pending() is None and not lab.store.quarantined
        assert lab.objects() == before
        assert await lab.state.list(namespace="agent-workspace") == records
        loaded = await lab.store.read(st._read())
        if first_write:
            assert loaded is None
        else:
            assert loaded.content == (b"new bytes" if committed else b"old bytes")
        after = await lab.store.write(
            st._write(b"next bytes", expected_version=loaded.record.version if loaded else None)
        )
        assert after.version.value == (loaded.record.version.value + 1 if loaded else 1)
        assert (await lab.store.read(st._read())).content == b"next bytes"
        await lab.store.close()
    finally:
        await lab.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["wrong_observation", "wrong_intent", "corrupt", "missing"])
async def test_mismatch_or_damage_keeps_quarantine(tmp_path: Path, mode: str) -> None:
    lab = Lab(tmp_path)
    try:
        intent: Any = await lab.update_pending()
        decision = await lab.decide()
        assert decision.expected is IntentObservation.PREVIOUS_REFERENCED
        previous = lab.backing.root.joinpath(*intent.previous.segments)
        if mode == "wrong_observation":
            decision = IntentReconciliationDecision(intent, IntentObservation.CANDIDATE_REFERENCED)
        elif mode == "wrong_intent":
            other = WorkspaceWriteIntent(uuid4(), intent.candidate, intent.previous, intent.digest)
            decision = IntentReconciliationDecision(other, decision.expected)
        elif mode == "corrupt":
            previous.write_bytes(b"corrupt")
        else:
            await lab.backing.delete(intent.previous)
        before = lab.objects()
        with pytest.raises(AgentStateConflictError):
            await reconcile_pending_write(decision, **lab.args)
        assert lab.journal.pending() == intent and lab.store.quarantined
        assert lab.objects() == before
    finally:
        await lab.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "observation", [IntentObservation.INCONCLUSIVE, IntentObservation.ID_NOT_ALLOCATED]
)
async def test_unproven_observations_cannot_be_approved(tmp_path: Path, observation: Any) -> None:
    lab = Lab(tmp_path)
    try:
        intent = await lab.update_pending()
        with pytest.raises(AgentStateConflictError):
            await reconcile_pending_write(
                IntentReconciliationDecision(intent, observation), **lab.args
            )
        assert lab.journal.pending() == intent
    finally:
        await lab.close()


@pytest.mark.asyncio
async def test_wrong_or_unfenced_metadata_store_is_rejected(tmp_path: Path) -> None:
    lab = Lab(tmp_path)
    empty = SQLiteStateStore(tmp_path / "other.sqlite3", clock=lab.clock)
    memory = MemoryStateStore(clock=lab.clock)
    try:
        intent = await lab.update_pending()
        decision = await lab.decide()
        with pytest.raises(AgentStateConflictError):
            await reconcile_pending_write(decision, **{**lab.args, "state": empty})
        with pytest.raises(AgentServiceUnavailableError):
            await reconcile_pending_write(decision, **{**lab.args, "state": memory})
        assert lab.journal.pending() == intent
    finally:
        await memory.close()
        await empty.close()
        await lab.close()


@pytest.mark.asyncio
async def test_open_metadata_writer_blocks_reconciliation(tmp_path: Path) -> None:
    lab = Lab(tmp_path)
    writer = sqlite3.connect(tmp_path / "metadata.sqlite3", isolation_level=None)
    try:
        intent = await lab.update_pending()
        decision = await lab.decide()
        writer.execute("BEGIN IMMEDIATE")
        with pytest.raises(AgentServiceUnavailableError):
            await reconcile_pending_write(decision, **lab.args)
        assert lab.journal.pending() == intent
        writer.execute("ROLLBACK")
    finally:
        writer.close()
        await lab.close()


@pytest.mark.asyncio
async def test_settlement_happens_while_metadata_is_fenced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lab = Lab(tmp_path)
    seen = []
    settle = lab.journal.settle_not_committed

    def fenced(intent: Any) -> None:
        probe = sqlite3.connect(tmp_path / "metadata.sqlite3", isolation_level=None, timeout=0)
        try:
            with pytest.raises(sqlite3.OperationalError):
                probe.execute("BEGIN IMMEDIATE")
            seen.append(intent)
        finally:
            probe.close()
        settle(intent)

    try:
        intent = await lab.update_pending()
        decision = await lab.decide()
        monkeypatch.setattr(lab.journal, "settle_not_committed", fenced)
        await reconcile_pending_write(decision, **lab.args)
        assert seen == [intent] and lab.journal.pending() is None
    finally:
        await lab.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["changed", "corrupt_journal"])
async def test_journal_change_during_observation_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    lab = Lab(tmp_path)
    path = tmp_path / "intent.sqlite3"
    exists = lab.backing.exists
    replacement = []

    async def interfere(key: Any) -> Any:
        with sqlite3.connect(path) as db:
            if mode == "changed":
                replacement.append(uuid4())
                db.execute("UPDATE pending_write SET token=?", (replacement[0].hex,))
            else:
                db.execute("UPDATE pending_write SET digest='broken'")
        db.close()
        return await exists(key)

    try:
        await lab.update_pending()
        decision = await lab.decide()
        monkeypatch.setattr(lab.backing, "exists", interfere)
        expected = AgentStateConflictError if mode == "changed" else AgentCodecError
        with pytest.raises(expected):
            await reconcile_pending_write(decision, **lab.args)
        if mode == "changed":
            assert lab is not None
            assert lab.journal.pending().token == replacement[0]  # type: ignore[union-attr]
        assert lab.store.quarantined
    finally:
        await lab.close()


@pytest.mark.asyncio
async def test_two_reconcilers_settle_once(tmp_path: Path) -> None:
    lab = Lab(tmp_path)
    other = Lab(tmp_path, create=False)
    try:
        await lab.update_pending()
        decision = await lab.decide()
        results = await asyncio.gather(
            reconcile_pending_write(decision, **lab.args),
            reconcile_pending_write(decision, **other.args),
            return_exceptions=True,
        )
        errors = [r for r in results if isinstance(r, BaseException)]
        assert len(errors) == 1
        assert isinstance(errors[0], AgentStateConflictError | AgentServiceUnavailableError)
        assert lab.journal.pending() is None
    finally:
        await other.close()
        await lab.close()


@pytest.mark.asyncio
async def test_failed_or_cancelled_settlement_keeps_intent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lab = Lab(tmp_path)
    try:
        intent = await lab.update_pending()
        decision = await lab.decide()

        def fail(_: Any) -> None:
            raise AgentServiceUnavailableError()

        with monkeypatch.context() as patch:
            patch.setattr(lab.journal, "settle_not_committed", fail)
            with pytest.raises(AgentServiceUnavailableError):
                await reconcile_pending_write(decision, **lab.args)
        entered = asyncio.Event()

        async def stall(_: Any) -> None:
            entered.set()
            await asyncio.Event().wait()

        with monkeypatch.context() as patch:
            patch.setattr(lab.backing, "exists", stall)
            task = asyncio.create_task(reconcile_pending_write(decision, **lab.args))
            await asyncio.wait_for(entered.wait(), 2)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        assert lab.journal.pending() == intent
        await reconcile_pending_write(decision, **lab.args)
        assert not lab.store.quarantined
    finally:
        await lab.close()
