"""Real process exits at durable write boundaries, never on operational data."""

import asyncio
import os
import subprocess
import sys
from pathlib import Path

import pytest

import test_agent_workspace_store as st
from phoenix_os.agent import AgentServiceUnavailableError, StateStoreWorkspaceStore
from phoenix_os.agent.workspace_backing import LocalFilesystemWorkspaceBackingAdapter
from phoenix_os.agent.workspace_intent_journal import LocalWorkspaceWriteJournal
from phoenix_os.agent.workspace_journal_binding import bind_write_journal
from phoenix_os.runtime.errors import ShutdownUnconfirmedError
from phoenix_os.state import SQLiteStateStore

_CHECKOUT = Path(__file__).resolve().parents[1]

_CHILD = """
import asyncio, os, sys
from pathlib import Path
import test_agent_workspace_store as st
from phoenix_os.agent import StateStoreWorkspaceStore
from phoenix_os.agent.workspace_backing import LocalFilesystemWorkspaceBackingAdapter
from phoenix_os.agent.workspace_intent_journal import LocalWorkspaceWriteJournal
from phoenix_os.state import SQLiteStateStore

async def main():
    root = Path(sys.argv[1])
    phase = sys.argv[2]
    operation = sys.argv[3]
    clock = st.FakeClock()
    journal = LocalWorkspaceWriteJournal(root / 'intent.sqlite3')

    class Backing(LocalFilesystemWorkspaceBackingAdapter):
        async def create(self, *args, **kwargs):
            if phase == 'before_backing':
                os._exit(73)
            await super().create(*args, **kwargs)
            if phase == 'after_backing':
                os._exit(73)
        async def delete(self, key):
            if phase == 'after_settlement':
                os._exit(73)
            await super().delete(key)

    state = SQLiteStateStore(root / 'metadata.sqlite3', clock=clock)
    backing = Backing(root / 'backing')
    store = StateStoreWorkspaceStore(state, backing, clock=clock, write_journal=journal)
    original = await store.read(st._read())
    assert (original is not None) == (operation == 'update')
    begin = journal.begin
    settle = journal.settle_confirmed
    def begin_hook(intent):
        begin(intent)
        if phase == 'after_intent':
            os._exit(73)
    def settle_hook(intent):
        if phase == 'after_commit':
            os._exit(73)
        settle(intent)
        if phase == 'after_settlement':
            os._exit(73)
    journal.begin = begin_hook
    journal.settle_confirmed = settle_hook
    original_transaction = state.transaction
    def transaction(*args, **kwargs):
        tx = original_transaction(*args, **kwargs)
        commit = tx.commit
        async def commit_hook():
            if phase == 'before_commit':
                os._exit(73)
            await commit()
        tx.commit = commit_hook
        return tx
    state.transaction = transaction
    await store.write(st._write(
        b'new bytes', expected_version=original.record.version if original else None,
    ))
    assert phase == 'normal'
    await store.close()
    await backing.close()
    await state.close()

asyncio.run(main())
"""


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["create", "update"])
@pytest.mark.parametrize(
    "phase",
    [
        "after_intent",
        "before_backing",
        "after_backing",
        "before_commit",
        "after_commit",
        "after_settlement",
        "normal",
    ],
)
async def test_process_exit_preserves_durable_write_evidence(
    tmp_path: Path, operation: str, phase: str
) -> None:
    clock = st.FakeClock()
    state = SQLiteStateStore(tmp_path / "metadata.sqlite3", clock=clock)
    backing = LocalFilesystemWorkspaceBackingAdapter(tmp_path / "backing", create=True)
    journal = LocalWorkspaceWriteJournal(tmp_path / "intent.sqlite3", create=True)
    store = StateStoreWorkspaceStore(state, backing, clock=clock, write_journal=journal)
    await bind_write_journal(state, journal)
    old = None
    if operation == "update":
        old = await store.write(st._write(b"old bytes"))
    old_objects = {
        p.relative_to(backing.root): p.read_bytes() for p in backing.root.rglob("*.blob")
    }
    await store.close()
    await backing.close()
    await state.close()

    checkout = _CHECKOUT
    env = dict(
        os.environ,
        PYTHONPATH=os.pathsep.join((str(checkout / "src"), str(checkout / "tests"))),
        PYTHONDONTWRITEBYTECODE="1",
    )
    cp = await asyncio.to_thread(
        subprocess.run,
        [sys.executable, "-B", "-c", _CHILD, str(tmp_path), phase, operation],
        env=env,
        capture_output=True,
        text=True,
        timeout=25,
        check=False,
    )
    assert cp.returncode == (0 if phase == "normal" else 73), cp.stdout + cp.stderr

    state = SQLiteStateStore(tmp_path / "metadata.sqlite3", clock=clock)
    backing = LocalFilesystemWorkspaceBackingAdapter(tmp_path / "backing")
    journal = LocalWorkspaceWriteJournal(tmp_path / "intent.sqlite3")
    reopened = StateStoreWorkspaceStore(state, backing, clock=clock, write_journal=journal)
    try:
        pending = journal.pending()
        committed = phase in {"after_commit", "after_settlement", "normal"}
        settled = phase in {"after_settlement", "normal"}
        records = await state.list(namespace="agent-workspace", prefix="record.")
        if committed:
            assert len(records) == 1
            assert records[0].value["version"] == (2 if old else 1)  # type: ignore[index]
        elif old:
            assert len(records) == 1 and records[0].value["version"] == 1  # type: ignore[index]
        else:
            assert not records

        objects = {
            p.relative_to(backing.root): p.read_bytes() for p in backing.root.rglob("*.blob")
        }
        assert not list(backing.root.rglob("*.tmp"))
        if settled:
            assert pending is None and not reopened.quarantined
            loaded = await reopened.read(st._read())
            assert loaded is not None
            assert loaded.content == b"new bytes"
            # An exit immediately after settlement can leave obsolete bytes.
            if phase == "normal":
                assert list(objects.values()) == [b"new bytes"]
            await reopened.close()
        else:
            assert pending is not None and reopened.quarantined
            assert all(objects.get(k) == v for k, v in old_objects.items())
            candidate = Path(*pending.candidate.segments)
            if phase in {"after_intent", "before_backing"}:
                assert candidate not in objects
            else:
                assert objects[candidate] == b"new bytes"
            with pytest.raises(AgentServiceUnavailableError):
                await reopened.read(st._read())
            with pytest.raises(AgentServiceUnavailableError):
                await reopened.write(st._write(b"must not publish"))
            with pytest.raises(ShutdownUnconfirmedError):
                await reopened.close()
            assert journal.pending() == pending
            assert objects == {
                p.relative_to(backing.root): p.read_bytes() for p in backing.root.rglob("*.blob")
            }
    finally:
        await backing.close()
        await state.close()
