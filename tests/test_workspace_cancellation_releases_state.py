"""Cancelling a workspace operation must release the owned SQLite transaction."""

import asyncio
from pathlib import Path
from typing import Any

import pytest

import test_agent_workspace_store as st
from phoenix_os.agent import StateStoreWorkspaceStore
from phoenix_os.agent.workspace_backing import InMemoryWorkspaceBackingAdapter
from phoenix_os.state import SQLiteStateStore


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["write", "update", "read"])
async def test_cancelled_operation_releases_sqlite_store(tmp_path: Path, operation: str) -> None:
    clock = st.FakeClock()
    state = SQLiteStateStore(tmp_path / "metadata.sqlite3", clock=clock)
    entered = asyncio.Event()

    class StallingBacking(InMemoryWorkspaceBackingAdapter):
        stall = False

        async def read(self, *args: Any, **kwargs: Any) -> Any:
            if self.stall:
                entered.set()
                await asyncio.Event().wait()
            return await super().read(*args, **kwargs)

    backing = StallingBacking()
    store = StateStoreWorkspaceStore(state, backing, clock=clock)
    try:
        version = None
        if operation != "write":
            version = (await store.write(st._write(b"old bytes"))).version
        request = st._write(b"new bytes", expected_version=version)
        backing.stall = True
        work = store.read(st._read()) if operation == "read" else store.write(request)
        task = asyncio.create_task(work)
        await asyncio.wait_for(entered.wait(), 2)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        backing.stall = False

        await asyncio.wait_for(state.list(namespace="agent-workspace"), 2)
        assert not store.quarantined
        loaded = await store.read(st._read())
        assert (loaded.content if loaded is not None else None) == (
            None if version is None else b"old bytes"
        )
        assert (await store.write(request)).content_digest == request.provenance.content_digest
        await store.close()
    finally:
        await backing.close()
        await asyncio.wait_for(state.close(), 2)
