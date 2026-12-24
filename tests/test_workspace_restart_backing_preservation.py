from pathlib import Path
from typing import Any
from uuid import UUID

import pytest

import test_agent_workspace_store as st
from phoenix_os.agent import (
    AgentStateConflictError,
    ArtifactVersion,
    StateStoreWorkspaceStore,
    artifact_content_digest,
)
from phoenix_os.agent import workspace_store as module
from phoenix_os.agent.workspace_backing import (
    LocalFilesystemWorkspaceBackingAdapter,
    workspace_backing_key,
)
from phoenix_os.state import SQLiteStateStore


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["create", "update"])
@pytest.mark.parametrize("orphan", ["different", "same", "absent", "distinct"])
async def test_reopened_store_preserves_unreconciled_candidate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, operation: str, orphan: str
) -> None:
    clock = st.FakeClock()
    db = tmp_path / "workspace.sqlite3"
    root = tmp_path / "backing"
    state = SQLiteStateStore(db, clock=clock)
    backing = LocalFilesystemWorkspaceBackingAdapter(root, create=True)
    store = StateStoreWorkspaceStore(state, backing, clock=clock)
    original = None
    if operation == "update":
        original = await store.write(st._write(b"committed prior version"))
    request = st._write(b"next request", expected_version=original.version if original else None)
    version = original.version.next() if original else ArtifactVersion(1)
    key = workspace_backing_key(request.scope, request.artifact_id, version, token=UUID(int=1))
    content = request.content if orphan == "same" else b"unreconciled previous bytes"
    digest = artifact_content_digest(content)
    if orphan != "absent":
        # Model the persistent bytes left by an interruption before metadata commit.
        await backing.write(key, content, expected_digest=digest)
    await store.close()
    await backing.close()
    await state.close()

    state = SQLiteStateStore(db, clock=clock)
    backing = LocalFilesystemWorkspaceBackingAdapter(root)
    reopened = StateStoreWorkspaceStore(state, backing, clock=clock)
    if orphan != "distinct":
        monkeypatch.setattr(module, "workspace_backing_key", lambda *args: key)
    try:
        before = await state.list(namespace="agent-workspace")
        if orphan in {"same", "different"}:
            with pytest.raises(AgentStateConflictError):
                await reopened.write(request)
            assert await backing.exists(key)
            assert await backing.read(key, expected_digest=digest) == content
            assert await state.list(namespace="agent-workspace") == before
            loaded = await reopened.read(st._read())
            assert (loaded.record if loaded else None) == original
        else:
            written = await reopened.write(request)
            assert written.version == version
            assert (await reopened.read(st._read())).content == request.content  # type: ignore[union-attr]
            if orphan == "distinct":
                assert await backing.read(key, expected_digest=digest) == content
    finally:
        await reopened.close()
        await backing.close()
        await state.close()


@pytest.mark.asyncio
async def test_backing_conflict_after_absence_check_does_not_delete_other_bytes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class CollisionBacking(st._InspectableBacking):
        async def create(
            self, key: Any, content: Any, *, expected_digest: Any, on_created: Any
        ) -> None:
            other = b"previous writer bytes"
            await super().write(key, other, expected_digest=artifact_content_digest(other))
            raise AgentStateConflictError()

    from phoenix_os.state import MemoryStateStore

    clock = st.FakeClock()
    state = MemoryStateStore(clock=clock)
    backing = CollisionBacking()
    store = StateStoreWorkspaceStore(state, backing, clock=clock)
    request = st._write(b"new bytes")
    key = workspace_backing_key(request.scope, request.artifact_id, ArtifactVersion(1))
    monkeypatch.setattr(module, "workspace_backing_key", lambda *args: key)
    try:
        with pytest.raises(AgentStateConflictError):
            await store.write(request)
        assert (
            await backing.read(
                key, expected_digest=artifact_content_digest(b"previous writer bytes")
            )
            == b"previous writer bytes"
        )
        assert await state.list(namespace="agent-workspace") == ()
    finally:
        await store.close()
        await backing.close()
        await state.close()
