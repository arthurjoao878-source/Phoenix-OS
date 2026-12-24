from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest

import test_agent_workspace_store as st
from phoenix_os.agent import (
    AgentStateConflictError,
    StateStoreWorkspaceStore,
    artifact_content_digest,
)
from phoenix_os.agent.workspace_backing import (
    LocalFilesystemWorkspaceBackingAdapter,
    workspace_backing_key,
)
from phoenix_os.agent.workspace_contracts import ArtifactId, ArtifactVersion, WorkspaceLimits
from phoenix_os.agent.workspace_intent_diagnostic import IntentObservation, diagnose_pending_write
from phoenix_os.agent.workspace_intent_journal import (
    LocalWorkspaceWriteJournal,
    WorkspaceWriteIntent,
)
from phoenix_os.agent.workspace_store import _record_key
from phoenix_os.state import SQLiteStateStore


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "mode",
    [
        "empty",
        "orphan",
        "previous",
        "committed",
        "corrupt",
        "wrong_digest",
        "missing",
        "wrong_scope",
        "wrong_id",
    ],
)
async def test_offline_diagnostic_preserves_all_evidence(tmp_path: Path, mode: str) -> None:
    clock = st.FakeClock()
    state = SQLiteStateStore(tmp_path / "metadata.sqlite3", clock=clock)
    backing = LocalFilesystemWorkspaceBackingAdapter(tmp_path / "backing", create=True)
    journal = LocalWorkspaceWriteJournal(tmp_path / "intent.sqlite3", create=True)
    store = StateStoreWorkspaceStore(state, backing, clock=clock)
    request = st._write(b"new bytes")
    previous = None
    candidate = workspace_backing_key(request.scope, request.artifact_id, ArtifactVersion(1))
    digest = request.provenance.content_digest
    if mode == "previous":
        prior = await store.write(st._write(b"old bytes"))
        row: Any = await state.get(_record_key(request.scope, request.artifact_id))
        from phoenix_os.agent.workspace_backing import WorkspaceBackingKey

        previous = WorkspaceBackingKey(row.value["backing_key"])
        candidate = workspace_backing_key(request.scope, request.artifact_id, prior.version.next())
        await backing.write(candidate, request.content, expected_digest=digest)
    elif mode in {"committed", "corrupt", "wrong_digest", "missing"}:
        await store.write(request)
        row = await state.get(_record_key(request.scope, request.artifact_id))
        from phoenix_os.agent.workspace_backing import WorkspaceBackingKey

        candidate = WorkspaceBackingKey(row.value["backing_key"])
        if mode == "corrupt":
            backing.root.joinpath(*candidate.segments).write_bytes(b"corrupt")
        elif mode == "missing":
            await backing.delete(candidate)
        elif mode == "wrong_digest":
            digest = artifact_content_digest(b"other")
    elif mode == "orphan":
        await backing.write(candidate, request.content, expected_digest=digest)
    intent = WorkspaceWriteIntent(uuid4(), candidate, previous, digest)
    journal.begin(intent)
    before = await state.list(namespace="agent-workspace")
    objects = {p.relative_to(backing.root): p.read_bytes() for p in backing.root.rglob("*.blob")}
    try:
        args: Any = dict(
            journal=journal,
            state=state,
            backing=backing,
            scope=request.scope,
            artifact_id=request.artifact_id,
            limits=WorkspaceLimits(),
            now=clock(),
        )
        if mode == "wrong_scope":
            args["scope"] = st._scope("other")
        if mode == "wrong_id":
            args["artifact_id"] = ArtifactId(uuid4())
        if mode in {"wrong_scope", "wrong_id"}:
            with pytest.raises(AgentStateConflictError):
                await diagnose_pending_write(**args)
        else:
            result = await diagnose_pending_write(**args)
            expected = {
                "empty": IntentObservation.ID_NOT_ALLOCATED,
                "orphan": IntentObservation.ID_NOT_ALLOCATED,
                "previous": IntentObservation.PREVIOUS_REFERENCED,
                "committed": IntentObservation.CANDIDATE_REFERENCED,
                "corrupt": IntentObservation.INCONCLUSIVE,
                "wrong_digest": IntentObservation.INCONCLUSIVE,
                "missing": IntentObservation.INCONCLUSIVE,
            }[mode]
            assert result.observation is expected
            assert result.candidate_present == (mode not in {"empty", "missing"})
            assert result.candidate_digest_verified == (mode in {"orphan", "previous", "committed"})
            assert result.referenced_bytes_verified == (mode in {"previous", "committed"})
        assert journal.pending() == intent
        assert await state.list(namespace="agent-workspace") == before
        assert objects == {
            p.relative_to(backing.root): p.read_bytes() for p in backing.root.rglob("*.blob")
        }
    finally:
        await store.close()
        await backing.close()
        await state.close()
