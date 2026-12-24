import os
from pathlib import Path
from typing import Any

import pytest

import test_agent_workspace_store as st
from phoenix_os.agent import AgentCodecError, AgentStateConflictError, StateStoreWorkspaceStore
from phoenix_os.agent.workspace_backing import LocalFilesystemWorkspaceBackingAdapter
from test_workspace_rollback_uncertainty import FaultState


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["normal", "confirmed"])
@pytest.mark.parametrize("same", [True, False])
async def test_publication_collision_cannot_claim_or_remove_competitor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str, same: bool
) -> None:
    clock = st.FakeClock()
    state = FaultState(clock)
    backing = LocalFilesystemWorkspaceBackingAdapter(tmp_path / "backing", create=True)
    store = StateStoreWorkspaceStore(state, backing, clock=clock)
    request = st._write(b"requested bytes")
    competing = request.content if same else b"other writer"
    published = []
    real_link = os.link

    def race(src: Any, dst: Any) -> None:
        from pathlib import Path

        target = Path(dst)
        target.write_bytes(competing)
        published.append(target)
        real_link(src, dst)

    monkeypatch.setattr(os, "link", race)
    state.mode = mode
    try:
        with pytest.raises(AgentStateConflictError):
            await store.write(request)
        assert len(published) == 1 and published[0].read_bytes() == competing
        assert await state.list(namespace="agent-workspace") == ()
        assert not list(backing.root.rglob("*.tmp"))
    finally:
        state.mode = "normal"
        await store.close()
        await backing.close()
        await state.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["normal", "confirmed"])
async def test_exclusive_creation_controls(tmp_path: Path, mode: str) -> None:
    clock = st.FakeClock()
    state = FaultState(clock)
    backing = LocalFilesystemWorkspaceBackingAdapter(tmp_path / "backing", create=True)
    store = StateStoreWorkspaceStore(state, backing, clock=clock)
    request = st._write(b"owned bytes")
    state.mode = mode
    try:
        if mode == "normal":
            await store.write(request)
            assert (await store.read(st._read())).content == request.content  # type: ignore[union-attr]
            assert len(list(backing.root.rglob("*.blob"))) == 1
        else:
            with pytest.raises(AgentCodecError):
                await store.write(request)
            assert not list(backing.root.rglob("*.blob"))
            assert await state.list(namespace="agent-workspace") == ()
    finally:
        state.mode = "normal"
        await store.close()
        await backing.close()
        await state.close()
