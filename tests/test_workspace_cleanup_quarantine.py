import asyncio
from typing import Any

import pytest

import test_agent_workspace_store as st
from phoenix_os.agent import AgentCodecError, AgentServiceUnavailableError, StateStoreWorkspaceStore
from test_workspace_rollback_uncertainty import FaultState


@pytest.mark.asyncio
@pytest.mark.parametrize("boundary", ["record", "ledger", "backing"])
@pytest.mark.parametrize("quarantine", [True, False])
async def test_admitted_cleanup_respects_quarantine_at_await_boundaries(
    monkeypatch: pytest.MonkeyPatch, boundary: str, quarantine: bool
) -> None:
    clock = st.FakeClock()
    state = FaultState(clock)
    backing = st._InspectableBacking()
    store = StateStoreWorkspaceStore(state, backing, clock=clock)
    created = await store.write(st._write(b"expired synthetic fixture"))
    clock.advance(store.limits.retention.artifact_ttl)
    entered = asyncio.Event()
    release = asyncio.Event()
    before = set(backing.keys)
    real_get = state.get
    real_put = state.put
    real_delete = backing.delete
    puts = []
    deletes = []

    async def pause() -> None:
        entered.set()
        await release.wait()

    async def get(key: Any, **kwargs: Any) -> Any:
        result = await real_get(key, **kwargs)
        if (boundary == "record" and key.name.startswith("record.")) or (
            boundary == "ledger" and key.name.startswith("ledger.")
        ):
            await pause()
        return result

    async def put(*args: Any, **kwargs: Any) -> Any:
        puts.append(args)
        return await real_put(*args, **kwargs)

    async def delete(key: Any) -> None:
        deletes.append(key)
        await real_delete(key)
        if boundary == "backing":
            await pause()

    monkeypatch.setattr(state, "get", get)
    monkeypatch.setattr(state, "put", put)
    monkeypatch.setattr(backing, "delete", delete)
    task = asyncio.create_task(
        store.cleanup_expired_batch(namespace=created.scope.namespace, after=None, max_records=2)
    )
    try:
        await asyncio.wait_for(entered.wait(), 2)
        if quarantine:
            state.mode = "indeterminate"
            with pytest.raises(AgentCodecError):
                await store.read(st._read())
            state.mode = "normal"
        release.set()
        if quarantine:
            with pytest.raises(AgentServiceUnavailableError):
                await asyncio.wait_for(task, 2)
            assert puts == []
            assert len(deletes) == (1 if boundary == "backing" else 0)
            assert set(backing.keys) == (set() if boundary == "backing" else before)
            docs = await state.list(namespace="agent-workspace", prefix="record.")
            assert docs[0].value["status"] == "active"  # type: ignore[index]
        else:
            assert (await asyncio.wait_for(task, 2))[2] == 1
            assert len(puts) == len(deletes) == 1
            assert backing.keys == ()
            await store.close()
    finally:
        state.mode = "normal"
        release.set()
        await asyncio.gather(task, return_exceptions=True)
        await backing.close()
        await state.close()
