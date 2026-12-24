import asyncio
from typing import Any

import pytest

import test_agent_workspace_store as st
from phoenix_os.agent import AgentCodecError, ArtifactListRequest, StateStoreWorkspaceStore
from phoenix_os.state.memory import _MemoryBoundedStateReadTransaction
from test_workspace_delete_commit_confirmation import ControlledDeleteState


class ControlledBoundedTransaction(_MemoryBoundedStateReadTransaction):
    async def commit(self) -> None:
        mode = self._store.mode  # type: ignore[attr-defined]
        if mode == "open":
            return
        if mode == "rolled_back":
            await self.rollback()
            return
        await super().commit()


class ControlledState(ControlledDeleteState):
    def bounded_read_transaction(self) -> Any:
        self._ensure_open()
        self.last = ControlledBoundedTransaction(self)  # type: ignore[assignment]
        return self.last


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["open", "rolled_back", "normal"])
@pytest.mark.parametrize(
    "operation", ["create", "update", "read", "list", "recover", "admin", "cleanup"]
)
async def test_workspace_requires_confirmed_commit(operation: str, mode: str) -> None:
    clock = st.FakeClock()
    state: Any = ControlledState(clock)
    backing = st._InspectableBacking()
    store = StateStoreWorkspaceStore(state, backing, clock=clock)
    created = None
    if operation != "create":
        created = await store.write(st._write(b"original fixture"))
    if operation == "cleanup":
        clock.advance(store.limits.retention.artifact_ttl)
    original_keys = backing.keys
    before = await state.list(namespace="agent-workspace")
    state.mode = mode
    try:

        async def invoke() -> Any:
            if operation == "create":
                return await store.write(st._write(b"new fixture"))
            if operation == "update":
                assert created is not None
                return await store.write(
                    st._write(b"updated fixture", expected_version=created.version)
                )
            if operation == "read":
                return await store.read(st._read())
            if operation == "list":
                assert created is not None
                return await store.list(
                    ArtifactListRequest(scope=created.scope, created_at=clock())
                )
            if operation == "recover":
                assert created is not None
                return await store.recover(
                    namespace=created.scope.namespace, max_scopes=2, max_records=2
                )
            if operation == "admin":
                assert created is not None
                return await store.administration_scan(scope=created.scope, max_records=2)
            assert created is not None
            return await store.cleanup_expired_batch(
                namespace=created.scope.namespace, after=None, max_records=2
            )

        if mode != "normal":
            with pytest.raises(AgentCodecError):
                await asyncio.wait_for(invoke(), 2)
            assert state.last.state.value == "rolled_back"
            state.mode = "normal"
            assert backing.keys == original_keys
            assert await state.list(namespace="agent-workspace") == before
            if operation not in {"create", "cleanup"}:
                loaded = await store.read(st._read())
                assert loaded is not None and loaded.record == created
        else:
            result = await asyncio.wait_for(invoke(), 2)
            assert result is not None
            assert state.last.state.value == "committed"
            if operation in {"create", "update"}:
                assert result.version.value == (1 if operation == "create" else 2)
                assert len(backing.keys) == 1
            if operation == "cleanup":
                assert result[2] == 1
                assert backing.keys == ()
    finally:
        state.mode = "normal"
        if state.last is not None and state.last.state.value == "open":
            await state.last.rollback()
        await store.close()
        await backing.close()
        await state.close()
