import asyncio
from typing import Any

import pytest

import test_agent_workspace_service as svc
import test_agent_workspace_store as st
from phoenix_os.agent import (
    AgentCodecError,
    AgentWorkspaceService,
    ArtifactDeleteRequest,
    StateStoreWorkspaceStore,
)
from phoenix_os.agent.workspace_observer import AgentWorkspaceOperationOutcome
from phoenix_os.state import MemoryStateStore
from phoenix_os.state.errors import StateTransactionError
from phoenix_os.state.memory import MemoryStateTransaction
from test_workspace_receipt_version_integrity import RecordingObserver


class ControlledDeleteState(MemoryStateStore):
    def __init__(self, clock: Any) -> None:
        super().__init__(clock=clock)
        self.mode = "normal"
        self.entered = asyncio.Event()
        self.release = asyncio.Event()
        self.last = None

    def transaction(self, *, context: Any = None) -> Any:
        self._ensure_open()
        self.last = ControlledDeleteTransaction(self, context=context)  # type: ignore[assignment]
        return self.last


class ControlledDeleteTransaction(MemoryStateTransaction):
    def __init__(self, store: Any, *, context: Any) -> None:
        super().__init__(store, context=context)
        self.owner = store

    async def commit(self) -> None:
        mode = self.owner.mode
        if mode == "open":
            return
        if mode == "rolled_back":
            await self.rollback()
            return
        if mode == "pre_error":
            raise StateTransactionError("injected precommit failure")
        if mode == "pre_cancel":
            self.owner.entered.set()
            await self.owner.release.wait()
        await super().commit()
        if mode == "post_error":
            raise StateTransactionError("injected postcommit failure")
        if mode == "post_cancel":
            self.owner.entered.set()
            await self.owner.release.wait()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "mode",
    ["open", "rolled_back", "pre_error", "pre_cancel", "post_error", "post_cancel", "normal"],
)
async def test_delete_requires_confirmed_transaction_before_cleanup_and_success(mode: str) -> None:
    clock = st.FakeClock()
    state = ControlledDeleteState(clock)
    backing = st._InspectableBacking()
    store = StateStoreWorkspaceStore(state, backing, clock=clock)
    observer = RecordingObserver()
    service = AgentWorkspaceService(
        store=store, authorizer=svc._Authorizer(allowed={"delete"}), observer=observer, clock=clock
    )
    created = await store.write(st._write(b"synthetic deletion fixture"))
    keys = backing.keys
    request = ArtifactDeleteRequest(
        scope=created.scope,
        artifact_id=created.artifact_id,
        expected_version=created.version,
        created_at=clock(),
    )
    state.mode = mode
    task = asyncio.create_task(service.delete(request, svc._context()))
    try:
        if mode.endswith("_cancel"):
            await asyncio.wait_for(state.entered.wait(), 1)
            task.cancel()
        if mode == "pre_cancel":
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, 2)
        elif mode in {"open", "rolled_back", "pre_error"}:
            with pytest.raises(AgentCodecError):
                await asyncio.wait_for(task, 2)
        else:
            assert await asyncio.wait_for(task, 2) is None  # type: ignore[func-returns-value]
        state.mode = "normal"
        if mode in {"open", "rolled_back", "pre_error", "pre_cancel"}:
            assert backing.keys == keys
            loaded = await store.read(st._read())
            assert loaded is not None and loaded.record == created
            assert observer.observations[0].outcome != AgentWorkspaceOperationOutcome.SUCCEEDED
        else:
            assert backing.keys == ()
            assert await store.read(st._read()) is None
            assert observer.observations[0].outcome == AgentWorkspaceOperationOutcome.SUCCEEDED
        docs = await state.list(namespace="agent-workspace", prefix="record.")
        assert len(docs) == 1
        committed = mode in {"post_error", "post_cancel", "normal"}
        assert docs[0].value["version"] == (2 if committed else 1)  # type: ignore[index]
        assert docs[0].value["status"] == ("tombstoned" if committed else "active")  # type: ignore[index]
        assert len(observer.observations) == 1
    finally:
        state.mode = "normal"
        state.release.set()
        await asyncio.gather(task, return_exceptions=True)
        if state.last is not None and state.last.state.value == "open":
            await state.last.rollback()
        await service.close()
        await store.close()
        await backing.close()
        await state.close()
