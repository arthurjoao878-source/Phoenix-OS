import asyncio
from typing import Any

import pytest

import test_agent_workspace_store as st
from phoenix_os.agent import AgentCodecError, AgentServiceUnavailableError, StateStoreWorkspaceStore
from phoenix_os.runtime.errors import ShutdownUnconfirmedError
from phoenix_os.state import MemoryStateStore, TransactionState
from phoenix_os.state.errors import StateTransactionError
from phoenix_os.state.memory import MemoryStateTransaction, _MemoryBoundedStateReadTransaction


class FaultMixin:
    async def commit(self) -> None:
        mode = self._store.mode  # type: ignore[attr-defined]
        if mode == "normal":
            await super().commit()  # type: ignore[misc]
            return
        if mode == "indeterminate":
            await super().commit()  # type: ignore[misc]
            self._state = TransactionState.INDETERMINATE
            raise StateTransactionError("synthetic unknown acknowledgement")
        if mode == "cancel":
            self._store.entered.set()  # type: ignore[attr-defined]
            await self._store.release.wait()  # type: ignore[attr-defined]
        raise StateTransactionError("synthetic precommit failure")

    async def rollback(self) -> None:
        mode = self._store.mode  # type: ignore[attr-defined]
        if mode == "raise":
            raise StateTransactionError("synthetic rollback failure")
        if mode in {"noop", "cancel"}:
            return
        await super().rollback()  # type: ignore[misc]


class FaultTransaction(FaultMixin, MemoryStateTransaction):
    pass


class FaultBoundedTransaction(FaultMixin, _MemoryBoundedStateReadTransaction):
    pass


class FaultState(MemoryStateStore):
    def __init__(self, clock: Any) -> None:
        super().__init__(clock=clock)
        self.mode = "normal"
        self.entered = asyncio.Event()
        self.release = asyncio.Event()
        self.transactions = []  # type: ignore[var-annotated]

    def transaction(self, *, context: Any = None) -> Any:
        self._ensure_open()
        tx = FaultTransaction(self, context=context)
        self.transactions.append(tx)
        return tx

    def bounded_read_transaction(self) -> Any:
        self._ensure_open()
        tx = FaultBoundedTransaction(self)
        self.transactions.append(tx)
        return tx


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["raise", "noop", "indeterminate", "cancel", "confirmed"])
@pytest.mark.parametrize("operation", ["create", "update"])
async def test_unknown_write_outcome_preserves_candidate_bytes(operation: str, mode: str) -> None:
    clock = st.FakeClock()
    state = FaultState(clock)
    backing = st._InspectableBacking()
    store = StateStoreWorkspaceStore(state, backing, clock=clock)
    original = await store.write(st._write(b"old fixture")) if operation == "update" else None
    before = set(backing.keys)
    state.mode = mode
    task = asyncio.create_task(
        store.write(
            st._write(b"new fixture", expected_version=original.version if original else None)
        )
    )
    try:
        if mode == "cancel":
            await asyncio.wait_for(state.entered.wait(), 1)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, 2)
        else:
            with pytest.raises(AgentCodecError):
                await asyncio.wait_for(task, 2)
        if mode == "confirmed":
            assert set(backing.keys) == before
            state.mode = "normal"
            loaded = await store.read(st._read())
            assert (loaded.record if loaded else None) == original
            await store.close()
        else:
            assert before < set(backing.keys)
            assert len(backing.keys) == len(before) + 1
            # No subsequent provider transaction may start, even if the
            # simulated provider is now responsive again.
            count = len(state.transactions)
            state.mode = "normal"
            with pytest.raises(AgentServiceUnavailableError):
                await asyncio.wait_for(store.read(st._read()), 0.2)
            assert len(state.transactions) == count
            with pytest.raises(ShutdownUnconfirmedError):
                await asyncio.wait_for(store.close(), 0.2)
            assert not store.closed
            if mode == "indeterminate":
                # A real in-memory commit preceded loss of acknowledgement.
                docs = await state.list(namespace="agent-workspace", prefix="record.")
                assert docs[0].value["version"] == (2 if original else 1)  # type: ignore[index]
    finally:
        state.mode = "normal"
        state.release.set()
        await asyncio.gather(task, return_exceptions=True)
        for tx in state.transactions:
            if tx.state is TransactionState.OPEN:
                await tx.rollback()
        await backing.close()
        await state.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["read", "recover"])
@pytest.mark.parametrize("mode", ["raise", "noop", "indeterminate", "confirmed"])
async def test_unknown_read_transaction_seals_admission_and_close(
    operation: str, mode: str
) -> None:
    clock = st.FakeClock()
    state = FaultState(clock)
    backing = st._InspectableBacking()
    store = StateStoreWorkspaceStore(state, backing, clock=clock)
    created = await store.write(st._write(b"fixture"))
    state.mode = mode
    try:
        with pytest.raises(AgentCodecError):
            if operation == "read":
                await store.read(st._read())
            else:
                await store.recover(namespace=created.scope.namespace, max_scopes=2, max_records=2)
        state.mode = "normal"
        if mode == "confirmed":
            assert (await store.read(st._read())).record == created  # type: ignore[union-attr]
            await store.close()
        else:
            count = len(state.transactions)
            with pytest.raises(AgentServiceUnavailableError):
                await asyncio.wait_for(store.read(st._read()), 0.2)
            assert len(state.transactions) == count
            with pytest.raises(ShutdownUnconfirmedError):
                await asyncio.wait_for(store.close(), 0.2)
            assert not store.closed
    finally:
        state.mode = "normal"
        for tx in state.transactions:
            if tx.state is TransactionState.OPEN:
                await tx.rollback()
        await backing.close()
        await state.close()
