import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from phoenix_os.state import StateKey
from phoenix_os.state.contracts import TransactionState
from phoenix_os.state.errors import StateSnapshotError, StateTransactionError
from phoenix_os.state.sqlite import SQLiteStateStore


@pytest.mark.asyncio
async def test_other_task_cannot_use_or_exit_transaction(tmp_path: Path) -> None:
    store = SQLiteStateStore(tmp_path / "state.sqlite3")
    key: StateKey[Any] = StateKey("tx", "fixture")
    try:
        async with store.transaction() as tx:
            await tx.put(key, 1)

            async def outsider() -> None:
                for op in (
                    lambda: tx.get(key),
                    lambda: tx.put(key, 2),
                    lambda: tx.delete(key),
                    tx.list,
                    tx.commit,
                    tx.rollback,
                    lambda: tx.__aexit__(None, None, None),
                ):
                    with pytest.raises(StateTransactionError):
                        await op()

            await asyncio.create_task(outsider())
            assert store._lock.locked()
            assert tx.state is TransactionState.OPEN
            assert (await tx.get(key)).value == 1  # type: ignore[union-attr]
        assert (await store.get(key)).value == 1  # type: ignore[union-attr]
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_concurrent_enter_same_transaction_rejected(tmp_path: Path) -> None:
    store = SQLiteStateStore(tmp_path / "state.sqlite3")
    tx = store.transaction()
    await store._lock.acquire()
    started = asyncio.Event()

    async def enter() -> None:
        started.set()
        async with tx:
            await tx.put(StateKey("tx", "fixture"), 1)

    task = asyncio.create_task(enter())
    await started.wait()
    try:
        with pytest.raises(StateTransactionError):
            await tx.__aenter__()
    finally:
        store._lock.release()
    await task
    assert tx.state is TransactionState.COMMITTED
    await store.close()


@pytest.mark.asyncio
async def test_cancelled_waiter_leaves_transaction_new(tmp_path: Path) -> None:
    store = SQLiteStateStore(tmp_path / "state.sqlite3")
    tx = store.transaction()
    await store._lock.acquire()
    started = asyncio.Event()

    async def enter() -> None:
        started.set()
        async with tx:
            pass

    task = asyncio.create_task(enter())
    await started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert tx.state is TransactionState.NEW and store._lock.locked()
    store._lock.release()
    async with tx:
        pass
    assert tx.state is TransactionState.COMMITTED  # type: ignore[comparison-overlap]
    await store.close()


@pytest.mark.asyncio
async def test_restore_rechecks_expiration_after_waiting(tmp_path: Path) -> None:
    now = [datetime(2026, 12, 12, tzinfo=UTC)]
    store = SQLiteStateStore(tmp_path / "state.sqlite3", clock=lambda: now[0])
    key: StateKey[Any] = StateKey("ttl", "fixture")
    await store.put(key, 1, ttl=timedelta(seconds=1))
    snapshot = await store.snapshot()
    await store._lock.acquire()
    started = asyncio.Event()

    async def restore() -> None:
        started.set()
        await store.restore(snapshot)

    task = asyncio.create_task(restore())
    await started.wait()
    now[0] += timedelta(seconds=2)
    store._lock.release()
    with pytest.raises(StateSnapshotError):
        await task
    assert not store._connection.in_transaction
    assert await store.get(key) is None
    await store.close()
