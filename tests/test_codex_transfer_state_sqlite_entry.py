import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from phoenix_os.state import StateKey
from phoenix_os.state.contracts import TransactionState
from phoenix_os.state.errors import StateStoreClosedError, StateTransactionError
from phoenix_os.state.sqlite import SQLiteStateStore


@pytest.mark.asyncio
async def test_entry_failure_rolls_back(tmp_path: Path) -> None:
    now = [datetime(2026, 12, 12, tzinfo=UTC)]
    store = SQLiteStateStore(tmp_path / "state.sqlite3", clock=lambda: now[0])
    key: StateKey[Any] = StateKey("ttl", "fixture")
    try:
        await store.put(key, 1, ttl=timedelta(seconds=1))
        now[0] += timedelta(seconds=2)
        connection = store._connection
        connection.set_authorizer(
            lambda action, *args: (
                sqlite3.SQLITE_DENY if action == sqlite3.SQLITE_DELETE else sqlite3.SQLITE_OK
            )
        )
        transaction = store.transaction()
        with pytest.raises(sqlite3.DatabaseError):
            async with transaction:
                raise AssertionError("entered despite failed purge")
        connection.set_authorizer(None)
        assert not connection.in_transaction
        assert not store._lock.locked()
        assert transaction.state is TransactionState.ROLLED_BACK
        assert connection.execute("SELECT COUNT(*) FROM phoenix_state_records").fetchone()[0] == 1
        assert connection.execute("SELECT revision FROM phoenix_state_meta").fetchone()[0] == 1
        async with store.transaction() as next_transaction:
            await next_transaction.put(StateKey("ttl", "next"), 2)
        assert (await store.get(StateKey("ttl", "next"))).value == 2  # type: ignore[union-attr]
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_denied_rollback_quarantines_store(tmp_path: Path) -> None:
    now = [datetime(2026, 12, 12, tzinfo=UTC)]
    path = tmp_path / "state.sqlite3"
    store = SQLiteStateStore(path, clock=lambda: now[0])
    await store.put(StateKey("ttl", "fixture"), 1, ttl=timedelta(seconds=1))
    now[0] += timedelta(seconds=2)

    def deny(action: Any, *args: Any) -> Any:
        return (
            sqlite3.SQLITE_DENY
            if action == sqlite3.SQLITE_DELETE
            or (action == sqlite3.SQLITE_TRANSACTION and args[0] == "ROLLBACK")
            else sqlite3.SQLITE_OK
        )

    store._connection.set_authorizer(deny)
    with pytest.raises(StateTransactionError):
        async with store.transaction():
            raise AssertionError("entered")
    assert store.closed and not store._lock.locked()
    with pytest.raises(StateStoreClosedError):
        await store.get(StateKey("ttl", "fixture"))
    with sqlite3.connect(path) as con:
        assert con.execute("SELECT COUNT(*) FROM phoenix_state_records").fetchone()[0] == 1
        assert con.execute("SELECT revision FROM phoenix_state_meta").fetchone()[0] == 1


@pytest.mark.asyncio
async def test_failed_begin_does_not_claim_rollback(tmp_path: Path) -> None:
    store = SQLiteStateStore(tmp_path / "state.sqlite3")
    try:
        store._connection.set_authorizer(
            lambda action, *args: (
                sqlite3.SQLITE_DENY
                if action == sqlite3.SQLITE_TRANSACTION and args[0] == "BEGIN"
                else sqlite3.SQLITE_OK
            )
        )
        tx = store.transaction()
        with pytest.raises(sqlite3.DatabaseError):
            async with tx:
                raise AssertionError("entered")
        assert tx.state is TransactionState.NEW
        assert (
            not store._connection.in_transaction and not store._lock.locked() and not store.closed
        )
        store._connection.set_authorizer(None)
        async with store.transaction():
            pass
    finally:
        await store.close()
