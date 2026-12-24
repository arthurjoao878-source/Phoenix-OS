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
@pytest.mark.parametrize(
    "operation", ["get", "list", "snapshot", "stats", "put", "delete", "purge_expired", "restore"]
)
async def test_ttl_atomic_failure(tmp_path: Path, operation: str) -> None:
    now = [datetime(2026, 12, 12, tzinfo=UTC)]
    path = tmp_path / "state.sqlite3"
    store = SQLiteStateStore(path, clock=lambda: now[0])
    key: StateKey[Any] = StateKey("ttl", "first")
    await store.put(key, 1, ttl=timedelta(seconds=1))
    await store.put(StateKey("ttl", "second"), 2, ttl=timedelta(seconds=1))
    snapshot = await store.snapshot()
    now[0] += timedelta(seconds=2)
    con = store._connection
    # Trigger abort after a row deletion but before revision can be updated.
    con.execute(
        "CREATE TRIGGER fixture_fail BEFORE UPDATE ON phoenix_state_meta "
        "BEGIN SELECT RAISE(ABORT,'fixture'); END"
    )
    try:
        args = {"get": (key,), "put": (key, 3), "delete": (key,), "restore": (snapshot,)}
        if operation == "restore":
            from dataclasses import replace

            snapshot = replace(snapshot, records=())
            args["restore"] = (snapshot,)
        with pytest.raises(sqlite3.DatabaseError):
            await getattr(store, operation)(*args.get(operation, ()))
        assert not con.in_transaction and not store.closed
        assert con.execute("SELECT COUNT(*) FROM phoenix_state_records").fetchone()[0] == 2
        assert con.execute("SELECT revision FROM phoenix_state_meta").fetchone()[0] == 2
        assert store._expirations == 0
        con.execute("DROP TRIGGER fixture_fail")
        assert await store.purge_expired() == 2
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_commit_denial_confirmed_rollback(tmp_path: Path) -> None:
    store = SQLiteStateStore(tmp_path / "state.sqlite3")
    key: StateKey[Any] = StateKey("tx", "one")
    try:
        tx = store.transaction()
        with pytest.raises(sqlite3.DatabaseError):
            async with tx:
                await tx.put(key, 1)
                store._connection.set_authorizer(
                    lambda a, *args: (
                        sqlite3.SQLITE_DENY
                        if a == sqlite3.SQLITE_TRANSACTION and args[0] == "COMMIT"
                        else sqlite3.SQLITE_OK
                    )
                )
        assert tx.state is TransactionState.ROLLED_BACK
        assert not store._connection.in_transaction and not store._lock.locked()
        store._connection.set_authorizer(None)
        assert await store.get(key) is None
        assert (await store.stats()).writes == 0
    finally:
        await store.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("explicit", [True, False])
async def test_rollback_denial_quarantines(tmp_path: Path, explicit: bool) -> None:
    path = tmp_path / "state.sqlite3"
    store = SQLiteStateStore(path)
    key: StateKey[Any] = StateKey("tx", "one")

    def deny(a: Any, *args: Any) -> Any:
        return (
            sqlite3.SQLITE_DENY
            if a == sqlite3.SQLITE_TRANSACTION and args[0] in ("COMMIT", "ROLLBACK")
            else sqlite3.SQLITE_OK
        )

    store._connection.set_authorizer(deny)
    tx = store.transaction()
    with pytest.raises(StateTransactionError):
        if explicit:
            async with tx:
                await tx.put(key, 1)
        else:
            await store.put(key, 1)
    if explicit:
        assert tx.state is TransactionState.INDETERMINATE
    assert store.closed and not store._lock.locked()
    with pytest.raises(StateStoreClosedError):
        await store.get(key)
    with sqlite3.connect(path) as con:
        assert con.execute("SELECT COUNT(*) FROM phoenix_state_records").fetchone()[0] == 0


@pytest.mark.asyncio
async def test_commit_ack_loss_not_reported_as_rollback(tmp_path: Path) -> None:
    path = tmp_path / "state.sqlite3"
    store = SQLiteStateStore(path)
    key: StateKey[Any] = StateKey("tx", "one")
    real = store._connection

    class AckLost:
        def __getattr__(self, name: Any) -> Any:
            return getattr(real, name)

        def execute(self, sql: Any, *args: Any) -> Any:
            result = real.execute(sql, *args)
            if sql == "COMMIT":
                raise sqlite3.OperationalError("simulated lost acknowledgement")
            return result

    store._connection = AckLost()  # type: ignore[assignment]
    tx = store.transaction()
    with pytest.raises(StateTransactionError):
        async with tx:
            await tx.put(key, 1)
    assert tx.state is TransactionState.INDETERMINATE
    assert store.closed and not store._lock.locked()
    with sqlite3.connect(path) as con:
        assert con.execute("SELECT COUNT(*) FROM phoenix_state_records").fetchone()[0] == 1


@pytest.mark.asyncio
async def test_caught_statement_failure_cannot_commit(tmp_path: Path) -> None:
    store = SQLiteStateStore(tmp_path / "state.sqlite3")
    tx = store.transaction()
    try:
        with pytest.raises(StateTransactionError):
            async with tx:
                await tx.put(StateKey("tx", "first"), 1)
                store._connection.set_authorizer(
                    lambda a, *args: (
                        sqlite3.SQLITE_DENY if a == sqlite3.SQLITE_INSERT else sqlite3.SQLITE_OK
                    )
                )
                with pytest.raises(sqlite3.DatabaseError):
                    await tx.put(StateKey("tx", "second"), 2)
                store._connection.set_authorizer(None)
                with pytest.raises(StateTransactionError):
                    await tx.commit()
        assert tx.state is TransactionState.ROLLED_BACK
        assert not store._lock.locked() and not store._connection.in_transaction
        assert await store.list() == ()
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_expiration_during_explicit_transaction(tmp_path: Path) -> None:
    now = [datetime(2026, 12, 12, tzinfo=UTC)]
    store = SQLiteStateStore(tmp_path / "state.sqlite3", clock=lambda: now[0])
    key: StateKey[Any] = StateKey("tx", "ttl")
    try:
        async with store.transaction() as tx:
            await tx.put(key, 1, ttl=timedelta(seconds=1))
            now[0] += timedelta(seconds=2)
            assert await tx.get(key) is None
            assert await tx.list() == ()
        assert (await store.stats()).expirations == 1
    finally:
        await store.close()
