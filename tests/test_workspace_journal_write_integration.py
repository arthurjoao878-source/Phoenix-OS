import asyncio
from pathlib import Path
from typing import Any

import pytest

import test_agent_workspace_store as st
from phoenix_os.agent import AgentCodecError, AgentServiceUnavailableError, StateStoreWorkspaceStore
from phoenix_os.agent.workspace_intent_journal import LocalWorkspaceWriteJournal
from phoenix_os.agent.workspace_journal_binding import bind_write_journal
from phoenix_os.runtime.errors import ShutdownUnconfirmedError
from test_workspace_rollback_uncertainty import FaultState


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "mode", ["normal", "confirmed", "indeterminate", "cancel", "settlement", "begin"]
)
async def test_journal_write_outcomes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    clock = st.FakeClock()
    state = FaultState(clock)
    path = tmp_path / "intent.sqlite3"
    journal = LocalWorkspaceWriteJournal(path, create=True)

    class ObservedBacking(st._InspectableBacking):
        async def create(
            self, key: Any, content: Any, *, expected_digest: Any, on_created: Any
        ) -> None:
            pending = LocalWorkspaceWriteJournal(path).pending()
            assert pending is not None and pending.candidate == key
            assert pending.digest == expected_digest
            await super().create(
                key, content, expected_digest=expected_digest, on_created=on_created
            )

    backing = ObservedBacking()
    store = StateStoreWorkspaceStore(state, backing, clock=clock, write_journal=journal)
    await bind_write_journal(state, journal)
    request = st._write(b"journal fixture")
    if mode in {"confirmed", "indeterminate", "cancel"}:
        state.mode = mode

    def fail(*args: Any) -> None:
        raise AgentServiceUnavailableError()

    if mode == "settlement":
        monkeypatch.setattr(journal, "settle_confirmed", fail)
    if mode == "begin":
        monkeypatch.setattr(journal, "begin", fail)
    try:
        if mode in {"normal", "settlement"}:
            receipt = await store.write(request)
            assert receipt.version.value == 1 and len(backing.keys) == 1
        elif mode == "cancel":
            task = asyncio.create_task(store.write(request))
            await asyncio.wait_for(state.entered.wait(), 2)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        else:
            with pytest.raises(
                AgentServiceUnavailableError if mode == "begin" else AgentCodecError
            ):
                await store.write(request)
        state.mode = "normal"
        pending = LocalWorkspaceWriteJournal(path).pending()
        if mode == "normal":
            assert pending is None and not store.quarantined
            assert (await store.read(st._read())).content == request.content  # type: ignore[union-attr]
            await store.close()
        else:
            assert store.quarantined
            assert (pending is None) == (mode == "begin")
            if mode in {"indeterminate", "cancel", "settlement"}:
                assert pending is not None
                assert pending.candidate in backing.keys
            else:
                assert backing.keys == ()
            count = len(state.transactions)
            with pytest.raises(AgentServiceUnavailableError):
                await store.read(st._read())
            assert len(state.transactions) == count
            with pytest.raises(ShutdownUnconfirmedError):
                await store.close()
            if pending is not None:
                reopened = StateStoreWorkspaceStore(
                    state, backing, clock=clock, write_journal=LocalWorkspaceWriteJournal(path)
                )
                assert reopened.quarantined
                with pytest.raises(AgentServiceUnavailableError):
                    await reopened.write(request)
                assert len(state.transactions) == count
                assert LocalWorkspaceWriteJournal(path).pending() == pending
    finally:
        state.mode = "normal"
        state.release.set()
        for tx in state.transactions:
            if tx.state.value == "open":
                await tx.rollback()
        await backing.close()
        await state.close()


@pytest.mark.asyncio
async def test_missing_journal_seals_store_before_provider_transaction(tmp_path: Path) -> None:
    clock = st.FakeClock()
    state = FaultState(clock)
    backing = st._InspectableBacking()
    path = tmp_path / "intent.sqlite3"
    journal = LocalWorkspaceWriteJournal(path, create=True)
    store = StateStoreWorkspaceStore(state, backing, clock=clock, write_journal=journal)
    path.unlink()
    try:
        assert store.quarantined
        with pytest.raises(AgentServiceUnavailableError):
            await store.write(st._write(b"fixture"))
        assert not state.transactions and not backing.keys
        assert not path.exists()
        LocalWorkspaceWriteJournal(path, create=True)
        assert store.quarantined  # A replacement cannot silently unseal the instance.
    finally:
        await backing.close()
        await state.close()
