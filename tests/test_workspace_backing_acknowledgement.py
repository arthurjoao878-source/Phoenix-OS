from typing import Any

import pytest

import test_agent_workspace_store as st
from phoenix_os.agent import AgentCodecError, AgentServiceUnavailableError, StateStoreWorkspaceStore
from test_workspace_rollback_uncertainty import FaultState


class MissingAcknowledgement(st._InspectableBacking):
    async def create(
        self, key: Any, content: Any, *, expected_digest: Any, on_created: Any
    ) -> None:
        await super().write(key, content, expected_digest=expected_digest)


class DuplicateAcknowledgement(st._InspectableBacking):
    async def create(
        self, key: Any, content: Any, *, expected_digest: Any, on_created: Any
    ) -> None:
        await super().create(key, content, expected_digest=expected_digest, on_created=on_created)
        on_created()


class LegacyAdapter:
    def __init__(self, backing: Any) -> None:
        self.backing = backing

    def __getattr__(self, name: Any) -> Any:
        if name == "create":
            raise AttributeError(name)
        return getattr(self.backing, name)


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["missing", "duplicate", "legacy"])
async def test_ownership_acknowledgement_contract(mode: str) -> None:
    clock = st.FakeClock()
    state = FaultState(clock)
    raw = (
        MissingAcknowledgement()
        if mode == "missing"
        else DuplicateAcknowledgement()
        if mode == "duplicate"
        else st._InspectableBacking()
    )
    backing = LegacyAdapter(raw) if mode == "legacy" else raw
    store = StateStoreWorkspaceStore(state, backing, clock=clock)
    try:
        expected = AgentServiceUnavailableError if mode == "legacy" else AgentCodecError
        with pytest.raises(expected):
            await store.write(st._write(b"fixture"))
        assert await state.list(namespace="agent-workspace") == ()
        assert len(raw.keys) == (1 if mode == "missing" else 0)
        assert not store.quarantined
        if mode == "legacy":
            assert state.transactions == []
        assert await store.read(st._read()) is None
    finally:
        await store.close()
        await raw.close()
        await state.close()
