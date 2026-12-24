import asyncio
from typing import Any

import pytest

from phoenix_os.agent import (
    AgentServiceUnavailableError,
    InMemoryWorkspaceBackingAdapter,
    StateStoreWorkspaceStore,
)
from phoenix_os.runtime.errors import ShutdownUnconfirmedError
from phoenix_os.state import MemoryStateStore
from test_agent_workspace_store import FakeClock, _BlockingBacking, _read, _write


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["normal", "cancel", "reentrant"])
async def test_store_drains_direct_write(monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    clock = FakeClock()
    backing = _BlockingBacking()
    state = MemoryStateStore(clock=clock)
    store = StateStoreWorkspaceStore(
        state, backing, clock=clock, owns_backing=True, owns_state_store=True
    )
    original = backing.create

    async def write(*args: Any, **kwargs: Any) -> Any:
        if mode == "reentrant":
            with pytest.raises(ShutdownUnconfirmedError):
                await asyncio.create_task(store.close())
        return await original(*args, **kwargs)

    monkeypatch.setattr(backing, "create", write)
    work = asyncio.create_task(store.write(_write(b"fixture")))
    close = None
    try:
        await asyncio.wait_for(backing.written.wait(), 1)
        close = asyncio.create_task(store.close())
        await asyncio.sleep(0)
        assert not close.done() and not backing.closed and not state.closed and not store.closed
        with pytest.raises(AgentServiceUnavailableError):
            await store.read(_read())
        if mode == "cancel":
            close.cancel()
            with pytest.raises(asyncio.CancelledError):
                await close
            with pytest.raises(AgentServiceUnavailableError):
                await store.read(_read())
            close = asyncio.create_task(store.close())
        backing.release.set()
        assert await asyncio.wait_for(work, 1) is not None
        await asyncio.wait_for(close, 1)
        assert store.closed and state.closed and backing.closed
    finally:
        backing.release.set()
        await asyncio.gather(work, *([] if close is None else [close]), return_exceptions=True)
        if not store.closed:
            await store.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("target", ["backing", "state"])
@pytest.mark.parametrize("mode", ["error", "noop", "ack_loss"])
async def test_store_close_requires_confirmation(
    monkeypatch: pytest.MonkeyPatch, target: str, mode: str
) -> None:
    state = MemoryStateStore()
    backing = InMemoryWorkspaceBackingAdapter()
    store = StateStoreWorkspaceStore(state, backing, owns_backing=True, owns_state_store=True)
    resource = backing if target == "backing" else state
    original = resource.close

    async def fail() -> None:
        if mode == "ack_loss":
            await original()
        if mode != "noop":
            raise RuntimeError("fixture")

    monkeypatch.setattr(resource, "close", fail)
    with pytest.raises(ShutdownUnconfirmedError):
        await store.close()
    assert not store.closed
    if target == "backing":
        assert not state.closed
    else:
        assert backing.closed
    with pytest.raises(AgentServiceUnavailableError):
        await store.read(_read())
    monkeypatch.setattr(resource, "close", original)
    await store.close()
    assert store.closed and state.closed and backing.closed
