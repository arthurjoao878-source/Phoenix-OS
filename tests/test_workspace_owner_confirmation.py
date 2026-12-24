import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from phoenix_os import (
    ComponentSpec,
    HookComponent,
    RuntimeStartError,
    RuntimeState,
)
from phoenix_os.agent import (
    AgentServiceUnavailableError,
    AgentWorkspaceRuntimeConfiguration,
    AgentWorkspaceRuntimeOwner,
    WorkspaceLimits,
    WorkspaceNamespace,
    WorkspaceRecoverySnapshot,
)
from phoenix_os.runtime import RuntimeContext
from phoenix_os.runtime.errors import ShutdownUnconfirmedError
from test_runtime import make_runtime


class Store:
    limits = WorkspaceLimits()

    def __init__(self, mode: Any) -> None:
        self.closed = False
        self.mode = mode
        self.entered = asyncio.Event()
        self.cancelled = asyncio.Event()
        self.release = asyncio.Event()
        self.finished = asyncio.Event()
        self.close_calls = 0

    async def block(self) -> None:
        self.entered.set()
        try:
            await asyncio.Future()
        except asyncio.CancelledError:
            self.cancelled.set()
            await self.release.wait()
        finally:
            self.finished.set()

    async def recover(
        self, *, namespace: Any, max_scopes: Any, max_records: Any
    ) -> WorkspaceRecoverySnapshot:
        if self.mode == "recovery":
            await self.block()
        return WorkspaceRecoverySnapshot(
            namespace=namespace,
            scopes=0,
            records=0,
            active_artifacts=0,
            active_bytes=0,
            expired_artifacts=0,
            tombstones=0,
            created_at=datetime.now(UTC),
        )

    async def cleanup_expired_batch(self, **kwargs: Any) -> Any:
        if self.mode == "cleanup":
            await self.block()
        return None, 0, 0

    async def close(self) -> None:
        self.close_calls += 1
        if self.mode in ("recovery", "cleanup"):
            assert self.finished.is_set()
        elif self.mode == "close":
            await self.block()
        elif self.mode == "error":
            raise RuntimeError("fixture")
        elif self.mode == "noop":
            return
        self.closed = True


def make_owner(store: Any) -> AgentWorkspaceRuntimeOwner:
    return AgentWorkspaceRuntimeOwner(
        configuration=AgentWorkspaceRuntimeConfiguration(
            namespace=WorkspaceNamespace("fixture"), operation_timeout=timedelta(milliseconds=30)
        ),
        store=store,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["recovery", "cleanup", "close", "error", "noop"])
async def test_owner_retains_unconfirmed_work(mode: str) -> None:
    store = Store(mode)
    owner = make_owner(store)
    context = RuntimeContext(services={})
    try:
        if mode == "recovery":
            with pytest.raises(AgentServiceUnavailableError):
                await owner.start(context)
            await asyncio.wait_for(store.cancelled.wait(), 1)
            assert store.close_calls == 0
        else:
            await owner.start(context)
            if mode == "cleanup":
                with pytest.raises(AgentServiceUnavailableError):
                    await owner.cleanup_once()
                await asyncio.wait_for(store.cancelled.wait(), 1)
                with pytest.raises(ShutdownUnconfirmedError):
                    await owner.close()
                assert store.close_calls == 0
            else:
                with pytest.raises(ShutdownUnconfirmedError):
                    await owner.close()
        assert not owner.closed and not owner.running and not store.closed
        with pytest.raises(AgentServiceUnavailableError):
            await owner.recover_once()
        with pytest.raises(AgentServiceUnavailableError):
            await owner.start(context)
        store.release.set()
        if mode in ("recovery", "cleanup", "close"):
            await asyncio.wait_for(store.finished.wait(), 1)
        else:
            store.mode = "normal"
        await owner.close()
        assert owner.closed and store.closed
        assert store.close_calls == (2 if mode in ("error", "noop") else 1)
    finally:
        store.release.set()
        store.mode = "normal"
        if not owner.closed:
            await owner.close()


@pytest.mark.asyncio
async def test_partial_startup_owner_preserved_by_runtime() -> None:
    store = Store("recovery")
    owner = make_owner(store)
    lower = []
    runtime, bus, caps = make_runtime(
        components=(
            ComponentSpec("dependency", HookComponent(stop=lambda _: lower.append(True))),
            ComponentSpec("workspace", owner),
        )
    )
    try:
        with pytest.raises(RuntimeStartError):
            await runtime.start(rollback_deadline=0.08)
        assert runtime.state is RuntimeState.FAILED and not lower
        assert not bus.closed and not caps.closed
        assert not store.closed and store.close_calls == 0
        assert (await runtime.snapshot()).active_components == ("dependency", "workspace")
        store.release.set()
        await asyncio.wait_for(store.finished.wait(), 1)
        await runtime.stop()
        assert runtime.state is RuntimeState.STOPPED and store.closed and lower == [True]  # type: ignore[comparison-overlap]
    finally:
        store.release.set()
        store.mode = "normal"
        if runtime.state is RuntimeState.FAILED:
            await runtime.stop()
