"""Local task accounting for service-owned awaited operations."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Iterator
from contextlib import asynccontextmanager, contextmanager
from typing import TypeVar

from phoenix_os._core_operation_drain import CoreAdmissionSealedError, CoreOperationDrain

_T = TypeVar("_T")


class ServiceOperationDrain:
    """Seal root admission, retaining only same-task continuations."""

    def __init__(self, error: type[Exception]) -> None:
        self._error = error
        self._sealed = False
        self._core: CoreOperationDrain | None = None
        self._tasks: dict[asyncio.Task[object], int] = {}
        self._drained = asyncio.Event()
        self._drained.set()

    def require_bindable(self) -> None:
        if self._core is not None or self._tasks or self._sealed:
            raise self._error("service unavailable for runtime ownership")

    def bind(self, core: CoreOperationDrain) -> None:
        self.require_bindable()
        self._core = core

    def require_open(self) -> None:
        if self._sealed and asyncio.current_task() not in self._tasks:
            raise self._error("service is closing or closed")

    @contextmanager
    def operation(self) -> Iterator[None]:
        with self._operation(parent=None):
            yield

    @contextmanager
    def _operation(self, *, parent: asyncio.Task[object] | None) -> Iterator[None]:
        if parent is None:
            self.require_open()
        elif parent not in self._tasks:
            raise self._error("batch parent no longer active")
        task = asyncio.current_task()
        if task is None:
            raise self._error("operation requires an asyncio task")
        if self._core is not None:
            try:
                if parent is None:
                    self._core.begin(event=False)
                else:
                    self._core._begin_batch_child(parent)
            except CoreAdmissionSealedError as exc:
                raise self._error("runtime service admission sealed") from exc
        self._tasks[task] = self._tasks.get(task, 0) + 1
        self._drained.clear()
        try:
            yield
        finally:
            depth = self._tasks[task]
            if depth == 1:
                del self._tasks[task]
            else:
                self._tasks[task] = depth - 1
            if not self._tasks:
                self._drained.set()
            if self._core is not None:
                self._core.finish(task)

    async def batch(self, actions: Iterable[Callable[[], Awaitable[_T]]]) -> tuple[_T, ...]:
        # Only this structured batch creates explicitly admitted child operations.
        # No inherited context is used to grant admission to arbitrary child tasks.
        parent = asyncio.current_task()
        if parent is None or parent not in self._tasks:
            raise self._error("batch requires an admitted parent")

        async def child(action: Callable[[], Awaitable[_T]]) -> _T | Exception:
            try:
                with self._operation(parent=parent):
                    return await action()
            except Exception as exc:
                return exc

        async with asyncio.TaskGroup() as group:
            tasks = [group.create_task(child(action)) for action in actions]
        # Preserve the ordinary exception type, but only after all children finish.
        results: list[_T] = []
        for task in tasks:
            result = task.result()
            if isinstance(result, Exception):
                raise result
            results.append(result)
        return tuple(results)

    def require_shutdown_owner(self) -> None:
        if self._core is not None and not self._core.lifecycle_owned_by_current_task():
            raise self._error("runtime owns service shutdown")

    async def seal_and_drain(self) -> None:
        self.require_shutdown_owner()
        if asyncio.current_task() in self._tasks:
            raise self._error("cannot close service from active operation")
        self._sealed = True
        await self._drained.wait()


class SubsystemServiceDrain:
    """Use the enclosing runtime's boundary, or establish one for standalone use."""

    def __init__(self, drains: tuple[ServiceOperationDrain, ...], error: type[Exception]) -> None:
        self._drains = drains
        self._error = error
        self._local: CoreOperationDrain | None = None

    def ensure_bound(self) -> CoreOperationDrain:
        existing = {drain._core for drain in self._drains}
        if existing == {None}:
            for drain in self._drains:
                drain.require_bindable()
            self._local = CoreOperationDrain()
            for drain in self._drains:
                drain.bind(self._local)
            return self._local
        if len(existing) != 1 or None in existing:
            raise self._error("inconsistent subsystem service ownership")
        core = next(iter(existing))
        assert core is not None
        return core

    def require_shutdown_caller(self) -> None:
        core = self.ensure_bound()
        if core is self._local:
            if core.has_active_lineage() or core.active_in_current_task():
                raise self._error("cannot stop subsystem from active operation")
        elif not core.lifecycle_owned_by_current_task():
            raise self._error("runtime owns subsystem shutdown")

    @asynccontextmanager
    async def shutdown(self) -> AsyncIterator[None]:
        self.require_shutdown_caller()
        core = self.ensure_bound()
        if core is not self._local:
            if not core.sealed:
                raise self._error("runtime subsystem drain not sealed")
            yield
            return
        core.begin_lifecycle()
        try:
            with core.lineage_scope():
                await core.seal_and_drain()
                yield
        finally:
            core.end_lifecycle()
