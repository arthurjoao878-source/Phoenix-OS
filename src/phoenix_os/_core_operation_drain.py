"""Task-scoped in-process admission for runtime-owned core operations."""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar, Token
from dataclasses import dataclass


class CoreAdmissionSealedError(RuntimeError):
    pass


@dataclass(slots=True)
class _LineageScope:
    active: bool = True


class CoreOperationDrain:
    """Seal new roots, drain admitted same-task continuations.

    This is an event-loop-local ownership boundary, not a security sandbox.
    Child tasks do not inherit admission. Lifecycle publication is restricted
    to the transition owner and cannot authorize capability invocation.
    """

    def __init__(self) -> None:
        self._sealed = False
        self._tasks: dict[asyncio.Task[object], int] = {}
        self._drained = asyncio.Event()
        self._drained.set()
        self._lifecycle_owner: asyncio.Task[object] | None = None
        # Inherited context is a denial signal only. It never grants admission.
        self._lineage: ContextVar[tuple[_LineageScope, ...]] = ContextVar(
            "core_lineage", default=()
        )
        self._task_lineage: dict[
            asyncio.Task[object], tuple[_LineageScope, Token[tuple[_LineageScope, ...]]]
        ] = {}

    @property
    def sealed(self) -> bool:
        return self._sealed

    def has_active_lineage(self) -> bool:
        return any(scope.active for scope in self._lineage.get())

    def _enter_lineage(self) -> tuple[_LineageScope, Token[tuple[_LineageScope, ...]]]:
        scope = _LineageScope()
        # Do not retain expired inherited scopes across new work.
        token = self._lineage.set(
            (*tuple(item for item in self._lineage.get() if item.active), scope)
        )
        return scope, token

    def _leave_lineage(self, entry: tuple[_LineageScope, Token[tuple[_LineageScope, ...]]]) -> None:
        scope, token = entry
        scope.active = False
        self._lineage.reset(token)

    @contextmanager
    def lineage_scope(self) -> Iterator[None]:
        entry = self._enter_lineage()
        try:
            yield
        finally:
            self._leave_lineage(entry)

    def lifecycle_owned_by_current_task(self) -> bool:
        return self._lifecycle_owner is not None and self._lifecycle_owner is asyncio.current_task()

    def active_in_current_task(self) -> bool:
        return asyncio.current_task() in self._tasks

    def begin(self, *, event: bool) -> asyncio.Task[object]:
        return self._begin(event=event, parent=None)

    def _begin_batch_child(self, parent: asyncio.Task[object]) -> asyncio.Task[object]:
        if parent not in self._tasks or parent is self._lifecycle_owner:
            raise CoreAdmissionSealedError("batch parent is not admitted")
        return self._begin(event=False, parent=parent)

    def _begin(self, *, event: bool, parent: asyncio.Task[object] | None) -> asyncio.Task[object]:
        task = asyncio.current_task()
        if task is None:
            raise RuntimeError("core operation requires an asyncio task")
        if self._sealed:
            if task is self._lifecycle_owner:
                if not event:
                    raise CoreAdmissionSealedError("lifecycle cannot invoke capabilities")
            elif task not in self._tasks and parent is None:
                raise CoreAdmissionSealedError("core admission is sealed")
        if task not in self._tasks:
            self._task_lineage[task] = self._enter_lineage()
        self._tasks[task] = self._tasks.get(task, 0) + 1
        self._drained.clear()
        return task

    def finish(self, task: asyncio.Task[object]) -> None:
        depth = self._tasks[task]
        if depth == 1:
            del self._tasks[task]
            self._leave_lineage(self._task_lineage.pop(task))
        else:
            self._tasks[task] = depth - 1
        if not self._tasks:
            self._drained.set()

    def begin_lifecycle(self) -> None:
        task = asyncio.current_task()
        if task is None or self._lifecycle_owner is not None or task in self._tasks:
            raise RuntimeError("lifecycle ownership unavailable")
        self._lifecycle_owner = task

    def end_lifecycle(self) -> None:
        if self._lifecycle_owner is not asyncio.current_task():
            raise RuntimeError("lifecycle ownership mismatch")
        self._lifecycle_owner = None

    def seal(self) -> None:
        if self.active_in_current_task():
            raise RuntimeError("cannot drain own core operation")
        self._sealed = True

    async def seal_and_drain(self) -> None:
        self.seal()
        await self._drained.wait()
