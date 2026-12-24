"""Runtime-owned bounded cleanup scheduling for secure Phoenix workspaces."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from datetime import timedelta
from typing import Protocol, runtime_checkable

from phoenix_os._core_operation_drain import CoreOperationDrain
from phoenix_os.agent.errors import AgentServiceUnavailableError
from phoenix_os.agent.workspace_contracts import WorkspaceNamespace, _workspace_quarantined
from phoenix_os.agent.workspace_observer import (
    AgentWorkspaceObserver,
    AgentWorkspaceOperation,
    AgentWorkspaceOperationObservation,
    AgentWorkspaceOperationOutcome,
    NullAgentWorkspaceObserver,
    workspace_observation_failure,
)
from phoenix_os.runtime import RuntimeContext
from phoenix_os.runtime.errors import ShutdownUnconfirmedError

MIN_WORKSPACE_CLEANUP_RUNTIME_INTERVAL = timedelta(milliseconds=10)
MAX_WORKSPACE_CLEANUP_RUNTIME_INTERVAL = timedelta(hours=24)
MAX_WORKSPACE_CLEANUP_RUNTIME_SHUTDOWN_TIMEOUT = timedelta(minutes=5)
WORKSPACE_CLEANUP_RUNTIME_QUEUE_CAPACITY = 1
WORKSPACE_CLEANUP_RUNTIME_WORKERS = 1


def _duration_ms(started: float) -> int:
    return max(0, round((time.perf_counter() - started) * 1_000))


def _consume_cleanup_runtime_task_result(task: asyncio.Task[None]) -> None:
    try:
        task.result()
    except asyncio.CancelledError:
        pass
    except Exception:
        pass


@runtime_checkable
class _WorkspaceCleanupOwner(Protocol):
    """Runtime owner exposing one already-bounded cleanup cycle."""

    @property
    def closed(self) -> bool: ...

    @property
    def running(self) -> bool: ...

    async def cleanup_once(self) -> int: ...


@dataclass(frozen=True, slots=True)
class AgentWorkspaceCleanupRuntimeConfiguration:
    """Strict finite scheduling and shutdown bounds for cleanup maintenance."""

    interval: timedelta = timedelta(minutes=1)
    shutdown_timeout: timedelta = timedelta(seconds=30)

    def __post_init__(self) -> None:
        if not isinstance(self.interval, timedelta):
            raise TypeError("interval must be timedelta")
        if (
            self.interval < MIN_WORKSPACE_CLEANUP_RUNTIME_INTERVAL
            or self.interval > MAX_WORKSPACE_CLEANUP_RUNTIME_INTERVAL
        ):
            raise ValueError("interval is outside supported bounds")
        if not isinstance(self.shutdown_timeout, timedelta):
            raise TypeError("shutdown_timeout must be timedelta")
        if (
            self.shutdown_timeout <= timedelta(0)
            or self.shutdown_timeout > MAX_WORKSPACE_CLEANUP_RUNTIME_SHUTDOWN_TIMEOUT
        ):
            raise ValueError("shutdown_timeout is outside supported bounds")


class AgentWorkspaceCleanupRuntime:
    """Schedule one coalesced Runtime-owned cleanup cycle at a time.

    The queue has exactly one slot and the worker count is exactly one. Slow or
    cancellation-suppressing maintenance therefore consumes bounded concurrency
    instead of causing task replacement or an unbounded backlog. Each real cleanup
    deadline remains owned by AgentWorkspaceRuntimeOwner.cleanup_once().
    """

    def __init__(
        self,
        *,
        configuration: AgentWorkspaceCleanupRuntimeConfiguration,
        owner: _WorkspaceCleanupOwner,
        namespace: WorkspaceNamespace | None = None,
        observer: AgentWorkspaceObserver | None = None,
    ) -> None:
        if not isinstance(configuration, AgentWorkspaceCleanupRuntimeConfiguration):
            raise TypeError("configuration must be AgentWorkspaceCleanupRuntimeConfiguration")
        if not isinstance(owner, _WorkspaceCleanupOwner):
            raise TypeError("owner must implement the workspace cleanup owner")
        if namespace is not None and not isinstance(namespace, WorkspaceNamespace):
            raise TypeError("namespace must be WorkspaceNamespace or None")
        if observer is not None and namespace is None:
            raise ValueError("observer requires namespace")
        resolved_observer = NullAgentWorkspaceObserver() if observer is None else observer
        if not isinstance(resolved_observer, AgentWorkspaceObserver):
            raise TypeError("observer must implement AgentWorkspaceObserver")

        self._configuration = configuration
        self._owner = owner
        self._namespace = namespace
        self._observer = resolved_observer
        self._queue: asyncio.Queue[None] = asyncio.Queue(
            maxsize=WORKSPACE_CLEANUP_RUNTIME_QUEUE_CAPACITY
        )
        self._scheduler: asyncio.Task[None] | None = None
        self._worker: asyncio.Task[None] | None = None
        self._started = False
        self._startup_failed = False
        self._closed = False
        self._closing = False
        self._close_lock = asyncio.Lock()
        self._cleanup_lineage = CoreOperationDrain()

    @property
    def construction_cleanup_pending(self) -> bool:
        return not self._closed

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def running(self) -> bool:
        return self._started and not self._closed and not _workspace_quarantined(self._owner)

    @property
    def queued_cycles(self) -> int:
        return self._queue.qsize()

    async def start(self, context: RuntimeContext) -> None:
        if not isinstance(context, RuntimeContext):
            raise TypeError("context must be RuntimeContext")
        if self._closed or self._closing or self._startup_failed:
            raise AgentServiceUnavailableError()
        self._require_owner_running()
        if self._started:
            return

        scheduler_coro = self._schedule_loop()
        try:
            self._scheduler = asyncio.create_task(
                scheduler_coro,
                name="phoenix-agent-workspace-cleanup-scheduler",
            )
        except BaseException:
            scheduler_coro.close()
            self._startup_failed = True
            raise
        worker_coro = self._worker_loop()
        try:
            self._worker = asyncio.create_task(
                worker_coro,
                name="phoenix-agent-workspace-cleanup-worker",
            )
        except BaseException:
            worker_coro.close()
            self._startup_failed = True
            # Keep the scheduler owned; close must confirm its termination.
            raise
        self._started = True

    async def stop(self, context: RuntimeContext) -> None:
        if not isinstance(context, RuntimeContext):
            raise TypeError("context must be RuntimeContext")
        await self.close()

    async def close(self) -> None:
        caller = asyncio.current_task()
        if self._cleanup_lineage.has_active_lineage() or caller in (self._worker, self._scheduler):
            raise ShutdownUnconfirmedError("cannot close cleanup runtime from owned work")
        async with self._close_lock:
            if self._closed:
                return
            tasks = tuple(task for task in (self._scheduler, self._worker) if task is not None)
            if not self._closing:
                self._closing = True
                self._started = False
                self._discard_pending_cycles()
                # A retry must not send a second cancellation to work that is
                # already settling its first cancellation.
                for task in tasks:
                    if not task.done():
                        task.cancel()
            if tasks:
                done, pending = await asyncio.wait(
                    set(tasks),
                    timeout=self._configuration.shutdown_timeout.total_seconds(),
                )
                for task in done:
                    _consume_cleanup_runtime_task_result(task)
                if pending:
                    raise ShutdownUnconfirmedError("workspace cleanup work still active")
            self._scheduler = None
            self._worker = None
            self._closed = True

    def _discard_pending_cycles(self) -> None:
        while True:
            try:
                self._queue.get_nowait()
            except asyncio.QueueEmpty:
                return
            self._queue.task_done()

    async def _schedule_loop(self) -> None:
        delay = self._configuration.interval.total_seconds()
        while not self._closing and not self._startup_failed:
            await asyncio.sleep(delay)
            if self._closing or _workspace_quarantined(self._owner):
                self._discard_pending_cycles()
                return
            try:
                self._queue.put_nowait(None)
            except asyncio.QueueFull:
                # One pending cycle is enough. Slow cleanup coalesces later ticks.
                pass

    async def _worker_loop(self) -> None:
        while not self._closing and not self._startup_failed:
            if _workspace_quarantined(self._owner):
                self._discard_pending_cycles()
                return
            await self._queue.get()
            try:
                if _workspace_quarantined(self._owner):
                    self._discard_pending_cycles()
                    return
                if self._closing:
                    continue
                started = time.perf_counter()
                try:
                    with self._cleanup_lineage.lineage_scope():
                        cleaned = await self._owner.cleanup_once()
                except asyncio.CancelledError as exception:
                    self._observe_cleanup_failure(exception, started=started)
                    raise
                except Exception as exception:
                    self._observe_cleanup_failure(exception, started=started)
                    # A failed maintenance cycle never kills the finite Runtime worker.
                    pass
                else:
                    self._observe_cleanup_success(cleaned, started=started)
            finally:
                self._queue.task_done()

    def _observe_cleanup_success(self, cleaned: int, *, started: float) -> None:
        namespace = self._namespace
        if namespace is None:
            return
        try:
            observation = AgentWorkspaceOperationObservation(
                operation=AgentWorkspaceOperation.CLEANUP,
                outcome=AgentWorkspaceOperationOutcome.SUCCEEDED,
                namespace=namespace,
                item_count=cleaned,
                duration_ms=_duration_ms(started),
            )
            self._observer.record(observation)
        except Exception:
            pass

    def _observe_cleanup_failure(
        self,
        exception: BaseException,
        *,
        started: float,
    ) -> None:
        namespace = self._namespace
        if namespace is None:
            return
        outcome, reason_code = workspace_observation_failure(exception)
        try:
            observation = AgentWorkspaceOperationObservation(
                operation=AgentWorkspaceOperation.CLEANUP,
                outcome=outcome,
                namespace=namespace,
                duration_ms=_duration_ms(started),
                reason_code=reason_code,
            )
            self._observer.record(observation)
        except Exception:
            pass

    def _require_owner_running(self) -> None:
        try:
            closed = self._owner.closed
            running = self._owner.running
        except Exception:
            raise AgentServiceUnavailableError() from None
        if not isinstance(closed, bool) or not isinstance(running, bool):
            raise AgentServiceUnavailableError()
        if closed or not running or _workspace_quarantined(self._owner):
            raise AgentServiceUnavailableError()
