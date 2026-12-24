"""Runtime-owned finite transfer workers for secure Phoenix workspaces."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Coroutine
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, Protocol, cast, runtime_checkable

from phoenix_os._core_operation_drain import CoreOperationDrain
from phoenix_os.agent.errors import (
    AgentCodecError,
    AgentError,
    AgentServiceUnavailableError,
)
from phoenix_os.agent.workspace_contracts import (
    ArtifactExportRequest,
    ArtifactImportRequest,
    ArtifactTransferDirection,
    ArtifactTransferReceipt,
    _workspace_quarantined,
)
from phoenix_os.agent.workspace_observer import (
    AgentWorkspaceObserver,
    AgentWorkspaceOperation,
    AgentWorkspaceOperationObservation,
    AgentWorkspaceOperationOutcome,
    NullAgentWorkspaceObserver,
    workspace_observation_failure,
)
from phoenix_os.policy import SecurityContext
from phoenix_os.runtime import RuntimeContext
from phoenix_os.runtime.errors import ShutdownUnconfirmedError

MAX_WORKSPACE_TRANSFER_RUNTIME_OPERATION_TIMEOUT = timedelta(minutes=5)
MAX_WORKSPACE_TRANSFER_RUNTIME_QUEUE_CAPACITY = 4_096
MAX_WORKSPACE_TRANSFER_RUNTIME_SETTLEMENT_TIMEOUT = timedelta(seconds=30)
MAX_WORKSPACE_TRANSFER_RUNTIME_WORKERS = 64


def _create_owned_task[T](coro: Coroutine[Any, Any, T], *, name: str) -> asyncio.Task[T]:
    try:
        return asyncio.create_task(coro, name=name)
    except BaseException:
        coro.close()
        raise


def _duration_ms(started: float) -> int:
    return max(0, round((time.perf_counter() - started) * 1_000))


def _consume_worker_task_result(task: asyncio.Task[None]) -> None:
    try:
        task.result()
    except asyncio.CancelledError:
        pass
    except Exception:
        pass


def _consume_receipt_task_result(task: asyncio.Task[ArtifactTransferReceipt]) -> None:
    try:
        task.result()
    except asyncio.CancelledError:
        pass
    except Exception:
        pass


def _consume_cancel_wait_result(task: asyncio.Task[bool]) -> None:
    try:
        task.result()
    except asyncio.CancelledError:
        pass
    except Exception:
        pass


@runtime_checkable
class _WorkspaceTransferService(Protocol):
    """Server-owned transfer service executed only after queue dequeue."""

    @property
    def closed(self) -> bool: ...

    async def import_artifact(
        self,
        request: ArtifactImportRequest,
        context: SecurityContext,
    ) -> ArtifactTransferReceipt: ...

    async def export_artifact(
        self,
        request: ArtifactExportRequest,
        context: SecurityContext,
    ) -> ArtifactTransferReceipt: ...


@dataclass(frozen=True, slots=True)
class AgentWorkspaceTransferRuntimeConfiguration:
    """Finite queue, concurrency, and cancellation-deadline bounds."""

    operation_timeout: timedelta = timedelta(seconds=30)
    settlement_timeout: timedelta = timedelta(seconds=1)
    worker_count: int = 4
    queue_capacity: int = 64

    def __post_init__(self) -> None:
        if not isinstance(self.operation_timeout, timedelta):
            raise TypeError("operation_timeout must be timedelta")
        if (
            self.operation_timeout <= timedelta(0)
            or self.operation_timeout > MAX_WORKSPACE_TRANSFER_RUNTIME_OPERATION_TIMEOUT
        ):
            raise ValueError("operation_timeout is outside supported bounds")
        if not isinstance(self.settlement_timeout, timedelta):
            raise TypeError("settlement_timeout must be timedelta")
        if (
            self.settlement_timeout <= timedelta(0)
            or self.settlement_timeout > MAX_WORKSPACE_TRANSFER_RUNTIME_SETTLEMENT_TIMEOUT
        ):
            raise ValueError("settlement_timeout is outside supported bounds")
        if (
            isinstance(self.worker_count, bool)
            or not isinstance(self.worker_count, int)
            or not 1 <= self.worker_count <= MAX_WORKSPACE_TRANSFER_RUNTIME_WORKERS
        ):
            raise ValueError("worker_count is outside supported bounds")
        if (
            isinstance(self.queue_capacity, bool)
            or not isinstance(self.queue_capacity, int)
            or not 1 <= self.queue_capacity <= MAX_WORKSPACE_TRANSFER_RUNTIME_QUEUE_CAPACITY
        ):
            raise ValueError("queue_capacity is outside supported bounds")


@dataclass(slots=True)
class _ImportJob:
    request: ArtifactImportRequest
    context: SecurityContext
    future: asyncio.Future[ArtifactTransferReceipt]
    cancel_event: asyncio.Event


@dataclass(slots=True)
class _ExportJob:
    request: ArtifactExportRequest
    context: SecurityContext
    future: asyncio.Future[ArtifactTransferReceipt]
    cancel_event: asyncio.Event
    started_event: asyncio.Event


type _TransferJob = _ImportJob | _ExportJob


class AgentWorkspaceTransferRuntime:
    """Queue immutable requests, then run fresh authorization inside workers.

    Queue admission is finite and non-blocking. Import deadlines are hard response
    deadlines. Export deadlines trigger cancellation, then allow one additional
    bounded settlement window so a compliant adapter can return completion evidence
    for an already-committed side effect. A non-settling provider cannot hold the
    caller forever. Fixed workers bound provider concurrency when cancellation is
    suppressed.
    """

    def __init__(
        self,
        *,
        configuration: AgentWorkspaceTransferRuntimeConfiguration,
        service: _WorkspaceTransferService,
        observer: AgentWorkspaceObserver | None = None,
    ) -> None:
        if not isinstance(configuration, AgentWorkspaceTransferRuntimeConfiguration):
            raise TypeError("configuration must be AgentWorkspaceTransferRuntimeConfiguration")
        if not isinstance(service, _WorkspaceTransferService):
            raise TypeError("service must implement the workspace transfer service")
        try:
            service_closed = service.closed
        except Exception:
            raise AgentServiceUnavailableError() from None
        if not isinstance(service_closed, bool):
            raise TypeError("service closed state must be bool")
        if service_closed:
            raise AgentServiceUnavailableError()
        resolved_observer = NullAgentWorkspaceObserver() if observer is None else observer
        if not isinstance(resolved_observer, AgentWorkspaceObserver):
            raise TypeError("observer must implement AgentWorkspaceObserver")

        self._configuration = configuration
        self._service = service
        self._observer = resolved_observer
        self._queue: asyncio.Queue[_TransferJob] = asyncio.Queue(
            maxsize=configuration.queue_capacity
        )
        self._workers: tuple[asyncio.Task[None], ...] = ()
        self._active_jobs: dict[asyncio.Task[object], _TransferJob] = {}
        self._started = False
        self._startup_failed = False
        self._worker_failed = False
        self._closed = False
        self._closing = False
        self._close_lock = asyncio.Lock()
        self._operation_lineage = CoreOperationDrain()
        self._operations: set[asyncio.Task[ArtifactTransferReceipt]] = set()
        self._cancel_requested: set[asyncio.Task[ArtifactTransferReceipt]] = set()
        self._monitors: set[asyncio.Task[bool]] = set()
        # One start monitor per queued/active export, one cancellation
        # monitor per worker. Retired but unsettled monitors retain capacity.
        self._monitor_capacity = configuration.queue_capacity + 2 * configuration.worker_count

    @property
    def construction_cleanup_pending(self) -> bool:
        return not self._closed

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def running(self) -> bool:
        return (
            self._started
            and not self._closed
            and not self._worker_failed
            and not _workspace_quarantined(self._service)
            and not any(worker.done() for worker in self._workers)
        )

    @property
    def queued_transfers(self) -> int:
        return self._queue.qsize()

    async def start(self, context: RuntimeContext) -> None:
        if not isinstance(context, RuntimeContext):
            raise TypeError("context must be RuntimeContext")
        if self._closed or self._closing or self._startup_failed or self._worker_failed:
            raise AgentServiceUnavailableError()
        self._require_service_open()
        if self._started:
            if not self.running:
                raise AgentServiceUnavailableError()
            return

        for index in range(self._configuration.worker_count):
            coro = self._worker_loop()
            try:
                worker = asyncio.create_task(
                    coro,
                    name=f"phoenix-agent-workspace-transfer-{index}",
                )
            except BaseException:
                coro.close()
                self._startup_failed = True
                # Retain each previously created worker for confirmed close.
                raise
            self._workers = (*self._workers, worker)
            worker.add_done_callback(self._worker_finished)
        self._started = True

    async def stop(self, context: RuntimeContext) -> None:
        if not isinstance(context, RuntimeContext):
            raise TypeError("context must be RuntimeContext")
        await self.close()

    async def import_artifact(
        self,
        request: ArtifactImportRequest,
        context: SecurityContext,
    ) -> ArtifactTransferReceipt:
        self._require_request_context(request, ArtifactImportRequest, context)
        self._ensure_running()
        started = time.perf_counter()
        try:
            loop = asyncio.get_running_loop()
            future: asyncio.Future[ArtifactTransferReceipt] = loop.create_future()
            cancel_event = asyncio.Event()
            self._admit(
                _ImportJob(
                    request=request,
                    context=context,
                    future=future,
                    cancel_event=cancel_event,
                )
            )
            receipt = await self._wait_for_import(future, cancel_event)
        except BaseException as exception:
            self._observe_failure(
                operation=AgentWorkspaceOperation.TRANSFER_IMPORT,
                request=request,
                context=context,
                exception=exception,
                started=started,
                direction=ArtifactTransferDirection.IMPORT,
            )
            raise
        self._observe_receipt(
            operation=AgentWorkspaceOperation.TRANSFER_IMPORT,
            receipt=receipt,
            context=context,
            started=started,
        )
        return receipt

    async def export_artifact(
        self,
        request: ArtifactExportRequest,
        context: SecurityContext,
    ) -> ArtifactTransferReceipt:
        self._require_request_context(request, ArtifactExportRequest, context)
        self._ensure_running()
        started = time.perf_counter()
        try:
            loop = asyncio.get_running_loop()
            future: asyncio.Future[ArtifactTransferReceipt] = loop.create_future()
            cancel_event = asyncio.Event()
            started_event = asyncio.Event()
            self._admit(
                _ExportJob(
                    request=request,
                    context=context,
                    future=future,
                    cancel_event=cancel_event,
                    started_event=started_event,
                )
            )
            receipt = await self._wait_for_export(
                future,
                cancel_event=cancel_event,
                started_event=started_event,
            )
        except BaseException as exception:
            self._observe_failure(
                operation=AgentWorkspaceOperation.TRANSFER_EXPORT,
                request=request,
                context=context,
                exception=exception,
                started=started,
                direction=ArtifactTransferDirection.EXPORT,
            )
            raise
        self._observe_receipt(
            operation=AgentWorkspaceOperation.TRANSFER_EXPORT,
            receipt=receipt,
            context=context,
            started=started,
        )
        return receipt

    async def close(self) -> None:
        if self._operation_lineage.has_active_lineage() or asyncio.current_task() in self._workers:
            raise ShutdownUnconfirmedError("cannot close transfer runtime from owned work")
        async with self._close_lock:
            if self._closed:
                return
            if not self._closing:
                self._closing = True
                self._started = False
                self._reject_queued_jobs()
                for worker in self._workers:
                    active = self._active_jobs.get(worker)
                    if active is not None:
                        active.cancel_event.set()
                    elif not worker.done():
                        worker.cancel()
            tasks = {*self._workers, *self._operations, *self._monitors}
            if tasks:
                _, pending = await asyncio.wait(
                    tasks, timeout=self._configuration.operation_timeout.total_seconds()
                )
                if pending:
                    raise ShutdownUnconfirmedError("workspace transfer work still active")
            for worker in self._workers:
                _consume_worker_task_result(worker)
            self._workers = ()
            self._closed = True

    def _reject_queued_jobs(self) -> None:
        while True:
            try:
                job = self._queue.get_nowait()
            except asyncio.QueueEmpty:
                return
            job.cancel_event.set()
            if not job.future.done():
                job.future.set_exception(AgentServiceUnavailableError())
            self._queue.task_done()

    def _worker_finished(self, worker: asyncio.Task[None]) -> None:
        _consume_worker_task_result(worker)
        if self._started and not self._closing and not self._startup_failed:
            self._worker_failed = True
            self._reject_queued_jobs()

    async def _invoke_transfer(self, job: _TransferJob) -> ArtifactTransferReceipt:
        with self._operation_lineage.lineage_scope():
            if _workspace_quarantined(self._service):
                raise AgentServiceUnavailableError()
            if isinstance(job, _ImportJob):
                return await self._service.import_artifact(job.request, job.context)
            return await self._service.export_artifact(job.request, job.context)

    def _create_monitor(self, coro: Coroutine[Any, Any, bool], *, name: str) -> asyncio.Task[bool]:
        if len(self._monitors) >= self._monitor_capacity:
            # A task may be done before its scheduled done callback runs.
            self._monitors.difference_update({task for task in self._monitors if task.done()})
        if len(self._monitors) >= self._monitor_capacity:
            coro.close()
            raise AgentServiceUnavailableError()
        task = _create_owned_task(coro, name=name)
        self._monitors.add(task)
        task.add_done_callback(self._monitor_finished)
        return task

    def _monitor_finished(self, task: asyncio.Task[bool]) -> None:
        self._monitors.discard(task)
        _consume_cancel_wait_result(task)

    def _track_operation(self, operation: asyncio.Task[ArtifactTransferReceipt]) -> None:
        self._operations.add(operation)
        operation.add_done_callback(self._operation_finished)

    def _operation_finished(self, operation: asyncio.Task[ArtifactTransferReceipt]) -> None:
        self._operations.discard(operation)
        self._cancel_requested.discard(operation)
        _consume_receipt_task_result(operation)

    def _request_operation_cancel(self, operation: asyncio.Task[ArtifactTransferReceipt]) -> None:
        if not operation.done() and operation not in self._cancel_requested:
            self._cancel_requested.add(operation)
            operation.cancel()

    def _observe(
        self,
        observation: AgentWorkspaceOperationObservation,
        context: SecurityContext,
    ) -> None:
        try:
            self._observer.record(observation, context)
        except Exception:
            pass

    def _observe_failure(
        self,
        *,
        operation: AgentWorkspaceOperation,
        request: ArtifactImportRequest | ArtifactExportRequest,
        context: SecurityContext,
        exception: BaseException,
        started: float,
        direction: ArtifactTransferDirection,
    ) -> None:
        outcome, reason_code = workspace_observation_failure(exception)
        self._observe(
            AgentWorkspaceOperationObservation(
                operation=operation,
                outcome=outcome,
                namespace=request.scope.namespace,
                scope=request.scope,
                artifact_id=request.artifact_id,
                transfer_direction=direction,
                duration_ms=_duration_ms(started),
                reason_code=reason_code,
            ),
            context,
        )

    def _observe_receipt(
        self,
        *,
        operation: AgentWorkspaceOperation,
        receipt: ArtifactTransferReceipt,
        context: SecurityContext,
        started: float,
    ) -> None:
        try:
            observation = AgentWorkspaceOperationObservation(
                operation=operation,
                outcome=AgentWorkspaceOperationOutcome.SUCCEEDED,
                namespace=receipt.scope.namespace,
                scope=receipt.scope,
                artifact_id=receipt.artifact_id,
                version=receipt.version,
                byte_count=receipt.byte_length,
                transfer_direction=receipt.direction,
                duration_ms=_duration_ms(started),
            )
        except Exception:
            return
        self._observe(observation, context)

    def _admit(self, job: _TransferJob) -> None:
        try:
            self._queue.put_nowait(job)
        except asyncio.QueueFull:
            raise AgentServiceUnavailableError() from None

    async def _wait_for_import(
        self,
        future: asyncio.Future[ArtifactTransferReceipt],
        cancel_event: asyncio.Event,
    ) -> ArtifactTransferReceipt:
        try:
            done, pending = await asyncio.wait(
                {future},
                timeout=self._configuration.operation_timeout.total_seconds(),
            )
        except asyncio.CancelledError:
            cancel_event.set()
            if not future.done():
                future.cancel()
            raise

        if pending or future not in done:
            cancel_event.set()
            if not future.done():
                future.cancel()
            raise AgentServiceUnavailableError()

        return self._receipt_result(future)

    async def _wait_for_export(
        self,
        future: asyncio.Future[ArtifactTransferReceipt],
        *,
        cancel_event: asyncio.Event,
        started_event: asyncio.Event,
    ) -> ArtifactTransferReceipt:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self._configuration.operation_timeout.total_seconds()
        try:
            started_wait = self._create_monitor(
                started_event.wait(),
                name="phoenix-agent-workspace-transfer-export-start",
            )
        except Exception:
            # Admission has not yielded to the worker yet.
            cancel_event.set()
            future.cancel()
            raise AgentServiceUnavailableError() from None
        try:
            remaining = max(0.0, deadline - loop.time())
            waitables: set[asyncio.Future[object]] = {
                cast(asyncio.Future[object], future),
                cast(asyncio.Future[object], started_wait),
            }
            done, _pending = await asyncio.wait(
                waitables,
                timeout=remaining,
                return_when=asyncio.FIRST_COMPLETED,
            )
        except asyncio.CancelledError:
            started_wait.cancel()
            if not started_event.is_set():
                cancel_event.set()
                if not future.done():
                    future.cancel()
                raise
            cancel_event.set()
            return await self._settle_started_export(
                future,
                cancellation_origin="caller",
            )

        if future in done:
            started_wait.cancel()
            return self._receipt_result(future)

        if started_wait not in done and not started_event.is_set():
            started_wait.cancel()
            cancel_event.set()
            if not future.done():
                future.cancel()
            raise AgentServiceUnavailableError()

        started_wait.cancel()

        remaining = max(0.0, deadline - loop.time())
        try:
            result_done, _result_pending = await asyncio.wait(
                {future},
                timeout=remaining,
            )
        except asyncio.CancelledError:
            cancel_event.set()
            return await self._settle_started_export(
                future,
                cancellation_origin="caller",
            )

        if future in result_done:
            return self._receipt_result(future)

        # The deadline is now a cancellation trigger, not permission to discard
        # post-commit completion evidence. A compliant service/adapter either
        # acknowledges cancellation before commit or returns the committed receipt.
        cancel_event.set()
        return await self._settle_started_export(
            future,
            cancellation_origin="deadline",
        )

    async def _settle_started_export(
        self,
        future: asyncio.Future[ArtifactTransferReceipt],
        *,
        cancellation_origin: str,
    ) -> ArtifactTransferReceipt:
        loop = asyncio.get_running_loop()
        settlement_deadline = loop.time() + self._configuration.settlement_timeout.total_seconds()
        while True:
            remaining = max(0.0, settlement_deadline - loop.time())
            if remaining <= 0:
                if not future.done():
                    future.cancel()
                if cancellation_origin == "caller":
                    raise asyncio.CancelledError
                raise AgentServiceUnavailableError()

            try:
                done, _pending = await asyncio.wait(
                    {future},
                    timeout=remaining,
                )
            except asyncio.CancelledError:
                # Repeated caller cancellation cannot extend the finite settlement
                # window. Preserve a committed receipt if it arrives inside the
                # bound; otherwise cancellation wins when the window expires.
                continue

            if future in done:
                if future.cancelled():
                    if cancellation_origin == "caller":
                        raise asyncio.CancelledError
                    raise AgentServiceUnavailableError()
                return self._receipt_result(future)

            if not future.done():
                future.cancel()
            if cancellation_origin == "caller":
                raise asyncio.CancelledError
            raise AgentServiceUnavailableError()

    async def _worker_loop(self) -> None:
        worker = asyncio.current_task()
        assert worker is not None
        while self.running:
            job = await self._queue.get()
            self._active_jobs[worker] = job
            try:
                if not self.running or job.future.done() or job.cancel_event.is_set():
                    if not job.future.done():
                        job.future.set_exception(AgentServiceUnavailableError())
                    continue
                if isinstance(job, _ImportJob):
                    await self._run_import_job(job)
                else:
                    await self._run_export_job(job)
            except BaseException:
                job.cancel_event.set()
                if not job.future.done():
                    job.future.set_exception(AgentServiceUnavailableError())
                raise
            finally:
                self._active_jobs.pop(worker, None)
                self._queue.task_done()

    async def _run_import_job(self, job: _ImportJob) -> None:
        try:
            cancel_wait = self._create_monitor(
                job.cancel_event.wait(),
                name="phoenix-agent-workspace-transfer-import-cancel",
            )
        except Exception:
            if not job.future.done():
                job.future.set_exception(AgentServiceUnavailableError())
            return
        try:
            operation = _create_owned_task(
                self._invoke_transfer(job),
                name="phoenix-agent-workspace-transfer-import",
            )
        except BaseException as exc:
            cancel_wait.cancel()
            if not job.future.done():
                job.future.set_exception(AgentServiceUnavailableError())
            if not isinstance(exc, Exception):
                raise
            return
        self._track_operation(operation)
        try:
            done, _pending = await asyncio.wait(
                {operation, cancel_wait},
                return_when=asyncio.FIRST_COMPLETED,
            )
        except asyncio.CancelledError:
            self._request_operation_cancel(operation)
            cancel_wait.cancel()
            if not job.future.done():
                job.future.set_exception(AgentServiceUnavailableError())
            raise

        if cancel_wait in done and operation not in done:
            self._request_operation_cancel(operation)
            try:
                await asyncio.wait({operation})
            except asyncio.CancelledError:
                if not job.future.done():
                    job.future.set_exception(AgentServiceUnavailableError())
                raise

        cancel_wait.cancel()
        self._complete_job_from_operation(
            job.future,
            operation,
            expected_direction=ArtifactTransferDirection.IMPORT,
            request=job.request,
        )

    async def _run_export_job(self, job: _ExportJob) -> None:
        # Fresh authorization remains inside AgentWorkspaceService and therefore
        # happens only after dequeue, immediately before its provider boundary.
        try:
            cancel_wait = self._create_monitor(
                job.cancel_event.wait(),
                name="phoenix-agent-workspace-transfer-export-cancel",
            )
        except Exception:
            if not job.future.done():
                job.future.set_exception(AgentServiceUnavailableError())
            return
        try:
            operation = _create_owned_task(
                self._invoke_transfer(job),
                name="phoenix-agent-workspace-transfer-export",
            )
        except BaseException as exc:
            cancel_wait.cancel()
            if not job.future.done():
                job.future.set_exception(AgentServiceUnavailableError())
            if not isinstance(exc, Exception):
                raise
            return
        self._track_operation(operation)
        job.started_event.set()
        try:
            done, _pending = await asyncio.wait(
                {operation, cancel_wait},
                return_when=asyncio.FIRST_COMPLETED,
            )
        except asyncio.CancelledError:
            self._request_operation_cancel(operation)
            cancel_wait.cancel()
            await self._settle_export_after_worker_loss(job, operation)
            raise

        if cancel_wait in done and operation not in done:
            self._request_operation_cancel(operation)
            try:
                await asyncio.wait({operation})
            except asyncio.CancelledError:
                cancel_wait.cancel()
                await self._settle_export_after_worker_loss(job, operation)
                raise

        cancel_wait.cancel()
        self._complete_job_from_operation(
            job.future,
            operation,
            expected_direction=ArtifactTransferDirection.EXPORT,
            request=job.request,
        )

    async def _settle_export_after_worker_loss(
        self, job: _ExportJob, operation: asyncio.Task[ArtifactTransferReceipt]
    ) -> None:
        # Seal admission immediately, even while this worker still owns a
        # bounded settlement attempt. Never repeat provider cancellation.
        self._worker_failed = True
        self._reject_queued_jobs()
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self._configuration.settlement_timeout.total_seconds()
        while not operation.done():
            remaining = deadline - loop.time()
            if remaining <= 0:
                break
            try:
                await asyncio.wait({operation}, timeout=remaining)
            except asyncio.CancelledError:
                # Repeated worker cancellation cannot extend the deadline.
                continue
        if operation.done():
            self._complete_job_from_operation(
                job.future,
                operation,
                expected_direction=ArtifactTransferDirection.EXPORT,
                request=job.request,
            )
        elif not job.future.done():
            # Operation ownership remains in _operations until termination.
            job.future.set_exception(AgentServiceUnavailableError())

    def _complete_job_from_operation(
        self,
        future: asyncio.Future[ArtifactTransferReceipt],
        operation: asyncio.Task[ArtifactTransferReceipt],
        *,
        expected_direction: ArtifactTransferDirection,
        request: ArtifactImportRequest | ArtifactExportRequest,
    ) -> None:
        if future.done():
            _consume_receipt_task_result(operation)
            return
        try:
            receipt = operation.result()
        except asyncio.CancelledError:
            future.cancel()
            return
        except AgentError as exception:
            future.set_exception(exception)
            return
        except Exception:
            future.set_exception(AgentServiceUnavailableError())
            return

        try:
            validated = self._validate_receipt(
                receipt,
                expected_direction=expected_direction,
                request=request,
            )
        except AgentError as exception:
            future.set_exception(exception)
            return
        future.set_result(validated)

    @staticmethod
    def _validate_receipt(
        receipt: ArtifactTransferReceipt,
        *,
        expected_direction: ArtifactTransferDirection | None = None,
        request: ArtifactImportRequest | ArtifactExportRequest | None = None,
    ) -> ArtifactTransferReceipt:
        if not isinstance(receipt, ArtifactTransferReceipt):
            raise AgentCodecError("workspace transfer receipt is invalid")
        if expected_direction is not None and receipt.direction is not expected_direction:
            raise AgentCodecError("workspace transfer receipt is invalid")
        if request is not None:
            if receipt.scope != request.scope or receipt.artifact_id != request.artifact_id:
                raise AgentCodecError("workspace transfer receipt is invalid")
            if (
                isinstance(request, ArtifactExportRequest)
                and receipt.version != request.expected_version
            ):
                raise AgentCodecError("workspace transfer receipt is invalid")
            if isinstance(request, ArtifactImportRequest) and receipt.version.value != (
                1 if request.expected_version is None else request.expected_version.value + 1
            ):
                raise AgentCodecError("workspace transfer receipt is invalid")
        return receipt

    @classmethod
    def _receipt_result(
        cls,
        future: asyncio.Future[ArtifactTransferReceipt],
    ) -> ArtifactTransferReceipt:
        try:
            return cls._validate_receipt(future.result())
        except asyncio.CancelledError:
            raise AgentServiceUnavailableError() from None

    @staticmethod
    def _require_request_context(
        request: object,
        request_type: type[object],
        context: SecurityContext,
    ) -> None:
        if not isinstance(request, request_type):
            raise TypeError(f"request must be {request_type.__name__}")
        if not isinstance(context, SecurityContext):
            raise TypeError("context must be SecurityContext")

    def _ensure_running(self) -> None:
        if not self.running:
            raise AgentServiceUnavailableError()
        self._require_service_open()

    def _require_service_open(self) -> None:
        try:
            closed = self._service.closed
        except Exception:
            raise AgentServiceUnavailableError() from None
        if not isinstance(closed, bool) or closed or _workspace_quarantined(self._service):
            raise AgentServiceUnavailableError()
