"""Authorized service boundary for secure Phoenix workspace operations."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime

from phoenix_os._core_operation_drain import CoreAdmissionSealedError, CoreOperationDrain
from phoenix_os.agent.errors import (
    AgentCodecError,
    AgentLimitExceededError,
    AgentServiceUnavailableError,
    AgentStateConflictError,
)
from phoenix_os.agent.tools import (
    ToolFinalAdmissionContext,
    ToolFinalAdmissionGrant,
    ToolFinalAdmissionValidator,
)
from phoenix_os.agent.workspace_authorization import WorkspaceAuthorizer
from phoenix_os.agent.workspace_contracts import (
    ArtifactDeleteRequest,
    ArtifactDigest,
    ArtifactExportRequest,
    ArtifactId,
    ArtifactImportRequest,
    ArtifactListRequest,
    ArtifactListResult,
    ArtifactLogicalPath,
    ArtifactMediaType,
    ArtifactOriginKind,
    ArtifactProvenance,
    ArtifactReadRequest,
    ArtifactReadResult,
    ArtifactRecord,
    ArtifactStatus,
    ArtifactTransferDirection,
    ArtifactTransferReceipt,
    ArtifactWriteRequest,
    WorkspaceExportPayload,
    WorkspaceExportResult,
    WorkspaceImportResult,
    WorkspaceLimits,
    WorkspaceScope,
    WorkspaceStore,
    WorkspaceTransferAdapterId,
    WorkspaceTransferReference,
    _workspace_quarantined,
    artifact_content_digest,
)
from phoenix_os.agent.workspace_observer import (
    AgentWorkspaceObserver,
    AgentWorkspaceOperation,
    AgentWorkspaceOperationObservation,
    AgentWorkspaceOperationOutcome,
    NullAgentWorkspaceObserver,
    workspace_observation_failure,
)
from phoenix_os.agent.workspace_transfer import WorkspaceTransferAdapter
from phoenix_os.policy import SecurityContext
from phoenix_os.runtime.errors import ShutdownUnconfirmedError

type Clock = Callable[[], datetime]


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _require_aware(value: datetime, *, label: str) -> None:
    if not isinstance(value, datetime):
        raise TypeError(f"{label} must be a datetime")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{label} must be timezone-aware")


class AgentWorkspaceService:
    """Authorize every workspace operation before touching data dependencies."""

    def __init__(
        self,
        *,
        store: WorkspaceStore,
        authorizer: WorkspaceAuthorizer,
        transfer_adapter: WorkspaceTransferAdapter | None = None,
        limits: WorkspaceLimits | None = None,
        observer: AgentWorkspaceObserver | None = None,
        clock: Clock = _utc_now,
    ) -> None:
        if not isinstance(store, WorkspaceStore):
            raise TypeError("store must implement WorkspaceStore")
        if not isinstance(authorizer, WorkspaceAuthorizer):
            raise TypeError("authorizer must implement WorkspaceAuthorizer")
        if transfer_adapter is not None and not isinstance(
            transfer_adapter, WorkspaceTransferAdapter
        ):
            raise TypeError("transfer_adapter must implement WorkspaceTransferAdapter")
        if limits is not None and not isinstance(limits, WorkspaceLimits):
            raise TypeError("limits must be WorkspaceLimits or None")
        resolved_observer = NullAgentWorkspaceObserver() if observer is None else observer
        if not isinstance(resolved_observer, AgentWorkspaceObserver):
            raise TypeError("observer must implement AgentWorkspaceObserver")
        configured_limits = store.limits if limits is None else limits
        if not isinstance(configured_limits, WorkspaceLimits):
            raise TypeError("store limits must be WorkspaceLimits")
        if configured_limits != store.limits:
            raise ValueError("service limits must match authoritative store limits")
        if not callable(clock):
            raise TypeError("clock must be callable")
        self._store = store
        self._authorizer = authorizer
        self._transfer_adapter = transfer_adapter
        self._limits = configured_limits
        self._observer = resolved_observer
        self._clock = clock
        self._closed = False
        self._operations = CoreOperationDrain()
        self._close_lock = asyncio.Lock()

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def limits(self) -> WorkspaceLimits:
        return self._limits

    async def list(
        self,
        request: ArtifactListRequest,
        context: SecurityContext,
        *,
        final_admission: ToolFinalAdmissionValidator | None = None,
    ) -> ArtifactListResult:
        self._require_request_context(request, ArtifactListRequest, context)
        with self._operation():
            self._ensure_open()
            started = time.perf_counter()
            try:
                await self._authorizer.authorize_list(request, context)
                result = await self._store.list(request)
                self._require_exact_list_result(result, request)
                await _run_final_admission(
                    final_admission,
                    source_provenance_attributes=tuple(
                        _workspace_provenance_attributes(record) for record in result.artifacts
                    ),
                )
                self._require_not_quarantined()
                now = self._now()
                for record in result.artifacts:
                    self._require_temporal_record(record, require_live=True, now=now)
            except BaseException as exception:
                self._observe_failure(
                    operation=AgentWorkspaceOperation.LIST,
                    scope=request.scope,
                    artifact_id=None,
                    context=context,
                    exception=exception,
                    started=started,
                )
                raise
            self._observe_list_result(
                request=request,
                result=result,
                context=context,
                started=started,
            )
            return result

    async def read(
        self,
        request: ArtifactReadRequest,
        context: SecurityContext,
        *,
        final_admission: ToolFinalAdmissionValidator | None = None,
    ) -> ArtifactReadResult | None:
        self._require_request_context(request, ArtifactReadRequest, context)
        with self._operation():
            self._ensure_open()
            started = time.perf_counter()
            try:
                await self._authorizer.authorize_read(request, context)
                initial = await self._store.read(request)
                if initial is None:
                    await _run_final_admission(final_admission)
                    result = None
                else:
                    self._require_exact_read_result(initial, request)
                    bound_request = replace(
                        request,
                        expected_version=initial.record.version,
                        created_at=self._now(),
                    )
                    await self._authorizer.authorize_read(bound_request, context)
                    admitted = await self._store.read(bound_request)
                    if admitted is None or admitted != initial:
                        raise AgentStateConflictError()
                    self._require_exact_read_result(admitted, bound_request)
                    await _run_final_admission(
                        final_admission,
                        source_provenance_attributes=(
                            _workspace_provenance_attributes(admitted.record),
                        ),
                    )
                    self._require_temporal_record(admitted.record, require_live=True)
                    result = admitted
                self._require_not_quarantined()
            except BaseException as exception:
                self._observe_failure(
                    operation=AgentWorkspaceOperation.READ,
                    scope=request.scope,
                    artifact_id=request.artifact_id,
                    context=context,
                    exception=exception,
                    started=started,
                )
                raise
            self._observe_read_result(
                request=request,
                result=result,
                context=context,
                started=started,
            )
            return result

    async def write(
        self,
        request: ArtifactWriteRequest,
        context: SecurityContext,
        *,
        final_admission: ToolFinalAdmissionValidator | None = None,
    ) -> ArtifactRecord:
        self._require_request_context(request, ArtifactWriteRequest, context)
        with self._operation():
            self._ensure_open()
            started = time.perf_counter()
            try:
                await self._authorizer.authorize_write(request, context)
                self._ensure_open()
                grant = await _run_final_admission(
                    final_admission,
                    mutation_bytes=len(request.content),
                )
                admitted_request = _workspace_request_with_grant(request, grant)
                record = await self._store.write(admitted_request)
                self._require_exact_written_record(record, admitted_request)
            except BaseException as exception:
                self._observe_failure(
                    operation=AgentWorkspaceOperation.WRITE,
                    scope=request.scope,
                    artifact_id=request.artifact_id,
                    context=context,
                    exception=exception,
                    started=started,
                    byte_count=len(request.content),
                )
                raise
            self._observe_record(
                operation=AgentWorkspaceOperation.WRITE,
                record=record,
                context=context,
                started=started,
            )
            return record

    async def delete(
        self,
        request: ArtifactDeleteRequest,
        context: SecurityContext,
        *,
        final_admission: ToolFinalAdmissionValidator | None = None,
    ) -> None:
        self._require_request_context(request, ArtifactDeleteRequest, context)
        with self._operation():
            self._ensure_open()
            started = time.perf_counter()
            try:
                await self._authorizer.authorize_delete(request, context)
                self._ensure_open()
                await _run_final_admission(final_admission)
                await self._store.delete(request)
            except BaseException as exception:
                self._observe_failure(
                    operation=AgentWorkspaceOperation.DELETE,
                    scope=request.scope,
                    artifact_id=request.artifact_id,
                    context=context,
                    exception=exception,
                    started=started,
                )
                raise
            self._observe(
                AgentWorkspaceOperationObservation(
                    operation=AgentWorkspaceOperation.DELETE,
                    outcome=AgentWorkspaceOperationOutcome.SUCCEEDED,
                    namespace=request.scope.namespace,
                    scope=request.scope,
                    artifact_id=request.artifact_id,
                    duration_ms=_duration_ms(started),
                ),
                context,
            )

    async def import_artifact(
        self,
        request: ArtifactImportRequest,
        context: SecurityContext,
        *,
        final_admission: ToolFinalAdmissionValidator | None = None,
    ) -> ArtifactTransferReceipt:
        self._require_request_context(request, ArtifactImportRequest, context)
        with self._operation():
            self._ensure_open()
            self._require_not_future(request.created_at)
            started = time.perf_counter()
            try:
                # Import is its own authority. The source cannot be touched before the
                # first exact policy decision and this path intentionally bypasses write().
                await self._authorizer.authorize_import(request, context)
                self._ensure_open()
                await _run_final_admission(final_admission)
                self._require_not_quarantined()
                adapter, adapter_id = self._require_transfer_adapter()
                imported = await self._call_import_adapter(
                    adapter,
                    request.source_reference,
                    max_bytes=self._limits.max_artifact_bytes,
                )
                validated = self._validated_import_result(imported)

                mutation_time = self._now()
                admission_request = replace(request, created_at=mutation_time)
                await self._authorizer.authorize_import(admission_request, context)
                # Runtime shutdown may close this boundary while a cancellation-suppressing
                # source adapter is still returning. Never begin an authoritative mutation
                # after the service has been closed.
                self._ensure_open()
                grant = await _run_final_admission(
                    final_admission,
                    mutation_bytes=len(validated.content),
                )
                write_request = ArtifactWriteRequest(
                    scope=request.scope,
                    artifact_id=request.artifact_id,
                    logical_path=validated.logical_path,
                    content=validated.content,
                    media_type=validated.media_type,
                    metadata=validated.metadata,
                    provenance=ArtifactProvenance(
                        origin=ArtifactOriginKind.IMPORT,
                        content_digest=validated.content_digest,
                        created_at=mutation_time,
                        source_version=validated.source_version,
                        attributes={"transfer_adapter_id": adapter_id.value},
                    ),
                    expected_version=request.expected_version,
                    created_at=mutation_time,
                )
                write_request = _workspace_request_with_grant(
                    write_request,
                    grant,
                )
                record = await self._store.write(write_request)
                self._require_exact_written_record(record, write_request)
                receipt = ArtifactTransferReceipt(
                    direction=ArtifactTransferDirection.IMPORT,
                    scope=record.scope,
                    artifact_id=record.artifact_id,
                    version=record.version,
                    content_digest=record.content_digest,
                    byte_length=record.byte_length,
                    adapter_id=adapter_id,
                    completed_at=record.updated_at,
                    transfer_reference=validated.transfer_reference,
                )
            except BaseException as exception:
                self._observe_failure(
                    operation=AgentWorkspaceOperation.IMPORT,
                    scope=request.scope,
                    artifact_id=request.artifact_id,
                    context=context,
                    exception=exception,
                    started=started,
                    transfer_direction=ArtifactTransferDirection.IMPORT,
                )
                raise

            # WorkspaceStore.write owns the authoritative cancellation boundary. Observer
            # admission is synchronous and non-blocking, so no await follows commit.
            self._observe_receipt(
                operation=AgentWorkspaceOperation.IMPORT,
                receipt=receipt,
                context=context,
                started=started,
            )
            return receipt

    async def export_artifact(
        self,
        request: ArtifactExportRequest,
        context: SecurityContext,
        *,
        final_admission: ToolFinalAdmissionValidator | None = None,
    ) -> ArtifactTransferReceipt:
        self._require_request_context(request, ArtifactExportRequest, context)
        with self._operation():
            self._ensure_open()
            self._require_not_future(request.created_at)
            started = time.perf_counter()
            try:
                # Export authority permits this one transfer but never exposes read() as
                # a public capability. Denial occurs before the store or adapter is used.
                await self._authorizer.authorize_export(request, context)
                adapter, adapter_id = self._require_transfer_adapter()
                loaded = await self._store.read(
                    ArtifactReadRequest(
                        scope=request.scope,
                        artifact_id=request.artifact_id,
                        expected_version=request.expected_version,
                        created_at=request.created_at,
                    )
                )
                if loaded is None:
                    raise AgentStateConflictError()
                initial_record, initial_content = self._require_exact_read_result(loaded, request)
                if initial_record.version != request.expected_version:
                    raise AgentStateConflictError()

                side_effect_time = self._now()
                admission_request = replace(request, created_at=side_effect_time)
                await self._authorizer.authorize_export(admission_request, context)
                admission_time = self._now()
                admitted = await self._store.read(
                    ArtifactReadRequest(
                        scope=request.scope,
                        artifact_id=request.artifact_id,
                        expected_version=admission_request.expected_version,
                        created_at=admission_time,
                    )
                )
                if admitted is None:
                    raise AgentStateConflictError()
                record, content = self._require_exact_read_result(admitted, request)
                if record.version != request.expected_version:
                    raise AgentStateConflictError()
                if record != initial_record or content != initial_content:
                    raise AgentStateConflictError()

                # This second authoritative read is the export admission point. It occurs
                # after fresh authorization and no await separates its result from entry
                # into the adapter. No StateStore transaction spans provider I/O.
                # The second authoritative read is complete. Re-check the service
                # boundary immediately before admitting the external export side effect so
                # Runtime shutdown cannot start a new transfer after admission closes.
                self._ensure_open()
                await _run_final_admission(
                    final_admission,
                    source_provenance_attributes=(_workspace_provenance_attributes(record),),
                    source_record_version=record.version.value,
                    source_content_digest=str(record.content_digest),
                )
                self._require_not_quarantined()
                self._require_temporal_record(record, require_live=True)
                assert record.logical_path is not None
                assert record.media_type is not None
                exported = await self._call_export_adapter(
                    adapter,
                    WorkspaceExportPayload(
                        scope=record.scope,
                        artifact_id=record.artifact_id,
                        version=record.version,
                        logical_path=record.logical_path,
                        media_type=record.media_type,
                        content_digest=record.content_digest,
                        content=content,
                        destination_reference=admission_request.destination_reference,
                    ),
                )
                # A malformed post-side-effect result is a server-owned adapter contract
                # failure. Fail closed and never retry it automatically in this service.
                transfer_reference = self._validated_export_result(exported)
                receipt = ArtifactTransferReceipt(
                    direction=ArtifactTransferDirection.EXPORT,
                    scope=record.scope,
                    artifact_id=record.artifact_id,
                    version=record.version,
                    content_digest=record.content_digest,
                    byte_length=record.byte_length,
                    adapter_id=adapter_id,
                    completed_at=self._now(),
                    transfer_reference=transfer_reference,
                )
            except BaseException as exception:
                self._observe_failure(
                    operation=AgentWorkspaceOperation.EXPORT,
                    scope=request.scope,
                    artifact_id=request.artifact_id,
                    context=context,
                    exception=exception,
                    started=started,
                    transfer_direction=ArtifactTransferDirection.EXPORT,
                )
                raise

            # A compliant adapter has already returned post-commit completion evidence.
            # Observer admission is synchronous and non-blocking, preserving the no-await
            # post-side-effect rule.
            self._observe_receipt(
                operation=AgentWorkspaceOperation.EXPORT,
                receipt=receipt,
                context=context,
                started=started,
            )
            return receipt

    @contextmanager
    def _operation(self) -> Iterator[None]:
        try:
            task = self._operations.begin(event=False)
        except CoreAdmissionSealedError:
            raise AgentServiceUnavailableError() from None
        try:
            yield
        finally:
            self._operations.finish(task)

    def request_drain(self) -> None:
        if self._operations.has_active_lineage():
            raise ShutdownUnconfirmedError("cannot close workspace service from owned operation")
        self._operations.seal()

    async def close(self) -> None:
        """Close only this boundary; dependency ownership remains server-side."""
        self.request_drain()
        async with self._close_lock:
            if self._closed:
                return
            await self._operations.seal_and_drain()
            self._closed = True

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
        scope: WorkspaceScope,
        artifact_id: ArtifactId | None,
        context: SecurityContext,
        exception: BaseException,
        started: float,
        byte_count: int | None = None,
        transfer_direction: ArtifactTransferDirection | None = None,
    ) -> None:
        outcome, reason_code = workspace_observation_failure(exception)
        self._observe(
            AgentWorkspaceOperationObservation(
                operation=operation,
                outcome=outcome,
                namespace=scope.namespace,
                scope=scope,
                artifact_id=artifact_id,
                byte_count=byte_count,
                transfer_direction=transfer_direction,
                duration_ms=_duration_ms(started),
                reason_code=reason_code,
            ),
            context,
        )

    def _observe_list_result(
        self,
        *,
        request: ArtifactListRequest,
        result: ArtifactListResult,
        context: SecurityContext,
        started: float,
    ) -> None:
        try:
            observation = AgentWorkspaceOperationObservation(
                operation=AgentWorkspaceOperation.LIST,
                outcome=AgentWorkspaceOperationOutcome.SUCCEEDED,
                namespace=request.scope.namespace,
                scope=request.scope,
                item_count=len(result.artifacts),
                truncated=result.truncated,
                duration_ms=_duration_ms(started),
            )
        except Exception:
            return
        self._observe(observation, context)

    def _observe_read_result(
        self,
        *,
        request: ArtifactReadRequest,
        result: ArtifactReadResult | None,
        context: SecurityContext,
        started: float,
    ) -> None:
        try:
            if result is None:
                observation = AgentWorkspaceOperationObservation(
                    operation=AgentWorkspaceOperation.READ,
                    outcome=AgentWorkspaceOperationOutcome.SUCCEEDED,
                    namespace=request.scope.namespace,
                    scope=request.scope,
                    artifact_id=request.artifact_id,
                    item_count=0,
                    duration_ms=_duration_ms(started),
                )
            else:
                record = result.record
                observation = AgentWorkspaceOperationObservation(
                    operation=AgentWorkspaceOperation.READ,
                    outcome=AgentWorkspaceOperationOutcome.SUCCEEDED,
                    namespace=record.scope.namespace,
                    scope=record.scope,
                    artifact_id=record.artifact_id,
                    version=record.version,
                    byte_count=record.byte_length,
                    status=record.status,
                    expires_at=record.expires_at,
                    item_count=1,
                    duration_ms=_duration_ms(started),
                )
        except Exception:
            return
        self._observe(observation, context)

    def _observe_record(
        self,
        *,
        operation: AgentWorkspaceOperation,
        record: ArtifactRecord,
        context: SecurityContext,
        started: float,
    ) -> None:
        try:
            observation = AgentWorkspaceOperationObservation(
                operation=operation,
                outcome=AgentWorkspaceOperationOutcome.SUCCEEDED,
                namespace=record.scope.namespace,
                scope=record.scope,
                artifact_id=record.artifact_id,
                version=record.version,
                byte_count=record.byte_length,
                status=record.status,
                expires_at=record.expires_at,
                duration_ms=_duration_ms(started),
            )
        except Exception:
            return
        self._observe(observation, context)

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

    def _require_not_future(self, created_at: datetime) -> None:
        if created_at > self._now():
            raise AgentStateConflictError()

    def _now(self) -> datetime:
        value = self._clock()
        _require_aware(value, label="clock result")
        return value

    @property
    def quarantined(self) -> bool:
        return _workspace_quarantined(self._store)

    def _require_not_quarantined(self) -> None:
        if self.quarantined:
            raise AgentServiceUnavailableError()

    def _ensure_open(self) -> None:
        if self._closed:
            raise AgentServiceUnavailableError()
        self._require_not_quarantined()

    def _require_transfer_adapter(
        self,
    ) -> tuple[WorkspaceTransferAdapter, WorkspaceTransferAdapterId]:
        adapter = self._transfer_adapter
        if adapter is None:
            raise AgentServiceUnavailableError()
        try:
            closed = adapter.closed
        except Exception:
            raise AgentServiceUnavailableError() from None
        if not isinstance(closed, bool):
            raise AgentCodecError("workspace transfer adapter is invalid")
        if closed:
            raise AgentServiceUnavailableError()
        try:
            configured_id = adapter.adapter_id
        except Exception:
            raise AgentServiceUnavailableError() from None
        try:
            if not isinstance(configured_id, WorkspaceTransferAdapterId):
                raise TypeError
            adapter_id = WorkspaceTransferAdapterId(configured_id.value)
        except Exception:
            raise AgentCodecError("workspace transfer adapter is invalid") from None
        return adapter, adapter_id

    @staticmethod
    async def _call_import_adapter(
        adapter: WorkspaceTransferAdapter,
        source_reference: WorkspaceTransferReference,
        *,
        max_bytes: int,
    ) -> WorkspaceImportResult:
        try:
            return await adapter.import_artifact(
                source_reference,
                max_bytes=max_bytes,
            )
        except asyncio.CancelledError:
            raise
        except Exception:
            raise AgentServiceUnavailableError() from None

    @staticmethod
    async def _call_export_adapter(
        adapter: WorkspaceTransferAdapter,
        payload: WorkspaceExportPayload,
    ) -> WorkspaceExportResult:
        try:
            return await adapter.export_artifact(payload)
        except asyncio.CancelledError:
            raise
        except Exception:
            raise AgentServiceUnavailableError() from None

    def _validated_import_result(
        self,
        result: WorkspaceImportResult,
    ) -> _ValidatedImport:
        if not isinstance(result, WorkspaceImportResult):
            raise AgentCodecError("workspace import result is invalid")

        # Copy every provider-controlled property into exact Phoenix-owned base
        # values before interpreting it. Even an AgentCodecError raised by a
        # malicious getter is untrusted here and must be replaced, not preserved.
        try:
            external_digest = result.external_digest
            source_version = result.source_version
            revalidated = WorkspaceImportResult(
                content=bytes(result.content),
                logical_path=str(result.logical_path),
                media_type=str(result.media_type),
                metadata=dict(result.metadata),
                external_digest=(None if external_digest is None else str(external_digest)),
                source_version=(None if source_version is None else str(source_version)),
                transfer_reference=_copy_transfer_reference(result.transfer_reference),
            )
        except Exception:
            raise AgentCodecError("workspace import result is invalid") from None

        # From this point onward all data belongs to exact Phoenix contracts. A
        # valid but divergent external digest gets its distinct safe error only
        # after the untrusted boundary has been crossed.
        try:
            content = bytes(revalidated.content)
            digest = artifact_content_digest(content)
            claimed_digest = (
                None
                if revalidated.external_digest is None
                else ArtifactDigest(revalidated.external_digest)
            )
            logical_path = ArtifactLogicalPath(revalidated.logical_path)
            media_type = ArtifactMediaType(revalidated.media_type)
            metadata = dict(revalidated.metadata)
            source_version = revalidated.source_version
            transfer_reference = _copy_transfer_reference(revalidated.transfer_reference)
        except Exception:
            raise AgentCodecError("workspace import result is invalid") from None
        if claimed_digest is not None and claimed_digest != digest:
            raise AgentCodecError("workspace import digest is invalid")
        if len(content) > self._limits.max_artifact_bytes:
            raise AgentLimitExceededError()
        if (
            len(logical_path.value.encode("utf-8")) > self._limits.max_logical_path_bytes
            or len(logical_path.segments) > self._limits.max_logical_path_segments
        ):
            raise AgentLimitExceededError()
        return _ValidatedImport(
            content=content,
            logical_path=logical_path,
            media_type=media_type,
            metadata=metadata,
            content_digest=digest,
            source_version=source_version,
            transfer_reference=transfer_reference,
        )

    @staticmethod
    def _validated_export_result(
        result: WorkspaceExportResult,
    ) -> WorkspaceTransferReference | None:
        if not isinstance(result, WorkspaceExportResult):
            raise AgentCodecError("workspace export result is invalid")
        try:
            revalidated = WorkspaceExportResult(transfer_reference=result.transfer_reference)
            return _copy_transfer_reference(revalidated.transfer_reference)
        except Exception:
            raise AgentCodecError("workspace export result is invalid") from None

    def _require_exact_written_record(
        self,
        record: ArtifactRecord,
        request: ArtifactWriteRequest,
    ) -> None:
        if (
            not isinstance(record, ArtifactRecord)
            or record.status is not ArtifactStatus.ACTIVE
            or record.scope != request.scope
            or record.artifact_id != request.artifact_id
            or record.logical_path != request.logical_path
            or record.media_type != request.media_type
            or record.metadata != request.metadata
            or record.provenance != request.provenance
            or record.version.value
            != (1 if request.expected_version is None else request.expected_version.value + 1)
            or record.content_digest != request.provenance.content_digest
            or record.byte_length != len(request.content)
        ):
            raise AgentCodecError("workspace authoritative result is invalid")
        self._require_temporal_record(record, require_live=False)

    def _require_temporal_record(
        self, record: ArtifactRecord, *, require_live: bool, now: datetime | None = None
    ) -> None:
        observed_at = self._now() if now is None else now
        if (
            record.updated_at > observed_at
            or record.expires_at - record.updated_at > self._limits.retention.artifact_ttl
            or (require_live and record.expires_at <= observed_at)
        ):
            raise AgentCodecError("workspace authoritative result is invalid")

    def _require_exact_list_result(
        self, result: ArtifactListResult, request: ArtifactListRequest
    ) -> None:
        if (
            not isinstance(result, ArtifactListResult)
            or result.scope != request.scope
            or len(result.artifacts) > min(request.max_results, self._limits.max_list_results)
        ):
            raise AgentCodecError("workspace authoritative result is invalid")
        now = self._now()
        for record in result.artifacts:
            self._require_temporal_record(record, require_live=True, now=now)
            if (
                record.scope != request.scope
                or record.status is not ArtifactStatus.ACTIVE
                or record.logical_path is None
                or record.byte_length > self._limits.max_artifact_bytes
                or (
                    request.prefix is not None
                    and record.logical_path.value != request.prefix.value
                    and not record.logical_path.value.startswith(f"{request.prefix.value}/")
                )
            ):
                raise AgentCodecError("workspace authoritative result is invalid")

    def _require_exact_read_result(
        self,
        result: ArtifactReadResult,
        request: ArtifactReadRequest | ArtifactExportRequest,
    ) -> tuple[ArtifactRecord, bytes]:
        if not isinstance(result, ArtifactReadResult):
            raise AgentCodecError("workspace authoritative result is invalid")
        record = result.record
        content = result.content
        if (
            record.status is not ArtifactStatus.ACTIVE
            or record.scope != request.scope
            or record.artifact_id != request.artifact_id
            or (
                isinstance(request, ArtifactReadRequest)
                and request.expected_version is not None
                and record.version != request.expected_version
            )
            or record.byte_length != len(content)
            or record.byte_length > self._limits.max_artifact_bytes
            or artifact_content_digest(content) != record.content_digest
        ):
            raise AgentCodecError("workspace authoritative result is invalid")
        self._require_temporal_record(record, require_live=True)
        return record, content


async def _run_final_admission(
    final_admission: ToolFinalAdmissionValidator | None,
    *,
    mutation_bytes: int = 0,
    source_provenance_attributes: tuple[Mapping[str, str], ...] = (),
    source_record_version: int | None = None,
    source_content_digest: str | None = None,
) -> ToolFinalAdmissionGrant | None:
    if final_admission is None:
        return None
    if (
        mutation_bytes
        or source_provenance_attributes
        or source_record_version is not None
        or source_content_digest is not None
    ):
        grant = await final_admission(
            ToolFinalAdmissionContext(
                mutation_bytes=mutation_bytes,
                source_provenance_attributes=source_provenance_attributes,
                source_record_version=source_record_version,
                source_content_digest=source_content_digest,
            )
        )
    else:
        grant = await final_admission()
    if grant is not None and not isinstance(grant, ToolFinalAdmissionGrant):
        raise TypeError("final admission must return ToolFinalAdmissionGrant or None")
    return grant


def _workspace_provenance_attributes(
    record: ArtifactRecord,
) -> Mapping[str, str]:
    if (
        not isinstance(record, ArtifactRecord)
        or record.status is not ArtifactStatus.ACTIVE
        or record.provenance is None
    ):
        raise AgentCodecError("workspace artifact provenance is unavailable")
    return record.provenance.attributes


def _workspace_request_with_grant(
    request: ArtifactWriteRequest,
    grant: ToolFinalAdmissionGrant | None,
) -> ArtifactWriteRequest:
    if grant is None:
        return request
    if not grant.provenance_attributes:
        return request

    attributes = dict(request.provenance.attributes)
    if set(attributes).intersection(grant.provenance_attributes):
        raise AgentCodecError("final admission provenance attributes collide")
    attributes.update(grant.provenance_attributes)
    try:
        provenance = replace(request.provenance, attributes=attributes)
        return replace(request, provenance=provenance)
    except (TypeError, ValueError) as exception:
        raise AgentCodecError("final admission provenance attributes are invalid") from exception


def _duration_ms(started: float) -> int:
    return max(0, round((time.perf_counter() - started) * 1_000))


@dataclass(frozen=True, slots=True)
class _ValidatedImport:
    content: bytes
    logical_path: ArtifactLogicalPath
    media_type: ArtifactMediaType
    metadata: Mapping[str, str]
    content_digest: ArtifactDigest
    source_version: str | None
    transfer_reference: WorkspaceTransferReference | None


def _copy_transfer_reference(
    value: WorkspaceTransferReference | None,
) -> WorkspaceTransferReference | None:
    if value is None:
        return None
    if not isinstance(value, WorkspaceTransferReference):
        raise TypeError
    return WorkspaceTransferReference(value.value)
