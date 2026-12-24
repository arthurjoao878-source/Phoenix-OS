"""Runtime-owned composition for optional durable agent recovery services."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from phoenix_os.agent.checkout_read_context import ReadContextStore
from phoenix_os.agent.durable_administration import (
    DurableAdministrationConfiguration,
    DurableMachineAdministrationGuard,
    DurableRunAdministration,
)
from phoenix_os.agent.durable_approval import DurableApprovalRevalidator
from phoenix_os.agent.durable_attempts import (
    DurableExecutionAttemptRecorder,
    StoreBackedDurableExecutionAttemptRecorder,
)
from phoenix_os.agent.durable_authorization import (
    DurableCancellationAuthorizer,
    DurableReconciliationAuthorizer,
    DurableResumeAuthorizer,
)
from phoenix_os.agent.durable_cancellation import (
    DurableCancellationCoordinator,
    StoreBackedDurableCancellationCoordinator,
)
from phoenix_os.agent.durable_cleanup_administration import DurableCleanupAdministration
from phoenix_os.agent.durable_compatibility import DurableCompatibilityValidator
from phoenix_os.agent.durable_contracts import (
    CheckpointProtector,
    DurableLease,
    DurableRunStore,
    RetentionPolicy,
)
from phoenix_os.agent.durable_lease import DurableLeaseManager
from phoenix_os.agent.durable_lease_keepalive import (
    StoreBackedDurableLeaseKeepaliveFactory,
)
from phoenix_os.agent.durable_live_binding import (
    StoreBackedDurableModelTurnBindingProvider,
    StoreBackedDurableToolInvocationBindingProvider,
)
from phoenix_os.agent.durable_live_model_turn import (
    DurableAgentModelTurnExecutionDriver,
)
from phoenix_os.agent.durable_live_tool import DurableAgentToolExecutionDriver
from phoenix_os.agent.durable_metadata import (
    DurableCheckpointHistoryValidator,
    DurableCheckpointMetadataProjector,
)
from phoenix_os.agent.durable_observer import (
    DurableRunObserver,
    NullDurableRunObserver,
)
from phoenix_os.agent.durable_payload import DurableProtectedPayloadStore
from phoenix_os.agent.durable_reconciliation import (
    StoreBackedDurableReconciliationDispositionApplier,
)
from phoenix_os.agent.durable_reconciliation_administration import (
    DurableReconciliationAdministration,
    DurableReconciliationStatusLookup,
)
from phoenix_os.agent.durable_recovery import (
    DurableRecoveryCoordinator,
    DurableRecoveryResumeGate,
    StartupDurableRecoveryCoordinator,
)
from phoenix_os.agent.durable_retention import DurableRetentionStore
from phoenix_os.agent.durable_retention_worker import (
    BoundedDurableRetentionWorker,
    DurableRetentionWorker,
    DurableRetentionWorkerConfiguration,
)
from phoenix_os.agent.durable_tool import DurableToolPreSubmitValidator
from phoenix_os.agent.durable_tool_execution import DurableToolResultMetadataProjectorFactory
from phoenix_os.agent.durable_worker import (
    BoundedDurableRecoveryWorker,
    DurableRecoveryWorker,
    DurableRecoveryWorkerConfiguration,
)
from phoenix_os.audit import AuditLedger
from phoenix_os.policy import SecurityContext
from phoenix_os.runtime import RuntimeContext
from phoenix_os.runtime.errors import ShutdownUnconfirmedError


def _utc_now() -> datetime:
    return datetime.now(UTC)


class DurableStorageLifecycle:
    """Own durable storage and lease shutdown as one Runtime lifecycle boundary."""

    def __init__(
        self,
        *,
        store: DurableRunStore,
        lease_manager: DurableLeaseManager,
    ) -> None:
        if not isinstance(store, DurableRunStore):
            raise TypeError("store must implement DurableRunStore")
        if not isinstance(lease_manager, DurableLeaseManager):
            raise TypeError("lease_manager must implement DurableLeaseManager")
        self._store = store
        self._lease_manager = lease_manager
        self._shutdown: asyncio.Task[None] | None = None

    async def start(self, context: RuntimeContext) -> None:
        if not isinstance(context, RuntimeContext):
            raise TypeError("context must be RuntimeContext")
        if self._store.closed:
            raise RuntimeError("durable store is closed")
        if self._lease_manager.closed:
            raise RuntimeError("durable lease manager is closed")

    async def stop(self, context: RuntimeContext) -> None:
        if not isinstance(context, RuntimeContext):
            raise TypeError("context must be RuntimeContext")
        await self.close()

    async def close(self) -> None:
        if self._shutdown is None:
            self._shutdown = asyncio.create_task(self._close_owned())
            self._shutdown.add_done_callback(_consume_shutdown)
        await asyncio.shield(self._shutdown)

    async def _close_owned(self) -> None:
        try:
            await self._store.close()
            await self._lease_manager.close()
        except (Exception, asyncio.CancelledError) as exception:
            raise ShutdownUnconfirmedError("durable storage shutdown not confirmed") from exception


def _consume_shutdown(task: asyncio.Task[None]) -> None:
    if not task.cancelled():
        task.exception()


class DurableRecoveryLifecycle:
    """Adapt the bounded durable recovery worker to Phoenix Runtime lifecycle hooks."""

    def __init__(self, worker: DurableRecoveryWorker) -> None:
        if not isinstance(worker, DurableRecoveryWorker):
            raise TypeError("worker must implement DurableRecoveryWorker")
        self._worker = worker

    async def start(self, context: RuntimeContext) -> None:
        if not isinstance(context, RuntimeContext):
            raise TypeError("context must be RuntimeContext")
        await self._worker.start()

    async def stop(self, context: RuntimeContext) -> None:
        if not isinstance(context, RuntimeContext):
            raise TypeError("context must be RuntimeContext")
        await self.close()

    async def close(self) -> None:
        """Close recovery admission without requiring a RuntimeContext."""

        await self._worker.close()


class DurableRetentionLifecycle:
    """Own cleanup administration admission above the bounded retention worker."""

    def __init__(
        self,
        worker: DurableRetentionWorker,
        *,
        cleanup_administration: DurableCleanupAdministration | None = None,
    ) -> None:
        if not isinstance(worker, DurableRetentionWorker):
            raise TypeError("worker must implement DurableRetentionWorker")
        if cleanup_administration is not None and not isinstance(
            cleanup_administration,
            DurableCleanupAdministration,
        ):
            raise TypeError("cleanup_administration must be DurableCleanupAdministration")
        self._worker = worker
        self._cleanup_administration = cleanup_administration

    async def start(self, context: RuntimeContext) -> None:
        if not isinstance(context, RuntimeContext):
            raise TypeError("context must be RuntimeContext")
        try:
            await self._worker.start()
        except (Exception, asyncio.CancelledError):
            if self._cleanup_administration is not None:
                try:
                    await self._cleanup_administration.close()
                except (Exception, asyncio.CancelledError):
                    pass
            raise

    async def stop(self, context: RuntimeContext) -> None:
        if not isinstance(context, RuntimeContext):
            raise TypeError("context must be RuntimeContext")
        await self.close()

    async def close(self) -> None:
        try:
            if self._cleanup_administration is not None:
                await self._cleanup_administration.close()
            await self._worker.close()
        except (Exception, asyncio.CancelledError) as exception:
            raise ShutdownUnconfirmedError(
                "durable retention shutdown not confirmed"
            ) from exception


@dataclass(frozen=True, slots=True)
class DurableAgentRuntimeStack:
    """Reviewed Runtime-owned durable services for one enabled agent."""

    store: DurableRunStore
    lease_manager: DurableLeaseManager
    compatibility_validator: DurableCompatibilityValidator
    recovery_coordinator: DurableRecoveryCoordinator
    recovery_worker: DurableRecoveryWorker
    storage_lifecycle: DurableStorageLifecycle
    recovery_lifecycle: DurableRecoveryLifecycle
    observer: DurableRunObserver
    administration: DurableRunAdministration
    cancellation: DurableCancellationCoordinator | None = None
    attempt_recorder: DurableExecutionAttemptRecorder | None = None
    metadata_projector: DurableCheckpointMetadataProjector | None = None
    history_validator: DurableCheckpointHistoryValidator | None = None
    reconciliation_administration: DurableReconciliationAdministration | None = None
    cleanup_administration: DurableCleanupAdministration | None = None
    protector: CheckpointProtector | None = None
    retention_policy: RetentionPolicy | None = None
    retention_worker: DurableRetentionWorker | None = None
    retention_lifecycle: DurableRetentionLifecycle | None = None

    def create_model_turn_execution_driver(
        self,
        *,
        lease: DurableLease,
        lease_renewal_interval: timedelta | None = None,
        clock: Callable[[], datetime] = _utc_now,
    ) -> DurableAgentModelTurnExecutionDriver:
        """Compose live durable model execution without taking lease ownership."""

        if not isinstance(lease, DurableLease):
            raise TypeError("lease must be DurableLease")

        recorder = self.attempt_recorder
        if recorder is None:
            raise RuntimeError("durable attempt recorder is unavailable")

        binding_provider = StoreBackedDurableModelTurnBindingProvider(
            store=self.store,
            lease_manager=self.lease_manager,
            lease=lease,
            metadata_projector=self.metadata_projector,
        )
        keepalive_factory = self._create_lease_keepalive_factory(
            lease=lease,
            lease_renewal_interval=lease_renewal_interval,
            clock=clock,
        )
        return DurableAgentModelTurnExecutionDriver(
            binding_provider=binding_provider,
            recorder=recorder,
            lease_keepalive_factory=keepalive_factory,
            clock=clock,
        )

    def create_tool_execution_driver(
        self,
        *,
        lease: DurableLease,
        lease_renewal_interval: timedelta | None = None,
        pre_submit_validator: DurableToolPreSubmitValidator | None = None,
        result_metadata_projector_factory: DurableToolResultMetadataProjectorFactory | None = None,
        read_context_utf8: bool = False,
        clock: Callable[[], datetime] = _utc_now,
    ) -> DurableAgentToolExecutionDriver:
        """Compose live durable tool execution without taking lease ownership."""
        if type(read_context_utf8) is not bool:
            raise TypeError("read_context_utf8 must be a boolean")

        if not isinstance(lease, DurableLease):
            raise TypeError("lease must be DurableLease")

        recorder = self.attempt_recorder
        if recorder is None:
            raise RuntimeError("durable attempt recorder is unavailable")

        binding_provider = StoreBackedDurableToolInvocationBindingProvider(
            store=self.store,
            lease_manager=self.lease_manager,
            lease=lease,
            metadata_projector=self.metadata_projector,
        )
        keepalive_factory = self._create_lease_keepalive_factory(
            lease=lease,
            lease_renewal_interval=lease_renewal_interval,
            clock=clock,
        )
        context_store = None
        if read_context_utf8:
            if (
                not isinstance(self.store, ReadContextStore)
                or self.store.lease_manager is not self.lease_manager
            ):
                raise ValueError("read context requires the exact store-owned lease manager")
            context_store = self.store
        return DurableAgentToolExecutionDriver(
            binding_provider=binding_provider,
            recorder=recorder,
            lease_keepalive_factory=keepalive_factory,
            pre_submit_validator=pre_submit_validator,
            result_metadata_projector_factory=result_metadata_projector_factory,
            read_context_store=context_store,
            clock=clock,
        )

    def _create_lease_keepalive_factory(
        self,
        *,
        lease: DurableLease,
        lease_renewal_interval: timedelta | None,
        clock: Callable[[], datetime],
    ) -> StoreBackedDurableLeaseKeepaliveFactory | None:
        if lease_renewal_interval is None:
            return None
        factory = StoreBackedDurableLeaseKeepaliveFactory(
            lease_manager=self.lease_manager,
            renewal_interval=lease_renewal_interval,
            clock=clock,
        )
        factory.require_compatible(lease)
        return factory

    async def close(self) -> None:
        """Do not close resources below an unconfirmed dependent shutdown."""
        try:
            if self.reconciliation_administration is not None:
                await self.reconciliation_administration.close()
            if self.retention_lifecycle is not None:
                await self.retention_lifecycle.close()
            await self.recovery_lifecycle.close()
            await self.storage_lifecycle.close()
        except (Exception, asyncio.CancelledError) as exception:
            raise ShutdownUnconfirmedError("durable stack shutdown not confirmed") from exception


def create_durable_agent_runtime_stack(
    *,
    store: DurableRunStore,
    lease_manager: DurableLeaseManager,
    compatibility_validator: DurableCompatibilityValidator,
    recovery_configuration: DurableRecoveryWorkerConfiguration | None = None,
    approval_revalidator: DurableApprovalRevalidator | None = None,
    metadata_projector: DurableCheckpointMetadataProjector | None = None,
    history_validator: DurableCheckpointHistoryValidator | None = None,
    resume_gate: DurableRecoveryResumeGate | None = None,
    resume_authorizer: DurableResumeAuthorizer | None = None,
    resume_context: SecurityContext | None = None,
    observer: DurableRunObserver | None = None,
    administration_configuration: DurableAdministrationConfiguration | None = None,
    machine_guard: DurableMachineAdministrationGuard | None = None,
    cancellation_authorizer: DurableCancellationAuthorizer | None = None,
    reconciliation_authorizer: DurableReconciliationAuthorizer | None = None,
    reconciliation_audit: AuditLedger | None = None,
    reconciliation_status_lookup: DurableReconciliationStatusLookup | None = None,
    protector: CheckpointProtector | None = None,
    retention_policy: RetentionPolicy | None = None,
    retention_configuration: DurableRetentionWorkerConfiguration | None = None,
    cleanup_audit: AuditLedger | None = None,
) -> DurableAgentRuntimeStack:
    """Compose bounded durable recovery without creating or scheduling agent work."""

    if not isinstance(store, DurableRunStore):
        raise TypeError("store must implement DurableRunStore")
    if not isinstance(lease_manager, DurableLeaseManager):
        raise TypeError("lease_manager must implement DurableLeaseManager")
    if not isinstance(compatibility_validator, DurableCompatibilityValidator):
        raise TypeError("compatibility_validator must implement DurableCompatibilityValidator")
    if approval_revalidator is not None and not isinstance(
        approval_revalidator,
        DurableApprovalRevalidator,
    ):
        raise TypeError("approval_revalidator must implement DurableApprovalRevalidator")
    if metadata_projector is not None and not isinstance(
        metadata_projector,
        DurableCheckpointMetadataProjector,
    ):
        raise TypeError("metadata_projector must implement DurableCheckpointMetadataProjector")
    if history_validator is not None and not isinstance(
        history_validator,
        DurableCheckpointHistoryValidator,
    ):
        raise TypeError("history_validator must implement DurableCheckpointHistoryValidator")
    if resume_gate is not None and not isinstance(
        resume_gate,
        DurableRecoveryResumeGate,
    ):
        raise TypeError("resume_gate must implement DurableRecoveryResumeGate")
    if resume_authorizer is not None and not isinstance(
        resume_authorizer,
        DurableResumeAuthorizer,
    ):
        raise TypeError("resume_authorizer must implement DurableResumeAuthorizer")
    if resume_context is not None and not isinstance(resume_context, SecurityContext):
        raise TypeError("resume_context must be SecurityContext")
    if (resume_authorizer is None) != (resume_context is None):
        raise ValueError("resume authorization requires authorizer and context")
    if observer is not None and not isinstance(observer, DurableRunObserver):
        raise TypeError("observer must implement DurableRunObserver")
    if administration_configuration is not None and not isinstance(
        administration_configuration,
        DurableAdministrationConfiguration,
    ):
        raise TypeError("administration_configuration must be DurableAdministrationConfiguration")
    if machine_guard is not None and not isinstance(
        machine_guard,
        DurableMachineAdministrationGuard,
    ):
        raise TypeError("machine_guard must implement DurableMachineAdministrationGuard")
    if cancellation_authorizer is not None and not isinstance(
        cancellation_authorizer,
        DurableCancellationAuthorizer,
    ):
        raise TypeError("cancellation_authorizer must implement DurableCancellationAuthorizer")
    if reconciliation_authorizer is not None and not isinstance(
        reconciliation_authorizer,
        DurableReconciliationAuthorizer,
    ):
        raise TypeError("reconciliation_authorizer must implement DurableReconciliationAuthorizer")
    if reconciliation_audit is not None and not isinstance(reconciliation_audit, AuditLedger):
        raise TypeError("reconciliation_audit must be AuditLedger")
    if reconciliation_status_lookup is not None and not isinstance(
        reconciliation_status_lookup,
        DurableReconciliationStatusLookup,
    ):
        raise TypeError(
            "reconciliation_status_lookup must implement DurableReconciliationStatusLookup"
        )
    if (reconciliation_authorizer is None) != (reconciliation_audit is None):
        raise ValueError("reconciliation administration requires authorizer and audit")
    if reconciliation_status_lookup is not None and reconciliation_authorizer is None:
        raise ValueError("reconciliation status lookup requires reconciliation administration")
    if protector is not None:
        if not isinstance(protector, CheckpointProtector):
            raise TypeError("protector must implement CheckpointProtector")
        if not isinstance(store, DurableProtectedPayloadStore):
            raise ValueError("checkpoint protector requires protected-payload store support")
    if recovery_configuration is not None and not isinstance(
        recovery_configuration,
        DurableRecoveryWorkerConfiguration,
    ):
        raise TypeError("recovery_configuration must be DurableRecoveryWorkerConfiguration")
    if retention_policy is not None and not isinstance(
        retention_policy,
        RetentionPolicy,
    ):
        raise TypeError("retention_policy must be RetentionPolicy")
    if retention_configuration is not None and not isinstance(
        retention_configuration,
        DurableRetentionWorkerConfiguration,
    ):
        raise TypeError("retention_configuration must be DurableRetentionWorkerConfiguration")
    if retention_configuration is not None and retention_policy is None:
        raise ValueError("retention_configuration requires retention_policy")
    if cleanup_audit is not None and not isinstance(cleanup_audit, AuditLedger):
        raise TypeError("cleanup_audit must be AuditLedger")
    if cleanup_audit is not None and retention_policy is None:
        raise ValueError("cleanup_audit requires retention_policy")
    if retention_policy is not None and not isinstance(
        store,
        DurableRetentionStore,
    ):
        raise TypeError("store must implement DurableRetentionStore when retention is enabled")

    bound_lease_manager = getattr(store, "lease_manager", None)
    if bound_lease_manager is not None and bound_lease_manager is not lease_manager:
        raise ValueError("lease_manager must match the durable store lease manager")
    if store.closed:
        raise ValueError("durable store must be open")
    if lease_manager.closed:
        raise ValueError("durable lease manager must be open")

    attempt_recorder = StoreBackedDurableExecutionAttemptRecorder(
        store=store,
        lease_manager=lease_manager,
        metadata_projector=metadata_projector,
    )

    coordinator = StartupDurableRecoveryCoordinator(
        store=store,
        lease_manager=lease_manager,
        compatibility_validator=compatibility_validator,
        approval_revalidator=approval_revalidator,
        attempt_recorder=attempt_recorder,
        metadata_projector=metadata_projector,
        history_validator=history_validator,
        resume_gate=resume_gate,
        resume_authorizer=resume_authorizer,
        resume_context=resume_context,
    )
    worker = BoundedDurableRecoveryWorker(
        store=store,
        coordinator=coordinator,
        configuration=recovery_configuration,
    )

    retention_worker: DurableRetentionWorker | None = None
    retention_lifecycle: DurableRetentionLifecycle | None = None
    cleanup_administration: DurableCleanupAdministration | None = None

    if retention_policy is not None:
        retention_store = store
        assert isinstance(retention_store, DurableRetentionStore)
        bounded_retention_worker = BoundedDurableRetentionWorker(
            store=retention_store,
            lease_manager=lease_manager,
            policy=retention_policy,
            configuration=retention_configuration,
        )
        retention_worker = bounded_retention_worker
        if cleanup_audit is not None:
            cleanup_administration = DurableCleanupAdministration(
                worker=bounded_retention_worker,
                audit=cleanup_audit,
            )
        retention_lifecycle = DurableRetentionLifecycle(
            retention_worker,
            cleanup_administration=cleanup_administration,
        )

    selected_observer = NullDurableRunObserver() if observer is None else observer
    cancellation: DurableCancellationCoordinator | None = None
    if cancellation_authorizer is not None:
        cancellation = StoreBackedDurableCancellationCoordinator(
            store=store,
            lease_manager=lease_manager,
            authorizer=cancellation_authorizer,
            metadata_projector=metadata_projector,
        )
    administration = DurableRunAdministration(
        store=store,
        lease_manager=lease_manager,
        compatibility_validator=compatibility_validator,
        configuration=administration_configuration,
        recovery_worker=worker,
        retention_worker=retention_worker,
        observer=selected_observer,
        machine_guard=machine_guard,
    )

    reconciliation_administration: DurableReconciliationAdministration | None = None
    if reconciliation_authorizer is not None and reconciliation_audit is not None:
        reconciliation_applier = StoreBackedDurableReconciliationDispositionApplier(
            store=store,
            authorizer=reconciliation_authorizer,
            metadata_projector=metadata_projector,
        )
        reconciliation_administration = DurableReconciliationAdministration(
            store=store,
            lease_manager=lease_manager,
            applier=reconciliation_applier,
            audit=reconciliation_audit,
            status_lookup=reconciliation_status_lookup,
            observer=selected_observer,
        )

    return DurableAgentRuntimeStack(
        store=store,
        lease_manager=lease_manager,
        compatibility_validator=compatibility_validator,
        recovery_coordinator=coordinator,
        recovery_worker=worker,
        storage_lifecycle=DurableStorageLifecycle(
            store=store,
            lease_manager=lease_manager,
        ),
        recovery_lifecycle=DurableRecoveryLifecycle(worker),
        observer=selected_observer,
        administration=administration,
        cancellation=cancellation,
        attempt_recorder=attempt_recorder,
        metadata_projector=metadata_projector,
        history_validator=history_validator,
        reconciliation_administration=reconciliation_administration,
        cleanup_administration=cleanup_administration,
        protector=protector,
        retention_policy=retention_policy,
        retention_worker=retention_worker,
        retention_lifecycle=retention_lifecycle,
    )
