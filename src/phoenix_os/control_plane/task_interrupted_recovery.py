"""Authenticated local classification of one interrupted model call, launch, or close request.

This is not a reconciliation decision and never authorizes external work.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime

from phoenix_os.agent.contracts import AgentRunId
from phoenix_os.agent.durable_authorization import (
    AGENT_RECONCILE_ACTION,
    durable_reconciliation_resource,
)
from phoenix_os.agent.durable_contracts import (
    CheckpointEnvelope,
    DurableRunStatus,
    ExecutionAttemptKind,
    ExecutionAttemptStatus,
    IndeterminateReason,
    RecoveryDisposition,
)
from phoenix_os.agent.durable_recovery import DurableSameLeaseIndeterminateRecoveryCoordinator
from phoenix_os.agent.errors import AgentAuthorizationRejectedError, AgentStateConflictError
from phoenix_os.authority import AuthorityFreshnessRejectedError, AuthorityFreshnessValidator
from phoenix_os.control_plane.task_runtime_bridge import TaskExecutionAuthority
from phoenix_os.control_plane.task_runtime_composition import (
    ServerOwnedDurableIntegratedTaskRuntime,
)
from phoenix_os.host_automation.launch_record import unconfirmed_close, unconfirmed_launch
from phoenix_os.integrated_agent.durable_projection import decode_integrated_durable_projection
from phoenix_os.integrated_agent.durable_run import integrated_durable_run_id
from phoenix_os.policy import (
    PhoenixPolicyError,
    PolicyEffect,
    PolicyRequest,
    PolicyRule,
    PrincipalType,
)


async def mark_interrupted_model(
    *,
    owner: ServerOwnedDurableIntegratedTaskRuntime,
    authority: TaskExecutionAuthority,
    freshness: AuthorityFreshnessValidator,
    run_id: AgentRunId,
    expected_version: int,
    lease_owner_id: str,
    clock: Callable[[], datetime],
) -> CheckpointEnvelope:
    """Mark an exact STARTED call unknown; never resume, repeat, or reconcile it.

    It is a call to the model, the launch of a program, or a request to close a window.
    """
    if type(expected_version) is not int or not 1 <= expected_version <= 2**63 - 1:
        raise AgentStateConflictError()
    context = authority.context
    if (
        context.principal_type is not PrincipalType.USER
        or AGENT_RECONCILE_ACTION not in context.permissions
        or context.session_id is None
        or not isinstance(freshness, AuthorityFreshnessValidator)
    ):
        raise AgentAuthorizationRejectedError()

    async def require_fresh() -> None:
        try:
            await freshness.validate(context)
        except AuthorityFreshnessRejectedError as exc:
            raise AgentAuthorizationRejectedError() from exc

    await require_fresh()
    stack = owner.durable_stack
    manager = stack.lease_manager
    durable_id = integrated_durable_run_id(run_id)
    # Acquire only an absent/expired lease. Never release or replace an active owner.
    lease = await manager.acquire(durable_id, owner_id=lease_owner_id, now=clock())
    try:
        current = await stack.store.get_current(durable_id)
        if current is None or current.agent_run_id != run_id:
            raise AgentStateConflictError()
        attempt = current.metadata.active_attempt
        projection = decode_integrated_durable_projection(current)
        if (
            current.run_version.value != expected_version
            or current.status is not DurableRunStatus.ACTIVE
            or current.metadata.agent_id != owner.profile.agent_id
            or projection is None
            or projection.execution_profile_id != owner.profile.profile_id
            or projection.execution_profile_generation != owner.profile.generation
            or not owner.profile.enabled
            or attempt is None
            or attempt.status is not ExecutionAttemptStatus.STARTED
        ):
            raise AgentStateConflictError()
        tool = attempt.kind is ExecutionAttemptKind.TOOL_INVOCATION
        if tool and unconfirmed_launch(current) is None and unconfirmed_close(current) is None:
            raise AgentStateConflictError()  # Other tools have their own reviewed recovery.
        resource = durable_reconciliation_resource(durable_id, attempt.attempt_id)
        attributes = {
            "operation": "mark_indeterminate_tool" if tool else "mark_indeterminate_model",
            "run_id": str(durable_id),
            "attempt_id": str(attempt.attempt_id),
            "expected_version": str(expected_version),
            "fencing_generation": str(lease.generation.value),
            "actor_id": context.principal,
            "checkpoint_digest": str(current.digest),
        }
        # Like existing task-policy projections, bind only the explicit operator
        # permission to a single resource. This rule cannot authorize a decision
        # (confirm-not-started, abandon, etc.) made by the reconciliation API.
        registration = await authority.policy.register(
            PolicyRule(
                rule_id=f"rfc0039.recover.{lease.lease_id}",
                effect=PolicyEffect.ALLOW,
                actions=frozenset({AGENT_RECONCILE_ACTION}),
                resources=frozenset({resource}),
                principals=frozenset({context.principal}),
                principal_types=frozenset({PrincipalType.USER}),
                required_permissions=frozenset({AGENT_RECONCILE_ACTION}),
                authenticated=True,
                attribute_equals=attributes,
                priority=-1000,
                reason="exact interrupted-attempt classification",
            )
        )
        try:
            try:
                await authority.policy.enforce(
                    PolicyRequest(
                        action=AGENT_RECONCILE_ACTION,
                        resource=resource,
                        context=context,
                        attributes=attributes,
                        created_at=clock(),
                    )
                )
            except PhoenixPolicyError as exc:
                raise AgentAuthorizationRejectedError() from exc
            await require_fresh()
            if await stack.store.get_current(durable_id) != current:
                raise AgentStateConflictError()
            recovery = stack.recovery_coordinator
            if not isinstance(recovery, DurableSameLeaseIndeterminateRecoveryCoordinator):
                raise AgentStateConflictError()
            assessment = await recovery.persist_indeterminate_candidate_with_lease(
                durable_id,
                lease=lease,
                now=clock(),
                clock=clock,
                reason=(
                    IndeterminateReason.TOOL_STATUS_UNKNOWN
                    if tool
                    else IndeterminateReason.PROVIDER_STATUS_UNKNOWN
                ),
                kind=attempt.kind,
            )
            result = await stack.store.get_current(durable_id)
            if (
                result is None
                or result.previous_digest != current.digest
                or result.status
                is not (
                    DurableRunStatus.INDETERMINATE_TOOL
                    if tool
                    else DurableRunStatus.INDETERMINATE_MODEL
                )
                or assessment.disposition is not RecoveryDisposition.PAUSE_OPERATOR
            ):
                raise AgentStateConflictError()
            return result
        finally:
            if not await authority.policy.unregister(registration):
                raise AgentStateConflictError()
    finally:
        await manager.release(lease, now=clock())
