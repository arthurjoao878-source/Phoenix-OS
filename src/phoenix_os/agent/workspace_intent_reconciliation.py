"""Controlled settlement of one pending workspace write intent.

Settlement needs an exact operator decision and independent metadata proof.
Doubt keeps the quarantine. Artifact bytes and metadata are never changed.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from phoenix_os.agent.errors import AgentServiceUnavailableError, AgentStateConflictError
from phoenix_os.agent.workspace_backing import WorkspaceBackingAdapter, WorkspaceBackingKey
from phoenix_os.agent.workspace_contracts import ArtifactId, WorkspaceLimits, WorkspaceScope
from phoenix_os.agent.workspace_intent_diagnostic import (
    IntentDiagnostic,
    IntentObservation,
    _observe_pending_write,
)
from phoenix_os.agent.workspace_intent_journal import (
    LocalWorkspaceWriteJournal,
    WorkspaceWriteIntent,
)
from phoenix_os.agent.workspace_journal_binding import BindingObservation
from phoenix_os.state.sqlite import SQLiteStateStore


class IntentResolution(StrEnum):
    COMMITTED = "committed"
    NOT_COMMITTED = "not_committed"


# Records alone are not proof: an empty, foreign or restored metadata database can
# show the same ones. The journal binding must independently agree.
_PROVEN = {
    IntentObservation.CANDIDATE_REFERENCED: (
        BindingObservation.COMMITTED,
        IntentResolution.COMMITTED,
    ),
    IntentObservation.PREVIOUS_REFERENCED: (
        BindingObservation.NOT_COMMITTED,
        IntentResolution.NOT_COMMITTED,
    ),
    IntentObservation.ID_NOT_ALLOCATED: (
        BindingObservation.NOT_COMMITTED,
        IntentResolution.NOT_COMMITTED,
    ),
}


@dataclass(frozen=True, slots=True)
class IntentReconciliationDecision:
    """One operator decision, valid only for this intent and this observation."""

    intent: WorkspaceWriteIntent
    expected: IntentObservation

    def __post_init__(self) -> None:
        if not isinstance(self.intent, WorkspaceWriteIntent):
            raise TypeError("reconciliation intent is invalid")
        if not isinstance(self.expected, IntentObservation):
            raise TypeError("reconciliation observation is invalid")


@dataclass(frozen=True, slots=True)
class IntentReconciliation:
    """Settled outcome. ``unreferenced`` may hold leftover bytes; none are deleted."""

    intent: WorkspaceWriteIntent
    resolution: IntentResolution
    unreferenced: WorkspaceBackingKey | None


async def reconcile_pending_write(
    decision: IntentReconciliationDecision,
    *,
    journal: LocalWorkspaceWriteJournal,
    state: SQLiteStateStore,
    backing: WorkspaceBackingAdapter,
    scope: WorkspaceScope,
    artifact_id: ArtifactId,
    limits: WorkspaceLimits,
    now: datetime,
) -> IntentReconciliation:
    """Re-prove the outcome under the metadata write fence, then settle it.

    The caller must have authorized the decision. The journal binding proves the
    metadata store; the caller still supplies the matching backing. Any mismatch
    leaves the intent pending.
    """
    if not isinstance(decision, IntentReconciliationDecision):
        raise TypeError("decision must be IntentReconciliationDecision")
    if not isinstance(state, SQLiteStateStore):
        # Other providers do not promise to exclude an open metadata writer.
        raise AgentServiceUnavailableError()
    proven = _PROVEN.get(decision.expected)
    if proven is None:
        raise AgentStateConflictError()
    binding, resolution = proven

    def settle(intent: WorkspaceWriteIntent, diagnostic: IntentDiagnostic) -> None:
        if (
            intent != decision.intent
            or diagnostic.observation is not decision.expected
            or diagnostic.binding is not binding
        ):
            raise AgentStateConflictError()
        if resolution is IntentResolution.COMMITTED:
            journal.settle_confirmed(intent)
        else:
            journal.settle_not_committed(intent)

    diagnostic = await _observe_pending_write(
        journal=journal,
        state=state,
        backing=backing,
        scope=scope,
        artifact_id=artifact_id,
        limits=limits,
        now=now,
        while_fenced=settle,
    )
    if resolution is IntentResolution.COMMITTED:
        unreferenced = decision.intent.previous
    else:
        unreferenced = decision.intent.candidate if diagnostic.candidate_present else None
    return IntentReconciliation(decision.intent, resolution, unreferenced)
