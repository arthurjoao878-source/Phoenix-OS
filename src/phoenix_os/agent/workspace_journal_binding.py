"""Bind one write journal to one metadata store with a transactional position.

The metadata store holds the journal identity, the number of journaled writes
committed there and the token of the last one. Each write advances that row in
the same transaction as its records, so the row proves the write's outcome.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from phoenix_os.agent.errors import (
    AgentCodecError,
    AgentServiceUnavailableError,
    AgentStateConflictError,
)
from phoenix_os.agent.workspace_intent_journal import (
    LocalWorkspaceWriteJournal,
    WorkspaceWriteIntent,
)
from phoenix_os.state.contracts import (
    ABSENT_VERSION,
    StateKey,
    StateStore,
    StateTransaction,
    TransactionState,
)

_SCHEMA_VERSION = 1
_KEY = StateKey[dict[str, object]]("agent-workspace-journal", "binding")
_FIELDS = frozenset({"schema_version", "journal_id", "committed", "token"})


class BindingObservation(StrEnum):
    COMMITTED = "committed"
    NOT_COMMITTED = "not_committed"
    UNPROVEN = "unproven"


@dataclass(frozen=True, slots=True)
class JournalBinding:
    """Validated binding row and the state version that guards its next update."""

    journal_id: str
    committed: int
    token: str | None
    version: int


async def _load(tx: StateTransaction) -> JournalBinding | None:
    row = await tx.get(_KEY)
    if row is None:
        return None
    value = row.value
    if (
        row.key.canonical != _KEY.canonical
        or not isinstance(value, dict)
        or frozenset(value) != _FIELDS
        or value["schema_version"] != _SCHEMA_VERSION
    ):
        raise AgentCodecError("workspace journal binding is invalid")
    journal_id, committed, token = value["journal_id"], value["committed"], value["token"]
    if (
        not isinstance(journal_id, str)
        or type(committed) is not int
        or committed < 0
        or (token is not None and not isinstance(token, str))
        or (token is None) != (committed == 0)
    ):
        raise AgentCodecError("workspace journal binding is invalid")
    return JournalBinding(journal_id, committed, token, row.version)


def _value(journal_id: str, committed: int, token: str | None) -> dict[str, object]:
    return {
        "schema_version": _SCHEMA_VERSION,
        "journal_id": journal_id,
        "committed": committed,
        "token": token,
    }


async def bind_write_journal(state: StateStore, journal: LocalWorkspaceWriteJournal) -> None:
    """Explicitly bind a new journal to a metadata store, once.

    Existing bindings are never replaced and a used journal is never rebound.
    """
    if not isinstance(journal, LocalWorkspaceWriteJournal):
        raise TypeError("journal must be LocalWorkspaceWriteJournal")
    async with state.transaction() as tx:
        position = journal.position()
        if position.confirmed or journal.pending() is not None or await _load(tx) is not None:
            raise AgentStateConflictError()
        await tx.put(
            _KEY, _value(position.journal_id.hex, 0, None), expected_version=ABSENT_VERSION
        )
        await tx.commit()
    if tx.state is not TransactionState.COMMITTED:
        raise AgentServiceUnavailableError()


async def require_journal_binding(
    tx: StateTransaction, journal: LocalWorkspaceWriteJournal
) -> JournalBinding:
    """Require that both sides agree before any new intent or bytes exist."""
    position = journal.position()
    binding = await _load(tx)
    if (
        binding is None
        or binding.journal_id != position.journal_id.hex
        or binding.committed != position.confirmed
    ):
        raise AgentServiceUnavailableError()
    return binding


async def advance_journal_binding(
    tx: StateTransaction, binding: JournalBinding, intent: WorkspaceWriteIntent
) -> None:
    """Record this write inside its own metadata transaction."""
    await tx.put(
        _KEY,
        _value(binding.journal_id, binding.committed + 1, intent.token.hex),
        expected_version=binding.version,
    )


async def observe_journal_binding(
    tx: StateTransaction, journal: LocalWorkspaceWriteJournal, intent: WorkspaceWriteIntent
) -> BindingObservation:
    """Classify a pending intent from the store's own committed position."""
    position = journal.position()
    binding = await _load(tx)
    if binding is None or binding.journal_id != position.journal_id.hex:
        return BindingObservation.UNPROVEN
    if binding.committed == position.confirmed + 1 and binding.token == intent.token.hex:
        return BindingObservation.COMMITTED
    if binding.committed == position.confirmed and binding.token != intent.token.hex:
        return BindingObservation.NOT_COMMITTED
    return BindingObservation.UNPROVEN
