"""Explicitly provisioned, independent write-intent journal.

The journal owns a random identity and the number of writes it has confirmed.
The metadata store carries the same pair, advanced by each write transaction.

This primitive is not a reconciler. A pending intent or inaccessible journal
requires controlled review. The caller must establish authoritative outcomes
before clearing an intent; opening never clears it.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID, uuid4

from phoenix_os.agent.errors import (
    AgentCodecError,
    AgentServiceUnavailableError,
    AgentStateConflictError,
)
from phoenix_os.agent.workspace_backing import (
    WorkspaceBackingKey,
    _require_safe_directory,
    _require_safe_regular_file,
)
from phoenix_os.agent.workspace_contracts import ArtifactDigest

_APPLICATION_ID = 0x5057494A  # PWIJ
_SCHEMA_VERSION = 2
_SCHEMA = (
    "CREATE TABLE pending_write ("
    "slot INTEGER PRIMARY KEY CHECK(slot=1), "
    "token TEXT NOT NULL, candidate TEXT NOT NULL, "
    "previous TEXT, digest TEXT NOT NULL)"
)
_IDENTITY_SCHEMA = (
    "CREATE TABLE journal_identity ("
    "slot INTEGER PRIMARY KEY CHECK(slot=1), "
    "journal_id TEXT NOT NULL, "
    "confirmed INTEGER NOT NULL CHECK(confirmed>=0))"
)
_SELECT = "SELECT token, candidate, previous, digest FROM pending_write ORDER BY slot"


@dataclass(frozen=True, slots=True)
class WorkspaceJournalPosition:
    """Journal identity and the number of metadata commits it has confirmed."""

    journal_id: UUID
    confirmed: int

    def __post_init__(self) -> None:
        if not isinstance(self.journal_id, UUID) or self.journal_id.int == 0:
            raise ValueError("workspace journal identity is invalid")
        if type(self.confirmed) is not int or self.confirmed < 0:
            raise ValueError("workspace journal position is invalid")


@dataclass(frozen=True, slots=True)
class WorkspaceWriteIntent:
    token: UUID
    candidate: WorkspaceBackingKey
    previous: WorkspaceBackingKey | None
    digest: ArtifactDigest

    def __post_init__(self) -> None:
        if not isinstance(self.token, UUID) or self.token.int == 0:
            raise ValueError("workspace intent token is invalid")
        if not isinstance(self.candidate, WorkspaceBackingKey):
            raise TypeError("workspace intent candidate is invalid")
        if self.previous is not None:
            if not isinstance(self.previous, WorkspaceBackingKey):
                raise TypeError("workspace intent previous object is invalid")
            if self.previous == self.candidate:
                raise ValueError("workspace intent objects must be distinct")
        if not isinstance(self.digest, ArtifactDigest):
            raise TypeError("workspace intent digest is invalid")

    def _row(self) -> tuple[str, str, str | None, str]:
        return (
            self.token.hex,
            self.candidate.value,
            None if self.previous is None else self.previous.value,
            self.digest.value,
        )


class LocalWorkspaceWriteJournal:
    """One pending write per trusted, dedicated local SQLite file.

    Provisioning is explicit and exclusive. Existing journals are opened
    read/write without CREATE, validated, and never reset on open. No payload,
    logical path, provider credentials or operational DB connection is stored.
    """

    def __init__(self, path: Path, *, create: bool = False) -> None:
        if not isinstance(path, Path) or not path.is_absolute():
            raise ValueError("workspace intent journal requires an absolute path")
        if not isinstance(create, bool):
            raise TypeError("create must be bool")
        self._path = path
        self._check_parents()
        if create:
            try:
                with path.open("xb"):
                    pass
            except FileExistsError:
                raise AgentStateConflictError() from None
            except OSError:
                raise AgentServiceUnavailableError() from None
            # On interrupted initialization, retain the file. Reopening a
            # partially initialized journal fails closed rather than resets it.
            with self._connection(validate=False) as db:
                if db.execute("PRAGMA journal_mode=DELETE").fetchone() != ("delete",):
                    raise AgentCodecError("workspace intent journal mode is invalid")
                db.execute("BEGIN IMMEDIATE")
                db.execute(_SCHEMA)
                db.execute(_IDENTITY_SCHEMA)
                db.execute("INSERT INTO journal_identity VALUES (1, ?, 0)", (uuid4().hex,))
                db.execute(f"PRAGMA application_id={_APPLICATION_ID}")
                db.execute(f"PRAGMA user_version={_SCHEMA_VERSION}")
                db.execute("COMMIT")
        with self._connection() as db:
            if db.execute("PRAGMA quick_check(1)").fetchone() != ("ok",):
                raise AgentCodecError("workspace intent journal is inconsistent")
            self._position(db)
            self._pending(db)

    def _check_parents(self) -> None:
        for parent in reversed(self._path.parents):
            _require_safe_directory(parent)

    @contextmanager
    def _connection(self, *, validate: bool = True) -> Iterator[sqlite3.Connection]:
        try:
            self._check_parents()
            _require_safe_regular_file(self._path)
            # No implicit CREATE, including if the journal disappears after
            # the path check. The dedicated directory must be trusted.
            with closing(
                sqlite3.connect(
                    self._path.as_uri() + "?mode=rw",
                    uri=True,
                    isolation_level=None,
                    timeout=0.25,
                )
            ) as db:
                db.execute("PRAGMA synchronous=FULL")
                db.execute("PRAGMA trusted_schema=OFF")
                if validate:
                    self._validate(db)
                yield db
        except (OSError, sqlite3.Error):
            raise AgentServiceUnavailableError() from None

    @staticmethod
    def _validate(db: sqlite3.Connection) -> None:
        if (
            db.execute("PRAGMA application_id").fetchone() != (_APPLICATION_ID,)
            or db.execute("PRAGMA user_version").fetchone() != (_SCHEMA_VERSION,)
            or db.execute("PRAGMA journal_mode").fetchone() != ("delete",)
            or db.execute("PRAGMA synchronous").fetchone() != (2,)
        ):
            raise AgentCodecError("workspace intent journal format is invalid")
        if db.execute(
            "SELECT type, name, sql FROM sqlite_master ORDER BY type, name"
        ).fetchall() != [
            ("table", "journal_identity", _IDENTITY_SCHEMA),
            ("table", "pending_write", _SCHEMA),
        ]:
            raise AgentCodecError("workspace intent journal schema is invalid")

    @staticmethod
    def _pending(db: sqlite3.Connection) -> WorkspaceWriteIntent | None:
        rows = db.execute(_SELECT + " LIMIT 2").fetchall()
        if not rows:
            return None
        if len(rows) != 1:
            raise AgentCodecError("workspace intent journal is inconsistent")
        token, candidate, previous, digest = rows[0]
        try:
            if not all(isinstance(v, str) for v in (token, candidate, digest)):
                raise ValueError
            if previous is not None and not isinstance(previous, str):
                raise ValueError
            intent = WorkspaceWriteIntent(
                UUID(hex=token),
                WorkspaceBackingKey(candidate),
                None if previous is None else WorkspaceBackingKey(previous),
                ArtifactDigest(digest),
            )
            if intent._row() != rows[0]:
                raise ValueError
            return intent
        except (TypeError, ValueError):
            raise AgentCodecError("workspace intent journal is inconsistent") from None

    @staticmethod
    def _position(db: sqlite3.Connection) -> WorkspaceJournalPosition:
        rows = db.execute(
            "SELECT journal_id, confirmed FROM journal_identity ORDER BY slot LIMIT 2"
        ).fetchall()
        try:
            if len(rows) != 1 or not isinstance(rows[0][0], str):
                raise ValueError
            position = WorkspaceJournalPosition(UUID(hex=rows[0][0]), rows[0][1])
            if position.journal_id.hex != rows[0][0]:
                raise ValueError
            return position
        except (TypeError, ValueError):
            raise AgentCodecError("workspace intent journal is inconsistent") from None

    def position(self) -> WorkspaceJournalPosition:
        """Return the identity that the bound metadata store must match."""
        with self._connection() as db:
            return self._position(db)

    def pending(self) -> WorkspaceWriteIntent | None:
        """Inspect the durable slot without clearing or reconciling it."""
        with self._connection() as db:
            return self._pending(db)

    def begin(self, intent: WorkspaceWriteIntent) -> None:
        """Record a new intent before backing publication; never overwrite."""
        if not isinstance(intent, WorkspaceWriteIntent):
            raise TypeError("intent must be WorkspaceWriteIntent")
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            if self._pending(db) is not None:
                raise AgentStateConflictError()
            db.execute("INSERT INTO pending_write VALUES (1, ?, ?, ?, ?)", intent._row())
            db.execute("COMMIT")

    def settle_confirmed(self, intent: WorkspaceWriteIntent) -> None:
        """Clear the exact intent and advance after its metadata commit is confirmed.

        This method compares identity, not authoritative metadata. It must not
        be called on startup merely because the database is readable.
        """
        self._settle(intent, advance=1)

    def settle_not_committed(self, intent: WorkspaceWriteIntent) -> None:
        """Clear the exact intent after proof that its metadata never committed.

        The confirmed position does not move, so the next write reuses it.
        """
        self._settle(intent, advance=0)

    def _settle(self, intent: WorkspaceWriteIntent, *, advance: int) -> None:
        if not isinstance(intent, WorkspaceWriteIntent):
            raise TypeError("intent must be WorkspaceWriteIntent")
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            self._position(db)
            if self._pending(db) != intent:
                raise AgentStateConflictError()
            db.execute("UPDATE journal_identity SET confirmed=confirmed+? WHERE slot=1", (advance,))
            db.execute("DELETE FROM pending_write WHERE slot=1")
            db.execute("COMMIT")
