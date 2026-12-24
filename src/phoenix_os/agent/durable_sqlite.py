"""Durable SQLite reference storage for RFC-0028 agent runs and leases."""

from __future__ import annotations

import asyncio
import os
import sqlite3
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from itertools import pairwise
from pathlib import Path
from typing import TYPE_CHECKING, Final, Never
from uuid import UUID, uuid4

from phoenix_os.agent.durable_codec import CanonicalCheckpointCodec
from phoenix_os.agent.durable_contracts import (
    MAX_RECOVERY_ATTEMPTS,
    MAX_RECOVERY_CANDIDATE_PAGE,
    CheckpointCodec,
    CheckpointDigest,
    CheckpointEnvelope,
    CheckpointPayloadProfile,
    DurableAgentRunId,
    DurableLease,
    DurableLeaseId,
    DurableRunLimits,
    DurableRunStatus,
    DurableRunStore,
    DurableRunTombstone,
    DurableRunVersion,
    FencingGeneration,
    RetentionPolicy,
)
from phoenix_os.agent.durable_lease import DurableLeaseManager
from phoenix_os.agent.durable_payload import validate_protected_payload_for_checkpoint
from phoenix_os.agent.durable_reliability import (
    MAX_DURABLE_STORE_GENERATION,
    NOOP_RELIABILITY_FAULT_INJECTOR,
    DurableStoreFreshnessCategory,
    DurableStoreFreshnessSnapshot,
    ReliabilityFaultInjector,
    ReliabilityFaultPoint,
)
from phoenix_os.agent.errors import (
    AgentCodecError,
    AgentLimitExceededError,
    AgentServiceUnavailableError,
    AgentStateConflictError,
)

if TYPE_CHECKING:
    from sqlite3 import Connection, Row

DURABLE_SQLITE_SCHEMA_VERSION: Final = 6
DEFAULT_DURABLE_SQLITE_BUSY_TIMEOUT_MS: Final = 5_000
_STORE_WITNESS_PREFIX: Final = "phoenix-durable-store-v1"
_MAX_STORE_WITNESS_BYTES: Final = 192
_CHECKOUT_REGISTRATION_DIGEST_LENGTH: Final = 64
_MAX_CHECKOUT_REGISTRATION_GENERATION: Final = 2**63 - 1


@dataclass(frozen=True, slots=True)
class CheckoutRegistrationIdentity:
    """Durable server-owned identity for one configured development checkout."""

    workspace_id: UUID
    generation: int

    def __post_init__(self) -> None:
        if not isinstance(self.workspace_id, UUID):
            raise TypeError("workspace_id must be UUID")
        if (
            isinstance(self.generation, bool)
            or not isinstance(self.generation, int)
            or not 1 <= self.generation <= _MAX_CHECKOUT_REGISTRATION_GENERATION
        ):
            raise ValueError("generation must be a positive bounded integer")


def _require_checkout_registration_digest(value: str, *, label: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{label} must be a string")
    if len(value) != _CHECKOUT_REGISTRATION_DIGEST_LENGTH or any(
        character not in "0123456789abcdef" for character in value
    ):
        raise ValueError(f"{label} must be a canonical sha256 hex digest")
    return value


def _checkout_registration_identity_from_row(
    row: Row,
) -> tuple[CheckoutRegistrationIdentity, str]:
    try:
        raw_workspace_id = _row_text(row, "workspace_id")
        workspace_id = UUID(raw_workspace_id)
        if str(workspace_id) != raw_workspace_id:
            raise ValueError("workspace_id is not canonical")
        generation = _row_int(row, "generation", positive=True)
        if generation > _MAX_CHECKOUT_REGISTRATION_GENERATION:
            raise ValueError("generation is outside supported bounds")
        registration_digest = _require_checkout_registration_digest(
            _row_text(row, "registration_digest"),
            label="persisted registration_digest",
        )
        return (
            CheckoutRegistrationIdentity(
                workspace_id=workspace_id,
                generation=generation,
            ),
            registration_digest,
        )
    except AgentCodecError:
        raise
    except (TypeError, ValueError) as exception:
        raise AgentCodecError("persisted checkout registration identity is invalid") from exception


_RUN_COLUMNS: Final = """
    run_id,
    current_sequence,
    current_version,
    current_checkpoint_id,
    current_digest,
    history_bytes,
    recovery_attempts,
    terminal,
    updated_at
"""

_CHECKPOINT_COLUMNS: Final = """
    run_id,
    sequence,
    checkpoint_id,
    run_version,
    digest,
    previous_digest,
    status,
    created_at,
    payload,
    payload_bytes
"""

_LEASE_COLUMNS: Final = """
    run_id,
    generation,
    active,
    lease_id,
    owner_id,
    acquired_at,
    expires_at
"""

_PROTECTED_PAYLOAD_COLUMNS: Final = """
    reference,
    run_id,
    sequence,
    checkpoint_id,
    schema_version,
    profile,
    key_version,
    plaintext_bytes,
    ciphertext_bytes,
    ciphertext_digest,
    created_at,
    ciphertext
"""


_TOMBSTONE_COLUMNS: Final = """
    run_id,
    terminal_status,
    terminal_version,
    final_checkpoint_digest,
    deletion_generation,
    terminal_at,
    retain_until
"""


def _require_timezone_aware(value: datetime, *, label: str) -> None:
    if not isinstance(value, datetime):
        raise TypeError(f"{label} must be a datetime")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{label} must be timezone-aware")


def _require_busy_timeout(value: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("busy_timeout_ms must be an integer")
    if value < 0:
        raise ValueError("busy_timeout_ms cannot be negative")


def _row_int(row: Row, key: str, *, positive: bool = False) -> int:
    value = row[key]
    if isinstance(value, bool) or not isinstance(value, int):
        raise AgentCodecError("persisted durable SQLite metadata is invalid")
    if positive and value <= 0:
        raise AgentCodecError("persisted durable SQLite metadata is invalid")
    return value


def _row_text(row: Row, key: str) -> str:
    value = row[key]
    if not isinstance(value, str) or not value:
        raise AgentCodecError("persisted durable SQLite metadata is invalid")
    return value


def _row_optional_text(row: Row, key: str) -> str | None:
    value = row[key]
    if value is None:
        return None
    if not isinstance(value, str) or not value:
        raise AgentCodecError("persisted durable SQLite metadata is invalid")
    return value


def _parse_datetime(value: object) -> datetime:
    if not isinstance(value, str):
        raise AgentCodecError("persisted durable SQLite timestamp is invalid")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exception:
        raise AgentCodecError("persisted durable SQLite timestamp is invalid") from exception
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise AgentCodecError("persisted durable SQLite timestamp is invalid")
    return parsed


def _blob_bytes(value: object) -> bytes:
    if isinstance(value, memoryview):
        return value.tobytes()
    if isinstance(value, bytes):
        return value
    raise AgentCodecError("persisted durable checkpoint payload is invalid")


def _store_freshness_meta(row: Row) -> tuple[UUID, int, bool]:
    raw_epoch = row["store_epoch"]
    if not isinstance(raw_epoch, str) or not raw_epoch:
        raise AgentCodecError("persisted durable store epoch is invalid")
    try:
        epoch = UUID(raw_epoch)
    except ValueError as exception:
        raise AgentCodecError("persisted durable store epoch is invalid") from exception
    if str(epoch) != raw_epoch:
        raise AgentCodecError("persisted durable store epoch is not canonical")

    generation = _row_int(row, "store_generation")
    if generation < 0 or generation > MAX_DURABLE_STORE_GENERATION:
        raise AgentCodecError("persisted durable store generation is invalid")

    initialized = _row_int(row, "freshness_witness_initialized")
    if initialized not in {0, 1}:
        raise AgentCodecError("persisted durable freshness witness state is invalid")
    return epoch, generation, bool(initialized)


def _encode_store_witness(epoch: UUID, generation: int) -> bytes:
    if not isinstance(epoch, UUID):
        raise TypeError("store epoch must be UUID")
    if (
        isinstance(generation, bool)
        or not isinstance(generation, int)
        or generation < 0
        or generation > MAX_DURABLE_STORE_GENERATION
    ):
        raise ValueError("store generation is outside supported bounds")
    return f"{_STORE_WITNESS_PREFIX} {epoch} {generation}\n".encode("ascii")


def _decode_store_witness(payload: bytes) -> tuple[UUID, int]:
    if not isinstance(payload, bytes):
        raise TypeError("store witness payload must be bytes")
    if not payload or len(payload) > _MAX_STORE_WITNESS_BYTES:
        raise ValueError("store witness payload is invalid")
    try:
        text = payload.decode("ascii")
    except UnicodeDecodeError as exception:
        raise ValueError("store witness payload is invalid") from exception
    if not text.endswith("\n") or text.count("\n") != 1:
        raise ValueError("store witness payload is not canonical")
    parts = text[:-1].split(" ")
    if len(parts) != 3 or parts[0] != _STORE_WITNESS_PREFIX:
        raise ValueError("store witness payload is invalid")
    try:
        epoch = UUID(parts[1])
    except ValueError as exception:
        raise ValueError("store witness epoch is invalid") from exception
    if str(epoch) != parts[1]:
        raise ValueError("store witness epoch is not canonical")
    if not parts[2].isdigit() or (parts[2] != "0" and parts[2].startswith("0")):
        raise ValueError("store witness generation is not canonical")
    generation = int(parts[2])
    if generation < 0 or generation > MAX_DURABLE_STORE_GENERATION:
        raise ValueError("store witness generation is outside supported bounds")
    return epoch, generation


def _write_store_witness(path: Path, epoch: UUID, generation: int) -> None:
    payload = _encode_store_witness(epoch, generation)
    temporary = path.with_name(f".{path.name}.{uuid4().hex}.tmp")
    try:
        with temporary.open("xb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _same_lease_identity(left: DurableLease, right: DurableLease) -> bool:
    return (
        left.run_id == right.run_id
        and left.lease_id == right.lease_id
        and left.owner_id == right.owner_id
        and left.generation == right.generation
    )


def _lease_from_row(row: Row) -> tuple[DurableLease, bool]:
    try:
        active_value = _row_int(row, "active")
        if active_value not in {0, 1}:
            raise AgentCodecError("persisted durable lease activity is invalid")
        lease = DurableLease(
            run_id=DurableAgentRunId(UUID(_row_text(row, "run_id"))),
            lease_id=DurableLeaseId(UUID(_row_text(row, "lease_id"))),
            owner_id=_row_text(row, "owner_id"),
            generation=FencingGeneration(_row_int(row, "generation", positive=True)),
            acquired_at=_parse_datetime(row["acquired_at"]),
            expires_at=_parse_datetime(row["expires_at"]),
        )
    except AgentCodecError:
        raise
    except (TypeError, ValueError) as exception:
        raise AgentCodecError("persisted durable lease is invalid") from exception
    return lease, bool(active_value)


def _tombstone_from_row(row: Row) -> DurableRunTombstone:
    try:
        return DurableRunTombstone(
            run_id=DurableAgentRunId(UUID(_row_text(row, "run_id"))),
            terminal_status=DurableRunStatus(_row_text(row, "terminal_status")),
            terminal_version=DurableRunVersion(_row_int(row, "terminal_version", positive=True)),
            final_checkpoint_digest=CheckpointDigest(_row_text(row, "final_checkpoint_digest")),
            deletion_generation=FencingGeneration(
                _row_int(row, "deletion_generation", positive=True)
            ),
            terminal_at=_parse_datetime(row["terminal_at"]),
            retain_until=_parse_datetime(row["retain_until"]),
        )
    except AgentCodecError:
        raise
    except (TypeError, ValueError) as exception:
        raise AgentCodecError("persisted durable tombstone is invalid") from exception


def _require_current_lease(
    connection: Connection,
    lease: DurableLease,
    *,
    now: datetime,
) -> DurableLease:
    row = connection.execute(
        f"SELECT {_LEASE_COLUMNS} FROM durable_leases WHERE run_id = ?",
        (str(lease.run_id),),
    ).fetchone()
    if row is None:
        raise AgentStateConflictError()
    current, active = _lease_from_row(row)
    if (
        not active
        or not _same_lease_identity(current, lease)
        or now < current.acquired_at
        or now >= current.expires_at
    ):
        raise AgentStateConflictError()
    return current


class _SQLiteDurableDatabase:
    def __init__(
        self,
        path: str | Path,
        *,
        busy_timeout_ms: int,
        create_parent: bool,
        freshness_witness_path: str | Path | None = None,
    ) -> None:
        _require_busy_timeout(busy_timeout_ms)
        database_path = Path(path).expanduser()
        if str(database_path).strip() in {"", ":memory:"}:
            raise ValueError("SQLite durable path must identify a durable file")
        if database_path.exists() and database_path.is_dir():
            raise ValueError("SQLite durable path must not be a directory")
        if create_parent:
            database_path.parent.mkdir(parents=True, exist_ok=True)
        elif not database_path.parent.exists():
            raise ValueError("SQLite durable parent directory does not exist")

        self.path = database_path.resolve()

        if freshness_witness_path is None:
            self.freshness_witness_path: Path | None = None
        else:
            witness_path = Path(freshness_witness_path).expanduser()
            if witness_path.exists() and witness_path.is_dir():
                raise ValueError("SQLite freshness witness path must not be a directory")
            if create_parent:
                witness_path.parent.mkdir(parents=True, exist_ok=True)
            elif not witness_path.parent.exists():
                raise ValueError("SQLite freshness witness parent directory does not exist")
            resolved_witness = witness_path.resolve()
            if resolved_witness == self.path:
                raise ValueError("SQLite freshness witness must not be the database file")
            self.freshness_witness_path = resolved_witness

        self.busy_timeout_ms = busy_timeout_ms
        self.connection: Connection | None = None
        self.initialized = False
        self.closed = False
        self._quarantined = False
        self._schema_cookie: int | None = None
        self.lock = asyncio.Lock()
        self._freshness = DurableStoreFreshnessSnapshot(
            category=DurableStoreFreshnessCategory.WITNESS_UNAVAILABLE,
            store_generation=None,
            witness_generation=None,
        )

    @property
    def freshness(self) -> DurableStoreFreshnessSnapshot:
        if self.freshness_witness_path is None:
            raise RuntimeError("durable SQLite freshness witness is not configured")
        return self._freshness

    @property
    def automatic_recovery_available(self) -> bool:
        return (
            self.freshness_witness_path is not None and self._freshness.automatic_recovery_available
        )

    def require_current_freshness(self, connection: Connection | None = None) -> None:
        if connection is not None:
            self._refresh_freshness(connection)
        if not self.automatic_recovery_available:
            raise AgentStateConflictError()

    def ensure_open(self) -> None:
        if self.closed:
            raise RuntimeError("durable SQLite storage is closed")
        if self._quarantined:
            raise AgentServiceUnavailableError()

    def writer_connection(self) -> Connection:
        self.ensure_open()
        if self.connection is not None and self.connection.in_transaction:
            self._quarantine(self.connection)
        if self.connection is None:
            connection = self._connect()
            try:
                self._initialize(connection)
            except BaseException:
                connection.close()
                raise
            self.connection = connection
            self.initialized = True
        elif not self.initialized:
            self._initialize(self.connection)
            self.initialized = True
        elif self.freshness_witness_path is not None:
            self._refresh_freshness(self.connection)
        return self.connection

    async def close(self) -> None:
        async with self.lock:
            if self.closed:
                return
            connection = self.connection
            if connection is not None:
                connection.close()
            self.connection = None
            self.initialized = False
            self.closed = True

    def _quarantine(self, connection: Connection) -> Never:
        self._quarantined = True
        try:
            connection.close()
        except sqlite3.Error as exception:
            raise AgentServiceUnavailableError() from exception
        raise AgentServiceUnavailableError()

    def _rollback(self, connection: Connection) -> None:
        if self._quarantined:
            return
        try:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            if not connection.in_transaction:
                return
        except BaseException:
            self._quarantine(connection)
        self._quarantine(connection)

    def _commit(self, connection: Connection) -> None:
        try:
            connection.execute("COMMIT")
        except BaseException:
            # A failed acknowledgement after a committed transaction is not
            # a confirmed rollback. Stop this instance rather than retry.
            if not connection.in_transaction:
                self._quarantine(connection)
            raise
        if connection.in_transaction:
            self._quarantine(connection)

    def _refresh_freshness(self, connection: Connection) -> None:
        if connection.in_transaction:
            self._refresh_freshness_locked(connection)
            return
        connection.execute("BEGIN IMMEDIATE")
        try:
            self._refresh_freshness_locked(connection)
            self._commit(connection)
        except BaseException:
            self._rollback(connection)
            raise

    def _refresh_freshness_locked(self, connection: Connection) -> None:
        if self.freshness_witness_path is None:
            return

        schema_cookie = int(connection.execute("PRAGMA schema_version").fetchone()[0])
        if schema_cookie != self._schema_cookie:
            self._validate_schema(connection)
            self._validate_structural_schema(connection)
            self._schema_cookie = schema_cookie

        row = connection.execute(
            """
            SELECT
                schema_version,
                store_epoch,
                store_generation,
                freshness_witness_initialized
            FROM durable_meta
            WHERE singleton = 1
            """
        ).fetchone()
        if row is None:
            raise AgentCodecError("durable SQLite freshness metadata is missing")
        epoch, generation, initialized = _store_freshness_meta(row)

        witness_generation: int | None = None
        try:
            payload = self.freshness_witness_path.read_bytes()
        except FileNotFoundError:
            if not initialized:
                try:
                    _write_store_witness(
                        self.freshness_witness_path,
                        epoch,
                        generation,
                    )
                except OSError:
                    self._freshness = DurableStoreFreshnessSnapshot(
                        category=DurableStoreFreshnessCategory.WITNESS_UNAVAILABLE,
                        store_generation=generation,
                        witness_generation=None,
                    )
                    return
                self._mark_witness_initialized(
                    connection,
                    epoch=epoch,
                    generation=generation,
                )
                self._freshness = DurableStoreFreshnessSnapshot(
                    category=DurableStoreFreshnessCategory.CURRENT,
                    store_generation=generation,
                    witness_generation=generation,
                )
                return

            self._freshness = DurableStoreFreshnessSnapshot(
                category=DurableStoreFreshnessCategory.WITNESS_UNAVAILABLE,
                store_generation=generation,
                witness_generation=None,
            )
            return
        except OSError:
            self._freshness = DurableStoreFreshnessSnapshot(
                category=DurableStoreFreshnessCategory.WITNESS_UNAVAILABLE,
                store_generation=generation,
                witness_generation=None,
            )
            return

        try:
            witness_epoch, witness_generation = _decode_store_witness(payload)
        except (TypeError, ValueError):
            self._freshness = DurableStoreFreshnessSnapshot(
                category=DurableStoreFreshnessCategory.WITNESS_UNAVAILABLE,
                store_generation=generation,
                witness_generation=None,
            )
            return

        if witness_epoch != epoch:
            self._freshness = DurableStoreFreshnessSnapshot(
                category=DurableStoreFreshnessCategory.STORE_IDENTITY_MISMATCH,
                store_generation=generation,
                witness_generation=witness_generation,
            )
            return

        if generation < witness_generation:
            self._freshness = DurableStoreFreshnessSnapshot(
                category=DurableStoreFreshnessCategory.ROLLBACK_DETECTED,
                store_generation=generation,
                witness_generation=witness_generation,
            )
            return

        if generation > witness_generation:
            try:
                _write_store_witness(
                    self.freshness_witness_path,
                    epoch,
                    generation,
                )
            except OSError:
                self._freshness = DurableStoreFreshnessSnapshot(
                    category=DurableStoreFreshnessCategory.WITNESS_UNAVAILABLE,
                    store_generation=generation,
                    witness_generation=witness_generation,
                )
                return
            witness_generation = generation

        if not initialized:
            self._mark_witness_initialized(
                connection,
                epoch=epoch,
                generation=generation,
            )

        self._freshness = DurableStoreFreshnessSnapshot(
            category=DurableStoreFreshnessCategory.CURRENT,
            store_generation=generation,
            witness_generation=witness_generation,
        )

    @staticmethod
    def _mark_witness_initialized(
        connection: Connection,
        *,
        epoch: UUID,
        generation: int,
    ) -> None:
        cursor = connection.execute(
            """
            UPDATE durable_meta
            SET freshness_witness_initialized = 1
            WHERE singleton = 1
              AND store_epoch = ?
              AND store_generation = ?
              AND freshness_witness_initialized = 0
            """,
            (str(epoch), generation),
        )
        if cursor.rowcount not in {0, 1}:
            raise AgentCodecError("durable SQLite freshness witness initialization conflicted")

    def publish_store_generation(self, generation: int) -> None:
        if self.freshness_witness_path is None:
            raise RuntimeError("durable SQLite freshness witness is not configured")
        current = self._freshness
        if (
            not current.automatic_recovery_available
            or current.store_generation is None
            or generation <= current.store_generation
            or generation > MAX_DURABLE_STORE_GENERATION
        ):
            raise AgentStateConflictError()

        connection = self.connection
        if connection is None:
            raise RuntimeError("durable SQLite storage connection is not initialized")
        # Re-read committed generation under the SQLite writer lock. A later
        # cooperating publisher must never be overwritten by an older snapshot.
        self._refresh_freshness(connection)
        observed = self._freshness
        if observed.category is DurableStoreFreshnessCategory.WITNESS_UNAVAILABLE:
            raise AgentServiceUnavailableError()
        if (
            not observed.automatic_recovery_available
            or observed.store_generation is None
            or observed.store_generation < generation
        ):
            raise AgentStateConflictError()

    def _connect(self) -> Connection:
        try:
            connection = sqlite3.connect(
                self.path,
                timeout=self.busy_timeout_ms / 1000,
                isolation_level=None,
            )
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute(f"PRAGMA busy_timeout = {self.busy_timeout_ms}")
            connection.execute("PRAGMA trusted_schema = OFF")
            return connection
        except sqlite3.Error as exception:
            raise AgentServiceUnavailableError() from exception

    def _initialize(self, connection: Connection) -> None:
        try:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute("PRAGMA synchronous = FULL")
            connection.execute("BEGIN IMMEDIATE")
            version = int(connection.execute("PRAGMA user_version").fetchone()[0])
            if version not in {0, 1, 2, 3, 4, 5, DURABLE_SQLITE_SCHEMA_VERSION}:
                raise AgentCodecError("unsupported durable SQLite schema version")

            inventory = {
                str(row[0])
                for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
                if str(row[0]).startswith("durable_") or row[0] == "checkout_registrations"
            }
            if version == 0 and inventory:
                raise AgentCodecError("unversioned durable SQLite inventory is not empty")
            if version in {1, 2, 3, 4, 5}:
                if not {"durable_meta", "durable_runs"} <= inventory:
                    raise AgentCodecError("durable SQLite migration inventory is incomplete")
                legacy = connection.execute(
                    "SELECT schema_version FROM durable_meta WHERE singleton = 1"
                ).fetchone()
                if legacy is None or _row_int(legacy, "schema_version", positive=True) != version:
                    raise AgentCodecError("durable SQLite migration metadata is incompatible")
            if version != DURABLE_SQLITE_SCHEMA_VERSION:
                self._create_schema(connection)
            if version in {0, 1, 2, 3}:
                self._ensure_recovery_attempts_column(connection)
            if version in {0, 1, 2, 3, 4}:
                self._ensure_store_freshness_columns(connection)
            meta = connection.execute(
                """
                SELECT
                    schema_version,
                    store_epoch,
                    store_generation,
                    freshness_witness_initialized
                FROM durable_meta
                WHERE singleton = 1
                """
            ).fetchone()
            now = datetime.now(UTC).isoformat()

            if version == 0:
                if meta is None:
                    connection.execute(
                        """
                        INSERT INTO durable_meta (
                            singleton,
                            schema_version,
                            store_epoch,
                            store_generation,
                            freshness_witness_initialized,
                            created_at,
                            updated_at
                        ) VALUES (1, ?, ?, 0, 0, ?, ?)
                        """,
                        (
                            DURABLE_SQLITE_SCHEMA_VERSION,
                            str(uuid4()),
                            now,
                            now,
                        ),
                    )
                elif _row_int(meta, "schema_version", positive=True) != (
                    DURABLE_SQLITE_SCHEMA_VERSION
                ):
                    raise AgentCodecError(
                        "durable SQLite metadata is incompatible with an unversioned database"
                    )
                else:
                    _store_freshness_meta(meta)
                connection.execute(f"PRAGMA user_version = {DURABLE_SQLITE_SCHEMA_VERSION}")
            elif version in {1, 2, 3, 4, 5}:
                if meta is None or _row_int(meta, "schema_version", positive=True) != version:
                    raise AgentCodecError(
                        "durable SQLite migration metadata is missing or incompatible"
                    )

                raw_epoch = meta["store_epoch"]
                if raw_epoch is None:
                    store_epoch = str(uuid4())
                elif isinstance(raw_epoch, str):
                    try:
                        parsed_epoch = UUID(raw_epoch)
                    except ValueError as exception:
                        raise AgentCodecError(
                            "durable SQLite migration store epoch is invalid"
                        ) from exception
                    if str(parsed_epoch) != raw_epoch:
                        raise AgentCodecError(
                            "durable SQLite migration store epoch is not canonical"
                        )
                    store_epoch = raw_epoch
                else:
                    raise AgentCodecError("durable SQLite migration store epoch is invalid")

                store_generation = _row_int(meta, "store_generation")
                witness_initialized = _row_int(
                    meta,
                    "freshness_witness_initialized",
                )
                if (
                    store_generation < 0
                    or store_generation > MAX_DURABLE_STORE_GENERATION
                    or witness_initialized not in {0, 1}
                ):
                    raise AgentCodecError("durable SQLite migration freshness metadata is invalid")

                cursor = connection.execute(
                    """
                    UPDATE durable_meta
                    SET
                        schema_version = ?,
                        store_epoch = ?,
                        store_generation = ?,
                        freshness_witness_initialized = ?,
                        updated_at = ?
                    WHERE singleton = 1 AND schema_version = ?
                    """,
                    (
                        DURABLE_SQLITE_SCHEMA_VERSION,
                        store_epoch,
                        store_generation,
                        witness_initialized,
                        now,
                        version,
                    ),
                )
                if cursor.rowcount != 1:
                    raise AgentCodecError("durable SQLite migration did not update metadata")
                connection.execute(f"PRAGMA user_version = {DURABLE_SQLITE_SCHEMA_VERSION}")
            elif meta is None or _row_int(meta, "schema_version", positive=True) != (
                DURABLE_SQLITE_SCHEMA_VERSION
            ):
                raise AgentCodecError("durable SQLite metadata is missing or incompatible")
            else:
                _store_freshness_meta(meta)

            self._validate_schema(connection)
            self._validate_structural_schema(connection)
            self._schema_cookie = int(connection.execute("PRAGMA schema_version").fetchone()[0])
            self._commit(connection)
            if self.freshness_witness_path is not None:
                self._refresh_freshness(connection)
        except AgentCodecError:
            self._rollback(connection)
            raise
        except sqlite3.Error as exception:
            self._rollback(connection)
            raise AgentServiceUnavailableError() from exception

    @staticmethod
    def _create_schema(connection: Connection) -> None:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS durable_meta (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                schema_version INTEGER NOT NULL,
                store_epoch TEXT NOT NULL,
                store_generation INTEGER NOT NULL
                    CHECK (
                        store_generation >= 0
                        AND store_generation <= 9223372036854775807
                    ),
                freshness_witness_initialized INTEGER NOT NULL
                    CHECK (freshness_witness_initialized IN (0, 1)),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS checkout_registrations (
                registration_key TEXT PRIMARY KEY
                    CHECK (length(registration_key) = 64),
                workspace_id TEXT NOT NULL UNIQUE,
                generation INTEGER NOT NULL
                    CHECK (
                        generation > 0
                        AND generation <= 9223372036854775807
                    ),
                registration_digest TEXT NOT NULL
                    CHECK (length(registration_digest) = 64),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS durable_runs (
                run_id TEXT PRIMARY KEY,
                current_sequence INTEGER NOT NULL CHECK (current_sequence > 0),
                current_version INTEGER NOT NULL CHECK (current_version > 0),
                current_checkpoint_id TEXT NOT NULL,
                current_digest TEXT NOT NULL CHECK (length(current_digest) = 64),
                history_bytes INTEGER NOT NULL CHECK (history_bytes >= 0),
                recovery_attempts INTEGER NOT NULL DEFAULT 0
                    CHECK (recovery_attempts >= 0),
                terminal INTEGER NOT NULL CHECK (terminal IN (0, 1)),
                updated_at TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS durable_checkpoints (
                run_id TEXT NOT NULL,
                sequence INTEGER NOT NULL CHECK (sequence > 0),
                checkpoint_id TEXT NOT NULL,
                run_version INTEGER NOT NULL CHECK (run_version > 0),
                digest TEXT NOT NULL CHECK (length(digest) = 64),
                previous_digest TEXT,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL,
                payload BLOB NOT NULL,
                payload_bytes INTEGER NOT NULL CHECK (payload_bytes > 0),
                PRIMARY KEY (run_id, sequence),
                UNIQUE (run_id, checkpoint_id),
                FOREIGN KEY (run_id) REFERENCES durable_runs(run_id) ON DELETE CASCADE
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS durable_leases (
                run_id TEXT PRIMARY KEY,
                generation INTEGER NOT NULL CHECK (generation > 0),
                active INTEGER NOT NULL CHECK (active IN (0, 1)),
                lease_id TEXT NOT NULL,
                owner_id TEXT NOT NULL,
                acquired_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS durable_protected_payloads (
                reference TEXT PRIMARY KEY,
                run_id TEXT NOT NULL,
                sequence INTEGER NOT NULL CHECK (sequence > 0),
                checkpoint_id TEXT NOT NULL,
                schema_version INTEGER NOT NULL CHECK (schema_version > 0),
                profile TEXT NOT NULL,
                key_version TEXT NOT NULL,
                plaintext_bytes INTEGER NOT NULL CHECK (plaintext_bytes >= 0),
                ciphertext_bytes INTEGER NOT NULL CHECK (ciphertext_bytes > 0),
                ciphertext_digest TEXT NOT NULL CHECK (length(ciphertext_digest) = 64),
                created_at TEXT NOT NULL,
                ciphertext BLOB NOT NULL,
                UNIQUE (run_id, sequence),
                UNIQUE (run_id, checkpoint_id),
                FOREIGN KEY (run_id, sequence)
                    REFERENCES durable_checkpoints(run_id, sequence)
                    ON DELETE CASCADE
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS durable_tombstones (
                run_id TEXT PRIMARY KEY,
                terminal_status TEXT NOT NULL,
                terminal_version INTEGER NOT NULL CHECK (terminal_version > 0),
                final_checkpoint_digest TEXT NOT NULL
                    CHECK (length(final_checkpoint_digest) = 64),
                deletion_generation INTEGER NOT NULL
                    CHECK (deletion_generation > 0),
                terminal_at TEXT NOT NULL,
                retain_until TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS durable_tombstones_retention
            ON durable_tombstones(retain_until, run_id)
            """
        )
        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS durable_runs_recovery
            ON durable_runs(terminal, run_id)
            """
        )
        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS durable_checkpoints_identity
            ON durable_checkpoints(run_id, checkpoint_id)
            """
        )

    @staticmethod
    def _ensure_recovery_attempts_column(connection: Connection) -> None:
        columns = {
            str(row["name"])
            for row in connection.execute("PRAGMA table_info(durable_runs)").fetchall()
        }
        if "recovery_attempts" not in columns:
            connection.execute(
                """
                ALTER TABLE durable_runs
                ADD COLUMN recovery_attempts INTEGER NOT NULL DEFAULT 0
                    CHECK (recovery_attempts >= 0)
                """
            )

    @staticmethod
    def _ensure_store_freshness_columns(connection: Connection) -> None:
        columns = {
            str(row["name"])
            for row in connection.execute("PRAGMA table_info(durable_meta)").fetchall()
        }
        if "store_epoch" not in columns:
            connection.execute("ALTER TABLE durable_meta ADD COLUMN store_epoch TEXT")
        if "store_generation" not in columns:
            connection.execute(
                """
                ALTER TABLE durable_meta
                ADD COLUMN store_generation INTEGER NOT NULL DEFAULT 0
                    CHECK (
                        store_generation >= 0
                        AND store_generation <= 9223372036854775807
                    )
                """
            )
        if "freshness_witness_initialized" not in columns:
            connection.execute(
                """
                ALTER TABLE durable_meta
                ADD COLUMN freshness_witness_initialized INTEGER NOT NULL DEFAULT 0
                    CHECK (freshness_witness_initialized IN (0, 1))
                """
            )

    @staticmethod
    def _validate_structural_schema(connection: Connection) -> None:
        reference = sqlite3.connect(":memory:")
        reference.row_factory = sqlite3.Row
        try:
            _SQLiteDurableDatabase._create_schema(reference)
            tables = reference.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
            for table in tables:
                name = str(table["name"])
                expected = {
                    row["name"]: row for row in reference.execute(f"PRAGMA table_info({name})")
                }
                actual = {
                    row["name"]: row for row in connection.execute(f"PRAGMA table_info({name})")
                }
                if expected.keys() != actual.keys():
                    raise AgentCodecError("durable SQLite table inventory is incompatible")
                for column, row in expected.items():
                    found = actual[column]
                    if (
                        row["type"].upper() != found["type"].upper()
                        or row["pk"] != found["pk"]
                        or (
                            row["notnull"] != found["notnull"]
                            and (name, column) != ("durable_meta", "store_epoch")
                        )
                    ):
                        raise AgentCodecError("durable SQLite column constraints are incompatible")
                expected_fk = {
                    tuple(row) for row in reference.execute(f"PRAGMA foreign_key_list({name})")
                }
                actual_fk = {
                    tuple(row) for row in connection.execute(f"PRAGMA foreign_key_list({name})")
                }
                if expected_fk != actual_fk:
                    raise AgentCodecError("durable SQLite foreign keys are incompatible")

                def index_signature(db: Connection, index: sqlite3.Row) -> tuple[object, ...]:
                    index_name = str(index["name"]).replace('"', '""')
                    return (
                        index["origin"],
                        index["unique"],
                        index["partial"],
                        tuple(
                            (row["seqno"], row["name"], row["desc"], row["coll"])
                            for row in db.execute(f'PRAGMA index_xinfo("{index_name}")')
                            if row["key"]
                        ),
                    )

                actual_indexes = list(connection.execute(f"PRAGMA index_list({name})"))
                for index in reference.execute(f"PRAGMA index_list({name})"):
                    signature = index_signature(reference, index)
                    if not any(
                        index_signature(connection, found) == signature
                        and (index["origin"] != "c" or found["name"] == index["name"])
                        for found in actual_indexes
                    ):
                        raise AgentCodecError("durable SQLite index constraints are incompatible")
        finally:
            reference.close()

    @staticmethod
    def _validate_schema(connection: Connection) -> None:
        version = int(connection.execute("PRAGMA user_version").fetchone()[0])
        if version != DURABLE_SQLITE_SCHEMA_VERSION:
            raise AgentCodecError("unsupported durable SQLite schema version")
        row = connection.execute(
            """
            SELECT
                schema_version,
                store_epoch,
                store_generation,
                freshness_witness_initialized
            FROM durable_meta
            WHERE singleton = 1
            """
        ).fetchone()
        if row is None or _row_int(row, "schema_version", positive=True) != (
            DURABLE_SQLITE_SCHEMA_VERSION
        ):
            raise AgentCodecError("durable SQLite metadata is missing or incompatible")
        _store_freshness_meta(row)
        columns = {
            str(item["name"])
            for item in connection.execute("PRAGMA table_info(durable_runs)").fetchall()
        }
        if "recovery_attempts" not in columns:
            raise AgentCodecError("durable SQLite recovery bookkeeping is missing")

        checkout_columns = {
            str(item["name"])
            for item in connection.execute("PRAGMA table_info(checkout_registrations)").fetchall()
        }
        if checkout_columns != {
            "registration_key",
            "workspace_id",
            "generation",
            "registration_digest",
            "created_at",
            "updated_at",
        }:
            raise AgentCodecError(
                "durable SQLite checkout registration schema is missing or incompatible"
            )


class SQLiteDurableLeaseManager(DurableLeaseManager):
    """Persistent fenced lease manager backed by the RFC-0028 SQLite schema."""

    def __init__(
        self,
        path: str | Path,
        *,
        limits: DurableRunLimits | None = None,
        busy_timeout_ms: int = DEFAULT_DURABLE_SQLITE_BUSY_TIMEOUT_MS,
        create_parent: bool = True,
        fault_injector: ReliabilityFaultInjector | None = None,
        freshness_witness_path: str | Path | None = None,
    ) -> None:
        selected_limits = DurableRunLimits() if limits is None else limits
        if not isinstance(selected_limits, DurableRunLimits):
            raise TypeError("limits must be DurableRunLimits")
        selected_fault_injector = (
            NOOP_RELIABILITY_FAULT_INJECTOR if fault_injector is None else fault_injector
        )
        if not isinstance(selected_fault_injector, ReliabilityFaultInjector):
            raise TypeError("fault_injector must implement ReliabilityFaultInjector")
        self._limits = selected_limits
        self._fault_injector = selected_fault_injector
        database_path = Path(path).expanduser()
        selected_witness_path = (
            database_path.with_name(f"{database_path.name}.freshness")
            if freshness_witness_path is None
            else Path(freshness_witness_path).expanduser()
        )
        self._database = _SQLiteDurableDatabase(
            path,
            busy_timeout_ms=busy_timeout_ms,
            create_parent=create_parent,
            freshness_witness_path=selected_witness_path,
        )
        self._closed = False

    @property
    def path(self) -> Path:
        return self._database.path

    @property
    def freshness_witness_path(self) -> Path:
        witness = self._database.freshness_witness_path
        if witness is None:
            raise RuntimeError("durable SQLite freshness witness is not configured")
        return witness

    @property
    def limits(self) -> DurableRunLimits:
        return self._limits

    @property
    def closed(self) -> bool:
        return self._closed or self._database.closed

    async def acquire(
        self,
        run_id: DurableAgentRunId,
        *,
        owner_id: str,
        now: datetime,
    ) -> DurableLease:
        self._ensure_open()
        self._require_run_id(run_id)
        _require_timezone_aware(now, label="now")
        self._fault_injector.inject(ReliabilityFaultPoint.LEASE_BEFORE_ACQUIRE)

        async with self._database.lock:
            self._ensure_open()
            connection = self._database.writer_connection()
            try:
                connection.execute("BEGIN IMMEDIATE")
                self._database._refresh_freshness(connection)
                if (
                    self._database.freshness.category
                    is DurableStoreFreshnessCategory.STORE_IDENTITY_MISMATCH
                ):
                    raise AgentStateConflictError()
                row = connection.execute(
                    f"SELECT {_LEASE_COLUMNS} FROM durable_leases WHERE run_id = ?",
                    (str(run_id),),
                ).fetchone()

                previous_generation = 0
                if row is not None:
                    previous, active = _lease_from_row(row)
                    if previous.run_id != run_id or now < previous.acquired_at:
                        raise AgentStateConflictError()
                    if active and now < previous.expires_at:
                        raise AgentStateConflictError()
                    previous_generation = previous.generation.value

                try:
                    generation = FencingGeneration(previous_generation + 1)
                except ValueError as exception:
                    raise AgentLimitExceededError() from exception

                lease = DurableLease(
                    run_id=run_id,
                    lease_id=DurableLeaseId(),
                    owner_id=owner_id,
                    generation=generation,
                    acquired_at=now,
                    expires_at=now + self._limits.lease_duration,
                )
                connection.execute(
                    """
                    INSERT INTO durable_leases (
                        run_id, generation, active, lease_id, owner_id, acquired_at, expires_at
                    ) VALUES (?, ?, 1, ?, ?, ?, ?)
                    ON CONFLICT(run_id) DO UPDATE SET
                        generation = excluded.generation,
                        active = 1,
                        lease_id = excluded.lease_id,
                        owner_id = excluded.owner_id,
                        acquired_at = excluded.acquired_at,
                        expires_at = excluded.expires_at
                    """,
                    (
                        str(run_id),
                        generation.value,
                        str(lease.lease_id),
                        lease.owner_id,
                        lease.acquired_at.isoformat(),
                        lease.expires_at.isoformat(),
                    ),
                )
                self._database._commit(connection)
                self._fault_injector.inject(ReliabilityFaultPoint.LEASE_AFTER_ACQUIRE)
                return lease
            except sqlite3.IntegrityError as exception:
                self._database._rollback(connection)
                raise AgentStateConflictError() from exception
            except sqlite3.Error as exception:
                self._database._rollback(connection)
                raise AgentServiceUnavailableError() from exception
            except BaseException:
                self._database._rollback(connection)
                raise

    async def get_current(
        self,
        run_id: DurableAgentRunId,
        *,
        now: datetime,
    ) -> DurableLease | None:
        self._ensure_open()
        self._require_run_id(run_id)
        _require_timezone_aware(now, label="now")

        async with self._database.lock:
            self._ensure_open()
            connection = self._database.writer_connection()
            try:
                row = connection.execute(
                    f"SELECT {_LEASE_COLUMNS} FROM durable_leases WHERE run_id = ?",
                    (str(run_id),),
                ).fetchone()
            except sqlite3.Error as exception:
                raise AgentServiceUnavailableError() from exception
            if row is None:
                return None
            lease, active = _lease_from_row(row)
            if lease.run_id != run_id:
                raise AgentCodecError("persisted durable lease changed run identity")
            if not active:
                return None
            if now < lease.acquired_at:
                raise AgentStateConflictError()
            if now >= lease.expires_at:
                return None
            return lease

    async def renew(
        self,
        lease: DurableLease,
        *,
        now: datetime,
    ) -> DurableLease:
        self._ensure_open()
        self._require_lease(lease)
        _require_timezone_aware(now, label="now")
        self._fault_injector.inject(ReliabilityFaultPoint.LEASE_BEFORE_RENEW)

        async with self._database.lock:
            self._ensure_open()
            connection = self._database.writer_connection()
            try:
                connection.execute("BEGIN IMMEDIATE")
                self._database.require_current_freshness(connection)
                current = _require_current_lease(connection, lease, now=now)
                renewed = DurableLease(
                    run_id=current.run_id,
                    lease_id=current.lease_id,
                    owner_id=current.owner_id,
                    generation=current.generation,
                    acquired_at=now,
                    expires_at=now + self._limits.lease_duration,
                )
                cursor = connection.execute(
                    """
                    UPDATE durable_leases
                    SET acquired_at = ?, expires_at = ?
                    WHERE run_id = ? AND generation = ? AND lease_id = ? AND active = 1
                    """,
                    (
                        renewed.acquired_at.isoformat(),
                        renewed.expires_at.isoformat(),
                        str(renewed.run_id),
                        renewed.generation.value,
                        str(renewed.lease_id),
                    ),
                )
                if cursor.rowcount != 1:
                    raise AgentStateConflictError()
                self._database._commit(connection)
                self._fault_injector.inject(ReliabilityFaultPoint.LEASE_AFTER_RENEW)
                return renewed
            except sqlite3.Error as exception:
                self._database._rollback(connection)
                raise AgentServiceUnavailableError() from exception
            except BaseException:
                self._database._rollback(connection)
                raise

    async def require_current(
        self,
        lease: DurableLease,
        *,
        now: datetime,
    ) -> DurableLease:
        self._ensure_open()
        self._require_lease(lease)
        _require_timezone_aware(now, label="now")

        async with self._database.lock:
            self._ensure_open()
            connection = self._database.writer_connection()
            try:
                connection.execute("BEGIN IMMEDIATE")
                self._database.require_current_freshness(connection)
                current = _require_current_lease(connection, lease, now=now)
                self._database._commit(connection)
                return current
            except sqlite3.Error as exception:
                self._database._rollback(connection)
                raise AgentServiceUnavailableError() from exception
            except BaseException:
                self._database._rollback(connection)
                raise

    @asynccontextmanager
    async def guard_current(
        self,
        lease: DurableLease,
        *,
        now: datetime,
    ) -> AsyncIterator[DurableLease]:
        self._ensure_open()
        self._require_lease(lease)
        _require_timezone_aware(now, label="now")

        async with self._database.lock:
            self._ensure_open()
            connection = self._database.writer_connection()
            try:
                connection.execute("BEGIN IMMEDIATE")
                self._database.require_current_freshness(connection)
                current = _require_current_lease(connection, lease, now=now)
                yield current
                self._database._commit(connection)
            except sqlite3.Error as exception:
                self._database._rollback(connection)
                raise AgentServiceUnavailableError() from exception
            except BaseException:
                self._database._rollback(connection)
                raise

    async def release(
        self,
        lease: DurableLease,
        *,
        now: datetime,
    ) -> None:
        self._ensure_open()
        self._require_lease(lease)
        _require_timezone_aware(now, label="now")

        async with self._database.lock:
            self._ensure_open()
            connection = self._database.writer_connection()
            try:
                connection.execute("BEGIN IMMEDIATE")
                self._database._refresh_freshness(connection)
                if (
                    self._database.freshness.category
                    is DurableStoreFreshnessCategory.STORE_IDENTITY_MISMATCH
                ):
                    raise AgentStateConflictError()
                current = _require_current_lease(connection, lease, now=now)
                cursor = connection.execute(
                    """
                    UPDATE durable_leases
                    SET active = 0
                    WHERE run_id = ? AND generation = ? AND lease_id = ? AND active = 1
                    """,
                    (
                        str(current.run_id),
                        current.generation.value,
                        str(current.lease_id),
                    ),
                )
                if cursor.rowcount != 1:
                    raise AgentStateConflictError()
                self._database._commit(connection)
            except sqlite3.Error as exception:
                self._database._rollback(connection)
                raise AgentServiceUnavailableError() from exception
            except BaseException:
                self._database._rollback(connection)
                raise

    async def close(self) -> None:
        self._closed = True
        await self._database.close()

    @staticmethod
    def _require_run_id(run_id: DurableAgentRunId) -> None:
        if not isinstance(run_id, DurableAgentRunId):
            raise TypeError("run_id must be DurableAgentRunId")

    @staticmethod
    def _require_lease(lease: DurableLease) -> None:
        if not isinstance(lease, DurableLease):
            raise TypeError("lease must be DurableLease")

    def _ensure_open(self) -> None:
        if self.closed:
            raise RuntimeError("durable SQLite lease manager is closed")


class SQLiteDurableRunStore(DurableRunStore):
    """File-backed durable run history with atomic fenced SQLite mutations."""

    def __init__(
        self,
        path: str | Path,
        *,
        codec: CheckpointCodec | None = None,
        limits: DurableRunLimits | None = None,
        lease_manager: SQLiteDurableLeaseManager | None = None,
        busy_timeout_ms: int = DEFAULT_DURABLE_SQLITE_BUSY_TIMEOUT_MS,
        create_parent: bool = True,
        freshness_witness_path: str | Path | None = None,
    ) -> None:
        selected_codec = CanonicalCheckpointCodec() if codec is None else codec
        selected_limits = DurableRunLimits() if limits is None else limits
        if not isinstance(selected_codec, CheckpointCodec):
            raise TypeError("codec must implement CheckpointCodec")
        if not isinstance(selected_limits, DurableRunLimits):
            raise TypeError("limits must be DurableRunLimits")

        self._codec = selected_codec
        self._limits = selected_limits
        database_path = Path(path).expanduser()
        selected_witness_path = (
            database_path.with_name(f"{database_path.name}.freshness")
            if freshness_witness_path is None
            else Path(freshness_witness_path).expanduser()
        )
        self._database = _SQLiteDurableDatabase(
            path,
            busy_timeout_ms=busy_timeout_ms,
            create_parent=create_parent,
            freshness_witness_path=selected_witness_path,
        )
        if lease_manager is None:
            self._lease_manager = SQLiteDurableLeaseManager(
                self._database.path,
                limits=selected_limits,
                busy_timeout_ms=busy_timeout_ms,
                create_parent=False,
                freshness_witness_path=self._database.freshness_witness_path,
            )
            self._owns_lease_manager = True
        else:
            if not isinstance(lease_manager, SQLiteDurableLeaseManager):
                raise TypeError("lease_manager must be SQLiteDurableLeaseManager")
            if lease_manager.path != self._database.path:
                raise ValueError("lease_manager must use the same SQLite durable path")
            if lease_manager.freshness_witness_path != self._database.freshness_witness_path:
                raise ValueError("lease_manager must use the same freshness witness path")
            if lease_manager.limits != selected_limits:
                raise ValueError("lease_manager limits must match store limits")
            self._lease_manager = lease_manager
            self._owns_lease_manager = False
        self._closed = False

    @property
    def path(self) -> Path:
        return self._database.path

    @property
    def limits(self) -> DurableRunLimits:
        return self._limits

    @property
    def freshness_witness_path(self) -> Path:
        witness = self._database.freshness_witness_path
        if witness is None:
            raise RuntimeError("durable SQLite freshness witness is not configured")
        return witness

    @property
    def lease_manager(self) -> SQLiteDurableLeaseManager:
        return self._lease_manager

    @property
    def closed(self) -> bool:
        return self._closed or self._database.closed

    async def get_store_freshness(self) -> DurableStoreFreshnessSnapshot:
        """Return bounded content-free restore freshness evidence."""

        self._ensure_open()
        async with self._database.lock:
            self._ensure_open()
            self._database.writer_connection()
            return self._database.freshness

    async def resolve_checkout_registration_identity(
        self,
        *,
        registration_key: str,
        registration_digest: str,
    ) -> CheckoutRegistrationIdentity:
        """Resolve one stable checkout UUID and monotonic configuration generation."""

        key = _require_checkout_registration_digest(
            registration_key,
            label="registration_key",
        )
        digest = _require_checkout_registration_digest(
            registration_digest,
            label="registration_digest",
        )
        self._ensure_open()
        now = datetime.now(UTC)

        async with self._database.lock:
            self._ensure_open()
            connection = self._database.writer_connection()
            try:
                connection.execute("BEGIN IMMEDIATE")
                self._database.require_current_freshness(connection)

                row = connection.execute(
                    """
                    SELECT workspace_id, generation, registration_digest
                    FROM checkout_registrations
                    WHERE registration_key = ?
                    """,
                    (key,),
                ).fetchone()

                freshness_generation: int | None = None
                if row is None:
                    identity = CheckoutRegistrationIdentity(
                        workspace_id=uuid4(),
                        generation=1,
                    )
                    connection.execute(
                        """
                        INSERT INTO checkout_registrations (
                            registration_key,
                            workspace_id,
                            generation,
                            registration_digest,
                            created_at,
                            updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (
                            key,
                            str(identity.workspace_id),
                            identity.generation,
                            digest,
                            now.isoformat(),
                            now.isoformat(),
                        ),
                    )
                    freshness_generation = self._advance_store_generation(
                        connection,
                        now=now,
                    )
                else:
                    identity, persisted_digest = _checkout_registration_identity_from_row(row)
                    if persisted_digest != digest:
                        if identity.generation >= _MAX_CHECKOUT_REGISTRATION_GENERATION:
                            raise AgentLimitExceededError()
                        next_identity = CheckoutRegistrationIdentity(
                            workspace_id=identity.workspace_id,
                            generation=identity.generation + 1,
                        )
                        cursor = connection.execute(
                            """
                            UPDATE checkout_registrations
                            SET
                                generation = ?,
                                registration_digest = ?,
                                updated_at = ?
                            WHERE registration_key = ?
                              AND workspace_id = ?
                              AND generation = ?
                              AND registration_digest = ?
                            """,
                            (
                                next_identity.generation,
                                digest,
                                now.isoformat(),
                                key,
                                str(identity.workspace_id),
                                identity.generation,
                                persisted_digest,
                            ),
                        )
                        if cursor.rowcount != 1:
                            raise AgentStateConflictError()
                        identity = next_identity
                        freshness_generation = self._advance_store_generation(
                            connection,
                            now=now,
                        )

                self._database._commit(connection)
                if freshness_generation is not None:
                    self._database.publish_store_generation(freshness_generation)
                return identity
            except sqlite3.IntegrityError as exception:
                self._database._rollback(connection)
                raise AgentStateConflictError() from exception
            except sqlite3.Error as exception:
                self._database._rollback(connection)
                raise AgentServiceUnavailableError() from exception
            except BaseException:
                self._database._rollback(connection)
                raise

    async def create(self, checkpoint: CheckpointEnvelope) -> None:
        """Create one metadata-only durable run checkpoint."""

        await self._create(checkpoint, protected_payload=None)

    async def create_protected(
        self,
        checkpoint: CheckpointEnvelope,
        *,
        protected_payload: bytes,
    ) -> None:
        """Atomically create one run checkpoint and its protected ciphertext."""

        await self._create(checkpoint, protected_payload=protected_payload)

    async def _create(
        self,
        checkpoint: CheckpointEnvelope,
        *,
        protected_payload: bytes | None,
    ) -> None:
        self._ensure_open()
        encoded, decoded = self._prepare_checkpoint(checkpoint)
        protected = validate_protected_payload_for_checkpoint(
            decoded,
            protected_payload,
            limits=self._limits,
        )
        if (
            decoded.sequence.value != 1
            or decoded.run_version.value != 1
            or decoded.previous_digest is not None
        ):
            raise AgentStateConflictError()
        self._require_history_bounds(checkpoint_count=1, total_bytes=len(encoded))

        async with self._database.lock:
            self._ensure_open()
            connection = self._database.writer_connection()
            try:
                connection.execute("BEGIN IMMEDIATE")
                self._database.require_current_freshness(connection)

                freshness_generation: int | None = None
                existing = connection.execute(
                    "SELECT 1 FROM durable_runs WHERE run_id = ?",
                    (str(decoded.durable_run_id),),
                ).fetchone()

                tombstone = connection.execute(
                    """
                    SELECT 1
                    FROM durable_tombstones
                    WHERE run_id = ?
                    """,
                    (str(decoded.durable_run_id),),
                ).fetchone()

                if existing is not None or tombstone is not None:
                    raise AgentStateConflictError()

                self._insert_run(connection, decoded, history_bytes=len(encoded))
                self._insert_checkpoint(connection, decoded, encoded)
                if protected is not None:
                    self._insert_protected_payload(connection, decoded, protected)

                connection.execute(
                    "UPDATE durable_leases SET active = 0 WHERE run_id = ? AND active = 1",
                    (str(decoded.durable_run_id),),
                )
                if decoded.status.terminal:
                    freshness_generation = self._advance_store_generation(
                        connection,
                        now=decoded.created_at,
                    )
                self._database._commit(connection)
                if freshness_generation is not None:
                    self._database.publish_store_generation(freshness_generation)
            except sqlite3.IntegrityError as exception:
                self._database._rollback(connection)
                raise AgentStateConflictError() from exception
            except sqlite3.Error as exception:
                self._database._rollback(connection)
                raise AgentServiceUnavailableError() from exception
            except BaseException:
                self._database._rollback(connection)
                raise

    async def get_current(
        self,
        run_id: DurableAgentRunId,
    ) -> CheckpointEnvelope | None:
        self._ensure_open()
        self._require_run_id(run_id)

        async with self._database.lock:
            self._ensure_open()
            connection = self._database.writer_connection()
            try:
                connection.execute("BEGIN")
                run_row = self._run_row(connection, run_id)
                if run_row is None:
                    self._database._commit(connection)
                    return None
                checkpoint = self._current_checkpoint(connection, run_row)
                self._database._commit(connection)
                return checkpoint
            except sqlite3.Error as exception:
                self._database._rollback(connection)
                raise AgentServiceUnavailableError() from exception
            except BaseException:
                self._database._rollback(connection)
                raise

    async def list_history(
        self,
        run_id: DurableAgentRunId,
        *,
        limit: int,
    ) -> tuple[CheckpointEnvelope, ...]:
        self._ensure_open()
        self._require_run_id(run_id)
        self._require_history_limit(limit)

        async with self._database.lock:
            self._ensure_open()
            connection = self._database.writer_connection()
            try:
                connection.execute("BEGIN")
                run_row = self._run_row(connection, run_id)
                if run_row is None:
                    self._database._commit(connection)
                    return ()
                current_sequence = _row_int(run_row, "current_sequence", positive=True)
                rows = connection.execute(
                    f"""
                    SELECT {_CHECKPOINT_COLUMNS}
                    FROM durable_checkpoints
                    WHERE run_id = ?
                    ORDER BY sequence DESC
                    LIMIT ?
                    """,
                    (str(run_id), limit),
                ).fetchall()
                checkpoints = tuple(
                    reversed(tuple(self._decode_checkpoint_row(row) for row in rows))
                )
                self._validate_history_segment(
                    checkpoints,
                    run_id=run_id,
                    current_sequence=current_sequence,
                    requested_limit=limit,
                )
                if checkpoints:
                    self._validate_run_row(run_row, checkpoints[-1])
                self._database._commit(connection)
                return checkpoints
            except sqlite3.Error as exception:
                self._database._rollback(connection)
                raise AgentServiceUnavailableError() from exception
            except BaseException:
                self._database._rollback(connection)
                raise

    async def list_recovery_candidates(
        self,
        *,
        limit: int,
        after: DurableAgentRunId | None = None,
    ) -> tuple[DurableAgentRunId, ...]:
        self._ensure_open()
        self._require_recovery_limit(limit)
        if after is not None:
            self._require_run_id(after)

        async with self._database.lock:
            self._ensure_open()
            connection = self._database.writer_connection()
            if not self._database.automatic_recovery_available:
                return ()
            try:
                connection.execute("BEGIN")
                if after is None:
                    rows = connection.execute(
                        f"""
                        SELECT {_RUN_COLUMNS}
                        FROM durable_runs
                        WHERE terminal = 0 AND recovery_attempts < ?
                        ORDER BY run_id ASC
                        LIMIT ?
                        """,
                        (self._limits.max_recovery_attempts, limit),
                    ).fetchall()
                else:
                    rows = connection.execute(
                        f"""
                        SELECT {_RUN_COLUMNS}
                        FROM durable_runs
                        WHERE terminal = 0
                          AND recovery_attempts < ?
                          AND run_id > ?
                        ORDER BY run_id ASC
                        LIMIT ?
                        """,
                        (self._limits.max_recovery_attempts, str(after), limit),
                    ).fetchall()

                candidates: list[DurableAgentRunId] = []
                for row in rows:
                    try:
                        run_id = DurableAgentRunId(UUID(_row_text(row, "run_id")))
                    except (TypeError, ValueError) as exception:
                        raise AgentCodecError(
                            "persisted durable run identity is invalid"
                        ) from exception
                    checkpoint = self._current_checkpoint(connection, row)
                    if checkpoint.status.terminal:
                        raise AgentCodecError("persisted durable recovery index is inconsistent")
                    candidates.append(run_id)
                self._database._commit(connection)
                return tuple(candidates)
            except sqlite3.Error as exception:
                self._database._rollback(connection)
                raise AgentServiceUnavailableError() from exception
            except BaseException:
                self._database._rollback(connection)
                raise

    async def get_recovery_attempt_count(
        self,
        run_id: DurableAgentRunId,
    ) -> int:
        """Return persisted recovery-attempt bookkeeping for one live run."""

        self._ensure_open()
        self._require_run_id(run_id)

        async with self._database.lock:
            self._ensure_open()
            connection = self._database.writer_connection()
            try:
                connection.execute("BEGIN")
                run_row = self._run_row(connection, run_id)
                if run_row is None:
                    raise AgentStateConflictError()
                attempts = _row_int(run_row, "recovery_attempts")
                if attempts < 0 or attempts > MAX_RECOVERY_ATTEMPTS:
                    raise AgentCodecError("persisted recovery attempt count is invalid")
                self._database._commit(connection)
                return attempts
            except sqlite3.Error as exception:
                self._database._rollback(connection)
                raise AgentServiceUnavailableError() from exception
            except BaseException:
                self._database._rollback(connection)
                raise

    async def claim_recovery_attempt(
        self,
        run_id: DurableAgentRunId,
        *,
        lease: DurableLease,
        now: datetime,
    ) -> int:
        """Atomically consume one current fenced recovery attempt."""

        self._ensure_open()
        self._require_run_id(run_id)
        if not isinstance(lease, DurableLease):
            raise TypeError("lease must be DurableLease")
        _require_timezone_aware(now, label="now")
        if lease.run_id != run_id:
            raise AgentStateConflictError()
        if self._lease_manager.closed:
            raise RuntimeError("durable SQLite lease manager is closed")

        async with self._database.lock:
            self._ensure_open()
            connection = self._database.writer_connection()
            try:
                connection.execute("BEGIN IMMEDIATE")
                self._database.require_current_freshness(connection)

                _require_current_lease(connection, lease, now=now)
                run_row = self._run_row(connection, run_id)
                if run_row is None:
                    raise AgentStateConflictError()
                current = self._current_checkpoint(connection, run_row)
                if current.status.terminal:
                    raise AgentStateConflictError()

                attempts = _row_int(run_row, "recovery_attempts")
                if attempts < 0 or attempts > MAX_RECOVERY_ATTEMPTS:
                    raise AgentCodecError("persisted recovery attempt count is invalid")
                if attempts >= self._limits.max_recovery_attempts:
                    raise AgentLimitExceededError()

                cursor = connection.execute(
                    """
                    UPDATE durable_runs
                    SET recovery_attempts = recovery_attempts + 1
                    WHERE run_id = ?
                      AND terminal = 0
                      AND recovery_attempts = ?
                    """,
                    (str(run_id), attempts),
                )
                if cursor.rowcount != 1:
                    raise AgentStateConflictError()
                self._database._commit(connection)
                return attempts + 1
            except sqlite3.Error as exception:
                self._database._rollback(connection)
                raise AgentServiceUnavailableError() from exception
            except BaseException:
                self._database._rollback(connection)
                raise

    async def append(
        self,
        checkpoint: CheckpointEnvelope,
        *,
        expected_version: DurableRunVersion,
        lease: DurableLease,
        now: datetime,
    ) -> CheckpointEnvelope:
        """Append one metadata-only checkpoint under a current persisted lease."""

        return await self._append(
            checkpoint,
            expected_version=expected_version,
            lease=lease,
            now=now,
            protected_payload=None,
        )

    async def append_protected(
        self,
        checkpoint: CheckpointEnvelope,
        *,
        expected_version: DurableRunVersion,
        lease: DurableLease,
        now: datetime,
        protected_payload: bytes,
    ) -> CheckpointEnvelope:
        """Atomically append one checkpoint and its protected ciphertext."""

        return await self._append(
            checkpoint,
            expected_version=expected_version,
            lease=lease,
            now=now,
            protected_payload=protected_payload,
        )

    async def _append(
        self,
        checkpoint: CheckpointEnvelope,
        *,
        expected_version: DurableRunVersion,
        lease: DurableLease,
        now: datetime,
        protected_payload: bytes | None,
    ) -> CheckpointEnvelope:
        self._ensure_open()
        if not isinstance(expected_version, DurableRunVersion):
            raise TypeError("expected_version must be DurableRunVersion")
        if not isinstance(lease, DurableLease):
            raise TypeError("lease must be DurableLease")
        _require_timezone_aware(now, label="now")
        encoded, decoded = self._prepare_checkpoint(checkpoint)
        protected = validate_protected_payload_for_checkpoint(
            decoded,
            protected_payload,
            limits=self._limits,
        )
        if lease.run_id != decoded.durable_run_id:
            raise AgentStateConflictError()
        if self._lease_manager.closed:
            raise RuntimeError("durable SQLite lease manager is closed")

        async with self._database.lock:
            self._ensure_open()
            connection = self._database.writer_connection()
            try:
                connection.execute("BEGIN IMMEDIATE")
                self._database.require_current_freshness(connection)

                freshness_generation: int | None = None
                _require_current_lease(connection, lease, now=now)
                run_row = self._run_row(connection, decoded.durable_run_id)
                if run_row is None:
                    raise AgentStateConflictError()
                current = self._current_checkpoint(connection, run_row)
                self._validate_history_aggregate(connection, run_row)
                self._validate_append(
                    current=current,
                    candidate=decoded,
                    expected_version=expected_version,
                )

                next_total_bytes = _row_int(run_row, "history_bytes") + len(encoded)
                self._require_history_bounds(
                    checkpoint_count=decoded.sequence.value,
                    total_bytes=next_total_bytes,
                )

                self._insert_checkpoint(connection, decoded, encoded)
                if protected is not None:
                    self._insert_protected_payload(connection, decoded, protected)
                cursor = connection.execute(
                    """
                    UPDATE durable_runs
                    SET
                        current_sequence = ?,
                        current_version = ?,
                        current_checkpoint_id = ?,
                        current_digest = ?,
                        history_bytes = ?,
                        terminal = ?,
                        updated_at = ?
                    WHERE run_id = ? AND current_version = ?
                    """,
                    (
                        decoded.sequence.value,
                        decoded.run_version.value,
                        str(decoded.checkpoint_id),
                        decoded.digest.value,
                        next_total_bytes,
                        int(decoded.status.terminal),
                        decoded.created_at.isoformat(),
                        str(decoded.durable_run_id),
                        expected_version.value,
                    ),
                )
                if cursor.rowcount != 1:
                    raise AgentStateConflictError()
                if decoded.status.terminal and not current.status.terminal:
                    freshness_generation = self._advance_store_generation(
                        connection,
                        now=decoded.created_at,
                    )
                self._database._commit(connection)
                if freshness_generation is not None:
                    self._database.publish_store_generation(freshness_generation)
                return decoded
            except sqlite3.IntegrityError as exception:
                self._database._rollback(connection)
                raise AgentStateConflictError() from exception
            except sqlite3.Error as exception:
                self._database._rollback(connection)
                raise AgentServiceUnavailableError() from exception
            except BaseException:
                self._database._rollback(connection)
                raise

    async def get_protected_payload(
        self,
        checkpoint: CheckpointEnvelope,
        *,
        lease: DurableLease,
        now: datetime,
    ) -> bytes:
        """Read current ciphertext under the exact persisted lease and envelope."""

        self._ensure_open()
        if not isinstance(lease, DurableLease):
            raise TypeError("lease must be DurableLease")
        _require_timezone_aware(now, label="now")
        _, decoded = self._prepare_checkpoint(checkpoint)
        if lease.run_id != decoded.durable_run_id:
            raise AgentStateConflictError()
        if (
            decoded.metadata.payload_profile is not CheckpointPayloadProfile.PROTECTED_CONTENT
            or decoded.metadata.payload_reference is None
            or decoded.metadata.compatibility.payload_codec is None
        ):
            raise AgentStateConflictError()
        if self._lease_manager.closed:
            raise RuntimeError("durable SQLite lease manager is closed")

        async with self._database.lock:
            self._ensure_open()
            connection = self._database.writer_connection()
            try:
                connection.execute("BEGIN IMMEDIATE")
                _require_current_lease(connection, lease, now=now)
                run_row = self._run_row(connection, decoded.durable_run_id)
                if run_row is None:
                    raise AgentStateConflictError()
                current = self._current_checkpoint(connection, run_row)
                if current != decoded:
                    raise AgentStateConflictError()
                row = connection.execute(
                    f"""
                    SELECT {_PROTECTED_PAYLOAD_COLUMNS}
                    FROM durable_protected_payloads
                    WHERE run_id = ? AND sequence = ?
                    """,
                    (str(decoded.durable_run_id), decoded.sequence.value),
                ).fetchone()
                if row is None:
                    raise AgentCodecError("persisted protected payload is missing")
                protected = self._decode_protected_payload_row(row, decoded)
                self._database._commit(connection)
                return protected
            except sqlite3.Error as exception:
                self._database._rollback(connection)
                raise AgentServiceUnavailableError() from exception
            except BaseException:
                self._database._rollback(connection)
                raise

    async def get_tombstone(
        self,
        run_id: DurableAgentRunId,
    ) -> DurableRunTombstone | None:
        """Return persisted content-free anti-resurrection metadata."""

        self._ensure_open()
        self._require_run_id(run_id)

        async with self._database.lock:
            self._ensure_open()
            connection = self._database.writer_connection()
            try:
                connection.execute("BEGIN")

                run_row = self._run_row(connection, run_id)
                row = connection.execute(
                    f"""
                    SELECT {_TOMBSTONE_COLUMNS}
                    FROM durable_tombstones
                    WHERE run_id = ?
                    """,
                    (str(run_id),),
                ).fetchone()

                if run_row is not None and row is not None:
                    raise AgentCodecError("durable run exists alongside its tombstone")

                tombstone = None if row is None else _tombstone_from_row(row)

                self._database._commit(connection)
                return tombstone
            except sqlite3.Error as exception:
                self._database._rollback(connection)
                raise AgentServiceUnavailableError() from exception
            except BaseException:
                self._database._rollback(connection)
                raise

    async def tombstone_terminal_run(
        self,
        run_id: DurableAgentRunId,
        *,
        policy: RetentionPolicy,
        lease: DurableLease,
        now: datetime,
    ) -> DurableRunTombstone:
        """Atomically replace retained terminal history with a tombstone."""

        self._ensure_open()
        self._require_run_id(run_id)

        if not isinstance(policy, RetentionPolicy):
            raise TypeError("policy must be RetentionPolicy")

        if not isinstance(lease, DurableLease):
            raise TypeError("lease must be DurableLease")

        _require_timezone_aware(now, label="now")

        if lease.run_id != run_id:
            raise AgentStateConflictError()

        if self._lease_manager.closed:
            raise RuntimeError("durable SQLite lease manager is closed")

        async with self._database.lock:
            self._ensure_open()
            connection = self._database.writer_connection()
            try:
                connection.execute("BEGIN IMMEDIATE")
                self._database.require_current_freshness(connection)

                _require_current_lease(
                    connection,
                    lease,
                    now=now,
                )

                run_row = self._run_row(connection, run_id)

                tombstone_row = connection.execute(
                    f"""
                    SELECT {_TOMBSTONE_COLUMNS}
                    FROM durable_tombstones
                    WHERE run_id = ?
                    """,
                    (str(run_id),),
                ).fetchone()

                if run_row is not None and tombstone_row is not None:
                    raise AgentCodecError("durable run exists alongside its tombstone")

                if tombstone_row is not None:
                    tombstone = _tombstone_from_row(tombstone_row)
                    self._database._commit(connection)
                    return tombstone

                if run_row is None:
                    raise AgentStateConflictError()

                current = self._current_checkpoint(
                    connection,
                    run_row,
                )

                self._validate_history_aggregate(
                    connection,
                    run_row,
                )

                if not current.status.terminal:
                    raise AgentStateConflictError()

                if now < current.created_at:
                    raise AgentStateConflictError()

                if now < current.created_at + policy.metadata_retention:
                    raise AgentStateConflictError()

                tombstone = DurableRunTombstone(
                    run_id=run_id,
                    terminal_status=current.status,
                    terminal_version=current.run_version,
                    final_checkpoint_digest=current.digest,
                    deletion_generation=lease.generation,
                    terminal_at=current.created_at,
                    retain_until=(current.created_at + policy.tombstone_retention),
                )

                connection.execute(
                    """
                    INSERT INTO durable_tombstones (
                        run_id,
                        terminal_status,
                        terminal_version,
                        final_checkpoint_digest,
                        deletion_generation,
                        terminal_at,
                        retain_until
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(tombstone.run_id),
                        tombstone.terminal_status.value,
                        tombstone.terminal_version.value,
                        tombstone.final_checkpoint_digest.value,
                        tombstone.deletion_generation.value,
                        tombstone.terminal_at.isoformat(),
                        tombstone.retain_until.isoformat(),
                    ),
                )

                cursor = connection.execute(
                    """
                    DELETE FROM durable_runs
                    WHERE run_id = ?
                    """,
                    (str(run_id),),
                )

                if cursor.rowcount != 1:
                    raise AgentStateConflictError()

                freshness_generation = self._advance_store_generation(
                    connection,
                    now=now,
                )
                self._database._commit(connection)
                self._database.publish_store_generation(freshness_generation)
                return tombstone

            except sqlite3.IntegrityError as exception:
                self._database._rollback(connection)
                raise AgentStateConflictError() from exception

            except sqlite3.Error as exception:
                self._database._rollback(connection)
                raise AgentServiceUnavailableError() from exception

            except BaseException:
                self._database._rollback(connection)
                raise

    @staticmethod
    def _cleanup_lease_is_active(
        connection: Connection,
        run_id: DurableAgentRunId,
        *,
        now: datetime,
    ) -> bool:
        row = connection.execute(
            f"""
            SELECT {_LEASE_COLUMNS}
            FROM durable_leases
            WHERE run_id = ?
            """,
            (str(run_id),),
        ).fetchone()

        if row is None:
            return False

        lease, active = _lease_from_row(row)

        if lease.run_id != run_id:
            raise AgentCodecError("persisted durable lease changed run identity")

        if not active:
            return False

        if now < lease.acquired_at:
            raise AgentStateConflictError()

        return now < lease.expires_at

    async def list_cleanup_candidates(
        self,
        *,
        policy: RetentionPolicy,
        now: datetime,
        limit: int,
        after: DurableAgentRunId | None = None,
    ) -> tuple[DurableAgentRunId, ...]:
        """List due terminal runs and tombstones without active leases."""

        self._ensure_open()

        if not isinstance(policy, RetentionPolicy):
            raise TypeError("policy must be RetentionPolicy")

        _require_timezone_aware(now, label="now")
        self._require_recovery_limit(limit)

        if after is not None:
            self._require_run_id(after)

        if self._lease_manager.closed:
            raise RuntimeError("durable SQLite lease manager is closed")

        async with self._database.lock:
            self._ensure_open()
            connection = self._database.writer_connection()
            if not self._database.automatic_recovery_available:
                return ()

            try:
                connection.execute("BEGIN")

                if after is None:
                    run_rows = connection.execute(
                        f"""
                        SELECT {_RUN_COLUMNS}
                        FROM durable_runs
                        WHERE terminal = 1
                        ORDER BY run_id ASC
                        """
                    ).fetchall()

                    tombstone_rows = connection.execute(
                        f"""
                        SELECT {_TOMBSTONE_COLUMNS}
                        FROM durable_tombstones
                        ORDER BY run_id ASC
                        """
                    ).fetchall()
                else:
                    run_rows = connection.execute(
                        f"""
                        SELECT {_RUN_COLUMNS}
                        FROM durable_runs
                        WHERE terminal = 1
                          AND run_id > ?
                        ORDER BY run_id ASC
                        """,
                        (str(after),),
                    ).fetchall()

                    tombstone_rows = connection.execute(
                        f"""
                        SELECT {_TOMBSTONE_COLUMNS}
                        FROM durable_tombstones
                        WHERE run_id > ?
                        ORDER BY run_id ASC
                        """,
                        (str(after),),
                    ).fetchall()

                live: dict[
                    DurableAgentRunId,
                    Row,
                ] = {}

                for row in run_rows:
                    try:
                        run_id = DurableAgentRunId(UUID(_row_text(row, "run_id")))
                    except (TypeError, ValueError) as exception:
                        raise AgentCodecError(
                            "persisted durable run identity is invalid"
                        ) from exception

                    if run_id in live:
                        raise AgentCodecError("persisted durable run identity is duplicated")

                    live[run_id] = row

                tombstones: dict[
                    DurableAgentRunId,
                    DurableRunTombstone,
                ] = {}

                for row in tombstone_rows:
                    tombstone = _tombstone_from_row(row)

                    if tombstone.run_id in tombstones:
                        raise AgentCodecError("persisted durable tombstone identity is duplicated")

                    tombstones[tombstone.run_id] = tombstone

                overlap = live.keys() & tombstones.keys()

                if overlap:
                    raise AgentCodecError("durable run exists alongside its tombstone")

                ordered_ids = sorted(
                    (*live.keys(), *tombstones.keys()),
                    key=str,
                )

                candidates: list[DurableAgentRunId] = []

                for run_id in ordered_ids:
                    if run_id in live:
                        checkpoint = self._current_checkpoint(
                            connection,
                            live[run_id],
                        )

                        if not checkpoint.status.terminal:
                            raise AgentCodecError("persisted durable cleanup index is inconsistent")

                        due = checkpoint.created_at + policy.payload_retention

                        if now < due:
                            continue
                    else:
                        tombstone = tombstones[run_id]

                        if now < tombstone.retain_until:
                            continue

                    if self._cleanup_lease_is_active(
                        connection,
                        run_id,
                        now=now,
                    ):
                        continue

                    candidates.append(run_id)

                    if len(candidates) >= limit:
                        break

                self._database._commit(connection)
                return tuple(candidates)

            except sqlite3.Error as exception:
                self._database._rollback(connection)
                raise AgentServiceUnavailableError() from exception

            except BaseException:
                self._database._rollback(connection)
                raise

    async def delete_expired_protected_payloads(
        self,
        run_id: DurableAgentRunId,
        *,
        policy: RetentionPolicy,
        lease: DurableLease,
        now: datetime,
    ) -> bool:
        """Delete protected ciphertext after terminal payload retention."""

        self._ensure_open()
        self._require_run_id(run_id)

        if not isinstance(policy, RetentionPolicy):
            raise TypeError("policy must be RetentionPolicy")

        if not isinstance(lease, DurableLease):
            raise TypeError("lease must be DurableLease")

        _require_timezone_aware(now, label="now")

        if lease.run_id != run_id:
            raise AgentStateConflictError()

        if self._lease_manager.closed:
            raise RuntimeError("durable SQLite lease manager is closed")

        async with self._database.lock:
            self._ensure_open()
            connection = self._database.writer_connection()
            try:
                connection.execute("BEGIN IMMEDIATE")
                self._database.require_current_freshness(connection)

                _require_current_lease(
                    connection,
                    lease,
                    now=now,
                )

                run_row = self._run_row(
                    connection,
                    run_id,
                )

                if run_row is None:
                    raise AgentStateConflictError()

                current = self._current_checkpoint(
                    connection,
                    run_row,
                )

                self._validate_history_aggregate(
                    connection,
                    run_row,
                )

                if not current.status.terminal:
                    raise AgentStateConflictError()

                if now < current.created_at:
                    raise AgentStateConflictError()

                if now < current.created_at + policy.payload_retention:
                    raise AgentStateConflictError()

                cursor = connection.execute(
                    """
                    DELETE FROM durable_protected_payloads
                    WHERE run_id = ?
                    """,
                    (str(run_id),),
                )

                removed = cursor.rowcount > 0

                self._database._commit(connection)
                return removed

            except sqlite3.Error as exception:
                self._database._rollback(connection)
                raise AgentServiceUnavailableError() from exception

            except BaseException:
                self._database._rollback(connection)
                raise

    async def purge_expired_tombstone(
        self,
        run_id: DurableAgentRunId,
        *,
        lease: DurableLease,
        now: datetime,
    ) -> bool:
        """Purge one tombstone only after its retention boundary."""

        self._ensure_open()
        self._require_run_id(run_id)

        if not isinstance(lease, DurableLease):
            raise TypeError("lease must be DurableLease")

        _require_timezone_aware(now, label="now")

        if lease.run_id != run_id:
            raise AgentStateConflictError()

        if self._lease_manager.closed:
            raise RuntimeError("durable SQLite lease manager is closed")

        async with self._database.lock:
            self._ensure_open()
            connection = self._database.writer_connection()
            try:
                connection.execute("BEGIN IMMEDIATE")
                self._database.require_current_freshness(connection)

                _require_current_lease(
                    connection,
                    lease,
                    now=now,
                )

                run_row = self._run_row(
                    connection,
                    run_id,
                )

                row = connection.execute(
                    f"""
                    SELECT {_TOMBSTONE_COLUMNS}
                    FROM durable_tombstones
                    WHERE run_id = ?
                    """,
                    (str(run_id),),
                ).fetchone()

                if run_row is not None and row is not None:
                    raise AgentCodecError("durable run exists alongside its tombstone")

                if row is None:
                    self._database._commit(connection)
                    return False

                tombstone = _tombstone_from_row(row)

                if tombstone.run_id != run_id:
                    raise AgentCodecError("persisted durable tombstone changed run identity")

                if now < tombstone.retain_until:
                    raise AgentStateConflictError()

                cursor = connection.execute(
                    """
                    DELETE FROM durable_tombstones
                    WHERE run_id = ?
                    """,
                    (str(run_id),),
                )

                if cursor.rowcount != 1:
                    raise AgentStateConflictError()

                self._database._commit(connection)
                return True

            except sqlite3.Error as exception:
                self._database._rollback(connection)
                raise AgentServiceUnavailableError() from exception

            except BaseException:
                self._database._rollback(connection)
                raise

    async def close(self) -> None:
        self._closed = True
        await self._database.close()
        if self._owns_lease_manager:
            await self._lease_manager.close()

    @staticmethod
    def _advance_store_generation(
        connection: Connection,
        *,
        now: datetime,
    ) -> int:
        row = connection.execute(
            """
            SELECT store_generation
            FROM durable_meta
            WHERE singleton = 1
            """
        ).fetchone()
        if row is None:
            raise AgentCodecError("durable SQLite freshness metadata is missing")
        current = _row_int(row, "store_generation")
        if current < 0 or current >= MAX_DURABLE_STORE_GENERATION:
            raise AgentLimitExceededError()

        next_generation = current + 1
        cursor = connection.execute(
            """
            UPDATE durable_meta
            SET store_generation = ?, updated_at = ?
            WHERE singleton = 1 AND store_generation = ?
            """,
            (
                next_generation,
                now.isoformat(),
                current,
            ),
        )
        if cursor.rowcount != 1:
            raise AgentStateConflictError()
        return next_generation

    def _prepare_checkpoint(
        self,
        checkpoint: CheckpointEnvelope,
    ) -> tuple[bytes, CheckpointEnvelope]:
        if not isinstance(checkpoint, CheckpointEnvelope):
            raise TypeError("checkpoint must be CheckpointEnvelope")
        computed_digest = self._codec.digest(checkpoint)
        if computed_digest != checkpoint.digest:
            raise AgentCodecError("checkpoint digest does not match canonical content")
        encoded = self._codec.encode(checkpoint)
        if not isinstance(encoded, bytes):
            raise TypeError("checkpoint codec must return bytes")
        if not encoded or len(encoded) > self._limits.max_checkpoint_envelope_bytes:
            raise AgentLimitExceededError()
        decoded = self._codec.decode(encoded)
        if not isinstance(decoded, CheckpointEnvelope):
            raise TypeError("checkpoint codec must decode CheckpointEnvelope")
        if decoded != checkpoint:
            raise AgentCodecError("checkpoint codec round-trip changed the checkpoint")
        return encoded, decoded

    def _decode_checkpoint_row(self, row: Row) -> CheckpointEnvelope:
        payload = _blob_bytes(row["payload"])
        payload_bytes = _row_int(row, "payload_bytes", positive=True)
        if len(payload) != payload_bytes:
            raise AgentCodecError("persisted durable checkpoint size is inconsistent")
        if len(payload) > self._limits.max_checkpoint_envelope_bytes:
            raise AgentCodecError("persisted checkpoint exceeds the configured bound")
        try:
            decoded = self._codec.decode(payload)
        except (TypeError, ValueError, AgentCodecError) as exception:
            raise AgentCodecError("persisted durable checkpoint cannot be decoded") from exception
        if not isinstance(decoded, CheckpointEnvelope):
            raise AgentCodecError("persisted checkpoint decoded to an invalid type")
        if self._codec.digest(decoded) != decoded.digest:
            raise AgentCodecError("persisted checkpoint digest is invalid")

        previous_digest = _row_optional_text(row, "previous_digest")
        if (
            _row_text(row, "run_id") != str(decoded.durable_run_id)
            or _row_int(row, "sequence", positive=True) != decoded.sequence.value
            or _row_text(row, "checkpoint_id") != str(decoded.checkpoint_id)
            or _row_int(row, "run_version", positive=True) != decoded.run_version.value
            or _row_text(row, "digest") != decoded.digest.value
            or previous_digest
            != (None if decoded.previous_digest is None else decoded.previous_digest.value)
            or _row_text(row, "status") != decoded.status.value
            or _parse_datetime(row["created_at"]) != decoded.created_at
        ):
            raise AgentCodecError("persisted durable checkpoint metadata is inconsistent")
        return decoded

    def _current_checkpoint(
        self,
        connection: Connection,
        run_row: Row,
    ) -> CheckpointEnvelope:
        self._validate_history_aggregate(connection, run_row)
        run_id = _row_text(run_row, "run_id")
        sequence = _row_int(run_row, "current_sequence", positive=True)
        row = connection.execute(
            f"""
            SELECT {_CHECKPOINT_COLUMNS}
            FROM durable_checkpoints
            WHERE run_id = ? AND sequence = ?
            """,
            (run_id, sequence),
        ).fetchone()
        if row is None:
            raise AgentCodecError("persisted durable run head is missing")
        checkpoint = self._decode_checkpoint_row(row)
        self._validate_run_row(run_row, checkpoint)
        return checkpoint

    @staticmethod
    def _validate_run_row(
        run_row: Row,
        checkpoint: CheckpointEnvelope,
    ) -> None:
        terminal = _row_int(run_row, "terminal")
        recovery_attempts = _row_int(run_row, "recovery_attempts")
        if terminal not in {0, 1}:
            raise AgentCodecError("persisted durable terminal marker is invalid")
        if recovery_attempts < 0 or recovery_attempts > MAX_RECOVERY_ATTEMPTS:
            raise AgentCodecError("persisted recovery attempt count is invalid")
        if (
            _row_text(run_row, "run_id") != str(checkpoint.durable_run_id)
            or _row_int(run_row, "current_sequence", positive=True) != checkpoint.sequence.value
            or _row_int(run_row, "current_version", positive=True) != checkpoint.run_version.value
            or _row_text(run_row, "current_checkpoint_id") != str(checkpoint.checkpoint_id)
            or _row_text(run_row, "current_digest") != checkpoint.digest.value
            or bool(terminal) != checkpoint.status.terminal
        ):
            raise AgentCodecError("persisted durable run head metadata is inconsistent")

    def _validate_history_aggregate(
        self,
        connection: Connection,
        run_row: Row,
    ) -> None:
        row = connection.execute(
            """
            SELECT COUNT(*) AS checkpoint_count,
                   COALESCE(SUM(payload_bytes), 0) AS history_bytes,
                   COALESCE(MAX(sequence), 0) AS max_sequence
            FROM durable_checkpoints
            WHERE run_id = ?
            """,
            (_row_text(run_row, "run_id"),),
        ).fetchone()
        if row is None:
            raise AgentCodecError("persisted durable history metadata is missing")
        current_sequence = _row_int(run_row, "current_sequence", positive=True)
        if (
            _row_int(row, "checkpoint_count") != current_sequence
            or _row_int(row, "max_sequence") != current_sequence
            or _row_int(row, "history_bytes") != _row_int(run_row, "history_bytes")
        ):
            raise AgentCodecError("persisted durable history aggregate is inconsistent")

    def _insert_run(
        self,
        connection: Connection,
        checkpoint: CheckpointEnvelope,
        *,
        history_bytes: int,
    ) -> None:
        connection.execute(
            """
            INSERT INTO durable_runs (
                run_id,
                current_sequence,
                current_version,
                current_checkpoint_id,
                current_digest,
                history_bytes,
                recovery_attempts,
                terminal,
                updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(checkpoint.durable_run_id),
                checkpoint.sequence.value,
                checkpoint.run_version.value,
                str(checkpoint.checkpoint_id),
                checkpoint.digest.value,
                history_bytes,
                0,
                int(checkpoint.status.terminal),
                checkpoint.created_at.isoformat(),
            ),
        )

    @staticmethod
    def _insert_checkpoint(
        connection: Connection,
        checkpoint: CheckpointEnvelope,
        payload: bytes,
    ) -> None:
        connection.execute(
            """
            INSERT INTO durable_checkpoints (
                run_id,
                sequence,
                checkpoint_id,
                run_version,
                digest,
                previous_digest,
                status,
                created_at,
                payload,
                payload_bytes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(checkpoint.durable_run_id),
                checkpoint.sequence.value,
                str(checkpoint.checkpoint_id),
                checkpoint.run_version.value,
                checkpoint.digest.value,
                None if checkpoint.previous_digest is None else checkpoint.previous_digest.value,
                checkpoint.status.value,
                checkpoint.created_at.isoformat(),
                sqlite3.Binary(payload),
                len(payload),
            ),
        )

    @staticmethod
    def _insert_protected_payload(
        connection: Connection,
        checkpoint: CheckpointEnvelope,
        protected_payload: bytes,
    ) -> None:
        reference = checkpoint.metadata.payload_reference
        if reference is None:
            raise AgentStateConflictError()
        connection.execute(
            """
            INSERT INTO durable_protected_payloads (
                reference,
                run_id,
                sequence,
                checkpoint_id,
                schema_version,
                profile,
                key_version,
                plaintext_bytes,
                ciphertext_bytes,
                ciphertext_digest,
                created_at,
                ciphertext
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                reference.reference,
                str(checkpoint.durable_run_id),
                checkpoint.sequence.value,
                str(checkpoint.checkpoint_id),
                checkpoint.schema_version.value,
                checkpoint.metadata.payload_profile.value,
                reference.key_version,
                reference.plaintext_bytes,
                reference.ciphertext_bytes,
                reference.ciphertext_digest.value,
                reference.created_at.isoformat(),
                sqlite3.Binary(protected_payload),
            ),
        )

    def _decode_protected_payload_row(
        self,
        row: Row,
        checkpoint: CheckpointEnvelope,
    ) -> bytes:
        reference = checkpoint.metadata.payload_reference
        if reference is None:
            raise AgentStateConflictError()
        if (
            _row_text(row, "reference") != reference.reference
            or _row_text(row, "run_id") != str(checkpoint.durable_run_id)
            or _row_int(row, "sequence", positive=True) != checkpoint.sequence.value
            or _row_text(row, "checkpoint_id") != str(checkpoint.checkpoint_id)
            or _row_int(row, "schema_version", positive=True) != checkpoint.schema_version.value
            or _row_text(row, "profile") != checkpoint.metadata.payload_profile.value
            or _row_text(row, "key_version") != reference.key_version
            or _row_int(row, "plaintext_bytes") != reference.plaintext_bytes
            or _row_int(row, "ciphertext_bytes", positive=True) != reference.ciphertext_bytes
            or _row_text(row, "ciphertext_digest") != reference.ciphertext_digest.value
            or _parse_datetime(row["created_at"]) != reference.created_at
        ):
            raise AgentCodecError("persisted protected payload metadata is inconsistent")
        protected = validate_protected_payload_for_checkpoint(
            checkpoint,
            _blob_bytes(row["ciphertext"]),
            limits=self._limits,
        )
        if protected is None:
            raise AgentCodecError("persisted protected payload binding is invalid")
        return protected

    @staticmethod
    def _run_row(
        connection: Connection,
        run_id: DurableAgentRunId,
    ) -> Row | None:
        row = connection.execute(
            f"SELECT {_RUN_COLUMNS} FROM durable_runs WHERE run_id = ?",
            (str(run_id),),
        ).fetchone()
        if row is None:
            return None
        if not isinstance(row, sqlite3.Row):
            raise TypeError("SQLite durable run query returned an invalid row")
        return row

    def _validate_append(
        self,
        *,
        current: CheckpointEnvelope,
        candidate: CheckpointEnvelope,
        expected_version: DurableRunVersion,
    ) -> None:
        if current.status.terminal:
            raise AgentStateConflictError()
        if expected_version != current.run_version:
            raise AgentStateConflictError()
        if candidate.durable_run_id != current.durable_run_id:
            raise AgentStateConflictError()
        if candidate.agent_run_id != current.agent_run_id:
            raise AgentStateConflictError()
        if candidate.schema_version != current.schema_version:
            raise AgentStateConflictError()

        current_metadata = current.metadata
        candidate_metadata = candidate.metadata
        if (
            candidate_metadata.agent_id != current_metadata.agent_id
            or candidate_metadata.actor_id != current_metadata.actor_id
            or candidate_metadata.payload_profile is not current_metadata.payload_profile
            or candidate_metadata.budget.started_at != current_metadata.budget.started_at
            or candidate_metadata.budget.deadline != current_metadata.budget.deadline
            or candidate_metadata.retention_deadline != current_metadata.retention_deadline
        ):
            raise AgentStateConflictError()

        current_budget = current_metadata.budget
        candidate_budget = candidate_metadata.budget
        current_counters = (
            current_budget.steps,
            current_budget.model_turns,
            current_budget.tool_calls,
            current_budget.model_output_bytes,
            current_budget.tool_result_bytes,
            current_budget.input_tokens,
            current_budget.output_tokens,
        )
        candidate_counters = (
            candidate_budget.steps,
            candidate_budget.model_turns,
            candidate_budget.tool_calls,
            candidate_budget.model_output_bytes,
            candidate_budget.tool_result_bytes,
            candidate_budget.input_tokens,
            candidate_budget.output_tokens,
        )
        if any(
            candidate_value < current_value
            for current_value, candidate_value in zip(
                current_counters,
                candidate_counters,
                strict=True,
            )
        ):
            raise AgentStateConflictError()

        if candidate.sequence.value != current.sequence.value + 1:
            raise AgentStateConflictError()
        if candidate.run_version.value != current.run_version.value + 1:
            raise AgentStateConflictError()
        if candidate.previous_digest != current.digest:
            raise AgentStateConflictError()
        if candidate.created_at < current.created_at:
            raise AgentStateConflictError()

    @staticmethod
    def _validate_history_segment(
        checkpoints: tuple[CheckpointEnvelope, ...],
        *,
        run_id: DurableAgentRunId,
        current_sequence: int,
        requested_limit: int,
    ) -> None:
        expected_count = min(current_sequence, requested_limit)
        if len(checkpoints) != expected_count:
            raise AgentCodecError("persisted durable history is incomplete")
        if not checkpoints:
            return
        expected_first = current_sequence - expected_count + 1
        if checkpoints[0].sequence.value != expected_first:
            raise AgentCodecError("persisted durable history has a sequence gap")
        if checkpoints[-1].sequence.value != current_sequence:
            raise AgentCodecError("persisted durable history does not reach the run head")
        for checkpoint in checkpoints:
            if checkpoint.durable_run_id != run_id:
                raise AgentCodecError("persisted durable history changed run identity")
        for previous, current in pairwise(checkpoints):
            if (
                current.sequence.value != previous.sequence.value + 1
                or current.run_version.value != previous.run_version.value + 1
                or current.previous_digest != previous.digest
            ):
                raise AgentCodecError("persisted durable history chain is invalid")

    def _require_history_bounds(
        self,
        *,
        checkpoint_count: int,
        total_bytes: int,
    ) -> None:
        if checkpoint_count > self._limits.max_checkpoints:
            raise AgentLimitExceededError()
        if total_bytes > self._limits.max_checkpoint_history_bytes:
            raise AgentLimitExceededError()

    def _require_history_limit(self, limit: int) -> None:
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise TypeError("limit must be an integer")
        if limit <= 0:
            raise ValueError("limit must be greater than zero")
        if limit > self._limits.max_checkpoints:
            raise AgentLimitExceededError()

    @staticmethod
    def _require_recovery_limit(limit: int) -> None:
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise TypeError("limit must be an integer")
        if limit <= 0:
            raise ValueError("limit must be greater than zero")
        if limit > MAX_RECOVERY_CANDIDATE_PAGE:
            raise AgentLimitExceededError()

    @staticmethod
    def _require_run_id(run_id: DurableAgentRunId) -> None:
        if not isinstance(run_id, DurableAgentRunId):
            raise TypeError("run_id must be DurableAgentRunId")

    def _ensure_open(self) -> None:
        if self.closed:
            raise RuntimeError("durable SQLite run store is closed")
