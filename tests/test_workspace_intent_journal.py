import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest

from phoenix_os.agent import (
    AgentCodecError,
    AgentServiceUnavailableError,
    AgentStateConflictError,
    artifact_content_digest,
)
from phoenix_os.agent.workspace_intent_journal import (
    LocalWorkspaceWriteJournal,
    WorkspaceWriteIntent,
)
from test_agent_workspace_backing import _key


def intent(n: Any = 1) -> WorkspaceWriteIntent:
    return WorkspaceWriteIntent(UUID(int=n), _key(), None, artifact_content_digest(b"fixture"))


def test_explicit_provision_and_reopen(tmp_path: Path) -> None:
    path = tmp_path / "intent.sqlite3"
    journal = LocalWorkspaceWriteJournal(path, create=True)
    assert journal.pending() is None
    journal.begin(intent())
    assert LocalWorkspaceWriteJournal(path).pending() == intent()
    with pytest.raises(AgentStateConflictError):
        LocalWorkspaceWriteJournal(path, create=True)
    assert journal.pending() == intent()


@pytest.mark.parametrize("same", [True, False])
def test_second_writer_never_overwrites_pending_intent(tmp_path: Path, same: bool) -> None:
    path = tmp_path / "intent.sqlite3"
    first = LocalWorkspaceWriteJournal(path, create=True)
    second = LocalWorkspaceWriteJournal(path)
    first.begin(intent())
    with pytest.raises(AgentStateConflictError):
        second.begin(intent(1 if same else 2))
    assert second.pending() == intent()


@pytest.mark.parametrize("mismatch", ["token", "digest", "empty"])
def test_settlement_requires_exact_pending_identity(tmp_path: Path, mismatch: str) -> None:
    path = tmp_path / "intent.sqlite3"
    journal = LocalWorkspaceWriteJournal(path, create=True)
    wrong = intent(2)
    if mismatch != "empty":
        journal.begin(intent())
    if mismatch == "digest":
        wrong = replace(intent(), digest=artifact_content_digest(b"other"))
    with pytest.raises(AgentStateConflictError):
        journal.settle_confirmed(wrong)
    assert journal.pending() == (None if mismatch == "empty" else intent())
    if mismatch != "empty":
        journal.settle_confirmed(intent())
        assert LocalWorkspaceWriteJournal(path).pending() is None


@pytest.mark.parametrize("mode", ["missing", "empty", "foreign", "bad_row", "bad_schema"])
def test_unusable_journal_fails_closed_without_reset(tmp_path: Path, mode: str) -> None:
    path = tmp_path / "intent.sqlite3"
    if mode == "empty":
        path.touch()
    elif mode == "foreign":
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("CREATE TABLE unrelated (x INTEGER)")
    elif mode in {"bad_row", "bad_schema"}:
        j = LocalWorkspaceWriteJournal(path, create=True)
        j.begin(intent())
        with closing(sqlite3.connect(path)) as db, db:
            if mode == "bad_row":
                db.execute("UPDATE pending_write SET token='bad'")
            else:
                db.execute("CREATE TABLE unexpected (x INTEGER)")
    before = path.read_bytes() if path.exists() else None
    with pytest.raises((AgentCodecError, AgentServiceUnavailableError)):
        LocalWorkspaceWriteJournal(path)
    assert (path.read_bytes() if path.exists() else None) == before


def test_disappearing_journal_is_not_recreated(tmp_path: Path) -> None:
    path = tmp_path / "intent.sqlite3"
    j = LocalWorkspaceWriteJournal(path, create=True)
    path.unlink()
    with pytest.raises(AgentServiceUnavailableError):
        j.begin(intent())
    assert not path.exists()


def test_locked_journal_never_confirms_begin(tmp_path: Path) -> None:
    path = tmp_path / "intent.sqlite3"
    j = LocalWorkspaceWriteJournal(path, create=True)
    with closing(sqlite3.connect(path)) as blocker, blocker:
        blocker.execute("BEGIN IMMEDIATE")
        with pytest.raises(AgentServiceUnavailableError):
            j.begin(intent())
        blocker.rollback()
    assert j.pending() is None


def test_abrupt_process_exit_retains_intent(tmp_path: Path) -> None:
    path = tmp_path / "intent.sqlite3"
    LocalWorkspaceWriteJournal(path, create=True)
    script = """
import os, sys
from pathlib import Path
from uuid import UUID
from phoenix_os.agent.workspace_backing import WorkspaceBackingKey
from phoenix_os.agent.workspace_contracts import ArtifactDigest
from phoenix_os.agent.workspace_intent_journal import (
    LocalWorkspaceWriteJournal, WorkspaceWriteIntent,
)
j = LocalWorkspaceWriteJournal(Path(sys.argv[1]))
j.begin(WorkspaceWriteIntent(
    UUID(hex=sys.argv[2]), WorkspaceBackingKey(sys.argv[3]),
    None, ArtifactDigest(sys.argv[4]),
))
os._exit(73)
"""
    i = intent()
    env = dict(
        os.environ,
        PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"),
        PYTHONDONTWRITEBYTECODE="1",
    )
    cp = subprocess.run(
        [
            sys.executable,
            "-B",
            "-c",
            script,
            str(path),
            i.token.hex,
            i.candidate.value,
            i.digest.value,
        ],
        env=env,
        timeout=15,
        check=False,
    )
    assert cp.returncode == 73
    reopened = LocalWorkspaceWriteJournal(path)
    assert reopened.pending() == i
    with pytest.raises(AgentStateConflictError):
        reopened.begin(intent(2))
    reopened.settle_confirmed(i)
    assert reopened.pending() is None
