"""Find configured workspace paths that are stored on disk under another spelling.

This is advice for the local operator only. It reads directory names, never file content, and it
neither grants nor refuses anything: the checkout adapter still requires the exact stored name.
"""

from __future__ import annotations

import os
import stat
import unicodedata
from dataclasses import dataclass
from pathlib import Path

from phoenix_os.agent.checkout_workspace import canonical_checkout_logical_path
from phoenix_os.control_plane.operator_configuration import OperatorWorkspaceConfiguration


@dataclass(frozen=True, slots=True)
class WorkspacePathSpelling:
    """``stored`` is None when Phoenix would not accept the stored name in a configuration."""

    configured: str
    stored: str | None


def differently_spelled_workspace_paths(
    workspace: OperatorWorkspaceConfiguration,
) -> tuple[WorkspacePathSpelling, ...]:
    """Return the configured paths that differ from disk only in letter case or accent form.

    A path that is absent, ambiguous, unreadable, or behind a link is left out, never guessed.
    """

    found: list[WorkspacePathSpelling] = []
    for configured in sorted({*workspace.read_prefixes, *workspace.patch_prefixes}):
        try:
            stored = _stored_path(Path(workspace.root), configured)
        except OSError:
            continue
        if stored is None or stored == configured:
            continue
        try:
            accepted = canonical_checkout_logical_path(stored)
        except ValueError:
            accepted = None
        found.append(WorkspacePathSpelling(configured, accepted))
    return tuple(found)


def _stored_path(root: Path, configured: str) -> str | None:
    current = root
    stored: list[str] = []
    for segment in configured.split("/"):
        if _is_link(current):
            return None
        with os.scandir(current) as scan:
            names = [entry.name for entry in scan if _folded(entry.name) == _folded(segment)]
        if segment in names:
            name = segment
        elif len(names) == 1:
            name = names[0]
        else:
            return None
        stored.append(name)
        current = current / name
    return None if _is_link(current) else "/".join(stored)


def _folded(name: str) -> str:
    return unicodedata.normalize("NFC", name).lower()


def _is_link(path: Path) -> bool:
    information = path.lstat()
    reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return stat.S_ISLNK(information.st_mode) or bool(
        getattr(information, "st_file_attributes", 0) & reparse
    )
