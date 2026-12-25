"""Exact identity of configured program files and of the executor package.

Reading only: nothing here starts a program, and no error carries a path.
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import stat
from collections.abc import Iterable
from enum import StrEnum
from pathlib import Path
from typing import Any

MAX_PROGRAM_BYTES = 1024 * 1024 * 1024
MAX_EXECUTOR_PACKAGE_FILES = 20_000
MAX_EXECUTOR_PACKAGE_BYTES = 256 * 1024 * 1024

_EXECUTOR_DIGEST_DOMAIN = b"phoenix.executor-package.v1\0"
_READ_CHUNK_BYTES = 1024 * 1024
_TOKEN_QUERY = 0x0008
_TOKEN_ELEVATION = 20


class HostFileProblem(StrEnum):
    """Why a configured file cannot be used; the value is the diagnostic status."""

    UNAVAILABLE = "unavailable"
    UNSAFE = "unsafe"
    INVALID = "invalid"


class HostFileError(ValueError):
    """A content-free failure to identify one configured file or directory."""

    def __init__(self, problem: HostFileProblem) -> None:
        super().__init__(f"configured file is {problem.value}")
        self.problem = problem


def program_digest(executable: str) -> str:
    """Return the SHA-256 of one exact program file."""

    path = Path(executable)
    require_exact_path(path, directory=False)
    return _file_digest(path, MAX_PROGRAM_BYTES)[0]


def executor_package_digest(package_root: str) -> str:
    """Return one digest over the relative name and content of every file in the package.

    Compiled caches are left out because Python rewrites them. The executor must therefore be
    started so that it never reads them.
    """

    root = Path(package_root)
    require_exact_path(root, directory=True)
    files: list[tuple[bytes, str]] = []
    pending = [(root, "")]
    remaining = MAX_EXECUTOR_PACKAGE_BYTES
    while pending:
        directory, prefix = pending.pop()
        try:
            with os.scandir(directory) as scan:
                entries = sorted(scan, key=lambda entry: entry.name)
            for entry in entries:
                information = entry.stat(follow_symlinks=False)
                name = prefix + entry.name
                if _is_link(information):
                    raise HostFileError(HostFileProblem.UNSAFE)
                if stat.S_ISDIR(information.st_mode):
                    if entry.name != "__pycache__":
                        pending.append((directory / entry.name, name + "/"))
                    continue
                if (
                    not stat.S_ISREG(information.st_mode)
                    or any(ord(character) < 32 for character in name)
                    or len(files) >= MAX_EXECUTOR_PACKAGE_FILES
                ):
                    raise HostFileError(HostFileProblem.INVALID)
                digest, size = _file_digest(directory / entry.name, remaining)
                remaining -= size
                files.append((name.encode("utf-8"), digest))
        except UnicodeEncodeError as exception:
            raise HostFileError(HostFileProblem.INVALID) from exception
        except OSError as exception:
            raise HostFileError(HostFileProblem.UNAVAILABLE) from exception
    if not files:
        raise HostFileError(HostFileProblem.INVALID)

    package = hashlib.sha256(_EXECUTOR_DIGEST_DOMAIN)
    for encoded_name, digest in sorted(files):
        package.update(encoded_name + b"\0" + digest.encode("ascii") + b"\n")
    return package.hexdigest()


def require_exact_path(path: Path, *, directory: bool) -> None:
    """Require the configured path itself, not something that a link or alias leads to."""

    try:
        information = path.lstat()
        # A Microsoft Store alias is a link that cannot be resolved, so look at it first.
        linked = _is_link(information) or _path_key(path) != _path_key(path.resolve(strict=True))
    except (OSError, RuntimeError) as exception:
        raise HostFileError(HostFileProblem.UNAVAILABLE) from exception
    if linked:
        raise HostFileError(HostFileProblem.UNSAFE)
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    if not expected(information.st_mode):
        raise HostFileError(HostFileProblem.INVALID)


def is_inside(path: str, folders: Iterable[str]) -> bool:
    """Compare by the place that each folder really names, because it may be an alias."""

    key = Path(_path_key(Path(path)))
    for folder in folders:
        try:
            resolved = Path(folder).resolve(strict=False)
        except (OSError, RuntimeError):
            return True
        if any(key.is_relative_to(_path_key(place)) for place in (Path(folder), resolved)):
            return True
    return False


def _file_digest(path: Path, maximum: int) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    try:
        with path.open("rb", buffering=0) as stream:
            while chunk := stream.read(_READ_CHUNK_BYTES):
                size += len(chunk)
                if size > maximum:
                    raise HostFileError(HostFileProblem.INVALID)
                digest.update(chunk)
    except OSError as exception:
        raise HostFileError(HostFileProblem.UNAVAILABLE) from exception
    return digest.hexdigest(), size


def _is_link(information: os.stat_result) -> bool:
    reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return stat.S_ISLNK(information.st_mode) or bool(
        getattr(information, "st_file_attributes", 0) & reparse
    )


def _path_key(path: Path) -> str:
    return os.path.normcase(os.path.normpath(str(path)))


def process_is_elevated() -> bool | None:
    """Return whether this process runs elevated, or None when Windows does not say."""

    win_dll = getattr(ctypes, "WinDLL", None)
    if win_dll is None:
        return None
    from ctypes import wintypes

    kernel32: Any = win_dll("kernel32", use_last_error=True)
    advapi32: Any = win_dll("advapi32", use_last_error=True)
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(
        kernel32.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token)
    ):
        return None
    try:
        elevated = wintypes.DWORD()
        returned = wintypes.DWORD()
        if not advapi32.GetTokenInformation(
            token,
            _TOKEN_ELEVATION,
            ctypes.byref(elevated),
            ctypes.sizeof(elevated),
            ctypes.byref(returned),
        ):
            return None
        return bool(elevated.value)
    finally:
        kernel32.CloseHandle(token)
