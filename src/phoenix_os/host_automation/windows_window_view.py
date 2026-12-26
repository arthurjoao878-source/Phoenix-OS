"""The functions of Windows behind ``window_view``, which loads this module when it needs it.

Nothing else imports this module, so a system without these functions only cannot close windows.
"""

from __future__ import annotations

import ctypes
import os
import sys
from collections.abc import Iterator
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import PureWindowsPath
from typing import Any

from phoenix_os.host_automation.window_view import (
    MAX_WINDOW_TEXT_UNITS,
    WindowCondition,
    WindowSight,
    WindowsUnreadableError,
    WindowTarget,
    WindowView,
    window_text_sha256,
)

assert sys.platform == "win32"

_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_TOKEN_QUERY = 0x0008
_TOKEN_INTEGRITY_LEVEL = 25
_SNAPSHOT_PROCESSES = 0x0002
_INVALID_HANDLE = ctypes.c_void_p(-1).value
_OWNER = 4
_EXTENDED_STYLE = -20
_TOOL_WINDOW = 0x0080
_CLOAKED = 14
# Consoles, and the windows that together are the Windows desktop.
_SYSTEM_CLASSES = frozenset(
    {
        "ConsoleWindowClass",
        "PseudoConsoleWindow",
        "Progman",
        "WorkerW",
        "Shell_TrayWnd",
        "Shell_SecondaryTrayWnd",
    }
)


class _ProcessEntry(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


_WINDOW_CALLBACK = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
_USER32: Any = ctypes.WinDLL("user32", use_last_error=True)
_KERNEL32: Any = ctypes.WinDLL("kernel32", use_last_error=True)
_ADVAPI32: Any = ctypes.WinDLL("advapi32", use_last_error=True)
_DWMAPI: Any = ctypes.WinDLL("dwmapi")


def _declare(function: Any, result: Any, *arguments: Any) -> None:
    function.restype = result
    function.argtypes = list(arguments)


for _signature in (
    (_USER32.EnumWindows, wintypes.BOOL, _WINDOW_CALLBACK, wintypes.LPARAM),
    (_USER32.IsWindowVisible, wintypes.BOOL, wintypes.HWND),
    (_USER32.IsWindowEnabled, wintypes.BOOL, wintypes.HWND),
    (_USER32.IsHungAppWindow, wintypes.BOOL, wintypes.HWND),
    (_USER32.IsIconic, wintypes.BOOL, wintypes.HWND),
    (_USER32.GetWindow, wintypes.HWND, wintypes.HWND, wintypes.UINT),
    (_USER32.GetWindowLongW, wintypes.LONG, wintypes.HWND, ctypes.c_int),
    (
        _USER32.GetWindowThreadProcessId,
        wintypes.DWORD,
        wintypes.HWND,
        ctypes.POINTER(wintypes.DWORD),
    ),
    (_USER32.GetClassNameW, ctypes.c_int, wintypes.HWND, wintypes.LPWSTR, ctypes.c_int),
    (
        _USER32.InternalGetWindowText,
        ctypes.c_int,
        wintypes.HWND,
        wintypes.LPWSTR,
        ctypes.c_int,
    ),
    (
        _DWMAPI.DwmGetWindowAttribute,
        ctypes.c_long,
        wintypes.HWND,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
    ),
    (_KERNEL32.GetConsoleWindow, wintypes.HWND),
    (_KERNEL32.GetCurrentProcess, wintypes.HANDLE),
    (_KERNEL32.CloseHandle, wintypes.BOOL, wintypes.HANDLE),
    (
        _KERNEL32.OpenProcess,
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.BOOL,
        wintypes.DWORD,
    ),
    (
        _KERNEL32.GetProcessTimes,
        wintypes.BOOL,
        wintypes.HANDLE,
        *([ctypes.POINTER(wintypes.FILETIME)] * 4),
    ),
    (
        _KERNEL32.QueryFullProcessImageNameW,
        wintypes.BOOL,
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ),
    (
        _KERNEL32.CreateToolhelp32Snapshot,
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.DWORD,
    ),
    (
        _KERNEL32.Process32FirstW,
        wintypes.BOOL,
        wintypes.HANDLE,
        ctypes.POINTER(_ProcessEntry),
    ),
    (
        _KERNEL32.Process32NextW,
        wintypes.BOOL,
        wintypes.HANDLE,
        ctypes.POINTER(_ProcessEntry),
    ),
    (
        _ADVAPI32.OpenProcessToken,
        wintypes.BOOL,
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ),
    (
        _ADVAPI32.GetTokenInformation,
        wintypes.BOOL,
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ),
    (
        _ADVAPI32.GetSidSubAuthorityCount,
        ctypes.POINTER(ctypes.c_ubyte),
        ctypes.c_void_p,
    ),
    (
        _ADVAPI32.GetSidSubAuthority,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
        wintypes.DWORD,
    ),
):
    _declare(*_signature)


@dataclass(frozen=True, slots=True)
class _Process:
    """What a window says about its process. ``None`` means that Windows did not say."""

    creation_time: int | None = None
    program: str | None = None
    permission: int | None = None


def windows(program: str) -> tuple[WindowView, ...]:
    """Return the open windows of one program file, the front one first."""

    wanted = _file_key(program)
    processes: dict[int, _Process] = {}
    around_phoenix: frozenset[int] | None = None
    views: list[WindowView] = []
    for window in _top_level_windows():
        if not _stands_alone(window):
            continue
        thread, number = _thread_and_process(window)
        if number not in processes:
            processes[number] = _read_process(number)
        process = processes[number]
        if process.program is None or _file_key(process.program) != wanted:
            continue
        if around_phoenix is None:
            around_phoenix = _processes_around_phoenix()
        kind, title = _text(_USER32.GetClassNameW, window), _title(window)
        if not thread or process.creation_time is None:
            continue  # It ended in this moment.
        views.append(
            WindowView(
                target=WindowTarget(
                    number=window,
                    thread=thread,
                    process=number,
                    creation_time=process.creation_time,
                    class_sha256=window_text_sha256(kind),
                    title_sha256=window_text_sha256(title),
                ),
                title=title,
                condition=(
                    WindowCondition.PROTECTED
                    if kind in _SYSTEM_CLASSES
                    or number in around_phoenix
                    or _has_more_permission(process)
                    else _current_condition(window)
                ),
                minimized=bool(_USER32.IsIconic(window)),
            )
        )
    return tuple(views)


def sight(target: WindowTarget) -> WindowSight:
    """Look for exactly this window, whatever its title says now."""

    shown, enabled = _is_shown(target.number), _USER32.IsWindowEnabled(target.number)
    # Asked last, so that a window that ends during this look is never called hidden.
    thread, number = _thread_and_process(target.number)
    created = _read_process(number).creation_time if thread else None
    if (thread, number) != (target.thread, target.process) or created not in (
        None,
        target.creation_time,
    ):
        return WindowSight.GONE
    if not shown:
        return WindowSight.HIDDEN
    return WindowSight.OPEN if enabled else WindowSight.QUESTION_OPEN


def _top_level_windows() -> list[int]:
    found: list[int] = []

    def collect(window: int, _parameter: int) -> bool:
        found.append(window)
        return True

    if not _USER32.EnumWindows(_WINDOW_CALLBACK(collect), 0):
        raise WindowsUnreadableError()
    return found


def _stands_alone(window: int) -> bool:
    """Leave out tool tips, and dialogs that belong to another window on the screen."""

    if not _is_shown(window):
        return False
    if _USER32.GetWindowLongW(window, _EXTENDED_STYLE) & _TOOL_WINDOW:
        return False
    owner = _USER32.GetWindow(window, _OWNER)
    return not (owner and _USER32.IsWindowVisible(owner))


def _is_shown(window: int) -> bool:
    if not _USER32.IsWindowVisible(window):
        return False
    # A window of another virtual desktop is visible for Windows, but it is cloaked.
    cloaked = wintypes.DWORD()
    _DWMAPI.DwmGetWindowAttribute(window, _CLOAKED, ctypes.byref(cloaked), ctypes.sizeof(cloaked))
    return not cloaked.value


def _thread_and_process(window: int) -> tuple[int, int]:
    number = wintypes.DWORD()
    thread = _USER32.GetWindowThreadProcessId(window, ctypes.byref(number))
    return thread, number.value


def _title(window: int) -> str:
    # Unlike the documented functions, this one never waits for the program.
    return _text(_USER32.InternalGetWindowText, window)


def _text(function: Any, window: int) -> str:
    buffer = ctypes.create_unicode_buffer(MAX_WINDOW_TEXT_UNITS + 1)
    function(window, buffer, len(buffer))
    return buffer.value


def _current_condition(window: int) -> WindowCondition:
    if _USER32.IsHungAppWindow(window):
        return WindowCondition.NOT_RESPONDING
    if not _USER32.IsWindowEnabled(window):
        return WindowCondition.QUESTION_OPEN
    return WindowCondition.READY


def _file_key(path: str) -> str:
    return str(PureWindowsPath(path)).casefold()


def _has_more_permission(process: _Process) -> bool:
    """Windows does not stop a close command to such a program, so Phoenix has to."""

    own = _permission(_KERNEL32.GetCurrentProcess())
    return own is None or process.permission is None or process.permission > own


def _read_process(number: int) -> _Process:
    process = _KERNEL32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, number)
    if not process:
        return _Process()
    try:
        times = [wintypes.FILETIME() for _ in range(4)]
        path = ctypes.create_unicode_buffer(32_768)
        length = wintypes.DWORD(len(path))
        return _Process(
            creation_time=(
                times[0].dwHighDateTime << 32 | times[0].dwLowDateTime
                if _KERNEL32.GetProcessTimes(process, *(ctypes.byref(item) for item in times))
                else None
            ),
            program=(
                path.value
                if _KERNEL32.QueryFullProcessImageNameW(process, 0, path, ctypes.byref(length))
                else None
            ),
            permission=_permission(process),
        )
    finally:
        _KERNEL32.CloseHandle(process)


def _permission(process: int) -> int | None:
    """Return the integrity level of a process, or ``None`` when Windows does not say."""

    token = wintypes.HANDLE()
    if not _ADVAPI32.OpenProcessToken(process, _TOKEN_QUERY, ctypes.byref(token)):
        return None
    try:
        label = ctypes.create_string_buffer(256)
        length = wintypes.DWORD()
        if not _ADVAPI32.GetTokenInformation(
            token, _TOKEN_INTEGRITY_LEVEL, label, len(label), ctypes.byref(length)
        ):
            return None
        identity = ctypes.cast(label, ctypes.POINTER(ctypes.c_void_p))[0]
        last = _ADVAPI32.GetSidSubAuthorityCount(identity)[0] - 1
        return int(_ADVAPI32.GetSidSubAuthority(identity, last)[0])
    finally:
        _KERNEL32.CloseHandle(token)


def _processes_around_phoenix() -> frozenset[int]:
    """Return Phoenix, every process that started it, and the owner of its console.

    Closing a window of one of them would end Phoenix in the middle of the task.
    """

    parents = dict(_parents())
    around = {os.getpid()}
    child, created = os.getpid(), _read_process(os.getpid()).creation_time
    while (parent := parents.get(child, 0)) and parent not in around:
        started = _read_process(parent).creation_time
        if started is not None and created is not None and started > created:
            break  # The parent ended, and its number belongs to a newer process.
        around.add(parent)
        child, created = parent, created if started is None else started
    console = _KERNEL32.GetConsoleWindow()
    while console:
        around.add(_thread_and_process(console)[1])
        console = _USER32.GetWindow(console, _OWNER)
    return frozenset(around)


def _parents() -> Iterator[tuple[int, int]]:
    snapshot = _KERNEL32.CreateToolhelp32Snapshot(_SNAPSHOT_PROCESSES, 0)
    if snapshot in (None, _INVALID_HANDLE):
        raise WindowsUnreadableError()
    try:
        entry = _ProcessEntry()
        entry.dwSize = ctypes.sizeof(entry)
        found = _KERNEL32.Process32FirstW(snapshot, ctypes.byref(entry))
        while found:
            yield entry.th32ProcessID, entry.th32ParentProcessID
            found = _KERNEL32.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        _KERNEL32.CloseHandle(snapshot)
