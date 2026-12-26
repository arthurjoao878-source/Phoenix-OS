"""A Windows program for the tests. It makes windows on the named desktop, and changes them.

Each line of the input is one command as JSON, and each command is answered with one line.
"""

from __future__ import annotations

import ctypes
import json
import os
import queue
import sys
import threading
import time
from ctypes import wintypes
from typing import Any

NATIVE: Any = ctypes
USER32: Any = NATIVE.WinDLL("user32", use_last_error=True)
HANDLE, INTEGER, TEXT = wintypes.HWND, ctypes.c_int, wintypes.LPCWSTR
PROCEDURE: Any = NATIVE.WINFUNCTYPE(
    ctypes.c_ssize_t, HANDLE, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM
)


class WindowClass(ctypes.Structure):
    _fields_ = [
        ("style", wintypes.UINT),
        ("procedure", PROCEDURE),
        ("extra", INTEGER * 2),
        ("handles", wintypes.HANDLE * 4),
        ("menu", TEXT),
        ("name", TEXT),
    ]


def declare(function: Any, result: Any, *arguments: Any) -> None:
    function.restype = result
    function.argtypes = arguments


for signature in (
    (USER32.OpenDesktopW, HANDLE, TEXT, wintypes.DWORD, wintypes.BOOL, wintypes.DWORD),
    (USER32.SetThreadDesktop, wintypes.BOOL, HANDLE),
    (USER32.RegisterClassW, wintypes.ATOM, ctypes.POINTER(WindowClass)),
    (
        USER32.CreateWindowExW,
        HANDLE,
        wintypes.DWORD,
        TEXT,
        TEXT,
        wintypes.DWORD,
        *([INTEGER] * 4),
        *([HANDLE] * 3),
        ctypes.c_void_p,
    ),
    (USER32.SetWindowTextW, wintypes.BOOL, HANDLE, TEXT),
    (USER32.ShowWindow, wintypes.BOOL, HANDLE, INTEGER),
    (USER32.EnableWindow, wintypes.BOOL, HANDLE, wintypes.BOOL),
    (USER32.DestroyWindow, wintypes.BOOL, HANDLE),
    (USER32.SetWindowPos, wintypes.BOOL, HANDLE, HANDLE, *([INTEGER] * 4), wintypes.UINT),
    (
        USER32.DefWindowProcW,
        ctypes.c_ssize_t,
        HANDLE,
        wintypes.UINT,
        wintypes.WPARAM,
        wintypes.LPARAM,
    ),
):
    declare(*signature)

SHOW = {"hide": 0, "show": 4, "minimize": 7}


def main() -> None:
    assert USER32.SetThreadDesktop(USER32.OpenDesktopW(sys.argv[1], 0, False, 0x10000000))
    commands: queue.SimpleQueue[str] = queue.SimpleQueue()

    def listen() -> None:
        for line in sys.stdin:
            commands.put(line)
        os._exit(0)  # The test ended, also when it failed.

    threading.Thread(target=listen, daemon=True).start()
    procedure = PROCEDURE(USER32.DefWindowProcW)
    known: set[str] = set()
    message = wintypes.MSG()
    while True:
        while USER32.PeekMessageW(ctypes.byref(message), None, 0, 0, 1):
            USER32.DispatchMessageW(ctypes.byref(message))
        try:
            command = json.loads(commands.get(timeout=0.01))
        except queue.Empty:
            continue
        window, action = command.get("window"), command["do"]
        if action == "create":
            kind = command.get("kind", "PhoenixTestWindow")
            if kind not in known:
                known.add(kind)
                register = WindowClass(procedure=procedure, name=kind)
                assert USER32.RegisterClassW(ctypes.byref(register)), kind
            window = USER32.CreateWindowExW(
                command.get("extended", 0),
                kind,
                command["title"],
                0x00CF0000,
                *(10, 10, 300, 200),
                command.get("owner"),
                None,
                None,
                None,
            )
            assert window
            if command.get("shown", True):
                USER32.ShowWindow(window, SHOW["show"])
        elif action == "title":
            USER32.SetWindowTextW(window, command["title"])
        elif action in SHOW:
            USER32.ShowWindow(window, SHOW[action])
        elif action in {"enable", "disable"}:
            USER32.EnableWindow(window, action == "enable")
        elif action == "front":
            USER32.SetWindowPos(window, None, 0, 0, 0, 0, 0x0013)
        elif action == "destroy":
            USER32.DestroyWindow(window)
        print(json.dumps({"window": window, "process": os.getpid()}), flush=True)
        if action == "stop answering":
            time.sleep(600)


main()
