"""What Phoenix reads about windows, tested with real ones on a desktop that nobody sees."""

from __future__ import annotations

import ctypes
import dataclasses
import hashlib
import importlib
import json
import os
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest

from phoenix_os.host_automation.window_view import (
    NativeWindowDesktop,
    WindowCondition,
    WindowSight,
    WindowsUnreadableError,
    WindowTarget,
    WindowView,
    window_text_sha256,
)

_WINDOWS = pytest.mark.skipif(sys.platform != "win32", reason="real windows exist only there")
_PROGRAM = Path(__file__).with_name("rfc0041_executor") / "window_program.py"
_NATIVE_NAME = "phoenix_os.host_automation.windows_window_view"
_NATIVE: Any = importlib.import_module(_NATIVE_NAME) if sys.platform == "win32" else None


def test_a_text_digest_covers_the_units_that_windows_returned() -> None:
    for text, units in (
        ("", b""),
        ("notes.txt \u2013 café", "notes.txt \u2013 café".encode("utf-16-le")),
        ("\U0001f600", b"\x3d\xd8\x00\xde"),
        ("half \ud83d", "half ".encode("utf-16-le") + b"\x3d\xd8"),
    ):
        assert window_text_sha256(text) == hashlib.sha256(units).hexdigest()


def test_nothing_private_is_shown_by_accident() -> None:
    target = WindowTarget(987_654, 21, 1_001, 5, "a" * 64, "b" * 64)
    view = WindowView(target, "secret title", WindowCondition.READY)

    assert "987654" not in repr(target) + repr(view)
    assert "secret" not in repr(view)


@pytest.mark.skipif(sys.platform == "win32", reason="windows can be read there")
def test_windows_are_unreadable_and_not_absent_on_another_system() -> None:
    with pytest.raises(WindowsUnreadableError):
        NativeWindowDesktop().windows("C:/Windows/System32/notepad.exe")


def test_nothing_else_loads_the_functions_that_read_windows() -> None:
    """A system without them loses only this, and no other task reads a window."""

    program = (
        "import sys; import phoenix_os.control_plane.authority_cli as cli; "
        "import phoenix_os.control_plane.task_runtime_bootstrap as task; "
        "from phoenix_os.host_automation.governed_close import NativeWindowDesktop; "
        "NativeWindowDesktop(); assert 'phoenix_os.host_automation.window_view' in sys.modules; "
        f"assert {_NATIVE_NAME!r} not in sys.modules"
    )
    subprocess.run([sys.executable, "-c", program], check=True)


@_WINDOWS
@pytest.mark.parametrize("missing", ["library", "function"])
def test_missing_functions_are_unreadable_windows(
    monkeypatch: pytest.MonkeyPatch, missing: str
) -> None:
    load: Any = getattr(ctypes, "WinDLL")  # noqa: B009

    def incomplete(name: str, **options: Any) -> object:
        if name != "dwmapi":
            return load(name, **options)
        if missing == "library":
            raise FileNotFoundError(name)
        return object()

    monkeypatch.delitem(sys.modules, _NATIVE_NAME)
    monkeypatch.delattr(sys.modules["phoenix_os.host_automation"], _NATIVE_NAME.rpartition(".")[2])
    monkeypatch.setattr(ctypes, "WinDLL", incomplete)
    with pytest.raises(WindowsUnreadableError):
        NativeWindowDesktop().windows("C:/Windows/System32/notepad.exe")


class _Desktop:
    """A separate Windows desktop, with test programs in it."""

    def __init__(self) -> None:
        self.name = f"phoenix-test-{uuid4().hex}"
        self.programs: list[_Program] = []
        user32: Any = getattr(ctypes, "WinDLL")("user32", use_last_error=True)  # noqa: B009
        user32.CreateDesktopW.restype = ctypes.c_void_p
        user32.SetThreadDesktop.argtypes = user32.CloseDesktop.argtypes = [ctypes.c_void_p]
        self._user32 = user32
        self._handle = user32.CreateDesktopW(self.name, None, None, 0, 0x10000000, None)
        assert self._handle

    def start(self, interpreter: str = "python.exe") -> _Program:
        program = _Program(self, Path(sys.base_exec_prefix) / interpreter)
        self.programs.append(program)
        return program

    def see[T](self, look: Callable[[], T]) -> T:
        """Look from a new thread, because a thread belongs to one desktop."""

        seen: list[T] = []
        failed: list[BaseException] = []

        def work() -> None:
            try:
                assert self._user32.SetThreadDesktop(self._handle)
                seen.append(look())
            except BaseException as exception:
                failed.append(exception)

        thread = threading.Thread(target=work)
        thread.start()
        thread.join(30)
        if failed:
            raise failed[0]
        return seen[0]

    def windows(self, program: _Program) -> tuple[WindowView, ...]:
        return self.see(lambda: NativeWindowDesktop().windows(str(program.file)))

    def sight(self, target: WindowTarget) -> WindowSight:
        return self.see(lambda: NativeWindowDesktop().sight(target))

    def close(self) -> None:
        for program in self.programs:
            program.end()
        self._user32.CloseDesktop(self._handle)


class _Program:
    def __init__(self, desktop: _Desktop, file: Path) -> None:
        self.file = file
        self._process = subprocess.Popen(
            [str(file), "-I", "-B", str(_PROGRAM), desktop.name],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            creationflags=0x08000000,  # No console window on the desktop of the person.
        )

    def do(self, action: str, window: int | None = None, **values: object) -> int:
        assert self._process.stdin is not None and self._process.stdout is not None
        command = {"do": action, "window": window, **values}
        self._process.stdin.write(json.dumps(command) + "\n")
        self._process.stdin.flush()
        answer = json.loads(self._process.stdout.readline())
        assert answer["process"] == self._process.pid
        return int(answer["window"] or 0)

    @property
    def number(self) -> int:
        return self._process.pid

    def end(self) -> None:
        self._process.kill()
        self._process.communicate()


@pytest.fixture
def desktop() -> Iterator[_Desktop]:
    created = _Desktop()
    try:
        yield created
    finally:
        created.close()


def _titles(views: tuple[WindowView, ...]) -> list[str]:
    return [view.title for view in views]


@_WINDOWS
def test_only_windows_that_a_person_sees_are_found_the_front_one_first(desktop: _Desktop) -> None:
    program = desktop.start()
    first = program.do("create", title="first")
    program.do("create", title="second")
    program.do("create", title="hidden", shown=False)
    program.do("create", title="tip", extended=0x80)
    program.do("create", title="dialog of the first", owner=first)
    secret = program.do("create", title="hidden owner", shown=False)
    program.do("create", title="dialog of a hidden one", owner=secret)
    minimized = program.do("create", title="minimized")
    program.do("minimize", minimized)
    program.do("front", first)

    views = desktop.windows(program)
    assert _titles(views)[0] == "first"
    assert sorted(_titles(views)) == ["dialog of a hidden one", "first", "minimized", "second"]
    assert [view.title for view in views if view.minimized] == ["minimized"]
    assert {view.condition for view in views} == {WindowCondition.READY}


@_WINDOWS
def test_a_window_of_another_virtual_desktop_is_not_on_the_screen(
    desktop: _Desktop, monkeypatch: pytest.MonkeyPatch
) -> None:
    program = desktop.start()
    program.do("create", title="here")
    elsewhere = program.do("create", title="elsewhere")
    target = next(view.target for view in desktop.windows(program) if view.title == "elsewhere")

    def cloaked(window: int, attribute: int, value: Any, _size: int) -> int:
        assert attribute == 14
        value._obj.value = 2 if window == elsewhere else 0
        return 0

    monkeypatch.setattr(_NATIVE._DWMAPI, "DwmGetWindowAttribute", cloaked)
    assert _titles(desktop.windows(program)) == ["here"]
    assert desktop.sight(target) is WindowSight.HIDDEN


@_WINDOWS
def test_the_target_has_the_values_of_that_window(desktop: _Desktop) -> None:
    program = desktop.start()
    before = time.time()
    window = program.do("create", title="ação \U0001f600", kind="Kind of Window")
    (view,) = desktop.windows(program)

    target = view.target
    assert (target.number, target.process) == (window, program.number)
    assert target.thread > 0
    started = target.creation_time / 10_000_000 - 11_644_473_600
    assert before - 60 < started < before + 5
    assert target.class_sha256 == window_text_sha256("Kind of Window")
    assert target.title_sha256 == window_text_sha256("ação \U0001f600")

    program.do("title", window, title="another")
    (changed,) = desktop.windows(program)
    assert dataclasses.replace(
        changed.target, title_sha256=target.title_sha256
    ) == target and changed.target.title_sha256 == window_text_sha256("another")


@_WINDOWS
def test_a_long_title_is_read_up_to_the_same_limit_every_time(desktop: _Desktop) -> None:
    program = desktop.start()
    program.do("create", title="x" * 1_022 + "yz" * 500)
    (view,) = desktop.windows(program)

    assert view.title == "x" * 1_022 + "y"
    assert view.target.title_sha256 == window_text_sha256(view.title)


@_WINDOWS
def test_a_title_of_another_program_is_never_read(
    desktop: _Desktop, monkeypatch: pytest.MonkeyPatch
) -> None:
    program, other = desktop.start(), desktop.start("pythonw.exe")
    mine = program.do("create", title="mine")
    theirs = other.do("create", title="theirs")
    read: list[int] = []
    text = _NATIVE._text

    def remember(function: object, window: int) -> object:
        read.append(window)
        return text(function, window)

    monkeypatch.setattr(_NATIVE, "_text", remember)
    assert _titles(desktop.windows(program)) == ["mine"]
    assert set(read) == {mine}
    assert _titles(desktop.windows(other)) == ["theirs"]
    assert set(read) == {mine, theirs}


@_WINDOWS
def test_each_window_says_whether_it_can_be_asked(desktop: _Desktop) -> None:
    program = desktop.start()
    asking = program.do("create", title="asking")
    program.do("disable", asking)
    program.do("create", title="ready")
    for kind in ("ConsoleWindowClass", "PseudoConsoleWindow", "Progman", "Shell_TrayWnd"):
        program.do("create", title=kind, kind=kind)

    conditions = {view.title: view.condition for view in desktop.windows(program)}
    assert conditions == {
        "asking": WindowCondition.QUESTION_OPEN,
        "ready": WindowCondition.READY,
        "ConsoleWindowClass": WindowCondition.PROTECTED,
        "PseudoConsoleWindow": WindowCondition.PROTECTED,
        "Progman": WindowCondition.PROTECTED,
        "Shell_TrayWnd": WindowCondition.PROTECTED,
    }


@_WINDOWS
def test_a_program_that_stopped_answering_is_read_without_waiting(desktop: _Desktop) -> None:
    program = desktop.start()
    window = program.do("create", title="stuck")
    program.do("disable", window)
    program.do("stop answering")
    limit = time.monotonic() + 20
    while desktop.windows(program)[0].condition is not WindowCondition.NOT_RESPONDING:
        assert time.monotonic() < limit
        time.sleep(0.25)

    before = time.monotonic()
    (view,) = desktop.windows(program)
    assert time.monotonic() - before < 1
    assert view.title == "stuck"


@_WINDOWS
@pytest.mark.parametrize(
    ("theirs", "own", "expected"),
    [
        (0x2000, 0x2000, WindowCondition.READY),
        (0x1000, 0x2000, WindowCondition.READY),
        (0x3000, 0x2000, WindowCondition.PROTECTED),
        (0x2010, 0x2000, WindowCondition.PROTECTED),
        (None, 0x2000, WindowCondition.PROTECTED),
        (0x2000, None, WindowCondition.PROTECTED),
    ],
)
def test_more_permission_or_an_unknown_one_protects_a_window(
    desktop: _Desktop,
    monkeypatch: pytest.MonkeyPatch,
    theirs: int | None,
    own: int | None,
    expected: WindowCondition,
) -> None:
    program = desktop.start()
    program.do("create", title="window")
    # The handle of Phoenix itself is a fixed value that no other process has.
    monkeypatch.setattr(
        _NATIVE,
        "_permission",
        lambda process: own if process == ctypes.c_void_p(-1).value else theirs,
    )

    assert desktop.windows(program)[0].condition is expected


@_WINDOWS
def test_windows_reports_the_permission_of_this_process() -> None:
    whoami = subprocess.run(
        ["whoami", "/groups", "/fo", "csv", "/nh"], capture_output=True, check=True
    ).stdout
    number = int(whoami.split(b"S-1-16-")[1].split(b'"')[0])

    own = _NATIVE._read_process(os.getpid())
    assert own.permission == number


@_WINDOWS
def test_a_window_that_phoenix_runs_in_is_protected(
    desktop: _Desktop, monkeypatch: pytest.MonkeyPatch
) -> None:
    program = desktop.start()
    program.do("create", title="terminal")
    assert desktop.windows(program)[0].condition is WindowCondition.READY

    parents = _NATIVE._parents
    between = 4_000_000_001
    monkeypatch.setattr(
        _NATIVE,
        "_parents",
        lambda: {**dict(parents()), os.getpid(): between, between: program.number}.items(),
    )
    # The shell between them ended or cannot be read, and that does not hide the terminal.
    created = _NATIVE._read_process
    now = created(os.getpid()).creation_time or 0

    def read(number: int) -> object:
        found = created(number)
        if number == program.number:
            return dataclasses.replace(found, creation_time=now - 1)
        return found

    monkeypatch.setattr(_NATIVE, "_read_process", read)
    assert desktop.windows(program)[0].condition is WindowCondition.PROTECTED

    # A number that a newer process received later is not a parent.
    now -= 2
    monkeypatch.setattr(
        _NATIVE,
        "_read_process",
        lambda number: (
            dataclasses.replace(created(number), creation_time=now)
            if number == os.getpid()
            else created(number)
        ),
    )
    assert desktop.windows(program)[0].condition is WindowCondition.READY


@_WINDOWS
def test_the_owner_of_the_console_is_protected(
    desktop: _Desktop, monkeypatch: pytest.MonkeyPatch
) -> None:
    terminal, program = desktop.start(), desktop.start()
    window = terminal.do("create", title="terminal")
    console = program.do("create", title="console", shown=False, owner=window)
    kernel32 = _NATIVE._KERNEL32
    monkeypatch.setattr(kernel32, "GetConsoleWindow", lambda: console)

    assert desktop.windows(terminal)[0].condition is WindowCondition.PROTECTED


@_WINDOWS
def test_phoenix_sees_what_became_of_one_window(desktop: _Desktop) -> None:
    program = desktop.start()
    window = program.do("create", title="window")
    program.do("create", title="another")
    target = next(view.target for view in desktop.windows(program) if view.target.number == window)

    assert desktop.sight(target) is WindowSight.OPEN
    program.do("title", window, title="saving")
    assert desktop.sight(target) is WindowSight.OPEN
    program.do("minimize", window)
    assert desktop.sight(target) is WindowSight.OPEN
    program.do("disable", window)
    assert desktop.sight(target) is WindowSight.QUESTION_OPEN
    program.do("hide", window)
    assert desktop.sight(target) is WindowSight.HIDDEN
    program.do("destroy", window)
    assert desktop.sight(target) is WindowSight.GONE


@_WINDOWS
def test_the_same_number_in_another_program_is_not_the_same_window(
    desktop: _Desktop, monkeypatch: pytest.MonkeyPatch
) -> None:
    program = desktop.start()
    program.do("create", title="window")
    target = desktop.windows(program)[0].target

    for changed in (
        dataclasses.replace(target, thread=target.thread + 1),
        dataclasses.replace(target, process=target.process + 4),
        dataclasses.replace(target, creation_time=target.creation_time + 1),
    ):
        assert desktop.sight(changed) is WindowSight.GONE
    # Without an answer from Windows, Phoenix never says that a window is gone.
    unknown = _NATIVE._Process()
    monkeypatch.setattr(_NATIVE, "_read_process", lambda _number: unknown)
    assert desktop.sight(target) is WindowSight.OPEN


@_WINDOWS
def test_a_failed_reading_is_not_an_empty_desktop(
    desktop: _Desktop, monkeypatch: pytest.MonkeyPatch
) -> None:
    program = desktop.start()
    program.do("create", title="window")
    user32 = _NATIVE._USER32
    kernel32 = _NATIVE._KERNEL32
    with monkeypatch.context() as change:
        change.setattr(user32, "EnumWindows", lambda *_: 0)
        with pytest.raises(WindowsUnreadableError):
            desktop.windows(program)
    with monkeypatch.context() as change:
        change.setattr(kernel32, "CreateToolhelp32Snapshot", lambda *_: ctypes.c_void_p(-1).value)
        with pytest.raises(WindowsUnreadableError):
            desktop.windows(program)
    assert len(desktop.windows(program)) == 1
