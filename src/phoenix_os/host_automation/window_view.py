"""The open windows of one configured program, read by Phoenix without any effect.

Phoenix looks for itself, so the person approves what is really on the screen, and a result never
depends on what an executor says. Reading a title sends no message, so a program that stopped
answering cannot stop Phoenix. A title is read only for windows of the requested program.
"""

from __future__ import annotations

import hashlib
import sys
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Protocol

MAX_WINDOW_TEXT_UNITS = 1_023


class WindowCondition(StrEnum):
    """Whether a window may be asked to close. Every other window is shown with its reason."""

    READY = "ready"
    PROTECTED = "protected"
    NOT_RESPONDING = "not_responding"
    QUESTION_OPEN = "question_open"


class WindowSight(StrEnum):
    """What is on the screen now in the place of one target."""

    OPEN = "open"
    QUESTION_OPEN = "question_open"
    HIDDEN = "hidden"
    GONE = "gone"


@dataclass(frozen=True, slots=True, repr=False)
class WindowTarget:
    """One exact window. With any other value it is another window, or another content."""

    number: int
    thread: int
    process: int
    creation_time: int
    class_sha256: str
    title_sha256: str


@dataclass(frozen=True, slots=True)
class WindowView:
    """What a person sees of one window. The title was written by the program."""

    target: WindowTarget = field(repr=False)
    title: str = field(repr=False)
    condition: WindowCondition
    minimized: bool = False


class WindowsUnreadableError(RuntimeError):
    """The windows cannot be read, which is not the same as having none."""

    def __init__(self) -> None:
        super().__init__("windows cannot be read")


class WindowDesktop(Protocol):
    def windows(self, program: str) -> tuple[WindowView, ...]:
        """Return the open windows of one program file, the front one first."""
        ...

    def sight(self, target: WindowTarget) -> WindowSight:
        """Look for exactly this window, whatever its title says now."""
        ...


def window_text_sha256(text: str) -> str:
    """Return the digest of a class or a title, over the UTF-16 units that Windows returned."""

    return hashlib.sha256(text.encode("utf-16-le", "surrogatepass")).hexdigest()


class NativeWindowDesktop:
    """Read the desktop that Phoenix runs in.

    What reads it is loaded by the first reading, so the rest of Phoenix does not depend on it.
    """

    def windows(self, program: str) -> tuple[WindowView, ...]:
        return _native_functions().windows(program)

    def sight(self, target: WindowTarget) -> WindowSight:
        return _native_functions().sight(target)


def _native_functions() -> WindowDesktop:
    if sys.platform == "win32":
        try:
            from phoenix_os.host_automation import windows_window_view
        except (AttributeError, OSError) as exception:
            raise WindowsUnreadableError() from exception  # Windows has not all the functions.
        return windows_window_view
    else:
        raise WindowsUnreadableError()
