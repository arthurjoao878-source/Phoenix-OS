"""A desktop made for the tests, so that closing a window can be tested without Windows.

The test decides which windows exist and what each program does when it is asked to close. The test
executor of RFC-0041 reads the same windows from a file, in its own process, and writes there what
it asked. Phoenix sees the result through this class, which it uses in the place of Windows.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, replace
from pathlib import Path

from phoenix_os.host_automation.window_view import (
    WindowCondition,
    WindowSight,
    WindowTarget,
    WindowView,
    window_text_sha256,
)

STARTED = 134_110_602_680_000_000  # 2025-12-24 14:31:08 UTC, as Windows counts time.


@dataclass(frozen=True)
class PretendedWindow:
    """One window. ``reaction`` says what is on the screen, by the seconds since it was asked."""

    number: int
    title: str
    program: str
    kind: str = "Notepad"
    thread: int = 21
    process: int = 1_001
    creation_time: int = STARTED
    condition: str = "ready"
    minimized: bool = False
    reaction: tuple[tuple[float, str], ...] = ((0, "gone"),)
    opens: PretendedWindow | None = None

    @property
    def target(self) -> WindowTarget:
        return WindowTarget(
            number=self.number,
            thread=self.thread,
            process=self.process,
            creation_time=self.creation_time,
            class_sha256=window_text_sha256(self.kind),
            title_sha256=window_text_sha256(self.title),
        )


class PretendedDesktop:
    """The windows of a test, the front one first. Every reading is remembered."""

    def __init__(self, folder: Path, *windows: PretendedWindow) -> None:
        self._folder = folder
        self.programs_read: list[str] = []
        self.looks = 0
        self.before_reading: Callable[[int], None] = lambda _count: None
        self.show(*windows)

    def show(self, *windows: PretendedWindow, executor_sees: bool = True) -> None:
        self._windows = windows
        if executor_sees:
            data = json.dumps([asdict(item) | {"opens": None} for item in windows])
            (self._folder / "desktop.json").write_text(data, encoding="utf-8")

    def change(self, number: int, *, executor_sees: bool = True, **values: object) -> None:
        self.show(
            *(
                replace(item, **values) if item.number == number else item  # type: ignore[arg-type]
                for item in self._windows
            ),
            executor_sees=executor_sees,
        )

    def asked(self) -> dict[int, float]:
        """Return each window that the executor asked to close, with the moment of it."""

        effects = self._folder / "effects.txt"
        lines = effects.read_text(encoding="utf-8").splitlines() if effects.exists() else []
        orders = [line.split() for line in lines if line.startswith("close ")]
        return {int(number): float(moment) for _, _order, number, moment in orders}

    def windows(self, program: str) -> tuple[WindowView, ...]:
        self.programs_read.append(program)
        self.before_reading(len(self.programs_read))
        return tuple(
            WindowView(
                target=item.target,
                title=item.title,
                condition=(
                    WindowCondition.QUESTION_OPEN
                    if sight is WindowSight.QUESTION_OPEN
                    else WindowCondition(item.condition)
                ),
                minimized=item.minimized,
            )
            for item, sight in self._now()
            if sight in {WindowSight.OPEN, WindowSight.QUESTION_OPEN}
            and item.program.casefold() == program.casefold()
        )

    def sight(self, target: WindowTarget) -> WindowSight:
        self.looks += 1
        for item, sight in self._now():
            if (item.number, item.thread, item.process, item.creation_time) == (
                target.number,
                target.thread,
                target.process,
                target.creation_time,
            ):
                return sight
        return WindowSight.GONE

    def _now(self) -> list[tuple[PretendedWindow, WindowSight]]:
        asked, seen = self.asked(), []
        for item in self._windows:
            state = "question_open" if item.condition == "question_open" else "open"
            if item.number in asked:
                elapsed = time.time() - asked[item.number]
                state = next(
                    (what for after, what in reversed(item.reaction) if elapsed >= after), state
                )
                if item.opens is not None:
                    seen.append((item.opens, WindowSight.OPEN))
            seen.append((item, WindowSight(state)))
        return seen
