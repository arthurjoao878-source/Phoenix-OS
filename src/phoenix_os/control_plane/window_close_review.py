"""What a person reads before one window is asked to close, and after nothing could be asked.

A title is text of a program, and a program may write anything there. It is shown between quotation
marks, in short lines, with every hidden character visible, so that it cannot look like a line of
Phoenix. It is shown to the person and goes nowhere else.
"""

from __future__ import annotations

import re
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from unicodedata import east_asian_width

from phoenix_os.agent.approval import ToolApprovalChallenge
from phoenix_os.host_automation.contracts import HostWindowCloseState
from phoenix_os.host_automation.governed_close import PreparedClose, WindowChoice
from phoenix_os.host_automation.window_view import (
    MAX_WINDOW_TEXT_UNITS,
    WindowCondition,
    WindowView,
)

_TITLE_COLUMNS = 56  # With the names on the left, a line still fits in a terminal of 80 columns.
_TITLE_LINES = 4
_WINDOWS_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)
# Python calls these characters printable, but they leave nothing or a gap on the screen.
_BLANK = re.compile(
    "[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2800\u3164\ufe00-\ufe0f\uffa0"
    "\U00013441\U00013442\U00016fe4\U0001d159\U000e0100-\U000e01ef]"
)
_CONDITIONS = {
    WindowCondition.READY: "",
    WindowCondition.PROTECTED: ", may not be closed here",
    WindowCondition.NOT_RESPONDING: ", not responding",
    WindowCondition.QUESTION_OPEN: ", already asking something",
}
_RESULTS = {
    HostWindowCloseState.HIDDEN: (
        "the window of {} is not on the screen any more, but the program is still running"
    ),
    HostWindowCloseState.STILL_OPEN: (
        "the window of {} was asked to close and is still open; the program may be asking something"
    ),
    HostWindowCloseState.QUESTION_OPEN: (
        "{} is asking something on the screen, so its window is still open; only you can answer it"
    ),
    HostWindowCloseState.NO_WINDOW: "{} has no open window, so nothing was asked to close",
    HostWindowCloseState.CHANGED: (
        "the window of {} changed or closed after it was shown, so nothing was asked to close"
    ),
    HostWindowCloseState.NOT_RESPONDING: "{} is not responding, so nothing was asked to close",
    HostWindowCloseState.PROTECTED: (
        "Phoenix may not close this window of {}, so nothing was asked to close"
    ),
}


def window_choice_text(choice: WindowChoice) -> str:
    """Render the open windows of one program, the front one first."""

    listed = len(choice.windows)
    order = "the front one first"
    if listed < choice.found:
        order = f"and shows the {listed} closest to the front, the front one first"
    # A task stopped from here on can be continued with `phoenix task resume <run_id>`.
    text = (
        f"\nrun_id={choice.run_id}\n"
        f"Phoenix found {choice.found} open windows of {choice.application_id}, {order}.\n"
        "The program wrote these titles.\n\n"
    )
    for number, window in enumerate(choice.windows, start=1):
        text += f"  {number}  {quoted_title(window.title, margin=5)}\n     program started "
        text += f"{_seen(window)}{_CONDITIONS[window.condition]}\n"
    return text


def chosen_window(typed: str | None, listed: int) -> int | None:
    """Return the listed number that was typed, or nothing for any other answer."""

    return {str(number): number for number in range(1, listed + 1)}.get((typed or "").strip(" "))


def window_close_review_text(
    challenge: ToolApprovalChallenge, prepared: PreparedClose, *, asked_by: str
) -> str:
    """Render the one window that is asked about, and what may be lost with it."""

    fields = {
        "run_id": str(challenge.run_id),
        "asked by": f"model {_visible(asked_by)}, in this task",
        "application": str(prepared.application_id),
        "program": _visible(prepared.program),
        "window title": quoted_title(prepared.window.title, margin=20),
        "program started": _seen(prepared.window),
    }
    text = "\nPhoenix window close review\n"
    for name, value in fields.items():
        text += f"  {name + ':':<18}{value}\n"
    return text + (
        "\nThe program wrote this title. Phoenix asks this window to close once, like a click on "
        "its X.\n"
        "Everything inside this window closes with it. What was not saved may be lost.\n"
        "If the program asks something, the question stays on the screen, and Phoenix does not "
        "answer it.\n"
    )


def window_close_result_line(application: str, state: HostWindowCloseState) -> str:
    """Say why a window is not closed, whatever the model says about it."""

    return f"phoenix: {_RESULTS[state].format(application)}\n"


def quoted_title(title: str, *, margin: int) -> str:
    """Quote a title in lines of its own, because a terminal would continue it at its edge."""

    lines, width, shown = [""], 0, 0
    for character in title:
        text = '\\"' if character == '"' else _visible(character)
        columns = sum(2 if east_asian_width(part) in {"W", "F"} else 1 for part in text)
        if width + columns > _TITLE_COLUMNS:
            if len(lines) == _TITLE_LINES:
                break
            lines.append("")
            width = 0
        lines[-1] += text
        width += columns
        shown += 1
    quoted = [f'"{line}"' for line in lines]
    if shown < len(title):
        # Phoenix reads a bounded part of a title, so a longer one has at least this length.
        units = len(title.encode("utf-16-le", "surrogatepass")) // 2
        least = "at least " if units >= MAX_WINDOW_TEXT_UNITS else ""
        quoted.append(f"(cut here; the whole title has {least}{len(title)} characters)")
    return ("\n" + " " * margin).join(quoted)


def _visible(text: str) -> str:
    """Write every character that hides, moves the text, or controls the terminal as a code."""

    return "".join(
        character
        if character.isprintable() and not _BLANK.match(character)
        else character.encode("unicode_escape").decode("ascii")
        for character in text
    )


def _seen(window: WindowView) -> str:
    moment = _WINDOWS_EPOCH + timedelta(microseconds=window.target.creation_time // 10)
    started = f"{moment:%Y-%m-%d %H:%M:%S} UTC"
    with suppress(OSError, OverflowError, ValueError):  # Windows cannot convert every old time.
        started = f"{moment.astimezone():%Y-%m-%d %H:%M:%S}"
    return started + (", minimized" if window.minimized else "")
