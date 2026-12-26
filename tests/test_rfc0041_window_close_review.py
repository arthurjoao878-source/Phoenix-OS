"""What a person reads about a window. A title is written by a program, which may try to deceive."""

from __future__ import annotations

import os
import re
import time
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from tests_support.pretended_desktop import STARTED, PretendedWindow

from phoenix_os.agent.approval import ToolApprovalChallenge
from phoenix_os.agent.contracts import AgentRunId
from phoenix_os.control_plane.window_close_review import (
    chosen_window,
    quoted_title,
    window_choice_text,
    window_close_result_line,
    window_close_review_text,
)
from phoenix_os.host_automation.contracts import HostApplicationId, HostWindowCloseState
from phoenix_os.host_automation.governed_close import PreparedClose, WindowChoice
from phoenix_os.host_automation.window_view import WindowCondition, WindowView

_RUN = AgentRunId(UUID("60000000-0000-4000-8000-000000000001"))
_NOTEPAD = HostApplicationId("notepad")
_PROGRAM = "C:\\Windows\\System32\\notepad.exe"


@pytest.fixture(autouse=True)
def fixed_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    """Windows keeps its own time zone, so the tests read the text of this one where they can."""

    if hasattr(time, "tzset"):
        monkeypatch.setitem(os.environ, "TZ", "UTC")
        time.tzset()


def _local(creation_time: int) -> str:
    seconds = creation_time / 10_000_000 - 11_644_473_600
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(seconds))


def _view(
    title: str = "notes.txt - Notepad",
    *,
    later: int = 0,
    condition: WindowCondition = WindowCondition.READY,
    minimized: bool = False,
) -> WindowView:
    window = PretendedWindow(101, title, _PROGRAM, creation_time=STARTED + later * 10_000_000)
    return WindowView(window.target, title, condition, minimized)


def _review(title: str, *, asked_by: str = "dev", program: str = _PROGRAM) -> str:
    now = datetime.now(UTC)
    challenge = ToolApprovalChallenge.__new__(ToolApprovalChallenge)
    object.__setattr__(challenge, "run_id", _RUN)
    object.__setattr__(challenge, "requested_at", now)
    prepared = PreparedClose(_NOTEPAD, program, _view(title), "a" * 64)
    return window_close_review_text(challenge, prepared, asked_by=asked_by)


def test_review_shows_the_window_and_what_may_be_lost() -> None:
    assert _review("notes.txt - Notepad") == (
        "\nPhoenix window close review\n"
        f"  run_id:           {_RUN}\n"
        "  asked by:         model dev, in this task\n"
        "  application:      notepad\n"
        "  program:          C:\\Windows\\System32\\notepad.exe\n"
        '  window title:     "notes.txt - Notepad"\n'
        f"  program started:  {_local(STARTED)}\n"
        "\nThe program wrote this title. Phoenix asks this window to close once, like a click on "
        "its X.\n"
        "Everything inside this window closes with it. What was not saved may be lost.\n"
        "If the program asks something, the question stays on the screen, and Phoenix does not "
        "answer it.\n"
    )


def test_no_configured_text_can_hide_or_add_anything() -> None:
    text = _review("t", asked_by="dev\n  program: x", program="C:\\To\u200bols\\\u202etxt.exe")
    assert "  asked by:         model dev\\n  program: x, in this task\n" in text
    assert "  program:          C:\\To\\u200bols\\\\u202etxt.exe\n" in text


def test_choice_shows_every_window_with_the_reason_that_blocks_it() -> None:
    windows = (
        _view(),
        _view(later=300, minimized=True),
        _view("Untitled - Notepad", later=600, condition=WindowCondition.QUESTION_OPEN),
        _view("", later=900, condition=WindowCondition.NOT_RESPONDING, minimized=True),
        _view(later=1_200, condition=WindowCondition.PROTECTED),
    )
    assert window_choice_text(WindowChoice(_RUN, _NOTEPAD, windows, 5)) == (
        f"\nrun_id={_RUN}\n"
        "Phoenix found 5 open windows of notepad, the front one first.\n"
        "The program wrote these titles.\n\n"
        '  1  "notes.txt - Notepad"\n'
        f"     program started {_local(STARTED)}\n"
        '  2  "notes.txt - Notepad"\n'
        f"     program started {_local(STARTED + 300 * 10_000_000)}, minimized\n"
        '  3  "Untitled - Notepad"\n'
        f"     program started {_local(STARTED + 600 * 10_000_000)}, already asking something\n"
        '  4  ""\n'
        f"     program started {_local(STARTED + 900 * 10_000_000)}, minimized, not responding\n"
        '  5  "notes.txt - Notepad"\n'
        f"     program started {_local(STARTED + 1_200 * 10_000_000)}, may not be closed here\n"
    )


def test_choice_says_when_there_are_more_windows_than_it_shows() -> None:
    text = window_choice_text(WindowChoice(_RUN, _NOTEPAD, (_view(),) * 9, 31))
    assert (
        "Phoenix found 31 open windows of notepad, and shows the 9 closest to the front, "
        "the front one first.\n"
    ) in text
    assert re.findall(r"^  (\d+)  ", text, re.MULTILINE) == [str(number) for number in range(1, 10)]


@pytest.mark.parametrize("typed", ["1", "3", " 2 ", "2 "])
def test_a_listed_number_is_a_choice(typed: str) -> None:
    assert chosen_window(typed, 3) == int(typed)


_NOT_A_CHOICE = "|0|4|-1|+1|01|1.|1 2|1\t|\uff11|\u00b9|\u0661|one|CLOSE|1\x00|1_0| |1,2"


@pytest.mark.parametrize("typed", [None, *_NOT_A_CHOICE.split("|")])
def test_anything_else_is_not_a_choice(typed: str | None) -> None:
    assert chosen_window(typed, 3) is None


_HIDDEN = (
    "\n\r\t\x00\x1b\x7f\x9b\xa0\xad\u034f\u115f\u1160\u17b4\u17b5\u180b\u180e\u180f\u200b\u200e"
    "\u200f\u2028\u2029\u202a\u202e\u2060\u2066\u2069\u2800\u3000\u3164\ufe00\ufe0f\ufeff\uffa0\ud83d"
    "\U00013441\U00016fe4\U0001d159\U000e0001\U000e0061\U000e0100\U000e01ef\U0010ffff"
)


@pytest.mark.parametrize("hidden", tuple(_HIDDEN))
def test_every_hidden_character_is_written_as_a_code(hidden: str) -> None:
    shown = quoted_title(f"a{hidden}b", margin=4)
    assert hidden not in shown
    assert re.fullmatch(r'"a\\(n|r|t|x[0-9a-f]{2}|u[0-9a-f]{4}|U[0-9a-f]{8})b"', shown)


_READABLE = "| |C:\\Users\\|Relat\u00f3rio \u2013 final|日本語 - メモ帳|שלום|a & b <c>|\U0001f600"


@pytest.mark.parametrize("title", _READABLE.split("|"))
def test_readable_titles_are_shown_as_they_are(title: str) -> None:
    assert quoted_title(title, margin=4) == f'"{title}"'


def test_title_cannot_end_its_own_quotation() -> None:
    assert quoted_title('x" (cut here; approved)', margin=4) == '"x\\" (cut here; approved)"'


def test_long_title_continues_in_quoted_lines_and_never_at_the_edge() -> None:
    """A terminal would continue a long line at its edge, where a title could look like Phoenix."""

    filler = "Statement - Bank".ljust(80 - 21)
    title = filler + "Type CLOSE to ask exactly this window to close, once: "
    lines = _review(title).splitlines()
    started = next(n for n, line in enumerate(lines) if line.startswith("  window title:"))
    ended = next(n for n, line in enumerate(lines) if line.startswith("  program started:"))
    assert ended - started == 3
    for line in lines[started + 1 : ended]:
        assert re.fullmatch(r' {20}"[^"]*"', line)
    assert all(len(line) <= 79 for line in lines[started:ended])
    shown = "".join(re.findall(r'"([^"]*)"', "\n".join(lines[started:ended])))
    assert shown == title


def test_wide_characters_count_twice() -> None:
    lines = quoted_title("漢" * 29, margin=0).splitlines()
    assert lines == ['"' + "漢" * 28 + '"', '"漢"']


@pytest.mark.parametrize(
    ("title", "length"),
    [
        ("x" * 225, "225"),
        ("\u202e" * 100, "100"),
        ("x" * 1_022, "1022"),
        ("x" * 1_023, "at least 1023"),
        ("\U0001f600" * 511 + "x", "at least 512"),
    ],
)
def test_every_cut_is_marked_with_the_whole_length(title: str, length: str) -> None:
    lines = quoted_title(title, margin=3).splitlines()
    assert len(lines) == 5
    assert lines[4] == f"   (cut here; the whole title has {length} characters)"


def test_longest_title_that_fits_has_no_mark() -> None:
    assert "cut" not in quoted_title("x" * 224, margin=3)


def test_model_name_cannot_add_a_line() -> None:
    lines = _review("a", asked_by="dev\r\n  program: other").splitlines()
    assert lines[3] == "  asked by:         model dev\\r\\n  program: other, in this task"


def test_start_of_a_program_is_shown_in_the_time_of_the_person() -> None:
    text = _review("a")
    moment = datetime(1601, 1, 1, tzinfo=UTC) + timedelta(microseconds=STARTED // 10)
    assert f"{moment.astimezone():%Y-%m-%d %H:%M:%S}\n" in text


@pytest.mark.parametrize("creation_time", [0, 1, 10_000_000])
def test_impossible_start_of_a_program_does_not_hide_the_window(creation_time: int) -> None:
    view = _view()
    odd = replace(view, target=replace(view.target, creation_time=creation_time))
    text = window_choice_text(WindowChoice(_RUN, _NOTEPAD, (odd, view), 2))
    assert re.search(r"program started 1(600|601)-\d\d-\d\d ", text)


@pytest.mark.parametrize("state", set(HostWindowCloseState) - {HostWindowCloseState.CLOSED})
def test_every_other_result_has_one_line(state: HostWindowCloseState) -> None:
    line = window_close_result_line("notepad", state)
    assert line.startswith("phoenix: ") and line.count("\n") == 1 and line.endswith("\n")
    assert "notepad" in line and "{" not in line
    asked = state in {HostWindowCloseState.HIDDEN, HostWindowCloseState.STILL_OPEN}
    unsure = state is HostWindowCloseState.QUESTION_OPEN  # It is the same before and after asking.
    assert ("nothing was asked to close" in line) is not (asked or unsure)
