"""Version 2 of the conversation closes windows, and version 1 did not change by one byte."""

from __future__ import annotations

import asyncio
import dataclasses
import hashlib
import json
import secrets
import shutil
from datetime import timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from tests_support.pretended_desktop import PretendedDesktop, PretendedWindow

from phoenix_os.host_automation import executor_protocol, executor_session
from phoenix_os.host_automation.contracts import HostApplicationId
from phoenix_os.host_automation.executor_protocol import (
    MAX_EXECUTOR_CATALOGUE,
    CloseAnswer,
    CloseOutcome,
    CloseRefusal,
    ExecutorConversation,
    ExecutorProtocolError,
    LaunchAnswer,
    LaunchOutcome,
)
from phoenix_os.host_automation.executor_session import (
    ExecutorDefinition,
    ExecutorProblem,
    ExecutorSession,
    ExecutorTimes,
    ExecutorUnavailableError,
)
from phoenix_os.host_automation.file_identity import executor_package_digest
from phoenix_os.host_automation.windows_effects import WindowsApplicationProfile
from test_rfc0040_executor_session import _PYTHON, _notes
from test_rfc0040_executor_session import _executor as _previous_executor

_SOURCE = Path(__file__).with_name("rfc0041_executor") / "closing_executor.py"
_SHA = "0123456789abcdef" * 4
_NAMES = _NOTEPAD, _CALC, _PAINT = tuple(map(HostApplicationId, ("notepad", "calc", "paint")))
_PROGRAMS = {
    name: WindowsApplicationProfile(name, f"C:/Programas/Edição 3/{name}.exe", "C:/Programas")
    for name in _NAMES
}
_OPENS = (_PROGRAMS[_NOTEPAD], _PROGRAMS[_CALC])
_CLOSES = (_PROGRAMS[_PAINT], _PROGRAMS[_NOTEPAD])
_QUICK = ExecutorTimes(
    start=timedelta(seconds=10), order=timedelta(seconds=1), shutdown=timedelta(seconds=3)
)
# The same conversation written by the code of v0.40.0, with this key and this session.
_PUBLISHED = "9ff5fbce8695114febaaa79bdaef57c57a77c2d8844e53326f1cfe0940b6eebd", 1_220
_WINDOW = PretendedWindow(101, "diário \u2013 ação.txt \U0001f600", _PROGRAMS[_NOTEPAD].executable)


@pytest.fixture(autouse=True)
def not_elevated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(executor_session, "process_is_elevated", lambda: False)


def closing_executor(tmp_path: Path, behavior: str = "") -> ExecutorDefinition:
    root = tmp_path / "hands"
    root.mkdir()
    shutil.copy(_SOURCE, root / "governed_executor.py")
    (root / "behavior.txt").write_text(behavior, encoding="utf-8")
    return ExecutorDefinition(
        interpreter=_PYTHON,
        package_root=str(root),
        expected_digest=executor_package_digest(str(root)),
    )


def _converse(
    executor: ExecutorDefinition,
    *orders: tuple[str, HostApplicationId],
    closes: tuple[WindowsApplicationProfile, ...] = _CLOSES,
) -> list[object]:
    async def run() -> list[object]:
        session = await ExecutorSession.start(executor, _OPENS, closes, times=_QUICK)
        answers: list[object] = []
        for action, name in orders:
            try:
                answers.append(
                    await session.launch(name, _SHA)
                    if action == "open"
                    else await session.close_window(name, _WINDOW.target)
                )
            except ExecutorUnavailableError as exception:
                answers.append(exception.problem)
        await session.close()
        assert session.ended
        return answers

    return asyncio.run(run())


def _messages(data: bytes) -> list[dict[str, Any]]:
    found = []
    while data:
        size = int.from_bytes(data[:4], "big")
        found.append(json.loads(data[4 : 4 + size]))
        data = data[4 + size :]
    return found


def test_a_session_that_only_opens_sends_the_same_bytes_as_the_published_version(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(secrets, "token_bytes", lambda size: bytes(range(size)))
    session = UUID("11111111-1111-4111-8111-111111111111")
    monkeypatch.setattr(executor_protocol, "uuid4", lambda: session)
    conversation = ExecutorConversation(
        (
            WindowsApplicationProfile(_NOTEPAD, "C:/Windows/System32/notepad.exe", "C:/Windows"),
            WindowsApplicationProfile(_CALC, "C:/Programas/Edição 3/calc.exe", "C:/Programas"),
        )
    )
    sent = b"".join(
        (
            conversation.open(),
            conversation.order(_NOTEPAD, _SHA, expires_at_ms=1_766_600_000_000),
            conversation.order(_CALC, "f" * 64, expires_at_ms=1_766_600_015_000),
            conversation.close(),
        )
    )

    assert (hashlib.sha256(sent).hexdigest(), len(sent)) == _PUBLISHED


def test_the_catalogue_says_what_each_program_allows() -> None:
    opened = _messages(ExecutorConversation(_OPENS, _CLOSES).open())[0]

    assert opened["protocol"] == "phoenix.governed-executor.v2"
    assert [(item["application"], item["actions"]) for item in opened["catalogue"]] == [
        ("calc", ["launch"]),
        ("notepad", ["close_window", "launch"]),
        ("paint", ["close_window"]),
    ]
    assert {frozenset(item) for item in opened["catalogue"]} == {
        frozenset({"application", "executable", "working_directory", "actions"})
    }
    only = _messages(ExecutorConversation((), _CLOSES).open())[0]
    assert [item["actions"] for item in only["catalogue"]] == [["close_window"]] * 2


def test_a_close_order_carries_six_values_and_no_text_of_the_program(tmp_path: Path) -> None:
    PretendedDesktop(tmp_path, _WINDOW)
    answers = _converse(closing_executor(tmp_path, "echo"), ("close", _NOTEPAD))

    assert answers == [CloseAnswer(CloseOutcome.REQUESTED)]
    notes = _notes(tmp_path)
    order = json.loads(notes[1])
    assert order.pop("expires_at_ms") > 1_766_600_000_000
    assert order == {
        "type": "order",
        "session": json.loads(notes[0])["session"],
        "number": 1,
        "action": "close_window",
        "application": "notepad",
        "window": {
            "number": 101,
            "thread": 21,
            "process": 1_001,
            "creation_time": _WINDOW.creation_time,
            "class_sha256": hashlib.sha256("Notepad".encode("utf-16-le")).hexdigest(),
            "title_sha256": hashlib.sha256(_WINDOW.title.encode("utf-16-le")).hexdigest(),
        },
    }
    everything = "\n".join(notes)
    assert "notepad" in everything  # The search finds what is there.
    for private in ("diário", "di\\u00e1rio", "\U0001f600", "\\ud83d", "Notepad"):
        assert private not in everything


def test_opening_and_closing_share_one_session(tmp_path: Path) -> None:
    PretendedDesktop(tmp_path, _WINDOW)
    answers = _converse(
        closing_executor(tmp_path), ("open", _CALC), ("close", _NOTEPAD), ("open", _NOTEPAD)
    )

    assert [getattr(answer, "outcome", answer) for answer in answers] == [
        LaunchOutcome.CREATED,
        CloseOutcome.REQUESTED,
        LaunchOutcome.CREATED,
    ]
    notes = [line.split() for line in _notes(tmp_path)]
    assert [line[:3] for line in notes] == [
        ["open", "1", "calc"],
        ["close", "2", "101"],
        ["open", "3", "notepad"],
        ["closed"],
    ]


@pytest.mark.parametrize("reason", list(CloseRefusal))
def test_an_executor_that_asked_nothing_says_why(tmp_path: Path, reason: CloseRefusal) -> None:
    PretendedDesktop(tmp_path, _WINDOW)
    answers = _converse(
        closing_executor(tmp_path, f"refuse:{reason.value}"), ("close", _NOTEPAD), ("open", _CALC)
    )

    assert answers[0] == CloseAnswer(CloseOutcome.NOT_REQUESTED, reason)
    assert isinstance(answers[1], LaunchAnswer) and answers[1].outcome is LaunchOutcome.CREATED


@pytest.mark.parametrize(
    "behavior",
    [
        'set {"number": 2}',
        'set {"number": true}',
        'set {"type": "ready"}',
        'set {"outcome": "closed"}',
        'set {"outcome": "created"}',
        'set {"outcome": "not_requested"}',
        'set {"outcome": ["requested"]}',
        'set {"outcome": "not_requested", "reason": "because"}',
        'set {"outcome": "not_requested", "reason": ["window_changed"]}',
        'set {"outcome": "not_requested", "reason": "file_changed"}',
        'set {"reason": "window_changed"}',
        'set {"outcome": "unknown", "reason": "window_changed"}',
        'set {"process": {"number": 7, "creation_time": 1}}',
        'set {"window": 101}',
        'set {"session": "00000000-0000-4000-8000-000000000001"}',
        "other-version",
        "exit",
        "hang",
    ],
)
def test_every_doubt_after_a_close_order_is_unknown_and_ends_the_executor(
    tmp_path: Path, behavior: str
) -> None:
    PretendedDesktop(tmp_path, _WINDOW)
    answers = _converse(
        closing_executor(tmp_path, f"order:{behavior}"), ("close", _NOTEPAD), ("close", _NOTEPAD)
    )

    assert answers == [CloseAnswer(CloseOutcome.UNKNOWN), ExecutorProblem.ENDED]
    assert [line.split()[:3] for line in _notes(tmp_path)] == [["close", "1", "101"]]


def test_an_executor_may_say_that_it_does_not_know(tmp_path: Path) -> None:
    PretendedDesktop(tmp_path, _WINDOW)
    answers = _converse(
        closing_executor(tmp_path, 'order:set {"outcome": "unknown"}'), ("close", _NOTEPAD)
    )

    assert answers == [CloseAnswer(CloseOutcome.UNKNOWN)]


def test_the_answer_to_one_kind_of_order_is_wrong_for_the_other() -> None:
    def answered(conversation: ExecutorConversation, message: dict[str, Any]) -> bytes:
        message |= {"type": "result", "session": conversation._session, "number": 1}
        return conversation._signed(message)[4:]

    opening, closing = (ExecutorConversation(_OPENS, _CLOSES) for _ in range(2))
    opening.order(_NOTEPAD, _SHA, expires_at_ms=1)
    closing.close_order(_NOTEPAD, _WINDOW.target, expires_at_ms=1)
    created = {"outcome": "created", "process": {"number": 1, "creation_time": 1}, "reason": None}
    requested = {"outcome": "requested", "process": None, "reason": None}

    assert opening.result(answered(opening, dict(created))).outcome is LaunchOutcome.CREATED
    assert closing.close_result(answered(closing, dict(requested))).refusal is None
    with pytest.raises(ExecutorProtocolError):
        opening.result(answered(opening, dict(requested)))
    with pytest.raises(ExecutorProtocolError):
        closing.close_result(answered(closing, dict(created)))


def test_a_message_of_one_version_is_never_valid_in_the_other(tmp_path: Path) -> None:
    with pytest.raises(ExecutorUnavailableError) as caught:
        _converse(closing_executor(tmp_path, "ready:other-version"))
    assert caught.value.problem is ExecutorProblem.WRONG_ANSWER

    first, second = ExecutorConversation(_OPENS), ExecutorConversation(_OPENS, _CLOSES)
    second._key, second._session = first._key, first._session
    old, new = first.close(), second.close()
    assert _messages(old)[0]["message"] == _messages(new)[0]["message"]
    assert _messages(old)[0]["signature"] != _messages(new)[0]["signature"]


def test_a_companion_that_only_opens_is_refused_before_any_order(tmp_path: Path) -> None:
    executor = _previous_executor(tmp_path)
    with pytest.raises(ExecutorUnavailableError) as caught:
        _converse(executor, ("close", _NOTEPAD))
    assert caught.value.problem is ExecutorProblem.WRONG_ANSWER
    assert not any(line.startswith(("order", "close ")) for line in _notes(tmp_path))

    # The same companion keeps opening programs when nothing may be closed.
    (answer,) = _converse(executor, ("open", _NOTEPAD), closes=())
    assert isinstance(answer, LaunchAnswer) and answer.outcome is LaunchOutcome.CREATED


def test_the_new_companion_also_speaks_the_previous_version(tmp_path: Path) -> None:
    (answer,) = _converse(closing_executor(tmp_path), ("open", _NOTEPAD), closes=())

    assert isinstance(answer, LaunchAnswer) and answer.outcome is LaunchOutcome.CREATED


def test_an_action_that_is_not_in_the_catalogue_is_never_ordered() -> None:
    conversation = ExecutorConversation(_OPENS, _CLOSES)

    with pytest.raises(ValueError, match="may not be closed"):
        conversation.close_order(_CALC, _WINDOW.target, expires_at_ms=1)
    with pytest.raises(ValueError, match="not in the executor catalogue"):
        conversation.order(_PAINT, _SHA, expires_at_ms=1)
    with pytest.raises(ValueError, match="may not be closed"):
        ExecutorConversation(_OPENS).close_order(_NOTEPAD, _WINDOW.target, expires_at_ms=1)


def test_a_catalogue_describes_each_program_once() -> None:
    many = tuple(
        WindowsApplicationProfile(HostApplicationId(f"app{number}"), f"C:/{number}.exe", "C:/")
        for number in range(MAX_EXECUTOR_CATALOGUE + 1)
    )
    ExecutorConversation(many[:-1], many[1:-1])
    ExecutorConversation(many[:8], many[8:-1])
    other = dataclasses.replace(_PROGRAMS[_NOTEPAD], executable="C:/Other/notepad.exe")
    without = dataclasses.replace(_PROGRAMS[_NOTEPAD], working_directory=None)
    for opens, closes in (
        (many[:8], many[8:]),
        ((), many),
        (_OPENS, (_CLOSES[0], _CLOSES[0])),
        (_OPENS, (other,)),
        ((), (without,)),
    ):
        with pytest.raises(ValueError, match="executor catalogue"):
            ExecutorConversation(opens, closes)
