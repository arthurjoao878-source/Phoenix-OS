"""RFC-0041 stays frozen: its rules may not be changed by an implementation slice."""

from __future__ import annotations

import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_RFC = (
    _ROOT / "docs/rfcs/RFC-0041-approved-window-close-with-preview-and-exact-target.md"
).read_text(encoding="utf-8")
_WORDS = " ".join(_RFC.split())
_STATUS = re.findall(r"(?m)^- Status: (.+)$", _RFC)[0]


def _section(title: str) -> str:
    return _RFC.split(f"\n## {title}\n", 1)[1].split("\n## ", 1)[0]


def _items(text: str) -> list[str]:
    """Read a numbered list as sentences, wherever its lines were broken."""

    found = re.findall(r"(?ms)^(\d+)\. (.+?)(?=^\d+\. |^\S|\Z)", text)
    assert [int(number) for number, _ in found] == list(range(1, len(found) + 1))
    return [" ".join(words.split()) for _, words in found]


def test_rfc0041_is_frozen_for_v041_with_every_decision_closed() -> None:
    assert _STATUS in ("Proposed", "Accepted")
    assert "- Target release: Phoenix OS v0.41.0" in _RFC
    assert "- Architecture freeze: 2026-12-25" in _RFC
    assert "Open decisions" not in _RFC
    decisions = _items(_section("Decisions"))
    assert len(decisions) == 11
    for number, words in (
        (1, "One approval is for one exact window."),
        (2, "Phoenix asks like the X button."),
        (3, "The person types the number of the window."),
        (4, "The model never receives a title."),
        (5, "A changed title cancels the approval."),
        (6, "A hidden window has its own result."),
        (7, "Closing has its own list and its own permission, both empty by default."),
        (8, "Version 2 of the protocol is used only when closing is on."),
        (9, "Opening and closing share the limit of three per task."),
        (10, "A result without an order lets the task go on."),
        (11, "A lost answer counts as closed when the window is gone"),
    ):
        assert decisions[number - 1].startswith(f"**{words}")


def test_rfc0041_keeps_every_security_invariant_in_order() -> None:
    invariants = _items(_section("Security invariants"))

    assert len(invariants) == 26
    for number, rule in (
        (1, "No window is asked to close without an approval given for that request."),
        (3, "The model can name only an application that its profile lists for closing."),
        (4, "Permission to open a program is never permission to close it."),
        (10, "A target that changed in any value after the review is not asked to close."),
        (17, "A hidden window is never reported as closed."),
        (19, "Phoenix does not repeat a close request, and recovery never sends one."),
        (20, "A title is read only for windows of the requested program."),
        (23, "A task opens and closes at most three times in total, also after it is resumed."),
    ):
        assert invariants[number - 1] == rule
    assert "only when Phoenix saw that the target no longer exists" in invariants[15]
    assert "no process is ended, no question is answered" in invariants[14]
    assert "Without a closable application, no window is read" in invariants[24]


def test_rfc0041_names_every_state_that_the_code_may_report() -> None:
    states = re.findall(r"(?m)^\| `([a-z_]+)` \| (yes|no|yes, or no) \|", _section("Results"))

    assert dict(states) == {
        "closed": "yes",
        "hidden": "yes",
        "still_open": "yes",
        "question_open": "yes, or no",
        "no_window": "no",
        "changed": "no",
        "not_responding": "no",
        "protected": "no",
    }


def test_rfc0041_describes_one_new_protocol_version_and_keeps_the_first() -> None:
    protocol = " ".join(_section("Executor protocol, version 2").split())

    assert "its messages are the same bytes as in v0.40" in protocol
    assert "No text written by a program crosses the pipe." in protocol
    assert re.findall(r"\| `([a-z_]+)` \| [a-zW]", protocol.split("| Reason |", 1)[1])[:6] == [
        "order_refused",
        "window_changed",
        "window_protected",
        "window_not_responding",
        "question_open",
        "windows_refused",
    ]


def test_rfc0041_boxes_and_checklist_agree_with_its_status() -> None:
    def slice_(number: int) -> str:
        return _RFC.split(f"### Slice {number} ", 1)[1].split("\n### ", 1)[0].split("\n## ", 1)[0]

    assert "- [ ]" not in slice_(0)
    checklist = (_ROOT / "docs/rfcs/RFC-0041-operator-checklist.md").read_text(encoding="utf-8")
    found = re.findall(r"(?ms)^- \[([ x])\] (\d+)\. (.+?)(?=^- \[|^\S|\Z)", checklist)
    items = [" ".join(words.split()) for _, _, words in found]
    assert [int(number) for _, number, _ in found] == list(range(1, 18))
    assert items == _items(_RFC.split("### Operator checklist\n", 1)[1].split("\n## ", 1)[0])
    done = {state for state, _, _ in found} == {"x"}
    assert ("**State:** complete" in checklist) is done
    assert ("- [x] Operator checklist with the official wheel" in slice_(7)) is done
    # Acceptance needs every step except the publication, which has its own authorization.
    if _STATUS == "Accepted":
        assert done
        steps = "".join(slice_(number) for number in range(8))
        open_steps = re.findall(r"(?m)^- \[ \] (.+)$", steps)
        assert all(step.startswith("Publication") for step in open_steps), open_steps
