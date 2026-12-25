"""RFC-0040 stays frozen: its rules may not be changed by an implementation slice."""

from __future__ import annotations

import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_RFC = (
    _ROOT / "docs/rfcs/RFC-0040-governed-external-executor-and-approved-application-launch.md"
).read_text(encoding="utf-8")
_WORDS = " ".join(_RFC.split())
_STATUS = re.findall(r"(?m)^- Status: (.+)$", _RFC)[0]


def test_rfc0040_is_frozen_for_v040_with_every_decision_closed() -> None:
    assert _STATUS in ("Proposed", "Accepted")
    assert "- Target release: Phoenix OS v0.40.0" in _RFC
    assert "- Architecture freeze: 2026-12-24" in _RFC
    assert "Open decisions" not in _RFC
    assert "Read-only actions in governed mode are refused in v0.40." in _WORDS
    assert "The digest of an application is optional." in _WORDS
    assert "An existing operator receives the permission through an explicit command." in _WORDS


def test_rfc0040_keeps_every_security_invariant_in_order() -> None:
    section = _RFC.split("## Security invariants", 1)[1].split("\n## ", 1)[0]
    numbers = [int(number) for number in re.findall(r"(?m)^(\d+)\. ", section)]

    assert numbers == list(range(1, 27))
    for rule in (
        "No program is opened without an approval given for that launch.",
        "The model can name only an application listed in its profile.",
        "Phoenix does not search for programs by name.",
        "Applications and executors are never inside a registered checkout.",
        "Phoenix does not retry a launch, restart an executor, or change to another one.",
        "Recovery never sends an order.",
        "A process with the same name is never evidence.",
        "Without a configured application, no executor starts and no launch tool exists.",
        "A companion setting that cannot be read means governed.",
    ):
        assert rule in section


def test_rfc0040_never_trusts_a_compiled_file_that_the_digest_leaves_out() -> None:
    assert "Directories named `__pycache__` are left out" in _WORDS
    assert "with its compiled cache redirected to a location that does not exist" in _WORDS


def test_rfc0040_boxes_agree_with_its_status() -> None:
    def section(number: int) -> str:
        return _RFC.split(f"### Slice {number} ", 1)[1].split("\n### ", 1)[0]

    assert "- [ ]" not in section(1) + section(2) + section(3) + section(4)
    assert "No tool and no process yet" in section(1)
    assert "No program opened yet" in section(2)
    assert "- [x] Explicit authorization to run the complete composition" in section(6)

    checklist = (_ROOT / "docs/rfcs/RFC-0040-operator-checklist.md").read_text(encoding="utf-8")
    states = re.findall(r"(?m)^- \[([ x])\] (\d+)\. ", checklist)
    assert [int(number) for _, number in states] == list(range(1, 16))
    done = {state for state, _ in states} == {"x"}
    assert ("**State:** complete" in checklist) is done
    assert ("- [x] Operator checklist with the official wheel" in section(7)) is done
    # Acceptance needs every step except the publication, which has its own authorization.
    if _STATUS == "Accepted":
        assert done
        open_steps = re.findall(r"(?m)^- \[ \] (.+)$", section(5) + section(6) + section(7))
        assert all(step.startswith("Publication") for step in open_steps), open_steps
