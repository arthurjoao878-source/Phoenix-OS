"""The named gate of RFC-0041 and its security review point only at evidence that exists."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_GATE = "scripts/check_window_close_release.py"
_REVIEW = _ROOT / "docs/security/RFC-0041-approved-window-close-threat-model-review.md"
_RFC = _ROOT / "docs/rfcs/RFC-0041-approved-window-close-with-preview-and-exact-target.md"


def test_every_security_invariant_has_its_own_words_and_existing_evidence() -> None:
    section = _RFC.read_text(encoding="utf-8").split("\n## Security invariants\n", 1)[1]
    section = section.split("\n## ", 1)[0]
    rules = re.findall(r"(?ms)^(\d+)\. (.+?)(?=^\d+\. |\Z)", section)
    blocks = re.split(r"(?m)^- Invariant (\d+): ", _REVIEW.read_text(encoding="utf-8"))[1:]
    assert [int(n) for n in blocks[::2]] == [int(n) for n, _ in rules] == list(range(1, 27))

    only_companion = []
    for (number, rule), text in zip(rules, blocks[1::2], strict=True):
        block = text.split("\n## ", 1)[0]
        assert " ".join(block.split("\n  - ", 1)[0].split()) == " ".join(rule.split()), number
        here = re.findall(r"`(tests/\w+\.py)::(test_\w+)`", block)
        companion = re.findall(r"`companion::(test_\w+)`", block)
        assert block.count("\n  - ") == len(here) + len(companion) > 0, number
        for path, name in here:
            assert f"def {name}(" in (_ROOT / path).read_text(encoding="utf-8"), (path, name)
        if not here:
            only_companion.append(int(number))
    # The command itself and the mode belong to the companion, so its repository shows them.
    assert only_companion == [14, 15, 26]


def test_gate_checks_itself_without_a_build() -> None:
    program = (
        "import check_window_close_release as gate; gate.validate_wiring(); "
        "gate.validate_documents(); gate.validate_no_dependency(); "
        "print(*gate.window_close_tests(), sep='\\n')"
    )
    shown = subprocess.run(
        [sys.executable, "-c", program],
        cwd=_ROOT / "scripts",
        capture_output=True,
        text=True,
        check=False,
    )
    assert shown.returncode == 0, shown.stderr
    present = {f"tests/{path.name}" for path in (_ROOT / "tests").glob("test_rfc0041_*.py")}
    assert present <= set(shown.stdout.split())


def test_gate_closes_no_window_and_needs_no_companion() -> None:
    gate = (_ROOT / _GATE).read_text(encoding="utf-8")
    assert '"--no-deps", "--no-index"' in gate
    for forbidden in ("notepad", "urllib", "socket", "ollama", "postmessage", "sc_close"):
        assert forbidden not in gate.lower()
    assert f"python {_GATE}" in (_ROOT / "README.md").read_text(encoding="utf-8")
