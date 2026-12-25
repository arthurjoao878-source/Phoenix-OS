"""The named gate of RFC-0040 and its security review point only at evidence that exists."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_GATE = "scripts/check_governed_launch_release.py"
_REVIEW = _ROOT / "docs/security/RFC-0040-governed-application-launch-threat-model-review.md"
_RFC = _ROOT / "docs/rfcs/RFC-0040-governed-external-executor-and-approved-application-launch.md"


def test_every_security_invariant_has_existing_evidence() -> None:
    section = _RFC.read_text(encoding="utf-8").split("## Security invariants", 1)[1]
    expected = [int(n) for n in re.findall(r"(?m)^(\d+)\. ", section.split("\n## ", 1)[0])]
    blocks = re.split(r"(?m)^- Invariant (\d+): ", _REVIEW.read_text(encoding="utf-8"))[1:]
    assert [int(n) for n in blocks[::2]] == expected == list(range(1, 27))

    only_companion = []
    for number, text in zip(blocks[::2], blocks[1::2], strict=True):
        block = text.split("\n## ", 1)[0]
        here = re.findall(r"`(tests/\w+\.py)::(test_\w+)`", block)
        companion = re.findall(r"`companion::(test_\w+)`", block)
        assert block.count("\n  - ") == len(here) + len(companion) > 0, number
        for path, name in here:
            assert f"def {name}(" in (_ROOT / path).read_text(encoding="utf-8"), (path, name)
        if not here:
            only_companion.append(int(number))
    # The setting belongs to the companion, so this repository cannot show how it is read.
    assert only_companion == [26]


def test_gate_checks_itself_without_a_build() -> None:
    program = (
        "import check_governed_launch_release as gate; gate.validate_wiring(); "
        "gate.validate_documents(); gate.validate_no_dependency(); "
        "print(*gate.governed_launch_tests(), sep='\\n')"
    )
    shown = subprocess.run(
        [sys.executable, "-c", program],
        cwd=_ROOT / "scripts",
        capture_output=True,
        text=True,
        check=False,
    )
    assert shown.returncode == 0, shown.stderr
    tests = shown.stdout.split()
    present = {f"tests/{path.name}" for path in (_ROOT / "tests").glob("test_rfc0040_*.py")}
    assert present <= set(tests)


def test_gate_opens_no_program_and_needs_no_companion() -> None:
    gate = (_ROOT / _GATE).read_text(encoding="utf-8")
    assert '"--no-deps", "--no-index"' in gate
    for forbidden in ("notepad", "urllib", "socket", "ollama", "ShellExecute", "startfile"):
        assert forbidden not in gate.lower()
    readme = (_ROOT / "README.md").read_text(encoding="utf-8")
    assert f"python {_GATE}" in readme
