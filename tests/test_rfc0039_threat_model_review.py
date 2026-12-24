"""The RFC-0039 security review names every invariant and only evidence that exists."""

from __future__ import annotations

import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_REVIEW = _ROOT / "docs/security/RFC-0039-usable-real-task-operation-threat-model-review.md"
_RFC = _ROOT / "docs/rfcs/RFC-0039-usable-real-task-operation-and-controlled-workspace-mutation.md"


def test_every_security_invariant_has_existing_evidence() -> None:
    section = _RFC.read_text(encoding="utf-8").split("## Security invariants", 1)[1]
    expected = [int(n) for n in re.findall(r"(?m)^(\d+)\. ", section.split("\n## ", 1)[0])]
    blocks = re.split(r"(?m)^- Invariant (\d+): ", _REVIEW.read_text(encoding="utf-8"))[1:]
    assert [int(n) for n in blocks[::2]] == expected == list(range(1, 31))
    for number, block in zip(blocks[::2], blocks[1::2], strict=True):
        evidence = re.findall(r"`(tests/\w+\.py)::(test_\w+)`", block.split("\n## ", 1)[0])
        assert evidence, number
        for path, name in evidence:
            assert f"def {name}(" in (_ROOT / path).read_text(encoding="utf-8"), (path, name)
