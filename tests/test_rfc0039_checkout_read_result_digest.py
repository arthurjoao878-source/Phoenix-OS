from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from uuid import UUID

import pytest

from phoenix_os.agent.checkout_workspace import RegisteredDevelopmentCheckoutAdapter
from phoenix_os.agent.contracts import AgentRunId


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("original", "different"),
    [("alpha\n", "bravo\n"), ("\u65e5\u672c", "\u65e5\u8a9e")],
)
async def test_read_result_binds_text_to_snapshot_digest(
    tmp_path: Path, original: str, different: str
) -> None:
    root = tmp_path / "checkout"
    (root / "src").mkdir(parents=True)
    (root / "src" / "example.txt").write_bytes(original.encode("utf-8"))
    adapter = RegisteredDevelopmentCheckoutAdapter(
        workspace_id=UUID("10000000-0000-4000-8000-000000000001"),
        workspace_name="project",
        generation=7,
        root=root,
        read_prefixes=("src",),
    )
    try:
        result = await adapter.read(
            "src/example.txt",
            run_id=AgentRunId(UUID("20000000-0000-4000-8000-000000000002")),
        )
        assert result.text == original
        assert replace(result, text=original) == result
        assert len(original.encode("utf-8")) == len(different.encode("utf-8"))
        with pytest.raises(ValueError, match="snapshot content digest"):
            replace(result, text=different)
    finally:
        await adapter.close()
