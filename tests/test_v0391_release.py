from __future__ import annotations

import re
import tomllib
from pathlib import Path

from phoenix_os.agent.checkout_workspace import checkout_logical_path_from_resource

_ROOT = Path(__file__).resolve().parents[1]
_RELEASE = _ROOT / "docs/releases/v0.39.1.md"
_MIGRATION = _ROOT / "docs/migrations/v0.39.0-to-v0.39.1-checkout-names-and-prefix-order.md"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def test_v0391_package_and_docs_contract() -> None:
    project = tomllib.loads(_read(_ROOT / "pyproject.toml"))["project"]
    assert project["version"] == "0.39.1"
    assert project["dependencies"] == []

    readme = _read(_ROOT / "README.md")
    assert "Version `0.39.1` implements thirty-nine accepted specifications" in readme
    assert "[Phoenix OS 0.39.1](docs/releases/v0.39.1.md)" in readme
    assert f"docs/migrations/{_MIGRATION.name}" in readme

    changelog = _read(_ROOT / "CHANGELOG.md").split("\n## [", 2)[1]
    assert changelog.startswith("0.39.1] - 2026-12-24\n")
    assert "may be written in any order" in changelog
    assert "must match the stored name exactly" in changelog


def test_v0391_release_notes_record_the_publication() -> None:
    release = _read(_RELEASE)
    assert "**Released:** 2026-12-24" in release
    assert "**Release candidate finalized:**" not in release
    assert "**Publication:** pending" not in release
    assert "annotated Git tag `v0.39.1`" in release
    for digest in (
        "85b6d3a4ad74a0cf21943ae322797ed9fd892bfc47a1963e46fc990e2d751c12",
        "8c23b5d139c7191059a9cca4181365d1514464b5717d2b20c4d7864029198ca9",
        "19d141996bd37fc61f104c8056992a3df9f00e73be2903dd47ae8db97f24a344",
    ):
        assert digest in release
    assert f"docs/migrations/{_MIGRATION.name}" in release
    for heading in (
        "## Security",
        "## Compatibility and migration",
        "## Known limits",
        "## Dogfood and operations",
        "## Release validation",
        "## Artifacts",
    ):
        assert heading in release


def test_v0391_migration_shows_a_real_resource() -> None:
    migration = _read(_MIGRATION)
    example = re.search(r"(?m)^(\S+) +path:(\S+)$", migration)
    assert example is not None
    assert checkout_logical_path_from_resource(example[2]) == example[1] == "src/README.md"
    assert "The order of the prefixes no longer matters." in migration
