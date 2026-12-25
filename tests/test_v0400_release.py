from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path

from phoenix_os.control_plane.operator_configuration import load_operator_configuration
from phoenix_os.control_plane.task_readiness import (
    TaskConfigurationProblem,
    task_configuration_problem,
)

_ROOT = Path(__file__).resolve().parents[1]
_RELEASE = _ROOT / "docs/releases/v0.40.0.md"
_MIGRATION = _ROOT / "docs/migrations/v0.39.1-to-v0.40.0-governed-application-launch.md"
_REVIEW = _ROOT / "docs/security/RFC-0040-governed-application-launch-threat-model-review.md"
_CHECKLIST = _ROOT / "docs/rfcs/RFC-0040-operator-checklist.md"
_RFC = _ROOT / "docs/rfcs/RFC-0040-governed-external-executor-and-approved-application-launch.md"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def test_v0400_package_and_docs_contract() -> None:
    project = tomllib.loads(_read(_ROOT / "pyproject.toml"))["project"]
    assert project["version"] == "0.40.0"
    assert project["dependencies"] == []

    readme = _read(_ROOT / "README.md")
    accepted = "- Status: Accepted" in _read(_RFC)
    words = "forty accepted specifications:"
    if not accepted:
        words = "thirty-nine accepted specifications and the proposed RFC-0040:"
    assert f"Version `0.40.0` implements {words}" in readme
    assert "RFC-0040 - Governed External Executor and Approved Application Launch" in readme
    for path in (_RELEASE, _MIGRATION, _REVIEW, _CHECKLIST):
        assert f"]({path.relative_to(_ROOT).as_posix()})" in readme

    changelog = _read(_ROOT / "CHANGELOG.md").split("\n## [", 2)[1]
    assert changelog.startswith("0.40.0] - 2026-12-")
    for phrase in ("RFC-0040", "`phoenix config digests`", "spelled differently on disk"):
        assert phrase in changelog


def test_v0400_release_notes_record_the_publication() -> None:
    release = _read(_RELEASE)
    assert "**Released:** 2026-12-25" in release
    assert "**Release candidate finalized:**" not in release
    assert "**Publication:** pending" not in release
    assert "annotated Git tag `v0.40.0`" in release
    assert re.findall(r"SHA256 `([0-9a-f]{64})`", release) == [
        "8a4bc389c3e07bf67fd7244ee23047d1be895a420097a8c1a7e400326aae904b",
        "1a3334b147d6ee16e70b89b9818527d76ae37791bb8bf78a4fdd6c4f487df7a6",
        "95ee426af79705eb7c29a20e3f0957de885bc9675573f98eebab29202ba0c320",
    ]
    assert "- [x] Publication, only after a separate explicit authorization" in _read(_RFC)
    for path in (_MIGRATION, _REVIEW, _CHECKLIST):
        assert f"`{path.relative_to(_ROOT).as_posix()}`" in release
    for heading in (
        "## Highlights",
        "## Security",
        "## Compatibility and migration",
        "## Known limits",
        "## Dogfood and operations",
        "## Release validation",
        "## Artifacts",
    ):
        assert heading in release


def test_v0400_migration_example_is_a_configuration_that_runs_tasks(tmp_path: Path) -> None:
    migration = _read(_MIGRATION)
    example = re.search(r"(?s)   ```toml\n(.+?)   ```", migration)
    assert example is not None
    text = re.sub(r"(?m)^   ", "", example[1])
    if sys.platform != "win32":  # Only the program has a Windows path on every system.
        text = re.sub(r'(?m)^(?!executable)(\w+ = )"C:/', r'\1"/', text)
    path = tmp_path / "phoenix.toml"
    path.write_text(text, encoding="utf-8")

    configuration = load_operator_configuration(path)
    (profile,) = configuration.profiles
    assert profile.applications == ("notepad",)
    assert task_configuration_problem(configuration, profile) is None


def test_v0400_guides_quote_the_sentences_of_the_program() -> None:
    migration = _read(_MIGRATION)
    source = "".join(
        _read(_ROOT / "src/phoenix_os/control_plane" / name)
        for name in ("task_cli.py", "task_runtime_bootstrap.py", "operator_bootstrap.py")
    )
    for phrase in (
        "phoenix: warning: the configuration says",
        "make both equal to use it",
        "Phoenix application launch review",
        "Type OPEN to open exactly this program once:",
        "phoenix: opening not confirmed, check the screen:",
        "phoenix: if this task was stopped, close it with: phoenix task recover",
        "phoenix: configuration not ready:",
    ):
        assert phrase in migration and phrase in source, phrase
    assert "`context_paths` is not supported in tasks" in migration
    assert TaskConfigurationProblem.CONTEXT_PATHS.status in migration
    assert TaskConfigurationProblem.MODEL_UNPINNED.status in migration
