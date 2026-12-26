from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path

from phoenix_os.control_plane.operator_configuration import load_operator_configuration
from phoenix_os.control_plane.task_readiness import task_configuration_problem
from phoenix_os.host_automation.governed_close import CloseTimes

_ROOT = Path(__file__).resolve().parents[1]
_RELEASE = _ROOT / "docs/releases/v0.41.0.md"
_MIGRATION = _ROOT / "docs/migrations/v0.40.0-to-v0.41.0-approved-window-close.md"
_REVIEW = _ROOT / "docs/security/RFC-0041-approved-window-close-threat-model-review.md"
_CHECKLIST = _ROOT / "docs/rfcs/RFC-0041-operator-checklist.md"
_RFC = _ROOT / "docs/rfcs/RFC-0041-approved-window-close-with-preview-and-exact-target.md"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def test_v0410_package_and_docs_contract() -> None:
    project = tomllib.loads(_read(_ROOT / "pyproject.toml"))["project"]
    assert project["version"] == "0.41.0"
    assert project["dependencies"] == []

    readme = _read(_ROOT / "README.md")
    words = "forty-one accepted specifications:"
    if "- Status: Accepted" not in _read(_RFC):
        words = "forty accepted specifications and the proposed RFC-0041:"
    assert f"Version `0.41.0` implements {words}" in readme
    assert "RFC-0041 - Approved Window Close with Preview and Exact Target" in readme
    for path in (_RELEASE, _MIGRATION, _REVIEW, _CHECKLIST):
        assert f"]({path.relative_to(_ROOT).as_posix()})" in readme

    changelog = _read(_ROOT / "CHANGELOG.md").split("\n## [", 2)[1]
    assert re.match(r"0\.41\.0\] - 20\d\d-\d\d-\d\d\n", changelog)
    for phrase in ("RFC-0041", "`closable_applications`", "`host.window.close`", "`outdated`"):
        assert phrase in changelog


def test_v0410_release_notes_say_what_is_still_pending() -> None:
    release = _read(_RELEASE)
    assert re.search(r"(?m)^\*\*Release candidate finalized:\*\* 20\d\d-\d\d-\d\d$", release)
    assert "**Publication:** pending" in release
    assert "SHA256 `" not in release and "**Released:**" not in release
    assert ("**State:** pending" in _read(_CHECKLIST)) == ("It is pending" in release)
    for path in (_MIGRATION, _REVIEW, _CHECKLIST):
        assert f"`{path.relative_to(_ROOT).as_posix()}`" in release
    for heading in (
        "## Highlights",
        "## Security",
        "## Compatibility and migration",
        "## Known limits",
        "## Local model measurement",
        "## Dogfood and operations",
        "## Release validation",
        "## Artifacts",
    ):
        assert heading in release


def test_v0410_migration_example_is_a_configuration_that_runs_tasks(tmp_path: Path) -> None:
    example = re.search(r"(?s)   ```toml\n(.+?)   ```", _read(_MIGRATION))
    assert example is not None
    text = re.sub(r"(?m)^   ", "", example[1])
    if sys.platform != "win32":  # Only the program has a Windows path on every system.
        text = re.sub(r'(?m)^(?!executable)(\w+ = )"C:/', r'\1"/', text)
    path = tmp_path / "phoenix.toml"
    path.write_text(text, encoding="utf-8")

    configuration = load_operator_configuration(path)
    (profile,) = configuration.profiles
    assert profile.applications == profile.closable_applications == ("notepad",)
    assert task_configuration_problem(configuration, profile) is None


def test_v0410_guides_quote_the_sentences_and_the_times_of_the_program() -> None:
    migration, release = _read(_MIGRATION), " ".join(_read(_RELEASE).split())
    source = "".join(
        _read(_ROOT / "src/phoenix_os" / name)
        for name in (
            "control_plane/task_runtime_bootstrap.py",
            "control_plane/task_failure_reason.py",
            "control_plane/window_close_review.py",
            "host_automation/governed_close.py",
        )
    )
    for phrase in (
        "Phoenix window close review",
        "The program wrote these titles.",
        "Everything inside this window closes with it. What was not saved may be lost.",
        "phoenix: closing not confirmed, check the screen:",
        "Type the number of one window:",
        "the model gave an answer that Phoenix could not use",
        "Type CLOSE to ask exactly this window to close, once:",
    ):
        assert phrase in migration and phrase in source, phrase
    times = CloseTimes()
    choice, reading = int(times.choice.total_seconds()), int(times.reading.total_seconds())
    waiting = "Phoenix waits up to {} seconds for this answer."
    assert re.findall(r"Phoenix waits up to \d+ seconds for this answer\.", migration) == [
        waiting.format(choice),
        waiting.format(reading),
    ]
    assert f"within {choice} seconds" in release and f"up to {reading} seconds" in release
