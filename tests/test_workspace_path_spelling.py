"""A configured path that differs from disk only in spelling is explained to the operator."""

from __future__ import annotations

import io
import json
import sys
import unicodedata
from pathlib import Path

import pytest

from phoenix_os.control_plane import authority_cli as cli
from phoenix_os.control_plane import task_cli
from phoenix_os.control_plane.operator_configuration import OperatorWorkspaceConfiguration
from phoenix_os.control_plane.task_cli import TaskRunSummary
from phoenix_os.control_plane.workspace_path_spelling import (
    WorkspacePathSpelling,
    differently_spelled_workspace_paths,
)

_RUN_ID = "00000000-0000-4000-8000-000000000001"
_ACTION = "match_configured_paths_to_stored_names"


def _spellings(
    root: Path, *read: str, patch: tuple[str, ...] = ()
) -> tuple[WorkspacePathSpelling, ...]:
    return differently_spelled_workspace_paths(
        OperatorWorkspaceConfiguration("project", "development-checkout", str(root), read, patch)
    )


def _config(tmp_path: Path, *prefixes: str) -> tuple[Path, Path]:
    root = tmp_path / "checkout"
    root.mkdir()
    config = tmp_path / "phoenix.toml"
    listed = json.dumps(prefixes, ensure_ascii=False)
    config.write_text(
        f"""schema_version = 1
[providers.ollama-local]
kind = "ollama-local"
[models.dev]
provider = "ollama-local"
provider_model_name = "fixture"
[workspaces.project]
kind = "development-checkout"
root = {json.dumps(root.as_posix())}
read_prefixes = {listed}
patch_prefixes = {listed}
[profiles.development]
model = "dev"
workspace = "project"
context_paths = []
allow_workspace_patch = true
""",
        encoding="utf-8",
    )
    return config, root


def _run_task(config: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[int, list[str]]:
    received: list[str] = []

    class Bridge:
        def run(self, *, task_text: str, **_: object) -> TaskRunSummary:
            received.append(task_text)
            return TaskRunSummary(1, "task-1", _RUN_ID, "completed")

    monkeypatch.setattr(task_cli, "_task_runtime_bridge", Bridge)
    monkeypatch.setattr(sys, "stdin", io.StringIO("Explique o projeto.\n"))
    arguments = ["--config", str(config), "--profile", "development", "--workspace", "project"]
    return cli.main(["task", "run", *arguments]), received


def _workspace_check(
    config: Path, capsys: pytest.CaptureFixture[str]
) -> tuple[int, dict[str, str]]:
    code = cli.main(["doctor", "--config", str(config)])
    checks = json.loads(capsys.readouterr().out)["checks"]
    return code, next(check for check in checks if check["category"] == "workspace")


def test_only_the_spelling_that_differs_is_reported(tmp_path: Path) -> None:
    (tmp_path / "Src" / "Núcleo").mkdir(parents=True)
    (tmp_path / "tests").mkdir()
    (tmp_path / "README.md").write_text("leia", encoding="utf-8")

    assert _spellings(tmp_path, "src/núcleo", "tests", "readme.md", patch=("src/núcleo",)) == (
        WorkspacePathSpelling("readme.md", "README.md"),
        WorkspacePathSpelling("src/núcleo", "Src/Núcleo"),
    )
    assert _spellings(tmp_path, "Src/Núcleo", "tests", "README.md") == ()


def test_patch_folder_inside_a_correct_read_folder_is_reported(tmp_path: Path) -> None:
    (tmp_path / "src" / "Gerado").mkdir(parents=True)

    assert _spellings(tmp_path, "src", patch=("src/gerado",)) == (
        WorkspacePathSpelling("src/gerado", "src/Gerado"),
    )


def test_absent_or_ambiguous_path_is_never_guessed(tmp_path: Path) -> None:
    (tmp_path / "source").mkdir()
    (tmp_path / "Preços").mkdir()
    (tmp_path / unicodedata.normalize("NFD", "Preços")).mkdir()
    (tmp_path / "arquivo.txt").write_text("x", encoding="utf-8")

    assert len(list(tmp_path.iterdir())) == 4
    assert _spellings(tmp_path, "src", "preços", "arquivo.txt/dentro") == ()
    assert _spellings(tmp_path / "ausente", "src") == ()


def test_exact_name_is_enough_when_another_spelling_also_exists(tmp_path: Path) -> None:
    (tmp_path / "Preços" / "Dentro").mkdir(parents=True)
    (tmp_path / unicodedata.normalize("NFD", "Preços")).mkdir()

    assert _spellings(tmp_path, "Preços") == ()
    assert _spellings(tmp_path, "Preços/dentro") == (
        WorkspacePathSpelling("Preços/dentro", "Preços/Dentro"),
    )


@pytest.mark.parametrize("configured", ["atalho", "atalho/dentro", "pasta/atalho"])
def test_linked_folder_is_neither_followed_nor_suggested(tmp_path: Path, configured: str) -> None:
    outside = tmp_path / "fora"
    (outside / "Dentro").mkdir(parents=True)
    root = tmp_path / "checkout"
    (root / "pasta").mkdir(parents=True)
    for link in (root / "Atalho", root / "pasta" / "Atalho"):
        if sys.platform == "win32":
            import _winapi

            _winapi.CreateJunction(str(outside), str(link))
        else:
            link.symlink_to(outside, target_is_directory=True)

    assert _spellings(root, configured) == ()


def test_doctor_asks_for_equal_names_without_printing_them(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config, root = _config(tmp_path, "src")
    (root / "Src").mkdir()

    code, check = _workspace_check(config, capsys)

    assert code == 5
    assert check == {
        "category": "workspace",
        "id": "project",
        "status": "invalid",
        "operator_action": _ACTION,
    }


def test_doctor_does_not_blame_the_spelling_of_right_or_absent_paths(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config, root = _config(tmp_path, "Src", "later")
    (root / "Src").mkdir()

    _, check = _workspace_check(config, capsys)

    assert check == {"category": "workspace", "id": "project", "status": "ready"}


def test_task_run_warns_before_the_task_is_typed_and_still_runs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    config, root = _config(tmp_path, "src", "tests")
    (root / "Src").mkdir()
    (root / "tests").mkdir()
    shown_before_typing: list[str] = []
    read = task_cli._read_task_input

    def typed() -> str:
        shown_before_typing.append(capsys.readouterr().err)
        return read()

    monkeypatch.setattr(task_cli, "_read_task_input", typed)

    assert _run_task(config, monkeypatch) == (0, ["Explique o projeto.\n"])

    assert shown_before_typing == [
        'phoenix: warning: the configuration says "src", but its stored name is "Src"; '
        "make both equal to use it\n"
    ]
    after = capsys.readouterr()
    assert after.err == ""
    assert json.loads(after.out)["status"] == "completed"


def test_stored_name_that_phoenix_refuses_must_be_renamed_not_copied(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    config, root = _config(tmp_path, "Preços")
    (root / unicodedata.normalize("NFD", "Preços")).mkdir()

    assert _run_task(config, monkeypatch)[0] == 0

    assert capsys.readouterr().err == (
        'phoenix: warning: the configuration says "Preços", but its stored name has characters '
        "that Phoenix does not accept; rename it on disk to use it\n"
    )


def test_right_configuration_shows_no_warning(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    config, root = _config(tmp_path, "Meus Textos", "src")
    (root / "Meus Textos").mkdir()
    (root / "src").mkdir()

    assert _run_task(config, monkeypatch)[0] == 0

    assert capsys.readouterr().err == ""
