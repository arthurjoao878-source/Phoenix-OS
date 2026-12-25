"""The application list is explicit, exact, and refused as a whole when any part is wrong."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

from phoenix_os.control_plane import authority_cli as cli
from phoenix_os.control_plane.operator_configuration import (
    OperatorConfiguration,
    OperatorConfigurationError,
    host_path_is_within,
    load_operator_configuration,
    project_operator_configuration,
)

_DIGEST = "0123456789abcdef" * 4
_NOTEPAD = "C:/Windows/System32/notepad.exe"


def _table(name: str, values: dict[str, object]) -> str:
    lines = (f"{key} = {json.dumps(value, ensure_ascii=False)}" for key, value in values.items())
    return "\n".join((f"[{name}]", *lines, ""))


def _load(
    tmp_path: Path,
    *,
    applications: dict[str, dict[str, object]] | None = None,
    executor: dict[str, object] | None = None,
    profile: dict[str, object] | None = None,
    model: dict[str, object] | None = None,
    root: Path | None = None,
    extra: str = "",
    reverse: bool = False,
) -> OperatorConfiguration:
    listed: dict[str, dict[str, object]] = (
        {"notepad": {"executor": "local-hands", "executable": _NOTEPAD}}
        if applications is None
        else applications
    )
    tables = [
        _table("providers.ollama-local", {"kind": "ollama-local"}),
        _table(
            "models.dev",
            {"provider": "ollama-local", "provider_model_name": "fixture", **(model or {})},
        ),
        _table(
            "workspaces.project",
            {
                "kind": "development-checkout",
                "root": (root or tmp_path / "checkout").as_posix(),
                "read_prefixes": ["src"],
                "patch_prefixes": [],
            },
        ),
        _table(
            "executors.local-hands",
            {
                "kind": "governed-external-executor",
                "interpreter": (tmp_path / "hands/python.exe").as_posix(),
                "package_root": (tmp_path / "hands/src").as_posix(),
                **(executor or {}),
            },
        ),
        *(_table(f"applications.{name}", values) for name, values in listed.items()),
        _table(
            "profiles.desktop",
            {
                "model": "dev",
                "workspace": "project",
                "context_paths": [],
                "allow_workspace_patch": False,
                "applications": [name.strip('"') for name in listed],
                **(profile or {}),
            },
        ),
    ]
    if reverse:
        tables.reverse()
    config = tmp_path / "phoenix.toml"
    config.write_text("\n".join(("schema_version = 1", *tables, extra)), encoding="utf-8")
    return load_operator_configuration(config)


def _application(**values: object) -> dict[str, dict[str, object]]:
    return {"tool": {"executor": "local-hands", "executable": _NOTEPAD, **values}}


def test_application_list_compiles_the_same_in_any_order(tmp_path: Path) -> None:
    applications: dict[str, dict[str, object]] = {
        "Paint": {
            "executable": "D:\\Programs\\Paint 3\\paint.EXE",
            "expected_digest": _DIGEST.upper(),
            "working_directory": "D:/Pictures",
            "executor": "LOCAL-hands",
        },
        "calc": {"executor": "local-hands", "executable": "C:/Windows/System32/calc.exe"},
        "notepad": {"executor": "local-hands", "executable": _NOTEPAD},
    }
    first = _load(tmp_path, applications=applications)
    second = _load(tmp_path, applications=dict(reversed(list(applications.items()))), reverse=True)

    assert first == second
    assert first.profiles[0].applications == ("calc", "notepad", "paint")
    assert [item.application_name for item in first.applications] == ["calc", "notepad", "paint"]
    calculator, notepad, paint = first.applications
    assert calculator.expected_digest is None
    assert notepad.executable == "C:\\Windows\\System32\\notepad.exe"
    assert notepad.working_directory == "C:\\Windows\\System32"
    assert paint.executable == "D:\\Programs\\Paint 3\\paint.EXE"
    assert paint.working_directory == "D:\\Pictures"
    assert paint.expected_digest == _DIGEST
    assert {item.executor_name for item in first.applications} == {"local-hands"}


def test_configuration_without_applications_stays_as_it_was(tmp_path: Path) -> None:
    config = tmp_path / "phoenix.toml"
    config.write_text(
        "\n".join(
            (
                "schema_version = 1",
                _table("providers.ollama-local", {"kind": "ollama-local"}),
                _table("models.dev", {"provider": "ollama-local", "provider_model_name": "x"}),
                _table(
                    "workspaces.project",
                    {
                        "kind": "development-checkout",
                        "root": tmp_path.as_posix(),
                        "read_prefixes": ["src"],
                        "patch_prefixes": [],
                    },
                ),
                _table(
                    "profiles.dev",
                    {
                        "model": "dev",
                        "workspace": "project",
                        "context_paths": [],
                        "allow_workspace_patch": False,
                    },
                ),
            )
        ),
        encoding="utf-8",
    )
    configuration = load_operator_configuration(config)
    shown = project_operator_configuration(configuration)

    assert configuration.executors == ()
    assert configuration.applications == ()
    assert configuration.profiles[0].applications == ()
    assert "executors" not in shown and "applications" not in shown
    assert "applications" not in json.dumps(shown["profiles"])


def test_config_show_prints_only_what_the_operator_wrote(tmp_path: Path) -> None:
    shown = project_operator_configuration(_load(tmp_path, executor={"expected_digest": _DIGEST}))

    assert shown["applications"] == {
        "notepad": {
            "executor": "local-hands",
            "executable": "C:\\Windows\\System32\\notepad.exe",
            "working_directory": "C:\\Windows\\System32",
        }
    }
    assert shown["executors"] == {
        "local-hands": {
            "kind": "governed-external-executor",
            "interpreter": os.path.abspath(tmp_path / "hands/python.exe"),
            "package_root": os.path.abspath(tmp_path / "hands/src"),
            "expected_digest": _DIGEST,
        }
    }


@pytest.mark.parametrize(
    "executable",
    [
        "notepad.exe",
        "Windows/notepad.exe",
        "/Windows/notepad.exe",
        "C:notepad.exe",
        "//server/share/tool.exe",
        "\\\\?\\C:\\Windows\\notepad.exe",
        "\\\\.\\C:\\Windows\\notepad.exe",
        "C:/Windows/notepad",
        "C:/Windows/start.lnk",
        "C:/Windows/run.bat",
        "C:/Windows/notepad.exe /p file.txt",
        "C:/Windows/../Temp/tool.exe",
        "C:/Temp/tool.txt:hidden.exe",
        "C:/Temp./tool.exe",
        "C:/Temp /tool.exe",
        "C:/Temp/*.exe",
        "%WINDIR%/notepad.exe",
        "",
    ],
)
def test_application_must_be_one_exact_local_program(tmp_path: Path, executable: str) -> None:
    with pytest.raises(OperatorConfigurationError):
        _load(tmp_path, applications=_application(executable=executable))


@pytest.mark.parametrize(
    "name",
    ["cmd.exe", "PowerShell.EXE", "pwsh.exe", "wt.exe", "wscript.exe", "RegEdit.exe", "python.exe"],
)
def test_shells_and_script_hosts_are_refused_by_name(tmp_path: Path, name: str) -> None:
    with pytest.raises(OperatorConfigurationError, match="application file is refused"):
        _load(tmp_path, applications=_application(executable=f"C:/Any Folder/{name}"))


@pytest.mark.parametrize(
    "values",
    [
        {"working_directory": "Windows"},
        {"working_directory": "C:/Windows/.."},
        {"working_directory": "//server/share"},
        {"working_directory": 5},
        {"expected_digest": "abc"},
        {"expected_digest": "g" * 64},
        {"expected_digest": True},
        {"executor": "another"},
        {"arguments": ["/p"]},
        {"environment": {"KEY": "value"}},
    ],
)
def test_wrong_application_values_are_refused(tmp_path: Path, values: dict[str, object]) -> None:
    with pytest.raises(OperatorConfigurationError):
        _load(tmp_path, applications=_application(**values))


@pytest.mark.parametrize(
    "values",
    [
        {"kind": "shell"},
        {"interpreter": "python.exe"},
        {"package_root": "src"},
        {"interpreter": "\\\\?\\C:\\python.exe"},
        {"expected_digest": "abc"},
        {"arguments": ["-c"]},
    ],
)
def test_wrong_executor_values_are_refused(tmp_path: Path, values: dict[str, object]) -> None:
    with pytest.raises(OperatorConfigurationError):
        _load(tmp_path, executor=values)


def test_only_one_executor_is_supported(tmp_path: Path) -> None:
    second = _table(
        "executors.other",
        {
            "kind": "governed-external-executor",
            "interpreter": (tmp_path / "other/python.exe").as_posix(),
            "package_root": (tmp_path / "other/src").as_posix(),
        },
    )
    with pytest.raises(OperatorConfigurationError, match="one executor"):
        _load(tmp_path, extra=second)


@pytest.mark.parametrize(
    "profile",
    [
        {"applications": "notepad"},
        {"applications": ["calc"]},
        {"applications": ["notepad", "Notepad"]},
        {"applications": ["C:/Windows/System32/notepad.exe"]},
        {"applications": [1]},
        {"read_context_utf8": True},
    ],
)
def test_profile_may_list_only_configured_names_once(
    tmp_path: Path, profile: dict[str, object]
) -> None:
    with pytest.raises(OperatorConfigurationError):
        _load(tmp_path, profile=profile)


def test_same_application_in_two_spellings_is_refused(tmp_path: Path) -> None:
    entry: dict[str, object] = {"executor": "local-hands", "executable": _NOTEPAD}
    with pytest.raises(OperatorConfigurationError, match="duplicate"):
        _load(
            tmp_path,
            applications={"notepad": entry, "NOTEPAD": entry},
            profile={"applications": ["notepad"]},
        )


def test_application_counts_are_bounded(tmp_path: Path) -> None:
    def listed(count: int) -> dict[str, dict[str, object]]:
        return {
            f"app{number}": {"executor": "local-hands", "executable": f"C:/Apps/{number}.exe"}
            for number in range(count)
        }

    assert len(_load(tmp_path, applications=listed(16)).profiles[0].applications) == 16
    with pytest.raises(OperatorConfigurationError, match="profile application count"):
        _load(tmp_path, applications=listed(17))
    one: dict[str, object] = {"applications": ["app0"]}
    assert len(_load(tmp_path, applications=listed(64), profile=one).applications) == 64
    with pytest.raises(OperatorConfigurationError, match="operator application count"):
        _load(tmp_path, applications=listed(65), profile=one)


@pytest.mark.parametrize("inside", ["checkout", "checkout/tools"])
def test_executor_may_not_be_inside_a_checkout(tmp_path: Path, inside: str) -> None:
    for values in (
        {"interpreter": (tmp_path / inside / "python.exe").as_posix()},
        {"package_root": (tmp_path / inside).as_posix()},
    ):
        with pytest.raises(OperatorConfigurationError, match="outside every configured checkout"):
            _load(tmp_path, executor=dict(values))


def test_checkout_may_not_be_inside_the_executor_package(tmp_path: Path) -> None:
    with pytest.raises(OperatorConfigurationError, match="outside every configured checkout"):
        _load(tmp_path, root=tmp_path / "hands/src/project")
    beside = _load(tmp_path, root=tmp_path / "hands/src-project")
    assert beside.executors[0].package_root == os.path.abspath(tmp_path / "hands/src")


@pytest.mark.skipif(sys.platform != "win32", reason="the checkout root is a Windows path")
def test_application_may_not_be_inside_a_checkout_in_any_letter_case(tmp_path: Path) -> None:
    root = tmp_path / "Checkout"
    changed = str(root).swapcase()
    for values in (
        {"executable": f"{changed}\\build\\tool.exe", "working_directory": "C:/Windows"},
        {"working_directory": changed},
    ):
        with pytest.raises(OperatorConfigurationError, match="outside every configured checkout"):
            _load(tmp_path, root=root, applications=_application(**values))
    outside = _load(
        tmp_path, root=root, applications=_application(executable=f"{changed}-2\\tool.exe")
    )
    assert outside.applications[0].application_name == "tool"


@pytest.mark.parametrize(
    ("path", "parent", "expected"),
    [
        ("C:\\Work\\app.exe", "c:/work", True),
        ("C:\\Work", "C:\\Work\\", True),
        ("C:\\Workshop\\app.exe", "C:\\Work", False),
        ("D:\\Work\\app.exe", "C:\\Work", False),
        ("C:\\Work", "C:\\Work\\inside", False),
        ("C:\\Work\\app.exe", "C:\\", True),
    ],
)
def test_path_comparison_follows_windows_names(path: str, parent: str, expected: bool) -> None:
    assert host_path_is_within(path, parent) is expected


def test_config_commands_accept_the_scaffold_and_refuse_a_shell_without_echo(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = tmp_path / "phoenix.toml"
    assert cli.main(["config", "init", "--config", str(config)]) == 0
    assert "[applications.notepad]" in config.read_text(encoding="utf-8")
    assert cli.main(["config", "digests", "--config", str(config)]) == 0
    capsys.readouterr()

    with pytest.raises(OperatorConfigurationError):
        _load(tmp_path, applications=_application(executable="C:/Private/cmd.exe"))
    assert cli.main(["config", "validate", "--config", str(config)]) == 3
    captured = capsys.readouterr()
    assert "Private" not in captured.out + captured.err


def test_uncommented_scaffold_example_is_a_valid_configuration(tmp_path: Path) -> None:
    config = tmp_path / "phoenix.toml"
    assert cli.main(["config", "init", "--config", str(config)]) == 0
    example = config.read_text(encoding="utf-8").split("Programs that a task may ask", 1)[1]
    tables = "\n".join(
        line.removeprefix("# ")
        for line in example.splitlines()
        if line.startswith(("# [", "# kind", "# inter", "# package", "# expected", "# exec"))
    )
    if sys.platform != "win32":
        tables = tables.replace("C:/Tools", "/opt")
    config.write_text(f"schema_version = 1\n{tables}\n", encoding="utf-8")
    configuration = load_operator_configuration(config)

    assert [item.executor_name for item in configuration.executors] == ["local-hands"]
    assert [item.application_name for item in configuration.applications] == ["notepad"]
