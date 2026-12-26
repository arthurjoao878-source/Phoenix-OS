"""Closing has its own list and its own permission, both empty until the operator writes them."""

from __future__ import annotations

import asyncio
import getpass
import io
import json
import re
import sys
from pathlib import Path

import pytest

from phoenix_os.authority.catalog import BUILTIN_AUTHORITY_CATALOG
from phoenix_os.control_plane import authority_cli as cli
from phoenix_os.control_plane.application_readiness import host_checks
from phoenix_os.control_plane.operator_configuration import (
    OperatorConfiguration,
    OperatorConfigurationError,
    load_operator_configuration,
    project_operator_configuration,
)
from phoenix_os.control_plane.operator_state import StateControlPlaneOperatorRegistry
from phoenix_os.host_automation.authorization import (
    HOST_WINDOW_CLOSE_ACTION,
    host_application_resource,
)
from phoenix_os.host_automation.contracts import HostApplicationId, HostId
from phoenix_os.state.sqlite import SQLiteStateStore

_TOKEN = "existing-local-maintainer-credential-0123456789abcdef"
_LAUNCH = "host.app.launch"
_CLOSE = "host.window.close"


def _write(
    tmp_path: Path,
    *lines: str,
    programs: dict[str, str] | None = None,
    other_profile: tuple[str, ...] = (),
) -> Path:
    """Write a whole configuration. ``lines`` are the lines that the operator adds to a profile."""

    listed = (
        {
            "notepad": "C:/Windows/System32/notepad.exe",
            "calculator": "C:/Windows/System32/calc.exe",
            "files": "C:/Windows/EXPLORER.exe",
        }
        if programs is None
        else programs
    )
    (tmp_path / "checkout").mkdir(exist_ok=True)
    (tmp_path / "state").mkdir(exist_ok=True)
    profile = ['model = "dev"', 'workspace = "project"', "context_paths = []"]
    text = [
        "schema_version = 1",
        "[profiles.desktop]",
        *profile,
        *lines,
        "[profiles.reading]",
        *profile,
        *other_profile,
        *(
            f'[applications.{name}]\nexecutor = "local-hands"\nexecutable = "{program}"'
            for name, program in listed.items()
        ),
        "[executors.local-hands]",
        'kind = "governed-external-executor"',
        f"interpreter = {json.dumps(str(tmp_path / 'hands' / 'python.exe'))}",
        f"package_root = {json.dumps(str(tmp_path / 'hands' / 'src'))}",
        "[workspaces.project]",
        'kind = "development-checkout"',
        f"root = {json.dumps(str(tmp_path / 'checkout'))}",
        'read_prefixes = ["src"]',
        "[models.dev]",
        'provider = "ollama-local"',
        'provider_model_name = "fixture"',
        "[providers.ollama-local]",
        'kind = "ollama-local"',
        "[runtime]",
        f"durable_state_path = {json.dumps(str(tmp_path / 'state' / 'agent.sqlite3'))}",
    ]
    config = tmp_path / "phoenix.toml"
    config.write_text("\n".join(text) + "\n", encoding="utf-8")
    return config


def _load(tmp_path: Path, *lines: str, **options: dict[str, str]) -> OperatorConfiguration:
    return load_operator_configuration(_write(tmp_path, *lines, programs=options.get("programs")))


def _refused(tmp_path: Path, *lines: str, **options: dict[str, str]) -> str:
    with pytest.raises(OperatorConfigurationError) as caught:
        _load(tmp_path, *lines, **options)
    return str(caught.value)


@pytest.mark.parametrize(
    ("lines", "opened", "closed"),
    [
        ((), (), ()),
        (("closable_applications = []",), (), ()),
        (('applications = ["notepad"]',), ("notepad",), ()),
        (('closable_applications = ["notepad"]',), (), ("notepad",)),
        (
            ('closable_applications = ["Notepad", "calculator"]', 'applications = ["NOTEPAD"]'),
            ("notepad",),
            ("calculator", "notepad"),
        ),
        (
            ('applications = ["notepad", "files"]', 'closable_applications = ["calculator"]'),
            ("files", "notepad"),
            ("calculator",),
        ),
    ],
)
def test_the_two_lists_are_separate_and_may_be_written_in_any_order(
    tmp_path: Path, lines: tuple[str, ...], opened: tuple[str, ...], closed: tuple[str, ...]
) -> None:
    desktop, reading = _load(tmp_path, *lines).profiles

    assert (desktop.applications, desktop.closable_applications) == (opened, closed)
    assert (reading.applications, reading.closable_applications) == ((), ())


@pytest.mark.parametrize(
    ("line", "message"),
    [
        ('closable_applications = "notepad"', "profile closable_applications must be a list"),
        ("closable_applications = [1]", "application reference must be a string"),
        (
            'closable_applications = ["word"]',
            "references an unconfigured application in closable_applications",
        ),
        (
            'closable_applications = ["notepad", "Notepad"]',
            "lists an application more than once in closable_applications",
        ),
        ('closable_applications = ["files"]', "application file is refused for closing"),
        ('closeable_applications = ["notepad"]', "profile contains unsupported fields; accepted"),
        (
            'closable_applications = ["notepad"]\nread_context_utf8 = true',
            "requires a read-only profile",
        ),
    ],
)
def test_a_wrong_list_is_refused_with_its_place_and_reason(
    tmp_path: Path, line: str, message: str
) -> None:
    refused = _refused(tmp_path, line)

    assert refused.startswith("profiles.desktop: ")
    assert message in refused


def test_the_program_that_draws_the_desktop_may_be_opened_but_not_closed(tmp_path: Path) -> None:
    opened = _load(tmp_path, 'applications = ["files"]').profiles[0]

    assert opened.applications == ("files",)
    assert "refused for closing" in _refused(
        tmp_path, 'applications = ["files"]', 'closable_applications = ["notepad", "files"]'
    )
    another = {"files": "D:/Any Folder/Explorer.EXE", "browser": "C:/Apps/iexplorer.exe"}
    assert "refused for closing" in _refused(
        tmp_path, 'closable_applications = ["files"]', programs=another
    )
    similar = _load(tmp_path, 'closable_applications = ["browser"]', programs=another)
    assert similar.profiles[0].closable_applications == ("browser",)


def test_the_two_lists_together_name_at_most_sixteen_programs(tmp_path: Path) -> None:
    programs = {f"app{number}": f"C:/Apps/{number}.exe" for number in range(17)}
    names = list(programs)

    def lines(opened: list[str], closed: list[str]) -> tuple[str, str]:
        return (
            f"applications = {json.dumps(opened)}",
            f"closable_applications = {json.dumps(closed)}",
        )

    same = _load(tmp_path, *lines(names[:16], names[:16]), programs=programs).profiles[0]
    assert len(same.applications) == len(same.closable_applications) == 16
    halves = _load(tmp_path, *lines(names[:8], names[8:16]), programs=programs).profiles[0]
    assert len({*halves.applications, *halves.closable_applications}) == 16
    for opened, closed in ((names[:9], names[9:]), (names[:16], names[16:]), ([], names)):
        refused = _refused(tmp_path, *lines(opened, closed), programs=programs)
        assert "profile application count exceeds the supported maximum" in refused


def test_config_show_prints_the_closing_list_only_when_it_exists(tmp_path: Path) -> None:
    shown = project_operator_configuration(
        _load(tmp_path, 'closable_applications = ["notepad", "calculator"]')
    )
    profiles = shown["profiles"]
    assert isinstance(profiles, dict)

    assert profiles["desktop"]["closable_applications"] == ["calculator", "notepad"]
    assert "applications" not in profiles["desktop"]
    assert "closable_applications" not in profiles["reading"]


def test_the_scaffold_shows_a_profile_that_opens_and_closes(tmp_path: Path) -> None:
    config = tmp_path / "phoenix.toml"
    assert cli.main(["config", "init", "--config", str(config)]) == 0
    # Every example is a comment, so the uncommented file must be a complete configuration.
    written = config.read_text(encoding="utf-8")
    example = re.findall(r"^# (\[[a-z.-]+\]|[a-z_]+ = .+)$", written, re.MULTILINE)
    lists = [line for line in example if line.startswith(("applications", "closable"))]
    example = [line for line in example if line not in lists]
    place = example.index("[profiles.development]") + 1
    text = "\n".join(("schema_version = 1", *example[:place], *lists, *example[place:]))
    if sys.platform != "win32":
        text = re.sub('"C:/(?!Windows)', '"/', text)
    config.write_text(text, encoding="utf-8")
    profile = load_operator_configuration(config).profiles[0]

    assert (profile.applications, profile.closable_applications) == (("notepad",), ("notepad",))


@pytest.mark.parametrize(
    ("lines", "other", "expected"),
    [
        ((), (), set()),
        (('applications = ["notepad"]',), (), {_LAUNCH}),
        (('closable_applications = ["notepad"]',), (), {_CLOSE}),
        (('applications = ["notepad"]',), ('closable_applications = ["notepad"]',), None),
    ],
)
def test_each_list_asks_for_its_own_permission(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    lines: tuple[str, ...],
    other: tuple[str, ...],
    expected: set[str] | None,
) -> None:
    needed = {_LAUNCH, _CLOSE} if expected is None else expected
    config = _write(tmp_path, *lines, other_profile=other)
    monkeypatch.setattr(getpass, "getpass", lambda _prompt="": _TOKEN)
    assert cli.main(["operator", "bootstrap", "--config", str(config)]) == 0

    async def permissions() -> frozenset[str]:
        store = SQLiteStateStore(tmp_path / "state" / "agent.sqlite3")
        try:
            record = await StateControlPlaneOperatorRegistry(store).get_by_username(
                "local-maintainer"
            )
        finally:
            await store.close()
        assert record is not None
        return record.additional_permissions

    assert asyncio.run(permissions()) & {_LAUNCH, _CLOSE} == needed
    checked = host_checks(load_operator_configuration(config))
    assert {check["id"] for check in checked if check["category"] == "permission"} == needed
    assert all(
        (check["status"], check["operator_action"]) == ("unchecked", "run_operator_permissions")
        for check in checked
        if check["category"] == "permission"
    )


def test_an_operator_of_the_previous_version_receives_only_the_new_permission(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    before = _write(tmp_path, 'applications = ["notepad"]')
    monkeypatch.setattr(getpass, "getpass", lambda _prompt="": _TOKEN)
    assert cli.main(["operator", "bootstrap", "--config", str(before)]) == 0
    capsys.readouterr()

    after = _write(tmp_path, 'applications = ["notepad"]', 'closable_applications = ["notepad"]')
    monkeypatch.setattr(sys, "stdin", io.StringIO("GRANT\n"))
    assert cli.main(["operator", "permissions", "--config", str(after)]) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["added_permissions"] == [_CLOSE]
    assert f"\n  {_CLOSE}\nType GRANT to add exactly these permissions: " in captured.err


def test_the_catalog_knows_closing_on_an_application_and_on_nothing_else() -> None:
    resource = host_application_resource(HostId("local"), HostApplicationId("notepad"))
    assert HOST_WINDOW_CLOSE_ACTION == _CLOSE
    assert ("tool.invoke", _CLOSE) in BUILTIN_AUTHORITY_CATALOG.mediated_transitions

    entry = BUILTIN_AUTHORITY_CATALOG.require(_CLOSE)
    assert entry.accepts_resource(resource)
    for wrong in (
        "host-automation:host:local",
        "host-automation:host:local/windows",
        "host-automation:host:local/window:11111111-1111-4111-8111-111111111111",
        "host-automation:host:local/process:11111111-1111-4111-8111-111111111111",
        f"{resource}/window:1",
    ):
        assert not entry.accepts_resource(wrong)
