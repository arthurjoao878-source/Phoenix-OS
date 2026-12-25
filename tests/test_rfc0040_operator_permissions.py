"""An existing operator receives exactly the missing task permissions, and only on purpose."""

from __future__ import annotations

import asyncio
import getpass
import io
import json
import sys
from collections.abc import Awaitable, Callable
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from phoenix_os.agent.durable_authorization import AGENT_RESUME_ACTION
from phoenix_os.agent.workspace_authorization import WORKSPACE_PATCH_ACTION
from phoenix_os.control_plane import authority_cli as cli
from phoenix_os.control_plane import operator_bootstrap
from phoenix_os.control_plane.operator_contracts import (
    ControlPlaneOperatorRecord,
    ControlPlaneOperatorStatus,
    ControlPlaneOperatorToken,
)
from phoenix_os.control_plane.operator_state import StateControlPlaneOperatorRegistry
from phoenix_os.state.sqlite import SQLiteStateStore

_TOKEN = "existing-local-maintainer-credential-0123456789abcdef"
_OTHER = "another-local-maintainer-credential-0123456789abcdef0"
_LAUNCH = "host.app.launch"


def _config(
    tmp_path: Path, *, applications: bool = True, patch: bool = False, name: str = "phoenix.toml"
) -> Path:
    (tmp_path / "checkout").mkdir(exist_ok=True)
    (tmp_path / "state").mkdir(exist_ok=True)
    config = tmp_path / name
    config.write_text(
        f"""schema_version = 1
[runtime]
durable_state_path = {json.dumps(str(tmp_path / "state" / "agent.sqlite3"))}
[providers.ollama-local]
kind = "ollama-local"
[models.dev]
provider = "ollama-local"
provider_model_name = "fixture"
[workspaces.project]
kind = "development-checkout"
root = {json.dumps(str(tmp_path / "checkout"))}
read_prefixes = ["src"]
patch_prefixes = {'["src"]' if patch else "[]"}
[executors.local-hands]
kind = "governed-external-executor"
interpreter = {json.dumps(str(tmp_path / "hands" / "python.exe"))}
package_root = {json.dumps(str(tmp_path / "hands" / "src"))}
[applications.notepad]
executor = "local-hands"
executable = "C:/Windows/System32/notepad.exe"
[profiles.reading]
model = "dev"
workspace = "project"
context_paths = []
allow_workspace_patch = false
[profiles.desktop]
model = "dev"
workspace = "project"
context_paths = []
allow_workspace_patch = {str(patch).lower()}
applications = {'["notepad"]' if applications else "[]"}
""",
        encoding="utf-8",
    )
    return config


@pytest.fixture
def person(monkeypatch: pytest.MonkeyPatch) -> Callable[..., list[str]]:
    """Answer the hidden credential prompt and the typed confirmation."""

    def answer(*credentials: str, types: str = "") -> list[str]:
        prompts: list[str] = []
        remaining = list(credentials)

        def hidden(prompt: str = "") -> str:
            prompts.append(prompt)
            return remaining.pop(0)

        monkeypatch.setattr(getpass, "getpass", hidden)
        monkeypatch.setattr(sys, "stdin", io.StringIO(types))
        return prompts

    return answer


def _registry[T](
    tmp_path: Path, action: Callable[[StateControlPlaneOperatorRegistry], Awaitable[T]]
) -> T:
    async def run() -> T:
        store = SQLiteStateStore(tmp_path / "state" / "agent.sqlite3")
        try:
            return await action(StateControlPlaneOperatorRegistry(store))
        finally:
            await store.close()

    return asyncio.run(run())


def _operator(tmp_path: Path) -> ControlPlaneOperatorRecord:
    record = _registry(tmp_path, lambda registry: registry.get_by_username("local-maintainer"))
    assert record is not None
    return record


def _change(tmp_path: Path, record: ControlPlaneOperatorRecord) -> None:
    async def write(registry: StateControlPlaneOperatorRegistry) -> None:
        await registry.replace(record, expected_revision=record.revision - 1)

    _registry(tmp_path, write)


def _permissions(config: Path) -> int:
    return cli.main(["operator", "permissions", "--config", str(config)])


def _bootstrap(config: Path, person: Callable[..., list[str]]) -> None:
    person(_TOKEN, _TOKEN)
    assert cli.main(["operator", "bootstrap", "--config", str(config)]) == 0


def test_new_operator_gets_the_launch_permission_only_with_applications(
    tmp_path: Path, person: Callable[..., list[str]]
) -> None:
    (tmp_path / "with").mkdir()
    (tmp_path / "without").mkdir()
    _bootstrap(_config(tmp_path / "with"), person)
    _bootstrap(_config(tmp_path / "without", applications=False), person)

    assert _LAUNCH in _operator(tmp_path / "with").additional_permissions
    assert _LAUNCH not in _operator(tmp_path / "without").effective_permissions


def test_existing_operator_receives_exactly_the_missing_permission(
    tmp_path: Path,
    person: Callable[..., list[str]],
    capsys: pytest.CaptureFixture[str],
) -> None:
    _bootstrap(_config(tmp_path, applications=False), person)
    before = _operator(tmp_path)
    capsys.readouterr()

    prompts = person(_TOKEN, types="GRANT\n")
    assert _permissions(_config(tmp_path)) == 0

    captured = capsys.readouterr()
    assert prompts == ["Operator credential: "]
    assert json.loads(captured.out) == {
        "operator": "updated",
        "username": "local-maintainer",
        "added_permissions": [_LAUNCH],
    }
    assert f"\n  {_LAUNCH}\nType GRANT to add exactly these permissions: " in captured.err
    assert _TOKEN not in captured.out + captured.err

    after = _operator(tmp_path)
    assert after.additional_permissions == before.additional_permissions | {_LAUNCH}
    assert after == replace(
        before,
        additional_permissions=after.additional_permissions,
        updated_at=after.updated_at,
        revision=before.revision + 1,
    )
    assert after.token_digest == ControlPlaneOperatorToken(_TOKEN).digest

    person(_TOKEN)
    assert _permissions(_config(tmp_path)) == 0
    assert json.loads(capsys.readouterr().out)["operator"] == "unchanged"
    assert _operator(tmp_path) == after


def test_every_permission_that_the_configuration_needs_is_listed_together(
    tmp_path: Path, person: Callable[..., list[str]], capsys: pytest.CaptureFixture[str]
) -> None:
    _bootstrap(_config(tmp_path, applications=False), person)
    record = _operator(tmp_path)
    _change(
        tmp_path,
        replace(
            record,
            additional_permissions=record.additional_permissions - {AGENT_RESUME_ACTION},
            revision=record.revision + 1,
        ),
    )
    capsys.readouterr()

    person(_TOKEN, types="GRANT\n")
    assert _permissions(_config(tmp_path, patch=True)) == 0

    added = json.loads(capsys.readouterr().out)["added_permissions"]
    assert added == sorted({AGENT_RESUME_ACTION, _LAUNCH, WORKSPACE_PATCH_ACTION})


def test_a_smaller_configuration_never_removes_a_permission(
    tmp_path: Path, person: Callable[..., list[str]]
) -> None:
    _bootstrap(_config(tmp_path, patch=True), person)
    before = _operator(tmp_path)

    person(_TOKEN)
    assert _permissions(_config(tmp_path, applications=False)) == 0
    assert _operator(tmp_path) == before


@pytest.mark.parametrize("typed", ["", "\n", "yes\n", "grant\n", " GRANT\n", "GRANT ALL\n"])
def test_nothing_is_added_without_the_exact_confirmation(
    tmp_path: Path,
    person: Callable[..., list[str]],
    capsys: pytest.CaptureFixture[str],
    typed: str,
) -> None:
    _bootstrap(_config(tmp_path, applications=False), person)
    before = _operator(tmp_path)
    capsys.readouterr()

    person(_TOKEN, types=typed)
    assert _permissions(_config(tmp_path)) == 4
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "nothing was added" in captured.err
    assert _operator(tmp_path) == before


@pytest.mark.parametrize("credential", [_OTHER, "short", "", f" {_TOKEN}"])
def test_wrong_credential_learns_nothing_and_changes_nothing(
    tmp_path: Path,
    person: Callable[..., list[str]],
    capsys: pytest.CaptureFixture[str],
    credential: str,
) -> None:
    _bootstrap(_config(tmp_path, applications=False), person)
    before = _operator(tmp_path)
    capsys.readouterr()

    person(credential, types="GRANT\n")
    assert _permissions(_config(tmp_path)) == 4
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "phoenix: operator credential rejected\n"
    assert _operator(tmp_path) == before


def test_disabled_operator_cannot_receive_permissions(
    tmp_path: Path, person: Callable[..., list[str]], capsys: pytest.CaptureFixture[str]
) -> None:
    _bootstrap(_config(tmp_path, applications=False), person)
    record = _operator(tmp_path)
    now = datetime.now(UTC)
    disabled = replace(
        record,
        status=ControlPlaneOperatorStatus.DISABLED,
        updated_at=now,
        disabled_at=now,
        revision=record.revision + 1,
    )
    _change(tmp_path, disabled)
    capsys.readouterr()

    person(_TOKEN, types="GRANT\n")
    assert _permissions(_config(tmp_path)) == 4
    assert "credential rejected" in capsys.readouterr().err
    assert _operator(tmp_path) == disabled


def test_operator_changed_while_the_person_reads_is_not_overwritten(
    tmp_path: Path,
    person: Callable[..., list[str]],
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from phoenix_os.control_plane import task_runtime_bootstrap

    _bootstrap(_config(tmp_path, applications=False), person)
    record = _operator(tmp_path)
    changed = replace(record, display_name="Renamed", revision=record.revision + 1)
    capsys.readouterr()

    def slow_person(_prompt: str, _expected: str) -> bool:
        _change(tmp_path, changed)
        return True

    monkeypatch.setattr(task_runtime_bootstrap, "_read_operator_confirmation", slow_person)
    person(_TOKEN)
    assert _permissions(_config(tmp_path)) == 5
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "were not confirmed" in captured.err
    assert _operator(tmp_path) == changed


def test_missing_operator_is_refused_without_a_prompt_or_a_new_file(
    tmp_path: Path, person: Callable[..., list[str]], capsys: pytest.CaptureFixture[str]
) -> None:
    prompts = person()
    config = _config(tmp_path)
    assert _permissions(config) == 4
    assert "run phoenix operator bootstrap" in capsys.readouterr().err
    assert list((tmp_path / "state").iterdir()) == []

    _registry(tmp_path, lambda registry: registry.snapshot())
    assert _permissions(config) == 4
    assert "run phoenix operator bootstrap" in capsys.readouterr().err
    assert prompts == []


def test_unusable_configuration_is_refused_before_the_credential(
    tmp_path: Path, person: Callable[..., list[str]], capsys: pytest.CaptureFixture[str]
) -> None:
    prompts = person()
    config = tmp_path / "phoenix.toml"
    for text, message in (
        (None, "configuration absent"),
        ("schema_version = 2\n", "configuration invalid"),
        ("schema_version = 1\n", "durable state configuration required"),
    ):
        if text is not None:
            config.write_text(text, encoding="utf-8")
        assert _permissions(config) == 3
        assert message in capsys.readouterr().err
    assert prompts == []


def test_bootstrap_never_changes_an_existing_operator(
    tmp_path: Path, person: Callable[..., list[str]]
) -> None:
    _bootstrap(_config(tmp_path, applications=False), person)
    before = _operator(tmp_path)

    prompts = person()
    assert operator_bootstrap.run_operator_bootstrap(_config(tmp_path)) == 4
    assert prompts == []
    assert _operator(tmp_path) == before
