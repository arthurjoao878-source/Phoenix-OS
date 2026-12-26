"""A valid configuration either runs ``phoenix task`` or says why not, before anything is typed.

Every case goes through the complete command. Only the local model is scripted.
"""

from __future__ import annotations

import getpass
import json
import re
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

import phoenix_os.inference.ollama as ollama_module
from phoenix_os.agent.durable_contracts import CheckpointEnvelope
from phoenix_os.control_plane import authority_cli as cli
from phoenix_os.control_plane.operator_bootstrap import run_operator_bootstrap
from phoenix_os.inference.ollama import OllamaModelProvider
from test_rfc0039_native_tool_task_end_to_end import (
    _CREDENTIAL,
    _FILE,
    _call,
    _checkpoints,
    _config,
    _ModelConnection,
    _patching_model,
)
from test_rfc0039_task_resume_from_text import _Stopped, _Terminal

_FOLDER = _FILE.split("/")[0]
_DIGEST_LINE = f'expected_digest = "{"a" * 64}"\n'
_SECRET = "sk-secret-value"


class _Desk:
    """One configuration file, one operator, and what each command shows."""

    def __init__(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        self.tmp_path, self.monkeypatch, self.capsys = tmp_path, monkeypatch, capsys
        self.path = _config(tmp_path, patch=False)
        self.seen: list[dict[str, Any]] = []
        self.prompts: list[str] = []
        self.script: Callable[[list[dict[str, Any]]], dict[str, Any]] = lambda _: {"content": "Oi."}
        desk = self

        class Connector:
            async def connect(self, *_: object, read_limit: int, **__: object) -> _ModelConnection:
                return _ModelConnection(
                    lambda messages: desk.script(messages), read_limit, desk.seen
                )

        def typed(prompt: str = "") -> str:
            desk.prompts.append(prompt)
            return "Explique o projeto." if prompt == "Task: " else _CREDENTIAL

        monkeypatch.setattr(ollama_module, "_AsyncioOllamaConnector", Connector)
        monkeypatch.setattr(getpass, "getpass", typed)

    def edit(self, old: str, new: str) -> None:
        text = self.path.read_text(encoding="utf-8")
        assert text.count(old) == 1
        self.path.write_text(text.replace(old, new), encoding="utf-8")

    def operator(self) -> None:
        assert run_operator_bootstrap(self.path) == 0
        self.capsys.readouterr()
        self.prompts.clear()

    def command(self, *arguments: str, answers: str = "") -> tuple[int, str, str]:
        self.monkeypatch.setattr(sys, "stdin", _Terminal(answers))
        self.capsys.readouterr()
        code = cli.main([*arguments, "--config", str(self.path)])
        return code, *self.capsys.readouterr()

    def run(self, profile: str = "development", answers: str = "") -> tuple[int, str, str]:
        arguments = ("task", "run", "--profile", profile, "--workspace", "project")
        return self.command(*arguments, answers=answers)

    def doctor(self) -> tuple[int, list[dict[str, str]]]:
        code, out, _err = self.command("doctor")
        return code, [
            check
            for check in json.loads(out)["checks"]
            if check["category"] in {"configuration", "profile", "task", "model"}
        ]

    @property
    def history(self) -> tuple[CheckpointEnvelope, ...]:
        return _checkpoints(self.tmp_path)


@pytest.fixture
def desk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> _Desk:
    return _Desk(tmp_path, monkeypatch, capsys)


# --- The example that `phoenix config init` writes


def test_the_scaffold_example_runs_a_task_once_its_comments_are_removed(desk: _Desk) -> None:
    desk.path.unlink()
    assert desk.command("config", "init")[0] == 0
    scaffold = desk.path.read_text(encoding="utf-8").split("Programs that a task may ask", 1)[0]
    text = "\n".join(
        line.removeprefix("# ")
        for line in scaffold.splitlines()
        if re.match(r"# (\[|\w+ = )", line) or not line.startswith("#")
    )
    for old, new in (
        ("C:/Phoenix/state/agent-durable.sqlite3", (desk.tmp_path / "state.sqlite3").as_posix()),
        ("C:/Projects/example", (desk.tmp_path / "project").as_posix()),
        ("qwen3:4b-instruct", "fixture"),
    ):
        assert text.count(old) == 1
        text = text.replace(old, new)
    for folder in ("src", "tests"):
        (desk.tmp_path / "project" / folder).mkdir(exist_ok=True)
    desk.path.write_text(text, encoding="utf-8")

    # The example digest is not a real one, and the command that shows the real one says so.
    code, out, _err = desk.command("config", "digests")
    assert (code, json.loads(out)["models"]) == (
        0,
        {"dev": {"status": "mismatch", "sha256": "a" * 64}},
    )
    desk.edit("0123456789abcdef" * 4, "a" * 64)

    code, checks = desk.doctor()
    assert (code, {check["status"] for check in checks}) == (0, {"ready", "available"})
    desk.operator()
    code, out, _err = desk.run()
    assert (code, json.loads(out)["status"]) == (0, "completed")


# --- A profile that may not patch, over a workspace that allows it


def _offered(desk: _Desk) -> list[str]:
    return [tool["function"]["name"] for tool in desk.seen[-1]["tools"]]


def test_read_only_profile_runs_over_a_workspace_with_patch_prefixes(desk: _Desk) -> None:
    prefixes = f"patch_prefixes = {json.dumps([_FOLDER], ensure_ascii=False)}"
    desk.edit("patch_prefixes = []", prefixes)
    desk.operator()

    code, out, _err = desk.run()
    assert (code, json.loads(out)["status"]) == (0, "completed")
    assert _offered(desk) == ["workspace_list", "workspace_read"]

    # The model cannot obtain by asking what the profile does not have.
    desk.script = lambda messages: (
        _call("workspace_patch", logical_path=_FILE, expected_old_text="a", replacement_text="b")
        if messages[-1]["role"] == "user"
        else {"content": "Pronto."}
    )
    before = (desk.tmp_path / "project" / _FILE).read_bytes()
    code, out, err = desk.run()
    assert "PREPARE" not in err and "files changed: none" in err
    assert (desk.tmp_path / "project" / _FILE).read_bytes() == before


def test_two_profiles_share_one_workspace_with_their_own_tools(desk: _Desk) -> None:
    prefixes = f"patch_prefixes = {json.dumps([_FOLDER], ensure_ascii=False)}"
    desk.edit("patch_prefixes = []", prefixes)
    text = desk.path.read_text(encoding="utf-8")
    profile = text[text.index("[profiles.development]") :]
    desk.path.write_text(
        text
        + profile.replace("profiles.development", "profiles.editor").replace(
            "allow_workspace_patch = false", "allow_workspace_patch = true"
        ),
        encoding="utf-8",
    )
    desk.operator()

    for name, tools in (
        ("development", ["workspace_list", "workspace_read"]),
        ("editor", ["workspace_list", "workspace_patch", "workspace_read"]),
        ("development", ["workspace_list", "workspace_read"]),
    ):
        code, out, _err = desk.run(name)
        assert (code, json.loads(out)["status"]) == (0, "completed")
        assert sorted(_offered(desk)) == tools

    if sys.platform == "win32":  # A reviewed change is written only on Windows.
        desk.script = _patching_model
        err = desk.run("editor", answers="PREPARE\nAPPLY\n")[2]
        assert f"phoenix: files changed: {_FILE}\n" in err


# --- What a valid configuration cannot run


def test_configured_context_files_are_refused_before_the_task_is_typed(desk: _Desk) -> None:
    desk.edit("context_paths = []", f"context_paths = {json.dumps([_FILE], ensure_ascii=False)}")
    desk.operator()

    sentence = "context_paths is not supported in a task yet; remove it from the profile"
    assert desk.run() == (3, "", f"phoenix: configuration not ready: {sentence}\n")
    assert desk.prompts == [] and desk.seen == []
    code, checks = desk.doctor()
    assert code == 5
    assert {
        "category": "profile",
        "id": "development",
        "status": "unsupported",
        "reason": sentence,
        "operator_action": "remove_context_paths",
    } in checks


def test_model_without_a_digest_is_refused_and_the_digest_is_shown(desk: _Desk) -> None:
    desk.edit(_DIGEST_LINE, "")
    desk.operator()

    code, out, err = desk.run()
    assert (code, out, desk.prompts, desk.seen) == (3, "", [], [])
    assert "the model of this profile has no expected_digest" in err
    assert "phoenix config digests" in err
    code, checks = desk.doctor()
    assert code == 5
    (profile,) = [check for check in checks if check["category"] == "profile"]
    assert (profile["status"], profile["operator_action"]) == (
        "unpinned",
        "review_and_pin_model_digest",
    )

    code, out, _err = desk.command("config", "digests")
    assert (code, json.loads(out)["models"]) == (
        0,
        {"dev": {"status": "unpinned", "sha256": "a" * 64}},
    )
    desk.edit("[workspaces.project]", f"{_DIGEST_LINE}[workspaces.project]")
    assert desk.doctor()[0] == 0
    assert desk.run()[0] == 0


def test_configuration_without_durable_state_says_so(desk: _Desk) -> None:
    state = (desk.tmp_path / "state.sqlite3").as_posix()
    desk.edit(f'[runtime]\ndurable_state_path = "{state}"\n', "")

    sentence = "the configuration has no [runtime] table with durable_state_path"
    assert desk.run() == (3, "", f"phoenix: configuration not ready: {sentence}\n")
    run_id = "00000000-0000-4000-8000-000000000000"
    assert desk.command("task", "status", run_id)[0] == 3
    assert desk.prompts == []
    code, checks = desk.doctor()
    # Such a configuration is valid for other uses, so this is a remark and not a failure.
    assert code == 0
    assert {
        "category": "task",
        "id": "development",
        "status": "unconfigured",
        "reason": sentence,
        "operator_action": "configure_durable_state_path",
    } in checks


def test_later_changes_to_the_configuration_do_not_hide_a_recorded_task(desk: _Desk) -> None:
    desk.operator()
    run_id = json.loads(desk.run()[1])["run_id"]
    original = desk.path.read_text(encoding="utf-8")

    # A setting that only stops new tasks does not stop the status of an old one.
    desk.edit("context_paths = []", f"context_paths = {json.dumps([_FILE], ensure_ascii=False)}")
    code, out, _err = desk.command("task", "status", run_id)
    assert (code, json.loads(out)["run_state"]) == (0, "completed")
    assert desk.command("task", "resume", run_id)[0] == 3

    for old, new, words in (
        (_DIGEST_LINE, "", "has no expected_digest"),
        ("[profiles.development]", "[profiles.other]", "the profile that started this task"),
    ):
        desk.path.write_text(original, encoding="utf-8")
        desk.edit(old, new)
        for name in ("status", "cancel"):
            code, out, err = desk.command("task", name, run_id)
            assert (code, out) == (3, "")
            assert err.startswith("phoenix: configuration not ready: ") and words in err


# --- Why a configuration is invalid


@pytest.mark.parametrize(
    ("old", "new", "reason"),
    [
        (
            "allow_workspace_patch = false",
            f'allow_workspace_patch = "{_SECRET}"',
            "profiles.development: allow_workspace_patch must be a boolean",
        ),
        ('model = "dev"', "", "profiles.development: model reference is required"),
        (
            'model = "dev"',
            f'model = "{_SECRET}"',
            "profiles.development: profile references an unconfigured model",
        ),
        (
            "context_paths = []",
            f'api_key = "{_SECRET}"',
            "profiles.development: profile contains unsupported fields; accepted: "
            "allow_workspace_patch, applications, closable_applications, context_paths, model, "
            "native_tool_calling, read_context_utf8, workspace",
        ),
        (
            "context_paths = []",
            f'context_paths = ["{_SECRET}/"]',
            "profiles.development: context_paths contains a non-canonical logical path",
        ),
        (
            _DIGEST_LINE,
            f'expected_digest = "{_SECRET}"\n',
            "models.dev: expected_digest must be a SHA-256 value",
        ),
        (
            'provider_model_name = "fixture"',
            "provider_model_name = 3",
            "models.dev: provider_model_name must be a string",
        ),
        (
            'provider_model_name = "fixture"',
            'provider_model_name = " "',
            "models.dev: provider_model_name is empty, too long, or has control characters",
        ),
        (
            "patch_prefixes = []",
            f'patch_prefixes = ["{_SECRET}"]',
            "workspaces.project: patch prefixes must be within read prefixes",
        ),
        (
            'kind = "development-checkout"',
            f'kind = "{_SECRET}"',
            "workspaces.project: unsupported workspace kind",
        ),
        (
            'kind = "ollama-local"',
            f'kind = "{_SECRET}"',
            "providers.ollama-local: unsupported provider registration",
        ),
        (
            "schema_version = 1",
            "schema_version = 2",
            "unsupported operator configuration schema version",
        ),
        (
            'kind = "development-checkout"',
            f'kind = {_SECRET} "',
            "operator configuration is not valid TOML near line 11",
        ),
        (
            "native_tool_calling = true\n",
            f'native_tool_calling = """{_SECRET}',
            "operator configuration is not valid TOML near the end",
        ),
    ],
)
def test_every_command_says_why_the_configuration_is_invalid(
    desk: _Desk, old: str, new: str, reason: str
) -> None:
    desk.edit(old, new)
    message = f"phoenix: configuration invalid: {reason}\n"

    for arguments in (("config", "validate"), ("config", "show"), ("operator", "bootstrap")):
        assert desk.command(*arguments) == (3, "", message)
    assert desk.run() == (3, "", message)
    assert desk.prompts == []
    code, out, err = desk.command("doctor")
    assert (code, err) == (5, "")
    assert {
        "category": "configuration",
        "status": "invalid",
        "reason": reason,
        "operator_action": "correct_selected_config",
    } in json.loads(out)["checks"]
    assert _SECRET not in out + message


def test_a_file_in_another_encoding_is_named_as_such(desk: _Desk) -> None:
    desk.path.write_bytes(desk.path.read_text(encoding="utf-8").encode("utf-16"))
    assert desk.command("config", "validate") == (
        3,
        "",
        "phoenix: configuration invalid: operator configuration is not UTF-8 text\n",
    )


# --- The digest of a configured model


def test_model_digests_never_claim_more_than_the_provider_said(
    desk: _Desk, monkeypatch: pytest.MonkeyPatch
) -> None:
    def shown() -> tuple[int, dict[str, str]]:
        code, out, _err = desk.command("config", "digests")
        return code, json.loads(out)["models"]["dev"]

    assert shown() == (0, {"status": "match", "sha256": "a" * 64})
    desk.edit('provider_model_name = "fixture"', 'provider_model_name = "other"')
    assert shown() == (5, {"status": "unavailable"})

    class Closed:
        async def connect(self, *_: object, **__: object) -> None:
            raise ConnectionRefusedError("private detail")

    monkeypatch.setattr(ollama_module, "_AsyncioOllamaConnector", Closed)
    assert shown() == (5, {"status": "unreachable"})


@pytest.mark.asyncio
async def test_installed_digest_accepts_only_a_configured_model(desk: _Desk) -> None:
    from phoenix_os.control_plane.operator_configuration import load_operator_configuration
    from phoenix_os.inference.contracts import ModelId
    from phoenix_os.inference.errors import ModelProviderExecutionError

    configuration = load_operator_configuration(desk.path)
    assert configuration.inference is not None
    provider = OllamaModelProvider(
        configuration.inference.providers[0], (configuration.models[0].binding,)
    )
    assert await provider.installed_digest(ModelId("dev")) == "a" * 64
    with pytest.raises(ModelProviderExecutionError):
        await provider.installed_digest(ModelId("other"))
    with pytest.raises(TypeError):
        await provider.installed_digest("dev")  # type: ignore[arg-type]


# --- A task interrupted while the model was answering


def test_interrupted_model_call_shows_the_number_that_recovery_asks_for(desk: _Desk) -> None:
    cut = _Stopped(desk.tmp_path, desk.monkeypatch)

    def stopped(_messages: list[dict[str, Any]]) -> dict[str, Any]:
        cut.kill()
        return {"content": "Oi."}

    desk.script = stopped
    desk.operator()
    run_id = json.loads(desk.run()[1])["run_id"]
    finished = desk.command("task", "status", run_id)
    assert finished[2] == "" and "recover_expected_version" not in json.loads(finished[1])

    cut.put_back()
    code, out, err = desk.command("task", "status", run_id)
    version = json.loads(out)["recover_expected_version"]
    assert (code, version) == (0, desk.history[-1].run_version.value)
    assert "unconfirmed_application" not in json.loads(out)
    assert err == (
        "\nphoenix: if this task was stopped, close it with: "
        f"phoenix task recover {run_id} --expected-version {version} --config <the same file>\n"
    )

    recover = ("task", "recover", run_id, "--expected-version", str(version))
    calls = len(desk.seen)
    # The interrupted process may still be alive while its lease is.
    assert desk.command(*recover)[0] == 4
    cut.expire_lease()
    code, out, err = desk.command(*recover)
    assert (code, json.loads(out)["status"], err) == (0, "indeterminate_model", "")
    after = desk.command("task", "status", run_id)
    assert after[2] == "" and "recover_expected_version" not in json.loads(after[1])
    assert len(desk.seen) == calls
