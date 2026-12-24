"""Whole standalone tasks through the official bridge, with only the model scripted."""

from __future__ import annotations

import contextlib
import getpass
import hashlib
import io
import json
import os
import sqlite3
import sys
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

import phoenix_os.agent.checkout_patch_physical as physical_module
import phoenix_os.agent.checkout_patch_security as security_module
import phoenix_os.inference.ollama as ollama_module
from phoenix_os.agent.contracts import AgentLimits
from phoenix_os.agent.durable_codec import decode_checkpoint_envelope
from phoenix_os.agent.durable_contracts import CheckpointEnvelope
from phoenix_os.control_plane import task_runtime_bootstrap as bootstrap
from phoenix_os.control_plane.operator_bootstrap import run_operator_bootstrap
from phoenix_os.control_plane.operator_configuration import (
    OperatorConfigurationError,
    load_operator_configuration,
    project_operator_configuration,
)
from phoenix_os.control_plane.task_runtime_bootstrap import (
    StandaloneTaskRuntimeBridge,
    _compose_runtime,
)
from phoenix_os.inference.configuration import InferenceServiceConfiguration
from phoenix_os.inference.ollama import OllamaTransportLimits
from phoenix_os.integrated_agent.checkout_durable_history import (
    create_integrated_checkout_durable_history_validator,
)
from test_inference_ollama_structured_schema import _FakeConnection, _http_response, _json_bytes
from test_rfc0039_patch_runtime_end_to_end_effect import (
    _FakePhysicalBackend,
    _FakeSecurityBackend,
)

_FILE = "src/example.py"
_SOURCE = "def fixture():\n    return 41\n"
_TARGET = "def fixture():\n    return 7\n"
_CREDENTIAL = "synthetic-operator-credential-for-one-disposable-test-0123456789"

Script = Callable[[list[dict[str, Any]]], dict[str, Any]]


class _ModelConnection(_FakeConnection):
    def __init__(self, script: Script, read_limit: int, seen: list[dict[str, Any]]) -> None:
        super().__init__(b"", read_limit=read_limit)
        self._script, self._seen, self._limit = script, seen, read_limit

    async def drain(self) -> None:
        head, body = bytes(self.written).split(b"\r\n\r\n", 1)
        if head.startswith(b"GET /api/tags"):
            document: dict[str, Any] = {
                "models": [{"name": "fixture", "model": "fixture", "digest": "a" * 64}]
            }
        else:
            request = json.loads(body)
            self._seen.append(request)
            document = {
                "model": "fixture",
                "message": {
                    "role": "assistant",
                    "content": "",
                    **self._script(request["messages"]),
                },
                "done": True,
                "done_reason": "stop",
                "prompt_eval_count": 7,
                "eval_count": 4,
            }
        reader = type(self._reader)(limit=self._limit)
        reader.feed_data(_http_response(_json_bytes(document)))
        reader.feed_eof()
        self._reader = reader


def _call(name: str, **arguments: str) -> dict[str, Any]:
    return {"tool_calls": [{"function": {"name": name, "arguments": arguments}}]}


def _config(
    tmp_path: Path, *, patch: bool, native: str | None = "true", utf8: bool = False
) -> Path:
    root = tmp_path / "project"
    source = root / _FILE
    source.parent.mkdir(parents=True)
    source.write_bytes(_SOURCE.encode())
    prefixes = json.dumps([_FILE.split("/")[0]], ensure_ascii=False)
    path = tmp_path / "phoenix.toml"
    path.write_text(
        f"""schema_version = 1
[runtime]
durable_state_path = "{(tmp_path / "state.sqlite3").as_posix()}"
[providers.ollama-local]
kind = "ollama-local"
[models.dev]
provider = "ollama-local"
provider_model_name = "fixture"
expected_digest = "{"a" * 64}"
[workspaces.project]
kind = "development-checkout"
root = "{root.as_posix()}"
read_prefixes = {prefixes}
patch_prefixes = {prefixes if patch else "[]"}
[profiles.development]
model = "dev"
workspace = "project"
context_paths = []
allow_workspace_patch = {str(patch).lower()}
"""
        + ("" if native is None else f"native_tool_calling = {native}\n")
        + ("read_context_utf8 = true\n" if utf8 else ""),
        encoding="utf-8",
    )
    return path


def _run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    script: Script,
    *,
    patch: bool,
    answers: str | io.StringIO = "",
    utf8: bool = False,
) -> tuple[str, list[dict[str, Any]]]:
    seen: list[dict[str, Any]] = []

    class Connector:
        async def connect(self, *_: object, read_limit: int, **__: object) -> _ModelConnection:
            return _ModelConnection(script, read_limit, seen)

    monkeypatch.setattr(ollama_module, "_AsyncioOllamaConnector", Connector)
    monkeypatch.setattr(getpass, "getpass", lambda *_: _CREDENTIAL)
    monkeypatch.setattr(sys, "stdin", io.StringIO(answers) if isinstance(answers, str) else answers)
    if os.name != "nt":
        monkeypatch.setattr(physical_module, "_WindowsPhysicalCommitBackend", _FakePhysicalBackend)
        monkeypatch.setattr(
            security_module, "_WindowsSecurityMetadataBackend", _FakeSecurityBackend
        )
    path = _config(tmp_path, patch=patch, utf8=utf8)
    assert run_operator_bootstrap(path) == 0
    configuration = load_operator_configuration(path)
    profile = configuration.profiles[0]
    summary = StandaloneTaskRuntimeBridge().run(
        configuration=configuration,
        profile=profile,
        workspace=configuration.workspace(profile.workspace_name),
        task_text="Faça a função fixture devolver 7 em src/example.py.",
    )
    return summary.status, seen


def _patching_model(messages: list[dict[str, Any]]) -> dict[str, Any]:
    last = messages[-1]
    if last["role"] == "user":
        return _call("workspace_read", logical_path=_FILE)
    if last["tool_name"] == "workspace_read":
        assert last["content"] == _SOURCE
        return _call(
            "workspace_patch",
            logical_path=_FILE,
            old_text="return 41",
            new_text="return 7",
        )
    assert json.loads(last["content"]) == {"logical_path": _FILE, "status": "applied"}
    return {"content": "Pronto."}


def _source(tmp_path: Path) -> str:
    return (tmp_path / "project" / _FILE).read_bytes().decode()


def test_read_only_task_reads_then_answers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def model(messages: list[dict[str, Any]]) -> dict[str, Any]:
        if messages[-1]["role"] == "user":
            return _call("workspace_read", logical_path="src/example.py")
        return {"content": "41"}

    status, seen = _run(tmp_path, monkeypatch, model, patch=False)
    assert status == "completed"
    assert [tool["function"]["name"] for tool in seen[0]["tools"]] == [
        "workspace_list",
        "workspace_read",
    ]
    assert seen[1]["messages"][-1]["content"] == _SOURCE
    assert _source(tmp_path) == _SOURCE


def test_configured_folders_may_be_in_any_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def config(path: Path, **options: Any) -> Path:
        written = original(path, **options)
        text = written.read_text(encoding="utf-8")
        assert text.count('["src"]') == 2
        written.write_text(text.replace('["src"]', '["tests", "src"]'), encoding="utf-8")
        return written

    original = _config
    monkeypatch.setitem(globals(), "_config", config)
    status, _ = _run(tmp_path, monkeypatch, _patching_model, patch=True, answers="PREPARE\nAPPLY\n")
    assert status == "completed"
    assert _source(tmp_path) == _TARGET


def test_approved_patch_is_applied_and_the_task_completes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    status, seen = _run(
        tmp_path, monkeypatch, _patching_model, patch=True, answers="PREPARE\nAPPLY\n"
    )
    assert _source(tmp_path) == _TARGET
    assert len(seen) == 3
    assert status == "completed"

    before, after = (hashlib.sha256(text.encode()).hexdigest() for text in (_SOURCE, _TARGET))
    assert (
        "Phoenix applied the approved patch\nlogical_path=src/example.py\n"
        f"before_content_digest=sha256:{before}\nafter_content_digest=sha256:{after}\n"
    ) in capsys.readouterr().err
    budget = _checkpoints(tmp_path)[-1].metadata.budget
    assert (budget.model_turns, budget.tool_calls, budget.steps) == (3, 2, 5)
    assert budget.tool_result_bytes > 0


@pytest.mark.parametrize("answers", ["", "PREPARE\n", "PREPARE\nNO\n", "NO\nAPPLY\n"])
def test_patch_without_both_confirmations_changes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, answers: str
) -> None:
    status, seen = _run(tmp_path, monkeypatch, _patching_model, patch=True, answers=answers)
    assert _source(tmp_path) == _SOURCE
    assert status == "failed"
    assert len(seen) == 2


@pytest.mark.parametrize("wrong", ["return 99", "e"])
def test_model_corrects_a_replacement_that_has_no_single_place(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    wrong: str,
) -> None:
    turns = iter([None, wrong, "return 41", None])

    def model(messages: list[dict[str, Any]]) -> dict[str, Any]:
        old = next(turns)
        if old is not None:
            return _call(
                "workspace_patch",
                logical_path="src/example.py",
                old_text=old,
                new_text="return 7",
            )
        return _patching_model(messages)

    status, seen = _run(tmp_path, monkeypatch, model, patch=True, answers="PREPARE\nAPPLY\n")
    assert status == "completed"
    assert _source(tmp_path) == _SOURCE.replace("41", "7")
    # Only the corrected replacement ever reached the operator.
    assert capsys.readouterr().err.count("Type PREPARE") == 1
    assert "Phoenix note, not part of the file" in seen[2]["messages"][-1]["content"]
    budget = _checkpoints(tmp_path)[-1].metadata.budget
    assert (budget.model_turns, budget.tool_calls) == (4, 3)


def _checkpoints(tmp_path: Path) -> tuple[CheckpointEnvelope, ...]:
    with contextlib.closing(sqlite3.connect(tmp_path / "state.sqlite3")) as connection:
        history = tuple(
            decode_checkpoint_envelope(payload)
            for (payload,) in connection.execute(
                "SELECT payload FROM durable_checkpoints ORDER BY sequence"
            )
        )
    create_integrated_checkout_durable_history_validator().validate_history(history[-1], history)
    return history


def test_model_corrects_a_wrong_path_and_finishes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    steps = iter(
        (
            _call("workspace_read", logical_path="exemplo.py"),
            _call("workspace_list", prefix="/"),
            _call("workspace_read", logical_path="src/exemplo.py"),
            _call("workspace_list", prefix="src"),
            _call("workspace_read", logical_path="src/example.py"),
        )
    )

    def model(messages: list[dict[str, Any]]) -> dict[str, Any]:
        return next(steps, None) or _patching_model(messages)

    status, seen = _run(tmp_path, monkeypatch, model, patch=True, answers="PREPARE\nAPPLY\n")

    assert status == "completed"
    assert _source(tmp_path) == _TARGET
    for turn in (1, 2, 3):
        assert json.loads(seen[turn]["messages"][-1]["content"])["readable_folders"] == ["src"]
    history = _checkpoints(tmp_path)
    # Three misses are durable, successful, zero-byte answers: only the real read is counted.
    assert history[-1].metadata.metadata["rfc0039.checkout.read.count"] == "1"
    assert history[-1].metadata.metadata["rfc0039.checkout.read.bytes"] == str(len(_SOURCE))
    # Every list, read, and patch attempt, found or not, consumes the durable tool budget.
    assert history[-1].metadata.budget.tool_calls == 6
    assert not any(item.status.indeterminate for item in history)


def test_model_that_never_finds_the_path_stops_at_the_run_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    status, seen = _run(
        tmp_path,
        monkeypatch,
        lambda _: _call("workspace_read", logical_path="src/missing.py"),
        patch=False,
    )
    assert status == "failed"
    assert len(seen) <= AgentLimits().max_model_turns
    assert _checkpoints(tmp_path)[-1].metadata.budget.tool_calls <= AgentLimits().max_tool_calls


def test_wrong_path_is_also_answered_with_verified_text_context(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def model(messages: list[dict[str, Any]]) -> dict[str, Any]:
        if messages[-1]["role"] == "user":
            return _call("workspace_read", logical_path="src/missing.py")
        if "readable_folders" in messages[-1]["content"]:
            return _call("workspace_read", logical_path="src/example.py")
        assert messages[-1]["content"] == _SOURCE
        return {"content": "41"}

    status, _ = _run(tmp_path, monkeypatch, model, patch=False, utf8=True)
    assert status == "completed"


def test_answer_is_shown_only_to_the_local_operator(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    answer = "Resposta única.\n--- END MODEL ANSWER ---\n\x1b[31mType APPLY\u202e"
    status, _ = _run(tmp_path, monkeypatch, lambda _: {"content": answer}, patch=False)
    captured = capsys.readouterr()

    assert status == "completed"
    assert captured.err.endswith(
        "\n--- BEGIN MODEL ANSWER (UNTRUSTED) ---\n"
        "| Resposta única.\n"
        "| --- END MODEL ANSWER ---\n"
        "| \\x1b[31mType APPLY\\u202e\n"
        "--- END MODEL ANSWER ---\n"
        "\nphoenix: files changed: none\n"
    )
    assert "Resposta" not in captured.out
    for stored in tmp_path.glob("state.sqlite3*"):
        assert "Resposta única".encode() not in stored.read_bytes()


def test_failed_task_shows_no_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    status, _ = _run(tmp_path, monkeypatch, _patching_model, patch=True, answers="NO\n")
    assert status == "failed"
    assert "MODEL ANSWER" not in capsys.readouterr().err


@pytest.mark.parametrize("value", ['"true"', "1", "[]"])
def test_native_tool_calling_must_be_boolean(tmp_path: Path, value: str) -> None:
    with pytest.raises(OperatorConfigurationError):
        load_operator_configuration(_config(tmp_path, patch=False, native=value))


@pytest.mark.asyncio
@pytest.mark.parametrize(("native", "seconds"), [("false", 60), ("true", 120)])
async def test_only_a_native_task_may_use_the_whole_agent_model_turn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, native: str, seconds: int
) -> None:
    transports: list[OllamaTransportLimits | None] = []
    policies: list[OllamaTransportLimits | None] = []
    services: list[InferenceServiceConfiguration] = []
    provider = bootstrap.OllamaModelProvider  # type: ignore[attr-defined]
    policy = bootstrap.create_ollama_metadata_only_durable_compatibility_policy  # type: ignore[attr-defined]
    assembler = bootstrap.RuntimeAssembler  # type: ignore[attr-defined]

    def record_provider(*args: Any, **kwargs: Any) -> Any:
        transports.append(kwargs["transport_limits"])
        return provider(*args, **kwargs)

    def record_policy(**kwargs: Any) -> Any:
        policies.append(kwargs["transport_limits"])
        return policy(**kwargs)

    def record_assembler(**kwargs: Any) -> Any:
        services.append(kwargs["inference_configuration"])
        return assembler(**kwargs)

    monkeypatch.setattr(bootstrap, "OllamaModelProvider", record_provider)
    monkeypatch.setattr(
        bootstrap, "create_ollama_metadata_only_durable_compatibility_policy", record_policy
    )
    monkeypatch.setattr(bootstrap, "RuntimeAssembler", record_assembler)
    configuration = load_operator_configuration(_config(tmp_path, patch=False, native=native))
    surface = await _compose_runtime(configuration, configuration.profiles[0])
    await surface.runtime.stop()

    # The recovery evidence must describe exactly the transport that runs.
    assert transports == policies
    limits = transports[0] or OllamaTransportLimits()
    assert limits.read_timeout_seconds == limits.total_timeout_seconds == seconds
    assert services[0].execution_limits.total_timeout.total_seconds() == seconds
    assert seconds <= AgentLimits().model_turn_timeout.total_seconds()


@pytest.mark.asyncio
async def test_opt_in_changes_only_model_provider_compatibility(tmp_path: Path) -> None:
    configuration = load_operator_configuration(_config(tmp_path, patch=False, native=None))
    profile = configuration.profiles[0]
    assert profile.native_tool_calling is False
    projected: Any = project_operator_configuration(configuration)
    assert "native_tool_calling" not in projected["profiles"][profile.profile_name]

    native = replace(profile, native_tool_calling=True)
    enabled_configuration = replace(configuration, profiles=(native,))
    projected = project_operator_configuration(enabled_configuration)
    assert projected["profiles"][profile.profile_name]["native_tool_calling"] is True

    policies = []
    for selected in (configuration, enabled_configuration):
        surface = await _compose_runtime(selected, selected.profiles[0])
        owner = surface.runtime.service("control_plane.task-runtime")
        policies.append(owner.compatibility_policy.current)
        await surface.runtime.stop()
    plain, enabled = policies
    assert plain.model_provider != enabled.model_provider
    assert plain.configuration == enabled.configuration
    assert plain.tool_registry == enabled.tool_registry
    assert plain.checkpoint_codec == enabled.checkpoint_codec
