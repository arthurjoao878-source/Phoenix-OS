from pathlib import Path
from typing import Any

import pytest

from phoenix_os.agent.checkout_read_context import (
    CONTEXT_TRANSFORM_METADATA_KEY,
    CONTEXT_TRANSFORM_VERSION,
)
from phoenix_os.agent.durable_compatibility import require_exact_configuration_compatibility
from phoenix_os.agent.durable_contracts import CheckpointPayloadProfile
from phoenix_os.control_plane.operator_configuration import (
    OperatorConfigurationError,
    load_operator_configuration,
    project_operator_configuration,
)
from phoenix_os.control_plane.task_runtime_bootstrap import _compose_runtime


def config(tmp_path: Path, value: Any = None, patch: Any = False) -> Any:
    root = tmp_path / "checkout"
    (root / "src").mkdir(parents=True)
    (root / "src/example.py").write_bytes(b"return 72831\n")
    state = tmp_path / "state"
    state.mkdir()
    prefix = '["src"]' if patch else "[]"
    allow = "true" if patch else "false"
    digest = "a" * 64
    s = f"""schema_version = 1
[runtime]
durable_state_path = "{(state / "db.sqlite3").as_posix()}"
[providers.ollama-local]
kind = "ollama-local"
[models.dev]
provider = "ollama-local"
provider_model_name = "fixture-model"
expected_digest = "{digest}"
[workspaces.project]
kind = "development-checkout"
root = "{root.as_posix()}"
read_prefixes = ["src"]
patch_prefixes = {prefix}
[profiles.development]
model = "dev"
workspace = "project"
context_paths = []
allow_workspace_patch = {allow}
"""
    if value is not None:
        s += "\nread_context_utf8 = " + value + "\n"
    p = tmp_path / "config.toml"
    p.write_text(s, encoding="utf-8")
    return p


@pytest.mark.parametrize("value,expected", [(None, False), ("false", False), ("true", True)])
def test_config(tmp_path: Path, value: str | None, expected: bool) -> None:
    c = load_operator_configuration(config(tmp_path, value))
    p = c.profiles[0]
    assert p.read_context_utf8 is expected
    assert (
        project_operator_configuration(c)["profiles"][p.profile_name].get(  # type: ignore[index]
            "read_context_utf8", False
        )
        is expected
    )


@pytest.mark.parametrize("value", ['"true"', "1", "[]"])
def test_invalid(tmp_path: Path, value: str) -> None:
    with pytest.raises(OperatorConfigurationError):
        load_operator_configuration(config(tmp_path, value))


def test_patch_conflict(tmp_path: Path) -> None:
    with pytest.raises(OperatorConfigurationError):
        load_operator_configuration(config(tmp_path, "true", patch=True))


@pytest.mark.asyncio
async def test_official_compose(tmp_path: Path) -> None:
    path = config(tmp_path)
    c = load_operator_configuration(path)
    surface = await _compose_runtime(c, c.profiles[0])
    owner = surface.runtime.service("control_plane.task-runtime")
    plain = owner.compatibility_policy
    assert owner.service.configuration.metadata.get(CONTEXT_TRANSFORM_METADATA_KEY) is None
    assert not owner.coordinator._read_context_utf8
    require_exact_configuration_compatibility(owner.service.configuration, plain)
    await surface.runtime.stop()
    with path.open("a", encoding="utf-8") as f:
        f.write("\nread_context_utf8 = true\n")
    c = load_operator_configuration(path)
    surface = await _compose_runtime(c, c.profiles[0])
    owner = surface.runtime.service("control_plane.task-runtime")
    try:
        enabled = owner.compatibility_policy
        assert owner.coordinator._read_context_utf8
        assert (
            owner.service.configuration.metadata[CONTEXT_TRANSFORM_METADATA_KEY]
            == CONTEXT_TRANSFORM_VERSION
        )
        assert plain.current.configuration != enabled.current.configuration
        assert plain.current.tool_registry == enabled.current.tool_registry
        assert plain.current.model_provider == enabled.current.model_provider
        assert plain.current.checkpoint_codec == enabled.current.checkpoint_codec
        assert enabled.payload_profile is CheckpointPayloadProfile.METADATA_ONLY
        require_exact_configuration_compatibility(owner.service.configuration, enabled)
        with pytest.raises(ValueError):
            require_exact_configuration_compatibility(owner.service.configuration, plain)
    finally:
        await surface.runtime.stop()
