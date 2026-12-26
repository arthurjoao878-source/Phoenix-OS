"""RFC-0039, RFC-0040, and RFC-0041 operator-facing configuration compiler.

The TOML document is operator state. It is parsed with a closed schema and
compiled into the existing typed inference contracts; it is never model input.
"""

from __future__ import annotations

import os
import re
import tomllib
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath

from phoenix_os.agent.checkout_workspace import canonical_checkout_logical_path
from phoenix_os.host_automation.contracts import HostApplicationId
from phoenix_os.host_automation.windows_effects import WindowsApplicationProfile
from phoenix_os.inference.configuration import (
    InferenceProviderConfiguration,
    InferenceServiceConfiguration,
)
from phoenix_os.inference.contracts import (
    MAX_INFERENCE_IDENTIFIER_LENGTH,
    MAX_INFERENCE_PROVIDER_MODEL_NAME_LENGTH,
    ModelCapabilities,
    ModelDescriptor,
    ModelId,
)
from phoenix_os.inference.endpoints import ModelEndpointMode, ModelEndpointPolicy
from phoenix_os.inference.ollama import (
    OLLAMA_ENDPOINT_URL,
    OLLAMA_PORT,
    OLLAMA_PROVIDER_ID,
    OllamaModelBinding,
)

OPERATOR_CONFIG_SCHEMA_VERSION = 1
MAX_OPERATOR_CONFIG_BYTES = 262_144
MAX_OPERATOR_MODELS = 32
MAX_OPERATOR_WORKSPACES = 64
MAX_OPERATOR_PROFILES = 64
MAX_OPERATOR_APPLICATIONS = 64
MAX_OPERATOR_PROFILE_APPLICATIONS = 16
MAX_OPERATOR_PATH_TEXT = 32_768
MAX_OPERATOR_PATH_ITEMS = 256

_IDENTIFIER_PATTERN = re.compile(r"^[a-z0-9](?:[a-z0-9._-]{0,127})$")
_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_ALLOWED_TOP_LEVEL = frozenset(
    {
        "schema_version",
        "runtime",
        "providers",
        "models",
        "workspaces",
        "profiles",
        "executors",
        "applications",
    }
)
# This catches mistakes. The boundary is the explicit application list, not these names.
_REFUSED_APPLICATION_FILES = frozenset(
    {
        "bash.exe",
        "cmd.exe",
        "conhost.exe",
        "cscript.exe",
        "git-bash.exe",
        "git-cmd.exe",
        "mintty.exe",
        "mshta.exe",
        "node.exe",
        "openconsole.exe",
        "powershell.exe",
        "powershell_ise.exe",
        "pwsh.exe",
        "py.exe",
        "python.exe",
        "pythonw.exe",
        "pyw.exe",
        "reg.exe",
        "regedit.exe",
        "regedt32.exe",
        "regsvr32.exe",
        "runas.exe",
        "rundll32.exe",
        "sh.exe",
        "windowsterminal.exe",
        "wscript.exe",
        "wsl.exe",
        "wt.exe",
    }
)
# The same program draws the Windows desktop, so none of its windows is ever asked to close.
_REFUSED_CLOSE_FILES = frozenset({"explorer.exe"})
_SCAFFOLD = """\
schema_version = 1

# Add only providers and models you explicitly intend Phoenix to use.
#
# [providers.ollama-local]
# kind = "ollama-local"
#
# [models.dev]
# provider = "ollama-local"
# provider_model_name = "qwen3:4b-instruct"
# expected_digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
#
# A task needs the digest of the model. See the one that is installed with:
# phoenix config digests --config <this file>
#
# Durable runtime state is explicit. Phoenix does not select a hidden state directory.
#
# [runtime]
# durable_state_path = "C:/Phoenix/state/agent-durable.sqlite3"
#
# Development-checkout declarations are operator-owned configuration only.
#
# [workspaces.project]
# kind = "development-checkout"
# root = "C:/Projects/example"
# read_prefixes = ["src", "tests"]
# patch_prefixes = ["src", "tests"]
#
# [profiles.development]
# model = "dev"
# workspace = "project"
# native_tool_calling = true
# allow_workspace_patch = false
#
# With allow_workspace_patch = true, a task may propose changes below patch_prefixes, and each one
# is reviewed and approved on its own.
#
# Programs that a task may ask to open. Every launch is reviewed and approved on its own.
# The same command computes the digest of the executor.
#
# [executors.local-hands]
# kind = "governed-external-executor"
# interpreter = "C:/Tools/the-hands/.venv/Scripts/python.exe"
# package_root = "C:/Tools/the-hands/src"
# expected_digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
#
# [applications.notepad]
# executor = "local-hands"
# executable = "C:/Windows/System32/notepad.exe"
#
# Then add this line to the profile:
# applications = ["notepad"]
#
# A task may also ask an open window of a program to close. That is another list and another
# permission, and each window is reviewed and approved on its own.
# closable_applications = ["notepad"]
"""


class OperatorConfigurationError(ValueError):
    """A content-free boundary error for invalid operator configuration."""


class OperatorConfigurationAbsentError(OperatorConfigurationError):
    """The explicitly selected operator configuration does not exist."""


@dataclass(frozen=True, slots=True)
class OperatorModelConfiguration:
    model_name: str
    provider_name: str
    provider_model_name: str
    expected_digest: str | None
    descriptor: ModelDescriptor
    binding: OllamaModelBinding


@dataclass(frozen=True, slots=True)
class OperatorRuntimeConfiguration:
    durable_state_path: Path


@dataclass(frozen=True, slots=True)
class OperatorWorkspaceConfiguration:
    workspace_name: str
    kind: str
    root: str
    read_prefixes: tuple[str, ...]
    patch_prefixes: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class OperatorExecutorConfiguration:
    """One external executor. Without ``expected_digest`` it loads but may not be used."""

    executor_name: str
    kind: str
    interpreter: str
    package_root: str
    expected_digest: str | None


@dataclass(frozen=True, slots=True)
class OperatorApplicationConfiguration:
    """One exact program that a profile may list."""

    application_name: str
    executor_name: str
    executable: str
    working_directory: str
    expected_digest: str | None


@dataclass(frozen=True, slots=True)
class OperatorProfileConfiguration:
    profile_name: str
    model_name: str
    workspace_name: str
    context_paths: tuple[str, ...]
    allow_workspace_patch: bool
    read_context_utf8: bool = False
    native_tool_calling: bool = False
    applications: tuple[str, ...] = ()
    closable_applications: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class OperatorConfiguration:
    source: Path
    runtime: OperatorRuntimeConfiguration | None
    inference: InferenceServiceConfiguration | None
    models: tuple[OperatorModelConfiguration, ...]
    workspaces: tuple[OperatorWorkspaceConfiguration, ...]
    profiles: tuple[OperatorProfileConfiguration, ...]
    executors: tuple[OperatorExecutorConfiguration, ...] = ()
    applications: tuple[OperatorApplicationConfiguration, ...] = ()

    def model(self, name: str) -> OperatorModelConfiguration:
        for model in self.models:
            if model.model_name == name:
                return model
        raise KeyError(name)

    def executor(self, name: str) -> OperatorExecutorConfiguration:
        for item in self.executors:
            if item.executor_name == name:
                return item
        raise KeyError(name)

    def application(self, name: str) -> OperatorApplicationConfiguration:
        for item in self.applications:
            if item.application_name == name:
                return item
        raise KeyError(name)

    def workspace(self, name: str) -> OperatorWorkspaceConfiguration:
        for workspace in self.workspaces:
            if workspace.workspace_name == name:
                return workspace
        raise KeyError(name)


def initialize_operator_configuration(path: Path) -> None:
    """Create a minimal commented schema-v1 scaffold, never overwriting a file."""

    destination = Path(path)
    try:
        with destination.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(_SCAFFOLD)
            stream.flush()
    except FileExistsError:
        raise
    except OSError as exception:
        raise OperatorConfigurationError(
            "operator configuration initialization failed"
        ) from exception


def load_operator_configuration(path: Path) -> OperatorConfiguration:
    """Parse and compile one explicit operator configuration path."""

    source = Path(path)
    try:
        resolved_source = source.resolve(strict=True)
        with resolved_source.open("rb") as stream:
            payload = stream.read(MAX_OPERATOR_CONFIG_BYTES + 1)
    except FileNotFoundError as exception:
        raise OperatorConfigurationAbsentError("operator configuration is absent") from exception
    except (OSError, RuntimeError) as exception:
        raise OperatorConfigurationError("operator configuration cannot be read") from exception

    if len(payload) > MAX_OPERATOR_CONFIG_BYTES:
        raise OperatorConfigurationError("operator configuration exceeds the supported size")
    try:
        document = tomllib.loads(payload.decode("utf-8"))
    except UnicodeDecodeError as exception:
        raise OperatorConfigurationError("operator configuration is not UTF-8 text") from exception
    except tomllib.TOMLDecodeError as exception:
        # Only the line: the rest of the parser message may repeat file text.
        line = re.search(r"\(at line (\d+), column \d+\)$", str(exception))
        place = "the end" if line is None else f"line {line[1]}"
        raise OperatorConfigurationError(
            f"operator configuration is not valid TOML near {place}"
        ) from exception

    try:
        return _compile_document(resolved_source, document)
    except OperatorConfigurationError:
        raise
    except (TypeError, ValueError, KeyError) as exception:
        raise OperatorConfigurationError("operator configuration is invalid") from exception


def project_operator_configuration(configuration: OperatorConfiguration) -> dict[str, object]:
    """Return a deterministic projection containing no credential material."""

    providers: dict[str, object] = {}
    if configuration.inference is not None:
        for provider in configuration.inference.providers:
            providers[str(provider.provider_id)] = {"kind": "ollama-local"}

    models = {
        model.model_name: {
            "provider": model.provider_name,
            "provider_model_name": model.provider_model_name,
            **(
                {"expected_digest": model.expected_digest}
                if model.expected_digest is not None
                else {}
            ),
        }
        for model in configuration.models
    }
    workspaces = {
        workspace.workspace_name: {
            "kind": workspace.kind,
            "root": workspace.root,
            "read_prefixes": list(workspace.read_prefixes),
            "patch_prefixes": list(workspace.patch_prefixes),
        }
        for workspace in configuration.workspaces
    }
    profiles = {
        profile.profile_name: {
            "model": profile.model_name,
            "workspace": profile.workspace_name,
            "context_paths": list(profile.context_paths),
            "allow_workspace_patch": profile.allow_workspace_patch,
            **({"read_context_utf8": True} if profile.read_context_utf8 else {}),
            **({"native_tool_calling": True} if profile.native_tool_calling else {}),
            **({"applications": list(profile.applications)} if profile.applications else {}),
            **(
                {"closable_applications": list(profile.closable_applications)}
                if profile.closable_applications
                else {}
            ),
        }
        for profile in configuration.profiles
    }
    projected: dict[str, object] = {
        "schema_version": OPERATOR_CONFIG_SCHEMA_VERSION,
        "source": {
            "kind": "explicit",
            "path": str(configuration.source),
        },
        "providers": providers,
        "models": models,
        "workspaces": workspaces,
        "profiles": profiles,
    }
    if configuration.runtime is not None:
        projected["runtime"] = {
            "durable_state_path": str(configuration.runtime.durable_state_path),
        }
    if configuration.executors:
        projected["executors"] = {
            executor.executor_name: {
                "kind": executor.kind,
                "interpreter": executor.interpreter,
                "package_root": executor.package_root,
                **_projected_digest(executor.expected_digest),
            }
            for executor in configuration.executors
        }
    if configuration.applications:
        projected["applications"] = {
            application.application_name: {
                "executor": application.executor_name,
                "executable": application.executable,
                "working_directory": application.working_directory,
                **_projected_digest(application.expected_digest),
            }
            for application in configuration.applications
        }
    return projected


def _projected_digest(expected_digest: str | None) -> dict[str, object]:
    return {} if expected_digest is None else {"expected_digest": expected_digest}


def _compile_document(source: Path, document: object) -> OperatorConfiguration:
    root = _mapping(document, "root")
    _exact_keys(root, _ALLOWED_TOP_LEVEL, "root")
    version = root.get("schema_version")
    if type(version) is not int or version != OPERATOR_CONFIG_SCHEMA_VERSION:
        raise OperatorConfigurationError("unsupported operator configuration schema version")

    runtime = _compile_runtime(source, root)
    providers_document = _named_table(root, "providers")
    models_document = _named_table(root, "models")
    workspaces_document = _named_table(root, "workspaces")
    profiles_document = _named_table(root, "profiles")
    executors_document = _named_table(root, "executors")
    applications_document = _named_table(root, "applications")

    provider_names = _compile_providers(providers_document)
    models = _compile_models(models_document, provider_names)
    workspaces = _compile_workspaces(workspaces_document)
    executors = _compile_executors(executors_document, workspaces)
    applications = _compile_applications(applications_document, executors, workspaces)
    profiles = _compile_profiles(profiles_document, models, workspaces, applications)

    inference: InferenceServiceConfiguration | None = None
    if provider_names or models:
        if not provider_names or not models:
            raise OperatorConfigurationError(
                "configured inference requires both a provider and a model"
            )
        provider_configuration = InferenceProviderConfiguration(
            provider_id=OLLAMA_PROVIDER_ID,
            endpoint_policy=ModelEndpointPolicy(
                OLLAMA_ENDPOINT_URL,
                mode=ModelEndpointMode.LOOPBACK_HTTP,
                allowed_ports=frozenset({OLLAMA_PORT}),
            ),
        )
        inference = InferenceServiceConfiguration(
            providers=(provider_configuration,),
            models=tuple(model.descriptor for model in models),
            source="phoenix.operator",
        )

    return OperatorConfiguration(
        source=source,
        runtime=runtime,
        inference=inference,
        models=models,
        workspaces=workspaces,
        profiles=profiles,
        executors=executors,
        applications=applications,
    )


def _compile_runtime(
    source: Path,
    root: dict[str, object],
) -> OperatorRuntimeConfiguration | None:
    if "runtime" not in root:
        return None
    item = _mapping(root["runtime"], "runtime")
    _exact_keys(item, frozenset({"durable_state_path"}), "runtime")
    durable_state_path = _normalize_durable_state_path(
        source,
        _string(
            item.get("durable_state_path"),
            maximum=MAX_OPERATOR_PATH_TEXT,
            label="durable_state_path",
        ),
    )
    return OperatorRuntimeConfiguration(durable_state_path=durable_state_path)


def _compile_providers(document: dict[str, object]) -> tuple[str, ...]:
    if len(document) > 1:
        raise OperatorConfigurationError("operator configuration supports one provider")
    providers: list[str] = []
    for name, value in _normalized_named_entries(document):
        with _located("providers", name):
            item = _mapping(value, "provider")
            _exact_keys(item, frozenset({"kind"}), "provider")
            kind = _string(item.get("kind"), maximum=MAX_INFERENCE_IDENTIFIER_LENGTH, label="kind")
            if kind != "ollama-local" or name != "ollama-local":
                raise OperatorConfigurationError("unsupported provider registration")
            providers.append(name)
    return tuple(providers)


def _compile_models(
    document: dict[str, object],
    provider_names: tuple[str, ...],
) -> tuple[OperatorModelConfiguration, ...]:
    if len(document) > MAX_OPERATOR_MODELS:
        raise OperatorConfigurationError("operator model count exceeds the supported maximum")
    provider_set = set(provider_names)
    result: list[OperatorModelConfiguration] = []
    for model_name, value in _normalized_named_entries(document):
        with _located("models", model_name):
            item = _mapping(value, "model")
            _exact_keys(
                item,
                frozenset({"provider", "provider_model_name", "expected_digest"}),
                "model",
            )
            provider_name = _identifier(item.get("provider"), "provider reference")
            if provider_name not in provider_set:
                raise OperatorConfigurationError("model references an unconfigured provider")
            provider_model_name = _string(
                item.get("provider_model_name"),
                maximum=MAX_INFERENCE_PROVIDER_MODEL_NAME_LENGTH,
                label="provider_model_name",
            )
            expected_digest = _sha256(item.get("expected_digest"))
            descriptor = ModelDescriptor(
                provider_id=OLLAMA_PROVIDER_ID,
                model_id=ModelId(model_name),
                provider_model_name=provider_model_name,
                capabilities=ModelCapabilities(complete=True, streaming=True),
            )
            binding = OllamaModelBinding(descriptor, expected_digest=expected_digest)
            result.append(
                OperatorModelConfiguration(
                    model_name=model_name,
                    provider_name=provider_name,
                    provider_model_name=provider_model_name,
                    expected_digest=expected_digest,
                    descriptor=descriptor,
                    binding=binding,
                )
            )
    return tuple(result)


def _compile_workspaces(
    document: dict[str, object],
) -> tuple[OperatorWorkspaceConfiguration, ...]:
    if len(document) > MAX_OPERATOR_WORKSPACES:
        raise OperatorConfigurationError("operator workspace count exceeds the supported maximum")
    result: list[OperatorWorkspaceConfiguration] = []
    for workspace_name, value in _normalized_named_entries(document):
        with _located("workspaces", workspace_name):
            item = _mapping(value, "workspace")
            _exact_keys(
                item,
                frozenset({"kind", "root", "read_prefixes", "patch_prefixes"}),
                "workspace",
            )
            kind = _string(item.get("kind"), maximum=64, label="kind")
            if kind != "development-checkout":
                raise OperatorConfigurationError("unsupported workspace kind")
            root = _normalize_host_path(
                _string(item.get("root"), maximum=MAX_OPERATOR_PATH_TEXT, label="root"),
                "development checkout root",
            )
            read_prefixes = _logical_path_list(item.get("read_prefixes", []), "read_prefixes")
            patch_prefixes = _logical_path_list(item.get("patch_prefixes", []), "patch_prefixes")
            if any(
                not any(_within_prefix(patch_prefix, read_prefix) for read_prefix in read_prefixes)
                for patch_prefix in patch_prefixes
            ):
                raise OperatorConfigurationError("patch prefixes must be within read prefixes")
            result.append(
                OperatorWorkspaceConfiguration(
                    workspace_name=workspace_name,
                    kind=kind,
                    root=root,
                    read_prefixes=read_prefixes,
                    patch_prefixes=patch_prefixes,
                )
            )
    return tuple(result)


def _compile_executors(
    document: dict[str, object],
    workspaces: tuple[OperatorWorkspaceConfiguration, ...],
) -> tuple[OperatorExecutorConfiguration, ...]:
    if len(document) > 1:
        raise OperatorConfigurationError("operator configuration supports one executor")
    result: list[OperatorExecutorConfiguration] = []
    for executor_name, value in _normalized_named_entries(document):
        with _located("executors", executor_name):
            item = _mapping(value, "executor")
            _exact_keys(
                item,
                frozenset({"kind", "interpreter", "package_root", "expected_digest"}),
                "executor",
            )
            kind = _string(item.get("kind"), maximum=64, label="kind")
            if kind != "governed-external-executor":
                raise OperatorConfigurationError("unsupported executor kind")
            interpreter = _normalize_host_path(
                _string(
                    item.get("interpreter"), maximum=MAX_OPERATOR_PATH_TEXT, label="interpreter"
                ),
                "executor interpreter",
            )
            package_root = _normalize_host_path(
                _string(
                    item.get("package_root"), maximum=MAX_OPERATOR_PATH_TEXT, label="package_root"
                ),
                "executor package root",
            )
            # A checkout can be changed by a task, so it may not hold, or sit inside, executor code.
            if any(
                host_path_is_within(interpreter, workspace.root)
                or host_path_is_within(package_root, workspace.root)
                or host_path_is_within(workspace.root, package_root)
                for workspace in workspaces
            ):
                raise OperatorConfigurationError(
                    "executor must be outside every configured checkout"
                )
            result.append(
                OperatorExecutorConfiguration(
                    executor_name=executor_name,
                    kind=kind,
                    interpreter=interpreter,
                    package_root=package_root,
                    expected_digest=_sha256(item.get("expected_digest")),
                )
            )
    return tuple(result)


def _compile_applications(
    document: dict[str, object],
    executors: tuple[OperatorExecutorConfiguration, ...],
    workspaces: tuple[OperatorWorkspaceConfiguration, ...],
) -> tuple[OperatorApplicationConfiguration, ...]:
    if len(document) > MAX_OPERATOR_APPLICATIONS:
        raise OperatorConfigurationError("operator application count exceeds the supported maximum")
    executor_names = {executor.executor_name for executor in executors}
    result: list[OperatorApplicationConfiguration] = []
    for application_name, value in _normalized_named_entries(document):
        with _located("applications", application_name):
            item = _mapping(value, "application")
            _exact_keys(
                item,
                frozenset({"executor", "executable", "working_directory", "expected_digest"}),
                "application",
            )
            executor_name = _identifier(item.get("executor"), "executor reference")
            if executor_name not in executor_names:
                raise OperatorConfigurationError("application references an unconfigured executor")
            executable = _string(
                item.get("executable"), maximum=MAX_OPERATOR_PATH_TEXT, label="executable"
            )
            working_directory = _optional_string(
                item.get("working_directory"),
                maximum=MAX_OPERATOR_PATH_TEXT,
                label="working_directory",
            )
            try:
                # The RFC-0032 rule: one absolute local `.exe`, never a command line.
                program = WindowsApplicationProfile(
                    application_id=HostApplicationId(application_name),
                    executable=_unambiguous_windows_path(executable),
                    working_directory=(
                        str(PureWindowsPath(executable).parent)
                        if working_directory is None
                        else _unambiguous_windows_path(working_directory)
                    ),
                )
            except (TypeError, ValueError) as exception:
                raise OperatorConfigurationError("application path is invalid") from exception
            if PureWindowsPath(program.executable).name.casefold() in _REFUSED_APPLICATION_FILES:
                raise OperatorConfigurationError("application file is refused")
            starts_in = program.working_directory
            if starts_in is None or any(
                host_path_is_within(path, workspace.root)
                for path in (program.executable, starts_in)
                for workspace in workspaces
            ):
                raise OperatorConfigurationError(
                    "application must be outside every configured checkout"
                )
            result.append(
                OperatorApplicationConfiguration(
                    application_name=application_name,
                    executor_name=executor_name,
                    executable=program.executable,
                    working_directory=starts_in,
                    expected_digest=_sha256(item.get("expected_digest")),
                )
            )
    return tuple(result)


def _compile_profiles(
    document: dict[str, object],
    models: tuple[OperatorModelConfiguration, ...],
    workspaces: tuple[OperatorWorkspaceConfiguration, ...],
    applications: tuple[OperatorApplicationConfiguration, ...],
) -> tuple[OperatorProfileConfiguration, ...]:
    if len(document) > MAX_OPERATOR_PROFILES:
        raise OperatorConfigurationError("operator profile count exceeds the supported maximum")
    model_names = {model.model_name for model in models}
    workspace_by_name = {workspace.workspace_name: workspace for workspace in workspaces}
    application_names = {application.application_name for application in applications}
    refused_for_closing = {
        application.application_name
        for application in applications
        if PureWindowsPath(application.executable).name.casefold() in _REFUSED_CLOSE_FILES
    }
    result: list[OperatorProfileConfiguration] = []
    for profile_name, value in _normalized_named_entries(document):
        with _located("profiles", profile_name):
            item = _mapping(value, "profile")
            _exact_keys(
                item,
                frozenset(
                    {
                        "model",
                        "workspace",
                        "context_paths",
                        "allow_workspace_patch",
                        "read_context_utf8",
                        "native_tool_calling",
                        "applications",
                        "closable_applications",
                    }
                ),
                "profile",
            )
            model_name = _identifier(item.get("model"), "model reference")
            workspace_name = _identifier(item.get("workspace"), "workspace reference")
            context_paths = _logical_path_list(item.get("context_paths", []), "context_paths")
            allow_workspace_patch = item.get("allow_workspace_patch", False)
            if type(allow_workspace_patch) is not bool:
                raise OperatorConfigurationError("allow_workspace_patch must be a boolean")
            read_context_utf8 = item.get("read_context_utf8", False)
            if type(read_context_utf8) is not bool:
                raise OperatorConfigurationError("read_context_utf8 must be a boolean")
            if read_context_utf8 and allow_workspace_patch:
                raise OperatorConfigurationError(
                    "experimental UTF-8 context requires a read-only profile"
                )
            native_tool_calling = item.get("native_tool_calling", False)
            if type(native_tool_calling) is not bool:
                raise OperatorConfigurationError("native_tool_calling must be a boolean")
            opened = _application_references(item, "applications", application_names)
            closed = _application_references(item, "closable_applications", application_names)
            if len({*opened, *closed}) > MAX_OPERATOR_PROFILE_APPLICATIONS:
                raise OperatorConfigurationError(
                    "profile application count exceeds the supported maximum"
                )
            if not refused_for_closing.isdisjoint(closed):
                raise OperatorConfigurationError("application file is refused for closing")
            if read_context_utf8 and (opened or closed):
                raise OperatorConfigurationError(
                    "experimental UTF-8 context requires a read-only profile"
                )
            if model_name not in model_names:
                raise OperatorConfigurationError("profile references an unconfigured model")
            workspace = workspace_by_name.get(workspace_name)
            if workspace is None:
                raise OperatorConfigurationError("profile references an unconfigured workspace")
            if any(
                not any(_within_prefix(path, prefix) for prefix in workspace.read_prefixes)
                for path in context_paths
            ):
                raise OperatorConfigurationError("profile context path is outside read prefixes")
            if allow_workspace_patch and not workspace.patch_prefixes:
                raise OperatorConfigurationError(
                    "workspace patch cannot be enabled without patch prefixes"
                )
            result.append(
                OperatorProfileConfiguration(
                    profile_name=profile_name,
                    model_name=model_name,
                    workspace_name=workspace_name,
                    context_paths=context_paths,
                    allow_workspace_patch=allow_workspace_patch,
                    read_context_utf8=read_context_utf8,
                    native_tool_calling=native_tool_calling,
                    applications=opened,
                    closable_applications=closed,
                )
            )
    return tuple(result)


def _application_references(
    profile: dict[str, object], key: str, configured: set[str]
) -> tuple[str, ...]:
    value = profile.get(key, [])
    if not isinstance(value, list):
        raise OperatorConfigurationError(f"profile {key} must be a list")
    if len(value) > MAX_OPERATOR_PROFILE_APPLICATIONS:
        raise OperatorConfigurationError("profile application count exceeds the supported maximum")
    names = [_identifier(item, "application reference") for item in value]
    if len(names) != len(set(names)):
        raise OperatorConfigurationError(f"profile lists an application more than once in {key}")
    if not configured.issuperset(names):
        raise OperatorConfigurationError(f"profile references an unconfigured application in {key}")
    return tuple(sorted(names))


@contextmanager
def _located(table: str, name: str) -> Iterator[None]:
    """Say which entry is wrong. The name was already checked; no value is ever repeated."""

    try:
        yield
    except OperatorConfigurationError as exception:
        raise OperatorConfigurationError(f"{table}.{name}: {exception}") from exception
    except (TypeError, ValueError, KeyError) as exception:
        raise OperatorConfigurationError(f"{table}.{name}: a value is not accepted") from exception


def _normalized_named_entries(document: dict[str, object]) -> tuple[tuple[str, object], ...]:
    seen: set[str] = set()
    result: list[tuple[str, object]] = []
    for raw_name, value in document.items():
        normalized = _identifier(raw_name, "configuration identifier")
        if normalized in seen:
            raise OperatorConfigurationError("duplicate normalized configuration identifier")
        seen.add(normalized)
        result.append((normalized, value))
    result.sort(key=lambda item: item[0])
    return tuple(result)


def _named_table(document: dict[str, object], key: str) -> dict[str, object]:
    value = document.get(key, {})
    return dict(_mapping(value, key))


def _mapping(value: object, label: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise OperatorConfigurationError(f"{label} must be a table")
    if any(not isinstance(key, str) for key in value):
        raise OperatorConfigurationError(f"{label} contains a non-string key")
    return value


def _exact_keys(
    document: dict[str, object],
    allowed: frozenset[str],
    label: str,
) -> None:
    unknown = set(document).difference(allowed)
    if unknown:
        # Name what is accepted, never what was written: it may be a misplaced secret.
        raise OperatorConfigurationError(
            f"{label} contains unsupported fields; accepted: {', '.join(sorted(allowed))}"
        )


def _identifier(value: object, label: str) -> str:
    text = _string(value, maximum=MAX_INFERENCE_IDENTIFIER_LENGTH, label=label).lower()
    if _IDENTIFIER_PATTERN.fullmatch(text) is None:
        raise OperatorConfigurationError(f"{label} is invalid")
    return text


def _string(value: object, *, maximum: int, label: str) -> str:
    if value is None:
        raise OperatorConfigurationError(f"{label} is required")
    if not isinstance(value, str):
        raise OperatorConfigurationError(f"{label} must be a string")
    normalized = value.strip()
    if (
        not normalized
        or len(normalized) > maximum
        or any(ord(character) < 32 for character in normalized)
    ):
        raise OperatorConfigurationError(f"{label} is empty, too long, or has control characters")
    return normalized


def _optional_string(value: object, *, maximum: int, label: str) -> str | None:
    if value is None:
        return None
    return _string(value, maximum=maximum, label=label)


def _sha256(value: object) -> str | None:
    text = _optional_string(value, maximum=64, label="expected_digest")
    if text is None:
        return None
    digest = text.lower()  # Windows tools print it in uppercase.
    if _SHA256_PATTERN.fullmatch(digest) is None:
        raise OperatorConfigurationError("expected_digest must be a SHA-256 value")
    return digest


def _logical_path_list(value: object, label: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise OperatorConfigurationError(f"{label} must be a list")
    if len(value) > MAX_OPERATOR_PATH_ITEMS:
        raise OperatorConfigurationError(f"{label} exceeds the supported item count")
    result: list[str] = []
    seen: set[str] = set()
    for item in value:
        path = _string(item, maximum=MAX_OPERATOR_PATH_TEXT, label=f"{label} item")
        try:
            canonical = canonical_checkout_logical_path(path)
        except (TypeError, ValueError) as exception:
            raise OperatorConfigurationError(
                f"{label} contains a non-canonical logical path"
            ) from exception
        if canonical in seen:
            raise OperatorConfigurationError(f"{label} contains a duplicate logical path")
        seen.add(canonical)
        result.append(canonical)
    return tuple(result)


def _within_prefix(path: str, prefix: str) -> bool:
    return path == prefix or path.startswith(prefix + "/")


def host_path_is_within(path: str, parent: str) -> bool:
    """Compare two absolute host paths by name only, without reading the disk."""

    inner, outer = _path_parts(path), _path_parts(parent)
    return inner[: len(outer)] == outer


def _path_parts(value: str) -> tuple[str, ...]:
    windows = PureWindowsPath(value)
    if os.name == "nt" or windows.drive:
        return tuple(part.casefold() for part in windows.parts)
    return PurePosixPath(value).parts


def _unambiguous_windows_path(value: str) -> str:
    """Refuse a path that Windows would read as a different file from the one written."""

    path = PureWindowsPath(value)
    for part in path.parts[1:]:
        # The last rule also refuses the parent step "..".
        if ":" in part or part != part.rstrip(". "):
            raise ValueError("path is ambiguous")
    return value


def _normalize_durable_state_path(source: Path, value: str) -> Path:
    namespace_form = value.replace("/", "\\")
    if os.name == "nt" and (
        namespace_form.startswith("\\\\?\\") or namespace_form.startswith("\\\\.\\")
    ):
        raise OperatorConfigurationError("durable state path uses a device namespace")
    candidate = Path(value)
    if not candidate.is_absolute():
        raise OperatorConfigurationError("durable state path must be native and absolute")
    try:
        resolved = candidate.resolve(strict=False)
        is_directory = resolved.exists() and resolved.is_dir()
    except (OSError, RuntimeError) as exception:
        raise OperatorConfigurationError("durable state path cannot be resolved") from exception
    if not resolved.is_absolute():
        raise OperatorConfigurationError("durable state path must be native and absolute")
    if resolved == source:
        raise OperatorConfigurationError("durable state path conflicts with configuration source")
    if is_directory:
        raise OperatorConfigurationError("durable state path must identify a file")
    return resolved


def _normalize_host_path(value: str, label: str) -> str:
    namespace_form = value.replace("/", "\\")
    if os.name == "nt" and (
        namespace_form.startswith("\\\\?\\") or namespace_form.startswith("\\\\.\\")
    ):
        raise OperatorConfigurationError(f"{label} uses a device namespace")
    if not Path(value).is_absolute():
        raise OperatorConfigurationError(f"{label} must be native and absolute")
    normalized = os.path.abspath(value)
    if not Path(normalized).is_absolute():
        raise OperatorConfigurationError(f"{label} must be native and absolute")
    return normalized
