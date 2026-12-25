"""Digests and doctor checks read files only, and never print a path or a digest by accident."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from phoenix_os.control_plane import application_readiness as readiness
from phoenix_os.control_plane import authority_cli as cli
from phoenix_os.control_plane.application_readiness import host_checks
from phoenix_os.control_plane.operator_configuration import load_operator_configuration
from phoenix_os.host_automation import executor_session, file_identity
from phoenix_os.host_automation.executor_session import (
    ExecutorNotEndedError,
    ExecutorProblem,
    ExecutorSession,
    ExecutorUnavailableError,
)
from phoenix_os.host_automation.file_identity import (
    HostFileError,
    HostFileProblem,
    executor_package_digest,
    program_digest,
)
from phoenix_os.inference.ollama import OllamaModelProvider

_WINDOWS = pytest.mark.skipif(sys.platform != "win32", reason="programs are Windows files")
_PERMISSION = {
    "category": "permission",
    "id": "host.app.launch",
    "status": "unchecked",
    "operator_action": "run_operator_permissions",
}


def _link(link: Path, target: Path) -> None:
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
    else:
        link.symlink_to(target, target_is_directory=True)


def _package(tmp_path: Path) -> Path:
    """An ordinary package. It is not an executor, so it can be hashed but never started."""

    root = tmp_path / "hands" / "src"
    (root / "pkg" / "inner").mkdir(parents=True)
    (root / "main.py").write_bytes(b"print(1)\n")
    (root / "pkg" / "a.py").write_bytes(b"a = 1\n")
    (root / "pkg" / "inner" / "b.py").write_bytes(b"b = 1\n")
    (tmp_path / "hands" / "python.exe").write_bytes(b"interpreter")
    return root


def _problem(path: Path, *, package: bool = False) -> HostFileProblem:
    with pytest.raises(HostFileError) as caught:
        (executor_package_digest if package else program_digest)(str(path))
    assert str(path) not in str(caught.value)
    return caught.value.problem


def test_program_digest_is_the_plain_sha256_of_the_file(tmp_path: Path) -> None:
    program = tmp_path / "tool.exe"
    program.write_bytes(b"x" * 3_000_000)

    assert program_digest(str(program)) == hashlib.sha256(b"x" * 3_000_000).hexdigest()


def test_missing_linked_and_wrong_kinds_of_file_are_told_apart(tmp_path: Path) -> None:
    folder = tmp_path / "folder"
    folder.mkdir()
    (folder / "tool.exe").write_bytes(b"tool")
    _link(tmp_path / "alias", folder)
    gone = tmp_path / "gone"
    gone.mkdir()
    _link(tmp_path / "broken", gone)
    gone.rmdir()

    assert _problem(tmp_path / "broken") is HostFileProblem.UNSAFE
    assert _problem(tmp_path / "absent.exe") is HostFileProblem.UNAVAILABLE
    assert _problem(folder) is HostFileProblem.INVALID
    assert _problem(tmp_path / "alias") is HostFileProblem.UNSAFE
    assert _problem(tmp_path / "alias" / "tool.exe") is HostFileProblem.UNSAFE
    assert _problem(folder / "tool.exe", package=True) is HostFileProblem.INVALID
    assert _problem(tmp_path / "alias", package=True) is HostFileProblem.UNSAFE


def test_executor_digest_is_the_documented_format(tmp_path: Path) -> None:
    root = _package(tmp_path)
    expected = hashlib.sha256(b"phoenix.executor-package.v1\0")
    for name, content in (
        (b"main.py", b"print(1)\n"),
        (b"pkg/a.py", b"a = 1\n"),
        (b"pkg/inner/b.py", b"b = 1\n"),
    ):
        expected.update(name + b"\0" + hashlib.sha256(content).hexdigest().encode() + b"\n")

    assert executor_package_digest(str(root)) == expected.hexdigest()


def test_executor_digest_notices_every_change_except_compiled_caches(tmp_path: Path) -> None:
    root = _package(tmp_path)
    original = executor_package_digest(str(root))
    seen = {original}

    cache = root / "pkg" / "__pycache__"
    cache.mkdir()
    (cache / "a.cpython-312.pyc").write_bytes(b"compiled")
    assert executor_package_digest(str(root)) == original

    (root / "pkg" / "a.pyc").write_bytes(b"compiled")
    seen.add(executor_package_digest(str(root)))
    (root / "pkg" / "a.pyc").unlink()
    (root / "pkg" / "a.py").write_bytes(b"a = 2\n")
    seen.add(executor_package_digest(str(root)))
    (root / "pkg" / "a.py").write_bytes(b"a = 1\n")
    (root / "pkg" / "a.py").rename(root / "pkg" / "c.py")
    seen.add(executor_package_digest(str(root)))
    (root / "pkg" / "c.py").rename(root / "a.py")
    seen.add(executor_package_digest(str(root)))
    (root / "a.py").rename(root / "pkg" / "a.py")

    assert len(seen) == 5
    assert executor_package_digest(str(root)) == original


def test_executor_package_with_a_link_inside_is_refused(tmp_path: Path) -> None:
    root = _package(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    _link(root / "pkg" / "linked", outside)

    assert _problem(root, package=True) is HostFileProblem.UNSAFE


def test_executor_package_is_bounded_and_not_empty(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _package(tmp_path)
    empty = tmp_path / "empty"
    (empty / "__pycache__").mkdir(parents=True)
    assert _problem(empty, package=True) is HostFileProblem.INVALID

    monkeypatch.setattr(file_identity, "MAX_EXECUTOR_PACKAGE_FILES", 3)
    monkeypatch.setattr(file_identity, "MAX_EXECUTOR_PACKAGE_BYTES", 21)
    executor_package_digest(str(root))
    monkeypatch.setattr(file_identity, "MAX_EXECUTOR_PACKAGE_BYTES", 20)
    assert _problem(root, package=True) is HostFileProblem.INVALID
    monkeypatch.setattr(file_identity, "MAX_EXECUTOR_PACKAGE_BYTES", 21)
    monkeypatch.setattr(file_identity, "MAX_EXECUTOR_PACKAGE_FILES", 2)
    assert _problem(root, package=True) is HostFileProblem.INVALID


def _config(
    tmp_path: Path,
    *,
    checkout: Path | None = None,
    program: Path | None = None,
    folder: Path | None = None,
    program_digest: str | None = None,
    executor_digest: str | None = None,
    interpreter: str | None = None,
    listed: bool = True,
) -> Path:
    """Write a configuration whose executor and program are ordinary files in ``tmp_path``."""

    root = checkout or tmp_path / "checkout"
    root.mkdir(exist_ok=True)
    executable = program or tmp_path / "apps" / "tool.exe"
    if program is None:
        executable.parent.mkdir(exist_ok=True)
        executable.write_bytes(b"tool")
    windows = sys.platform == "win32"
    lines = [
        "schema_version = 1",
        "[providers.ollama-local]",
        'kind = "ollama-local"',
        "[models.dev]",
        'provider = "ollama-local"',
        'provider_model_name = "fixture"',
        "[workspaces.project]",
        'kind = "development-checkout"',
        f"root = {json.dumps(str(root))}",
        "read_prefixes = []",
        "patch_prefixes = []",
        "[profiles.desktop]",
        'model = "dev"',
        'workspace = "project"',
        "context_paths = []",
        "allow_workspace_patch = false",
        f"applications = {json.dumps(['tool'] if listed else [])}",
        "[executors.local-hands]",
        'kind = "governed-external-executor"',
        f"interpreter = {json.dumps(interpreter or str(tmp_path / 'hands' / 'python.exe'))}",
        f"package_root = {json.dumps(str(tmp_path / 'hands' / 'src'))}",
        *([f'expected_digest = "{executor_digest}"'] if executor_digest else []),
        "[applications.tool]",
        'executor = "local-hands"',
        f"executable = {json.dumps(str(executable) if windows else 'C:/apps/tool.exe')}",
        *([f"working_directory = {json.dumps(str(folder))}"] if folder else []),
        *([f'expected_digest = "{program_digest}"'] if program_digest else []),
    ]
    config = tmp_path / "phoenix.toml"
    config.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return config


def _checks(config: Path) -> dict[str, dict[str, str]]:
    return {check["category"]: check for check in host_checks(load_operator_configuration(config))}


def _status(config: Path, category: str) -> tuple[str, str | None]:
    check = _checks(config)[category]
    return check["status"], check.get("operator_action")


@pytest.fixture
def supported(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(readiness, "_launch_supported", lambda: True)
    monkeypatch.setattr(readiness, "process_is_elevated", lambda: False)
    monkeypatch.setattr(executor_session, "process_is_elevated", lambda: False)


def _real_executor(tmp_path: Path, behavior: str = "") -> tuple[str, str]:
    """Install the test executor and return its interpreter and digest."""

    root = tmp_path / "hands" / "src"
    root.mkdir(parents=True, exist_ok=True)
    shutil.copy(Path(__file__).with_name("rfc0040_executor") / "governed_executor.py", root)
    (root / "behavior.txt").write_text(behavior, encoding="utf-8")
    interpreter = sys.executable if sys.platform == "win32" else os.path.realpath(sys.executable)
    return interpreter, executor_package_digest(str(root))


@pytest.mark.parametrize(
    ("behavior", "expected"),
    [
        ("", ("ready", None)),
        ("not-governed", ("ungoverned", "turn_on_governed_mode")),
        ("ready:not-json", ("invalid", "install_executor_for_this_phoenix")),
        ("ready:exit", ("unavailable", "inspect_executor_and_retry")),
    ],
)
@pytest.mark.usefixtures("supported")
def test_doctor_shakes_hands_with_the_executor_and_sends_no_order(
    tmp_path: Path, behavior: str, expected: tuple[str, str | None]
) -> None:
    interpreter, digest = _real_executor(tmp_path, behavior)
    config = _config(tmp_path, interpreter=interpreter, executor_digest=digest)

    assert _status(config, "executor") == expected
    notes = tmp_path / "hands" / "effects.txt"
    assert notes.exists() == (behavior in {"", "not-governed"})
    if notes.exists():
        assert notes.read_text(encoding="utf-8").splitlines() == ["closed"]


@pytest.mark.usefixtures("supported")
def test_doctor_reports_a_silent_or_immortal_executor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    interpreter, digest = _real_executor(tmp_path)
    config = _config(tmp_path, interpreter=interpreter, executor_digest=digest)
    for problem, expected in (
        (
            ExecutorUnavailableError(ExecutorProblem.NO_ANSWER),
            ("timeout", "inspect_executor_and_retry"),
        ),
        (ExecutorNotEndedError(), ("unknown", "inspect_host_and_retry")),
    ):

        async def fail(*_: object, error: Exception = problem) -> None:
            raise error

        monkeypatch.setattr(ExecutorSession, "start", fail)
        assert _status(config, "executor") == expected


@pytest.mark.usefixtures("supported")
def test_doctor_never_starts_an_executor_that_is_not_the_pinned_one(tmp_path: Path) -> None:
    interpreter, _digest = _real_executor(tmp_path)

    assert _status(_config(tmp_path, interpreter=interpreter), "executor")[0] == "unpinned"
    changed = _config(tmp_path, interpreter=interpreter, executor_digest="0" * 64)
    assert _status(changed, "executor")[0] == "revision_mismatch"
    assert not (tmp_path / "hands" / "effects.txt").exists()


def test_every_executor_problem_has_a_failing_status() -> None:
    from phoenix_os.control_plane.operator_cli import _DOCTOR_FAILURE_STATUSES

    assert set(readiness._EXECUTOR_PROBLEMS) == set(ExecutorProblem)
    assert {status for status, _ in readiness._EXECUTOR_PROBLEMS.values()} <= (
        _DOCTOR_FAILURE_STATUSES
    )


@pytest.mark.usefixtures("supported")
def test_executor_check_names_each_problem_and_its_action(tmp_path: Path) -> None:
    root = _package(tmp_path)
    digest = executor_package_digest(str(root))

    assert _status(_config(tmp_path), "executor") == ("unpinned", "review_and_pin_executor_digest")
    assert _status(_config(tmp_path, executor_digest=digest), "executor") == (
        "invalid",
        "install_executor_for_this_phoenix",
    )
    (root / "main.py").write_bytes(b"print(2)\n")
    assert _status(_config(tmp_path, executor_digest=digest), "executor") == (
        "revision_mismatch",
        "review_changed_executor_and_pin_digest",
    )
    (tmp_path / "hands" / "python.exe").unlink()
    assert _status(_config(tmp_path, executor_digest=digest), "executor") == (
        "unavailable",
        "correct_configured_executor",
    )


@pytest.mark.usefixtures("supported")
def test_executor_inside_a_checkout_reached_by_an_alias_is_unsafe(tmp_path: Path) -> None:
    root = _package(tmp_path)
    alias = tmp_path / "alias"
    _link(alias, tmp_path / "hands")
    config = _config(tmp_path, checkout=alias, executor_digest=executor_package_digest(str(root)))

    assert _status(config, "executor") == ("unsafe", "keep_executor_outside_checkouts")
    # The same, when the alias names only a part of the package.
    part = tmp_path / "part"
    _link(part, root / "pkg")
    config = _config(tmp_path, checkout=part, executor_digest=executor_package_digest(str(root)))
    assert _status(config, "executor") == ("unsafe", "keep_executor_outside_checkouts")


@_WINDOWS
@pytest.mark.usefixtures("supported")
def test_application_check_names_each_problem_and_its_action(tmp_path: Path) -> None:
    _package(tmp_path)
    digest = hashlib.sha256(b"tool").hexdigest()
    wrong_program = "correct_configured_application"

    assert _status(_config(tmp_path), "application") == ("ready", None)
    assert _status(_config(tmp_path, program_digest=digest), "application") == ("ready", None)
    assert _status(_config(tmp_path, program_digest="0" * 64), "application") == (
        "revision_mismatch",
        "review_changed_application_and_pin_digest",
    )
    assert _status(_config(tmp_path, program=tmp_path / "absent.exe"), "application") == (
        "unavailable",
        wrong_program,
    )
    (tmp_path / "folder.exe").mkdir()
    assert _status(_config(tmp_path, program=tmp_path / "folder.exe"), "application") == (
        "invalid",
        wrong_program,
    )
    _link(tmp_path / "apps-link", tmp_path / "apps")
    linked = _config(tmp_path, program=tmp_path / "apps-link" / "tool.exe")
    assert _status(linked, "application") == ("unsafe", wrong_program)
    assert _status(_config(tmp_path, folder=tmp_path / "absent"), "application") == (
        "unavailable",
        "correct_application_working_directory",
    )


@_WINDOWS
@pytest.mark.usefixtures("supported")
def test_application_inside_a_checkout_reached_by_an_alias_is_unsafe(tmp_path: Path) -> None:
    _package(tmp_path)
    (tmp_path / "apps").mkdir()
    alias = tmp_path / "alias"
    _link(alias, tmp_path / "apps")

    assert _status(_config(tmp_path, checkout=alias), "application") == (
        "unsafe",
        "keep_application_outside_checkouts",
    )
    elsewhere = tmp_path / "elsewhere.exe"
    elsewhere.write_bytes(b"tool")
    starts_inside = _config(tmp_path, checkout=alias, program=elsewhere, folder=tmp_path / "apps")
    assert _status(starts_inside, "application") == (
        "unsafe",
        "keep_application_outside_checkouts",
    )


def test_host_check_reports_platform_and_elevation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _package(tmp_path)
    config = _config(tmp_path)
    monkeypatch.setattr(readiness, "_launch_supported", lambda: True)
    for elevated, expected in (
        (False, ("ready", None)),
        (True, ("unsafe", "run_phoenix_without_elevation")),
        (None, ("unknown", "inspect_host_and_retry")),
    ):
        monkeypatch.setattr(readiness, "process_is_elevated", lambda value=elevated: value)
        assert _status(config, "host") == expected

    monkeypatch.setattr(readiness, "_launch_supported", lambda: False)
    unsupported = ("unsupported", "use_supported_platform")
    for category in ("executor", "application", "host"):
        assert _status(config, category) == unsupported


@pytest.mark.usefixtures("supported")
def test_permission_is_mentioned_only_when_a_profile_lists_an_application(tmp_path: Path) -> None:
    _package(tmp_path)

    assert _checks(_config(tmp_path))["permission"] == _PERMISSION
    assert "permission" not in _checks(_config(tmp_path, listed=False))


@_WINDOWS
def test_elevation_agrees_with_windows() -> None:
    query = "[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::"
    query += "GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)"
    answer = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", query],
        capture_output=True,
        check=True,
        text=True,
    ).stdout.strip()

    assert file_identity.process_is_elevated() is (answer == "True")


@_WINDOWS
def test_doctor_and_digests_commands_together(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from phoenix_os.control_plane import operator_cli

    async def no_provider(_configuration: object) -> list[dict[str, str]]:
        return []

    async def installed(_provider: object, _model: object) -> str:
        return "a" * 64

    monkeypatch.setattr(operator_cli, "_ollama_checks", no_provider)
    monkeypatch.setattr(OllamaModelProvider, "installed_digest", installed)
    monkeypatch.setattr(readiness, "process_is_elevated", lambda: False)
    monkeypatch.setattr(executor_session, "process_is_elevated", lambda: False)
    interpreter, _digest = _real_executor(tmp_path)
    root = tmp_path / "hands" / "src"
    config = _config(tmp_path, interpreter=interpreter)

    assert cli.main(["config", "digests", "--config", str(config)]) == 0
    digests = json.loads(capsys.readouterr().out)
    executor = digests["executors"]["local-hands"]
    tool = digests["applications"]["tool"]
    assert executor == {"status": "unpinned", "sha256": executor_package_digest(str(root))}
    assert tool == {"status": "unpinned", "sha256": hashlib.sha256(b"tool").hexdigest()}

    assert cli.main(["doctor", "--config", str(config)]) == 5
    capsys.readouterr()
    pinned = _config(
        tmp_path,
        interpreter=interpreter,
        executor_digest=executor["sha256"],
        program_digest=tool["sha256"],
    )
    assert cli.main(["config", "digests", "--config", str(pinned)]) == 0
    assert {
        entry["status"]
        for name, group in json.loads(capsys.readouterr().out).items()
        for entry in group.values()
        if name != "models"
    } == {"match"}

    (tmp_path / "hands" / "effects.txt").write_text("", encoding="utf-8")
    before = {path: path.stat().st_mtime_ns for path in tmp_path.rglob("*") if path.is_file()}
    del before[tmp_path / "hands" / "effects.txt"]
    assert cli.main(["doctor", "--config", str(pinned)]) == 0
    output = capsys.readouterr().out
    assert {path: path.stat().st_mtime_ns for path in before} == before
    assert json.loads(output)["checks"][-4:] == [
        {"category": "executor", "id": "local-hands", "status": "ready"},
        {"category": "application", "id": "tool", "status": "ready"},
        _PERMISSION,
        {"category": "host", "status": "ready"},
    ]
    for private in (tmp_path.name, "tool.exe", executor["sha256"], tool["sha256"]):
        assert private not in output

    (tmp_path / "apps" / "tool.exe").write_bytes(b"other")
    assert cli.main(["config", "digests", "--config", str(pinned)]) == 0
    changed = json.loads(capsys.readouterr().out)["applications"]["tool"]
    assert changed == {"status": "mismatch", "sha256": hashlib.sha256(b"other").hexdigest()}
    (tmp_path / "apps" / "tool.exe").unlink()
    assert cli.main(["config", "digests", "--config", str(pinned)]) == 5
    captured = capsys.readouterr()
    assert json.loads(captured.out)["applications"]["tool"] == {"status": "unavailable"}
    assert os.fspath(tmp_path) not in captured.out + captured.err


def test_doctor_without_applications_reports_the_host_as_before(tmp_path: Path) -> None:
    config = tmp_path / "phoenix.toml"
    config.write_text("schema_version = 1\n", encoding="utf-8")

    assert host_checks(load_operator_configuration(config)) == [
        {"category": "host", "status": "unconfigured"}
    ]
