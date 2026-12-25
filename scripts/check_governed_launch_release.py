"""Named release gate for RFC-0040. It opens no program and needs no model or companion."""

from __future__ import annotations

import re
import sys
import tempfile
import tomllib
import zipfile
from pathlib import Path

from check_reliability_release import (
    _extract_sdist,
    _project_metadata,
    _run,
    _sdist_relative_names,
    _single_artifact,
    _validate_archive_names,
    _venv_python,
)

_ROOT = Path(__file__).resolve().parents[1]
_GATE_COMMAND = "python scripts/check_governed_launch_release.py"
_PREVIOUS_GATE_COMMAND = "python scripts/check_reliability_release.py"

_REQUIRED_TESTS = frozenset(
    {
        "tests/test_rfc_0040.py",
        "tests/test_rfc0040_application_configuration.py",
        "tests/test_rfc0040_application_readiness.py",
        "tests/test_rfc0040_executor_session.py",
        "tests/test_rfc0040_governed_launch.py",
        "tests/test_rfc0040_operator_permissions.py",
        "tests/test_rfc0040_release_gate.py",
        "tests/test_rfc0040_task_command.py",
        "tests/test_rfc0040_task_composition.py",
        "tests/test_task_configuration_readiness.py",
        "tests/test_v0400_release.py",
    }
)
_REVIEW = "docs/security/RFC-0040-governed-application-launch-threat-model-review.md"
_REQUIRED_DOCUMENTS = (
    "docs/migrations/v0.39.1-to-v0.40.0-governed-application-launch.md",
    "docs/releases/v0.40.0.md",
    "docs/rfcs/RFC-0040-governed-external-executor-and-approved-application-launch.md",
    "docs/rfcs/RFC-0040-operator-checklist.md",
    _REVIEW,
)
_REQUIRED_MODULES = frozenset(
    {
        "phoenix_os/control_plane/application_readiness.py",
        "phoenix_os/control_plane/task_readiness.py",
        "phoenix_os/host_automation/executor_process.py",
        "phoenix_os/host_automation/executor_protocol.py",
        "phoenix_os/host_automation/executor_session.py",
        "phoenix_os/host_automation/file_identity.py",
        "phoenix_os/host_automation/governed_launch.py",
        "phoenix_os/host_automation/launch_driver.py",
        "phoenix_os/host_automation/launch_record.py",
    }
)
_SMOKE = """
import json
import subprocess
import sys
from importlib.metadata import requires, version
from pathlib import Path

import phoenix_os
from phoenix_os.control_plane.operator_configuration import load_operator_configuration
from phoenix_os.host_automation import executor_session, governed_launch, launch_driver

assert version("phoenix-os") == sys.argv[1]
assert all("extra ==" in item for item in requires("phoenix-os") or ())
assert Path(phoenix_os.__file__).resolve().is_relative_to(Path(sys.prefix).resolve())

command = Path(sys.executable).with_name("phoenix.exe" if sys.platform == "win32" else "phoenix")
subprocess.run([command, "config", "init", "--config", "phoenix.toml"], check=True)
configuration = load_operator_configuration(Path("phoenix.toml"))
assert configuration.applications == configuration.executors == ()

doctor = subprocess.run(
    [command, "doctor", "--config", "phoenix.toml"], check=True, capture_output=True, text=True
)
checks = {item["category"]: item["status"] for item in json.loads(doctor.stdout)["checks"]}
assert checks["host"] == "unconfigured"
assert not {"executor", "application", "permission"} & set(checks)
print("RFC-0040 isolated smoke passed: no application, no executor")
"""


def governed_launch_tests() -> tuple[str, ...]:
    found = {
        path.relative_to(_ROOT).as_posix() for path in (_ROOT / "tests").glob("test_rfc0040_*.py")
    }
    missing = sorted(name for name in _REQUIRED_TESTS if not (_ROOT / name).is_file())
    if missing:
        raise RuntimeError("RFC-0040 tests are missing: " + ", ".join(missing))
    return tuple(sorted(found | _REQUIRED_TESTS))


def validate_wiring() -> None:
    for relative in ("scripts/check.ps1", "scripts/check.sh", ".github/workflows/ci.yml"):
        text = (_ROOT / relative).read_text(encoding="utf-8")
        if text.count(_GATE_COMMAND) != 1:
            raise RuntimeError(f"{relative} must invoke the governed-launch gate exactly once")
        if text.index(_GATE_COMMAND) < text.index(_PREVIOUS_GATE_COMMAND):
            raise RuntimeError(f"{relative} must run the governed-launch gate last")


def validate_documents() -> None:
    for relative in _REQUIRED_DOCUMENTS:
        if not (_ROOT / relative).is_file():
            raise RuntimeError(f"RFC-0040 document is missing: {relative}")
    review = (_ROOT / _REVIEW).read_text(encoding="utf-8")
    numbers = [int(value) for value in re.findall(r"(?m)^- Invariant ([0-9]+):", review)]
    if numbers != list(range(1, 27)):
        raise RuntimeError("the RFC-0040 review must map exactly invariants 1..26 in order")


def validate_no_dependency() -> None:
    project = tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    if project["dependencies"]:
        raise RuntimeError("Phoenix OS must keep no runtime dependency")


def _validate_wheel(wheel: Path) -> None:
    with zipfile.ZipFile(wheel) as archive:
        names = tuple(archive.namelist())
    _validate_archive_names(names, label=f"wheel {wheel.name}")
    missing = sorted(_REQUIRED_MODULES - set(names))
    if missing:
        raise RuntimeError(f"wheel {wheel.name} is missing: " + ", ".join(missing))
    # Phoenix ships no executor. The one written for the tests must not reach an operator either.
    if any(not name.startswith(("phoenix_os/", "phoenix_os-")) for name in names):
        raise RuntimeError(f"wheel {wheel.name} contains files outside the package")


def _validate_sdist(sdist: Path) -> None:
    required = {*_REQUIRED_DOCUMENTS, *(f"src/{name}" for name in _REQUIRED_MODULES)}
    missing = sorted(required - _sdist_relative_names(sdist))
    if missing:
        raise RuntimeError(f"sdist {sdist.name} is missing: " + ", ".join(missing))


def _smoke(wheel: Path, *, version: str, workspace: Path) -> None:
    workspace.mkdir()
    _run((sys.executable, "-m", "venv", "environment"), cwd=workspace)
    python = str(_venv_python(workspace / "environment"))
    _run((python, "-m", "pip", "install", "--no-deps", "--no-index", str(wheel)), cwd=workspace)
    _run((python, "-I", "-c", _SMOKE, version), cwd=workspace)


def _build(*arguments: str, source: Path, output: Path) -> None:
    _run(
        (
            *(sys.executable, "-m", "build", "--no-isolation", *arguments),
            *("--outdir", str(output), str(source)),
        ),
        cwd=source,
    )


def main() -> int:
    _, version, _ = _project_metadata()
    validate_wiring()
    validate_documents()
    validate_no_dependency()
    _run((sys.executable, "-m", "pytest", "-q", *governed_launch_tests()))

    with tempfile.TemporaryDirectory(prefix="phoenix-rfc0040-") as temporary:
        workspace = Path(temporary)
        for name in ("dist", "extracted", "rebuilt"):
            (workspace / name).mkdir()
        _build(source=_ROOT, output=workspace / "dist")
        wheel = _single_artifact(workspace / "dist", "*.whl", label="wheel")
        sdist = _single_artifact(workspace / "dist", "*.tar.gz", label="sdist")
        _validate_wheel(wheel)
        _validate_sdist(sdist)

        source = _extract_sdist(sdist, workspace / "extracted")
        _build("--wheel", source=source, output=workspace / "rebuilt")
        rebuilt = _single_artifact(workspace / "rebuilt", "*.whl", label="rebuilt wheel")
        _validate_wheel(rebuilt)

        _smoke(wheel, version=version, workspace=workspace / "smoke-wheel")
        _smoke(rebuilt, version=version, workspace=workspace / "smoke-rebuilt")

    print("RFC-0040 governed-launch release gate passed.", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
