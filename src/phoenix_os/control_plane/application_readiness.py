"""Read-only readiness of configured programs and their executor.

Nothing here opens a configured program, reads the durable state, or puts a path in a diagnostic.
The executor is started only when its files are the pinned ones, and it receives no order.
"""

from __future__ import annotations

import asyncio
import sys
from collections.abc import Callable
from pathlib import Path

from phoenix_os.control_plane.operator_configuration import (
    OperatorApplicationConfiguration,
    OperatorConfiguration,
    OperatorExecutorConfiguration,
    host_path_is_within,
)
from phoenix_os.host_automation.authorization import (
    HOST_APPLICATION_LAUNCH_ACTION,
    HOST_WINDOW_CLOSE_ACTION,
)
from phoenix_os.host_automation.contracts import HostApplicationId
from phoenix_os.host_automation.executor_protocol import MAX_EXECUTOR_CATALOGUE
from phoenix_os.host_automation.executor_session import (
    ExecutorDefinition,
    ExecutorNotEndedError,
    ExecutorProblem,
    ExecutorSession,
    ExecutorUnavailableError,
)
from phoenix_os.host_automation.file_identity import (
    HostFileError,
    executor_package_digest,
    process_is_elevated,
    program_digest,
    require_exact_path,
)
from phoenix_os.host_automation.windows_effects import WindowsApplicationProfile

_EXECUTOR_PROBLEMS = {
    ExecutorProblem.UNAVAILABLE: ("unavailable", "correct_configured_executor"),
    ExecutorProblem.UNPINNED: ("unpinned", "review_and_pin_executor_digest"),
    ExecutorProblem.CHANGED: ("revision_mismatch", "review_changed_executor_and_pin_digest"),
    ExecutorProblem.ELEVATED: ("unsafe", "run_phoenix_without_elevation"),
    ExecutorProblem.NO_ENTRYPOINT: ("invalid", "install_executor_for_this_phoenix"),
    ExecutorProblem.NO_ANSWER: ("timeout", "inspect_executor_and_retry"),
    ExecutorProblem.WRONG_ANSWER: ("invalid", "install_executor_for_this_phoenix"),
    ExecutorProblem.NOT_GOVERNED: ("ungoverned", "turn_on_governed_mode"),
    ExecutorProblem.ENDED: ("unavailable", "inspect_executor_and_retry"),
}
# How a companion that only opens programs answers a session that may close windows.
_UNKNOWN_VERSION = {ExecutorProblem.ENDED, ExecutorProblem.WRONG_ANSWER}


def configured_digests(
    configuration: OperatorConfiguration,
) -> dict[str, dict[str, dict[str, str]]]:
    """Compute the current digests, for the operator to review and copy."""

    return {
        "executors": {
            executor.executor_name: _file_digest_entry(
                executor.expected_digest, executor_package_digest, executor.package_root
            )
            for executor in configuration.executors
        },
        "applications": {
            application.application_name: _file_digest_entry(
                application.expected_digest, program_digest, application.executable
            )
            for application in configuration.applications
        },
    }


def digest_entry(expected: str | None, digest: str) -> dict[str, str]:
    status = "unpinned" if expected is None else "match" if expected == digest else "mismatch"
    return {"status": status, "sha256": digest}


def _file_digest_entry(
    expected: str | None,
    compute: Callable[[str], str],
    path: str,
) -> dict[str, str]:
    try:
        digest = compute(path)
    except HostFileError as exception:
        return {"status": exception.problem.value}
    return digest_entry(expected, digest)


def host_checks(configuration: OperatorConfiguration) -> list[dict[str, str]]:
    """Return the bounded doctor checks for the configured programs."""

    if not configuration.executors and not configuration.applications:
        return [{"category": "host", "status": "unconfigured"}]

    checkouts = registered_checkouts(configuration)
    checks = [
        _check(
            "executor",
            executor.executor_name,
            *_executor_status(configuration, executor, checkouts),
        )
        for executor in configuration.executors
    ]
    checks.extend(
        _check("application", item.application_name, *_application_status(item, checkouts))
        for item in configuration.applications
    )
    checks.extend(
        _check("permission", action, "unchecked", "run_operator_permissions")
        for action, needed in (
            (
                HOST_APPLICATION_LAUNCH_ACTION,
                any(profile.applications for profile in configuration.profiles),
            ),
            (
                HOST_WINDOW_CLOSE_ACTION,
                any(profile.closable_applications for profile in configuration.profiles),
            ),
        )
        if needed
    )
    status, action = _host_status()
    checks.append(
        {
            "category": "host",
            "status": status,
            **({} if action is None else {"operator_action": action}),
        }
    )
    return checks


def registered_checkouts(configuration: OperatorConfiguration) -> tuple[str, ...]:
    """Return every folder that ``workspace.patch`` could reach, in any task."""

    # A configured root may itself be an alias, so compare with the place it really names.
    return tuple(
        root
        for workspace in configuration.workspaces
        for root in (workspace.root, _resolved(workspace.root))
    )


def _check(category: str, name: str, status: str, action: str | None) -> dict[str, str]:
    return {
        "category": category,
        "id": name,
        "status": status,
        **({} if action is None else {"operator_action": action}),
    }


def _executor_status(
    configuration: OperatorConfiguration,
    executor: OperatorExecutorConfiguration,
    checkouts: tuple[str, ...],
) -> tuple[str, str | None]:
    if not _launch_supported():
        return "unsupported", "use_supported_platform"
    try:
        require_exact_path(Path(executor.interpreter), directory=False)
        digest = executor_package_digest(executor.package_root)
    except HostFileError as exception:
        return exception.problem.value, "correct_configured_executor"
    if any(
        host_path_is_within(executor.interpreter, root)
        or host_path_is_within(executor.package_root, root)
        or host_path_is_within(root, executor.package_root)
        for root in checkouts
    ):
        return "unsafe", "keep_executor_outside_checkouts"
    if executor.expected_digest is None:
        return "unpinned", "review_and_pin_executor_digest"
    if executor.expected_digest != digest:
        return "revision_mismatch", "review_changed_executor_and_pin_digest"
    closable = {
        name for profile in configuration.profiles for name in profile.closable_applications
    }
    applications = [
        item for item in configuration.applications if item.executor_name == executor.executor_name
    ]
    # A session has a bounded catalogue, and the closable ones decide which version it speaks.
    applications.sort(key=lambda item: item.application_name not in closable)
    opens = tuple(map(launchable_application, applications[:MAX_EXECUTOR_CATALOGUE]))
    closes = tuple(item for item in opens if str(item.application_id) in closable)
    if not opens:
        return "verified", None  # The files are the pinned ones, and nothing needs the executor.
    try:
        asyncio.run(_shake_hands(executor, opens, closes))
    except ExecutorUnavailableError as exception:
        if closes and exception.problem in _UNKNOWN_VERSION and _only_opens(executor, opens):
            return "outdated", "install_executor_that_closes_windows"
        return _EXECUTOR_PROBLEMS[exception.problem]
    except ExecutorNotEndedError:
        return "unknown", "inspect_host_and_retry"
    return "ready", None


async def _shake_hands(
    executor: OperatorExecutorConfiguration,
    opens: tuple[WindowsApplicationProfile, ...],
    closes: tuple[WindowsApplicationProfile, ...] = (),
) -> None:
    session = await ExecutorSession.start(executor_definition(executor), opens, closes)
    await session.close()


def _only_opens(
    executor: OperatorExecutorConfiguration, opens: tuple[WindowsApplicationProfile, ...]
) -> bool:
    """Return whether the same executor completes the handshake of the previous version."""

    try:
        asyncio.run(_shake_hands(executor, opens))
    except ExecutorUnavailableError as exception:
        return exception.problem is ExecutorProblem.NOT_GOVERNED
    except ExecutorNotEndedError:
        return False
    return True


def executor_definition(executor: OperatorExecutorConfiguration) -> ExecutorDefinition:
    return ExecutorDefinition(
        interpreter=executor.interpreter,
        package_root=executor.package_root,
        expected_digest=executor.expected_digest,
    )


def launchable_application(
    application: OperatorApplicationConfiguration,
) -> WindowsApplicationProfile:
    return WindowsApplicationProfile(
        application_id=HostApplicationId(application.application_name),
        executable=application.executable,
        working_directory=application.working_directory,
    )


def _application_status(
    application: OperatorApplicationConfiguration,
    checkouts: tuple[str, ...],
) -> tuple[str, str | None]:
    if not _launch_supported():
        return "unsupported", "use_supported_platform"
    try:
        require_exact_path(Path(application.executable), directory=False)
        digest = (
            None if application.expected_digest is None else program_digest(application.executable)
        )
    except HostFileError as exception:
        return exception.problem.value, "correct_configured_application"
    try:
        require_exact_path(Path(application.working_directory), directory=True)
    except HostFileError as exception:
        return exception.problem.value, "correct_application_working_directory"
    if any(
        host_path_is_within(path, root)
        for path in (application.executable, application.working_directory)
        for root in checkouts
    ):
        return "unsafe", "keep_application_outside_checkouts"
    if digest != application.expected_digest:
        return "revision_mismatch", "review_changed_application_and_pin_digest"
    return "ready", None


def _host_status() -> tuple[str, str | None]:
    if not _launch_supported():
        return "unsupported", "use_supported_platform"
    elevated = process_is_elevated()
    if elevated is None:
        return "unknown", "inspect_host_and_retry"
    if elevated:
        return "unsafe", "run_phoenix_without_elevation"
    return "ready", None


def _resolved(path: str) -> str:
    try:
        return str(Path(path).resolve(strict=False))
    except (OSError, RuntimeError):
        return path


def _launch_supported() -> bool:
    return sys.platform == "win32"
