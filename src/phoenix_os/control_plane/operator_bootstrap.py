"""Local operator bootstrap and explicit permission grants for standalone task execution."""

from __future__ import annotations

import asyncio
import getpass
import json
import sys
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from phoenix_os.agent.authorization import AGENT_RUN_ACTION, TOOL_INVOKE_ACTION
from phoenix_os.agent.durable_authorization import AGENT_CANCEL_ACTION, AGENT_RESUME_ACTION
from phoenix_os.agent.workspace_authorization import (
    WORKSPACE_LIST_ACTION,
    WORKSPACE_PATCH_ACTION,
    WORKSPACE_READ_ACTION,
)
from phoenix_os.control_plane.operator_configuration import (
    OperatorConfiguration,
    OperatorConfigurationAbsentError,
    OperatorConfigurationError,
    load_operator_configuration,
)
from phoenix_os.control_plane.operator_contracts import (
    ControlPlaneOperatorRecord,
    ControlPlaneOperatorRole,
    ControlPlaneOperatorToken,
)
from phoenix_os.control_plane.operator_state import StateControlPlaneOperatorRegistry
from phoenix_os.host_automation.authorization import (
    HOST_APPLICATION_LAUNCH_ACTION,
    HOST_WINDOW_CLOSE_ACTION,
)
from phoenix_os.inference.authorization import INFERENCE_MODEL_ACTION
from phoenix_os.state.sqlite import SQLiteStateStore

_BOOTSTRAP_USERNAME = "local-maintainer"
_BOOTSTRAP_DISPLAY_NAME = "Local Maintainer"
_CREDENTIAL_PROMPT = "New operator credential: "
_CREDENTIAL_CONFIRM_PROMPT = "Confirm operator credential: "
_EXISTING_CREDENTIAL_PROMPT = "Operator credential: "
_GRANT_CONFIRMATION = "GRANT"


def run_operator_bootstrap(path: Path) -> int:
    """Create the first standalone task operator from hidden terminal input."""

    configuration = _load_task_configuration(path)
    if configuration is None:
        return 3

    try:
        if not asyncio.run(_registry_is_empty(configuration)):
            print("phoenix: operator registry already initialized", file=sys.stderr)
            return 4
    except Exception:
        print("phoenix: operator bootstrap unavailable", file=sys.stderr)
        return 5

    first = getpass.getpass(_CREDENTIAL_PROMPT)
    second = getpass.getpass(_CREDENTIAL_CONFIRM_PROMPT)
    if first != second:
        first = ""
        second = ""
        print("phoenix: operator credential invalid", file=sys.stderr)
        return 3

    try:
        token = ControlPlaneOperatorToken(first)
    except ValueError:
        first = ""
        second = ""
        print("phoenix: operator credential invalid", file=sys.stderr)
        return 3
    finally:
        second = ""

    first = ""

    try:
        created, permissions = asyncio.run(_create_first_operator(configuration, token))
    except Exception:
        print("phoenix: operator bootstrap failed", file=sys.stderr)
        return 5

    if not created:
        print("phoenix: operator registry already initialized", file=sys.stderr)
        return 4

    print(
        json.dumps(
            {
                "operator": "created",
                "username": _BOOTSTRAP_USERNAME,
                "role": ControlPlaneOperatorRole.MAINTAINER.value,
                "task_permissions": sorted(permissions),
            },
            sort_keys=True,
        )
    )
    return 0


def run_operator_permissions(path: Path) -> int:
    """Give the existing operator exactly the task permissions its configuration needs.

    Nothing is added without the operator credential and a typed confirmation, and nothing is
    ever removed.
    """

    configuration = _load_task_configuration(path)
    if configuration is None:
        return 3
    try:
        # Opening an absent state file would create it.
        initialized = _state_file_exists(configuration) and not asyncio.run(
            _registry_is_empty(configuration)
        )
    except Exception:
        print("phoenix: operator permissions unavailable", file=sys.stderr)
        return 5
    if not initialized:
        print(
            "phoenix: operator registry not initialized; run phoenix operator bootstrap",
            file=sys.stderr,
        )
        return 4

    try:
        token = ControlPlaneOperatorToken(getpass.getpass(_EXISTING_CREDENTIAL_PROMPT))
    except ValueError:
        print("phoenix: operator credential rejected", file=sys.stderr)
        return 4
    try:
        record = asyncio.run(_active_operator(configuration, token))
    except Exception:
        print("phoenix: operator permissions unavailable", file=sys.stderr)
        return 5
    if record is None:
        print("phoenix: operator credential rejected", file=sys.stderr)
        return 4

    missing = _task_permissions(configuration) - record.effective_permissions
    if missing:
        from phoenix_os.control_plane.task_runtime_bootstrap import _read_operator_confirmation

        listed = "".join(f"  {permission}\n" for permission in sorted(missing))
        sys.stderr.write(f"\nThis configuration needs permissions the operator lacks:\n{listed}")
        if not _read_operator_confirmation(
            f"Type {_GRANT_CONFIRMATION} to add exactly these permissions: ",
            _GRANT_CONFIRMATION,
        ):
            print("phoenix: nothing was added", file=sys.stderr)
            return 4
        try:
            asyncio.run(_grant_permissions(configuration, record, missing))
        except Exception:
            print("phoenix: operator permissions were not confirmed; run it again", file=sys.stderr)
            return 5

    print(
        json.dumps(
            {
                "operator": "updated" if missing else "unchanged",
                "username": record.username,
                "added_permissions": sorted(missing),
            },
            sort_keys=True,
        )
    )
    return 0


def _load_task_configuration(path: Path) -> OperatorConfiguration | None:
    try:
        configuration = load_operator_configuration(path)
    except OperatorConfigurationAbsentError:
        print("phoenix: configuration absent", file=sys.stderr)
        return None
    except OperatorConfigurationError as exception:
        print(f"phoenix: configuration invalid: {exception}", file=sys.stderr)
        return None

    if configuration.runtime is None:
        print("phoenix: durable state configuration required", file=sys.stderr)
        return None
    if not configuration.profiles:
        print("phoenix: task profile configuration required", file=sys.stderr)
        return None
    return configuration


def _state_file_exists(configuration: OperatorConfiguration) -> bool:
    runtime = configuration.runtime
    return runtime is not None and runtime.durable_state_path.is_file()


async def _active_operator(
    configuration: OperatorConfiguration,
    token: ControlPlaneOperatorToken,
) -> ControlPlaneOperatorRecord | None:
    runtime = configuration.runtime
    if runtime is None:
        raise ValueError("durable state configuration required")
    store = SQLiteStateStore(runtime.durable_state_path)
    try:
        record = await StateControlPlaneOperatorRegistry(store, capacity=1).get_by_token_digest(
            token.digest
        )
    finally:
        await store.close()
    return record if record is not None and record.status.authenticatable else None


async def _grant_permissions(
    configuration: OperatorConfiguration,
    record: ControlPlaneOperatorRecord,
    missing: frozenset[str],
) -> None:
    runtime = configuration.runtime
    if runtime is None:
        raise ValueError("durable state configuration required")
    updated = replace(
        record,
        additional_permissions=record.additional_permissions | missing,
        updated_at=max(datetime.now(UTC), record.updated_at),
        revision=record.revision + 1,
    )
    store = SQLiteStateStore(runtime.durable_state_path)
    registry = StateControlPlaneOperatorRegistry(store, capacity=1)
    try:
        # The expected revision refuses an operator that changed since the credential was checked.
        await registry.replace(updated, expected_revision=record.revision)
        if await registry.get(record.id) != updated:
            raise RuntimeError("operator permission verification failed")
    finally:
        await store.close()


async def _registry_is_empty(configuration: OperatorConfiguration) -> bool:
    runtime = configuration.runtime
    if runtime is None:
        raise ValueError("durable state configuration required")
    store = SQLiteStateStore(runtime.durable_state_path)
    registry = StateControlPlaneOperatorRegistry(store, capacity=1)
    try:
        return (await registry.snapshot()).operators == 0
    finally:
        await store.close()


async def _create_first_operator(
    configuration: OperatorConfiguration,
    token: ControlPlaneOperatorToken,
) -> tuple[bool, frozenset[str]]:
    runtime = configuration.runtime
    if runtime is None:
        raise ValueError("durable state configuration required")

    permissions = _task_permissions(configuration)
    store = SQLiteStateStore(runtime.durable_state_path)
    registry = StateControlPlaneOperatorRegistry(store, capacity=1)
    try:
        if (await registry.snapshot()).operators != 0:
            return False, permissions

        now = datetime.now(UTC)
        record = ControlPlaneOperatorRecord(
            id=uuid4(),
            username=_BOOTSTRAP_USERNAME,
            display_name=_BOOTSTRAP_DISPLAY_NAME,
            role=ControlPlaneOperatorRole.MAINTAINER,
            token_digest=token.digest,
            additional_permissions=permissions,
            created_at=now,
            updated_at=now,
        )
        await registry.add(record)

        persisted = await registry.get_by_username(_BOOTSTRAP_USERNAME)
        if (
            persisted is None
            or persisted.token_digest != token.digest
            or persisted.additional_permissions != permissions
        ):
            raise RuntimeError("operator bootstrap verification failed")
        return True, permissions
    finally:
        await store.close()


def _task_permissions(configuration: OperatorConfiguration) -> frozenset[str]:
    permissions = {
        AGENT_RUN_ACTION,
        AGENT_CANCEL_ACTION,
        AGENT_RESUME_ACTION,
        INFERENCE_MODEL_ACTION,
        TOOL_INVOKE_ACTION,
        WORKSPACE_LIST_ACTION,
        WORKSPACE_READ_ACTION,
    }
    if any(profile.allow_workspace_patch for profile in configuration.profiles):
        permissions.add(WORKSPACE_PATCH_ACTION)
    if any(profile.applications for profile in configuration.profiles):
        permissions.add(HOST_APPLICATION_LAUNCH_ACTION)
    if any(profile.closable_applications for profile in configuration.profiles):
        permissions.add(HOST_WINDOW_CLOSE_ACTION)
    return frozenset(permissions)
