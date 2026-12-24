"""Typed authenticated intent, still blocked before runtime authority.

The new HTTP field is optional; absence follows the original exact v1
contract. No real model, policy grant, operator database or terminal write.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import FrozenInstanceError, replace
from http import HTTPStatus
from types import SimpleNamespace
from typing import NoReturn, cast
from uuid import UUID

import pytest

from phoenix_os.control_plane.durable_session_access import ControlPlaneDurableSessionAuthentication
from phoenix_os.control_plane.operator_configuration import OperatorConfiguration
from phoenix_os.control_plane.task_http import (
    TASK_CONTROL_PLANE_BASE_PATH,
    ControlPlaneTaskHttpAdapter,
    ServerOwnedControlPlaneTaskHttpAdministration,
)
from phoenix_os.control_plane.task_request_mapping import (
    ServerOwnedTaskRequest,
    TaskRequestMappingError,
)
from phoenix_os.control_plane.task_runtime_bridge import (
    TaskRuntimeBridgeValidationError,
    TaskStatusSummary,
)
from phoenix_os.control_plane.task_runtime_composition import (
    ServerOwnedDurableIntegratedTaskRuntime,
)
from phoenix_os.integrated_agent.contracts import IntegratedTaskId
from test_control_plane_task_http import (
    _ORIGIN,
    _Administration,
    _authentication,
    _Csrf,
    _headers,
    _run_body,
)
from test_control_plane_task_request_mapping import (
    _RUN_ID,
    _TASK_ID,
    _configuration,
    _mapper,
)


def _map(path: str | None = None) -> ServerOwnedTaskRequest:
    return _mapper().map(
        _configuration(),
        profile_name="development",
        workspace_name="project",
        task_text="review the checkout",
        require_read=path,
    )


def test_01_legacy_mapper_output_has_no_intent() -> None:
    mapped = _map()
    assert mapped.required_read_intent is None


def test_02_explicit_path_is_bound_to_server_generated_ids() -> None:
    mapped = _map("src/approved.py")
    intent = mapped.required_read_intent
    assert intent is not None
    assert intent.task_id == _TASK_ID
    assert intent.task_digest == mapped.task.digest
    assert intent.run_id == _RUN_ID
    assert intent.workspace_name == "project"
    assert intent.logical_path == "src/approved.py"
    assert intent.path_sha256 == ("sha256:" + hashlib.sha256(b"src/approved.py").hexdigest())


def test_03_optin_does_not_change_original_run_request_or_task() -> None:
    legacy = _map()
    required = _map("src/approved.py")
    assert required.task == legacy.task
    assert required.run_request == legacy.run_request
    assert required.operator_profile == legacy.operator_profile
    assert required.workspace == legacy.workspace


@pytest.mark.parametrize(
    "path",
    [
        "../secrets.txt",
        "/src/approved.py",
        "src\\approved.py",
        "src/../tests/approved.py",
        "SRC/approved.py",
        "src-other/a.py",
        "private/a.py",
        "",
    ],
)
def test_04_invalid_or_unapproved_path_rejected_at_mapping(path: str) -> None:
    with pytest.raises(TaskRequestMappingError):
        _map(path)


@pytest.mark.parametrize("value", [123, False, [], {"logical_path": "src/a.py"}])
def test_05_nonstring_intent_refused(value: object) -> None:
    with pytest.raises(TaskRequestMappingError):
        _map(cast(str, value))


def test_06_intent_is_frozen_and_cannot_change_path() -> None:
    intent = _map("src/a.py").required_read_intent
    assert intent is not None
    with pytest.raises(FrozenInstanceError):
        field_name = "logical_path"
        setattr(intent, field_name, "src/b.py")


def test_07_tampering_with_bound_task_id_cannot_preserve_identity() -> None:
    intent = _map("src/a.py").required_read_intent
    assert intent is not None
    changed = replace(intent, task_id=IntegratedTaskId(UUID(int=683)))
    assert changed.task_id != _TASK_ID


def test_08_intent_does_not_disclose_full_path_in_repr() -> None:
    intent = _map("src/internal.py").required_read_intent
    assert intent is not None
    assert "src/internal.py" not in repr(intent)


class _RejectOptInAdministration(_Administration):
    def __init__(self) -> None:
        super().__init__()
        self.optin_received: str | None = None

    async def run(
        self,
        authentication: ControlPlaneDurableSessionAuthentication,
        *,
        profile_name: str,
        workspace_name: str,
        task_text: str,
        require_read: str | None = None,
    ) -> TaskStatusSummary:
        assert authentication.operator_id == _authentication().operator_id
        self.optin_received = require_read
        if require_read is not None:
            raise TaskRuntimeBridgeValidationError()
        return await super().run(
            authentication,
            profile_name=profile_name,
            workspace_name=workspace_name,
            task_text=task_text,
        )


async def _dispatch(
    body: bytes, *, headers: Mapping[str, tuple[str, ...]] | None = None
) -> tuple[HTTPStatus, Mapping[str, object], dict[str, str], _Csrf, _RejectOptInAdministration]:
    csrf = _Csrf()
    administration = _RejectOptInAdministration()
    adapter = ControlPlaneTaskHttpAdapter(
        administration=administration,
        boundary=csrf,
    )
    status, payload, response_headers = await adapter.dispatch(
        authentication=_authentication(),
        method="POST",
        path=TASK_CONTROL_PLANE_BASE_PATH,
        query={},
        headers=_headers() if headers is None else headers,
        body=body,
        server_origin=_ORIGIN,
    )
    return status, payload, response_headers, csrf, administration


@pytest.mark.asyncio
async def test_09_authenticated_optional_http_field_denied_before_admin() -> None:
    body = json.loads(_run_body())
    body["require_read"] = "src/a.py"
    status, payload, _, csrf, administration = await _dispatch(json.dumps(body).encode())
    assert status is HTTPStatus.BAD_REQUEST
    assert payload == {"error": "invalid_task_request"}
    assert csrf.calls == 1
    assert administration.optin_received is None
    assert administration.calls == []


@pytest.mark.asyncio
async def test_10_legacy_http_without_field_unchanged() -> None:
    status, payload, _, csrf, administration = await _dispatch(_run_body())
    assert status is HTTPStatus.CREATED
    assert payload["run_id"]
    assert csrf.calls == 1
    assert administration.optin_received is None
    assert len(administration.calls) == 1


@pytest.mark.asyncio
async def test_11_http_optin_requires_csrf_before_administration() -> None:
    body = json.loads(_run_body())
    body["require_read"] = "src/a.py"
    headers = _headers()
    headers["x-phoenix-csrf"] = ("invalid",)
    status, payload, _, csrf, administration = await _dispatch(
        json.dumps(body).encode(),
        headers=headers,
    )
    assert status is HTTPStatus.FORBIDDEN
    assert payload == {"error": "request_rejected"}
    assert csrf.calls == 1
    assert administration.optin_received is None
    assert administration.calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize("value", [None, False, 123, "", " src/a.py "])
async def test_12_http_optional_field_must_be_canonical_nonblank_string(value: object) -> None:
    body = json.loads(_run_body())
    body["require_read"] = value
    status, payload, _, csrf, administration = await _dispatch(json.dumps(body).encode())
    assert status is HTTPStatus.BAD_REQUEST
    assert payload == {"error": "invalid_task_request"}
    assert csrf.calls == 1
    assert administration.optin_received is None


@pytest.mark.asyncio
async def test_13_unexpected_http_field_still_refused() -> None:
    body = json.loads(_run_body())
    body["require_read"] = "src/a.py"
    body["run_id"] = str(_RUN_ID)
    status, payload, _, _, administration = await _dispatch(json.dumps(body).encode())
    assert status is HTTPStatus.BAD_REQUEST
    assert payload == {"error": "invalid_task_request"}
    assert administration.optin_received is None


@pytest.mark.asyncio
async def test_14_server_administration_blocks_after_identity_mapping_before_authority(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from phoenix_os.control_plane.task_http import (
        ServerOwnedControlPlaneTaskHttpAdministration as Admin,
    )

    attempts: list[str] = []
    admin = object.__new__(Admin)
    mapper = _mapper()

    def prohibited_derive(_mapped: ServerOwnedTaskRequest) -> NoReturn:
        raise AssertionError("must not derive policy targets for unfulfilled obligation")

    admin._owner = cast(
        ServerOwnedDurableIntegratedTaskRuntime,
        SimpleNamespace(
            request_mapper=mapper,
            derive_policy_targets=prohibited_derive,
        ),
    )

    def authority(_self: Admin, auth: ControlPlaneDurableSessionAuthentication) -> object:
        attempts.append("authenticate")
        assert auth.operator_id == _authentication().operator_id
        return object()

    def configuration(_self: Admin) -> tuple[OperatorConfiguration, object]:
        attempts.append("configuration")
        return _configuration(), object()

    monkeypatch.setattr(Admin, "_authority", authority)
    monkeypatch.setattr(Admin, "_configuration", configuration)
    with pytest.raises(TaskRuntimeBridgeValidationError):
        await admin.run(
            _authentication(),
            profile_name="development",
            workspace_name="project",
            task_text="review",
            require_read="src/a.py",
        )
    assert attempts == ["authenticate", "configuration"]


@pytest.mark.asyncio
async def test_15_administration_invalid_path_does_not_grant_execution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    Admin = ServerOwnedControlPlaneTaskHttpAdministration
    admin = object.__new__(Admin)
    admin._owner = cast(
        ServerOwnedDurableIntegratedTaskRuntime,
        SimpleNamespace(
            request_mapper=_mapper(),
            derive_policy_targets=lambda _mapped: (_ for _ in ()).throw(
                AssertionError("must not derive")
            ),
        ),
    )
    monkeypatch.setattr(Admin, "_authority", lambda _self, _auth: object())
    monkeypatch.setattr(Admin, "_configuration", lambda _self: (_configuration(), object()))
    with pytest.raises(TaskRequestMappingError):
        await admin.run(
            _authentication(),
            profile_name="development",
            workspace_name="project",
            task_text="task",
            require_read="private/secret",
        )
