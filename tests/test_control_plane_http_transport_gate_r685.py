"""Transport must deny required-read even with a permissive admin."""

from __future__ import annotations

import json
from collections.abc import Mapping
from http import HTTPStatus

import pytest

from phoenix_os.control_plane.durable_session_access import ControlPlaneDurableSessionAuthentication
from phoenix_os.control_plane.task_http import (
    TASK_CONTROL_PLANE_BASE_PATH,
    ControlPlaneTaskHttpAdapter,
)
from phoenix_os.control_plane.task_runtime_bridge import TaskStatusSummary
from test_control_plane_task_http import (
    _ORIGIN,
    _Administration,
    _authentication,
    _Csrf,
    _headers,
    _run_body,
)


class _WouldAcceptOptIn(_Administration):
    def __init__(self) -> None:
        super().__init__()
        self.optin_calls = 0

    async def run(
        self,
        authentication: ControlPlaneDurableSessionAuthentication,
        *,
        profile_name: str,
        workspace_name: str,
        task_text: str,
        require_read: str | None = None,
    ) -> TaskStatusSummary:
        if require_read is not None:
            self.optin_calls += 1
        return await super().run(
            authentication,
            profile_name=profile_name,
            workspace_name=workspace_name,
            task_text=task_text,
        )


async def request(
    body: object, *, valid_csrf: bool = True
) -> tuple[HTTPStatus, Mapping[str, object], dict[str, str], _WouldAcceptOptIn, _Csrf]:
    admin = _WouldAcceptOptIn()
    csrf = _Csrf()
    headers = _headers()
    if not valid_csrf:
        headers["x-phoenix-csrf"] = ("bad",)
    adapter = ControlPlaneTaskHttpAdapter(
        administration=admin,
        boundary=csrf,
    )
    status, payload, response_headers = await adapter.dispatch(
        authentication=_authentication(),
        method="POST",
        path=TASK_CONTROL_PLANE_BASE_PATH,
        query={},
        headers=headers,
        body=json.dumps(body).encode(),
        server_origin=_ORIGIN,
    )
    return status, payload, response_headers, admin, csrf


@pytest.mark.asyncio
async def test_01_optin_rejected_even_when_admin_would_accept() -> None:
    body = json.loads(_run_body())
    body["require_read"] = "src/approved.py"
    status, payload, headers, admin, csrf = await request(body)
    assert status is HTTPStatus.BAD_REQUEST
    assert payload == {"error": "invalid_task_request"}
    assert headers["Cache-Control"] == "no-store"
    assert csrf.calls == 1
    assert admin.optin_calls == 0
    assert admin.calls == []


@pytest.mark.asyncio
async def test_02_legacy_body_still_reaches_administration() -> None:
    status, payload, _, admin, csrf = await request(json.loads(_run_body()))
    assert status is HTTPStatus.CREATED
    assert "run_id" in payload
    assert csrf.calls == 1
    assert admin.optin_calls == 0
    assert len(admin.calls) == 1


@pytest.mark.asyncio
async def test_03_invalid_csrf_blocks_before_admin() -> None:
    body = json.loads(_run_body())
    body["require_read"] = "src/approved.py"
    status, payload, _, admin, csrf = await request(body, valid_csrf=False)
    assert status is HTTPStatus.FORBIDDEN
    assert payload == {"error": "request_rejected"}
    assert csrf.calls == 1
    assert admin.calls == []


@pytest.mark.asyncio
async def test_04_unknown_extra_fields_still_denied() -> None:
    body = json.loads(_run_body())
    body["require_read"] = "src/approved.py"
    body["run_id"] = "untrusted"
    status, payload, _, admin, _ = await request(body)
    assert status is HTTPStatus.BAD_REQUEST
    assert payload == {"error": "invalid_task_request"}
    assert admin.calls == []


@pytest.mark.asyncio
async def test_05_required_read_missing_or_null_still_denied() -> None:
    for value in ("", None):
        body = json.loads(_run_body())
        body["require_read"] = value
        status, payload, _, admin, _ = await request(body)
        assert status is HTTPStatus.BAD_REQUEST
        assert payload == {"error": "invalid_task_request"}
        assert admin.calls == []
