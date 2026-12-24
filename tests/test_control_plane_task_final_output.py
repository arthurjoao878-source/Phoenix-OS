"""Resumed answers reach only an explicit local sink, and only once durably completed."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, cast
from uuid import UUID

import pytest

import phoenix_os.control_plane.task_http as task_http
from phoenix_os.agent.contracts import AgentRunId, AgentRunResult, AgentRunStatus
from phoenix_os.control_plane.task_resume_context_resupply import TaskResumeContextResupply

_RUN_ID = "11111111-1111-1111-1111-111111111111"
_OTHER_ID = "22222222-2222-2222-2222-222222222222"
_COMPLETED = AgentRunResult(AgentRunId(UUID(_RUN_ID)), AgentRunStatus.COMPLETED, 1, 0, "Pronto.")
_FAILED = AgentRunResult(
    AgentRunId(UUID(_RUN_ID)), AgentRunStatus.FAILED, 1, 0, error_code="agent_failed"
)


async def _resume(
    monkeypatch: pytest.MonkeyPatch,
    result: AgentRunResult,
    *,
    run_state: str = "completed",
    run_id: str = _RUN_ID,
    with_sink: bool = True,
) -> tuple[object, object, list[str]]:
    """Run the real resume method with its already-tested collaborators replaced."""

    shown: list[str] = []
    summary = SimpleNamespace(run_state=run_state, run_id=run_id)
    limits = object()

    async def close() -> None:
        return None

    async def open_binding(*_: object) -> object:
        return SimpleNamespace(context=object(), close=close)

    async def checkpoint(*_: object) -> object:
        return object()

    async def execute(**_: object) -> AgentRunResult:
        return result

    for name in (
        "ServerOwnedTaskRequest",
        "compose_server_owned_task_resume_live_probes",
        "compose_server_owned_durable_integrated_task_resume_support",
    ):
        monkeypatch.setattr(task_http, name, lambda *_, **__: object())
    monkeypatch.setattr(task_http, "replace", lambda value, **_: value)
    monkeypatch.setattr(task_http, "execute_same_lease_durable_task_resume", execute)

    administration: Any = object.__new__(task_http.ServerOwnedControlPlaneTaskHttpAdministration)
    administration._owner = SimpleNamespace(
        request_mapper=SimpleNamespace(service_configuration=SimpleNamespace(limits=limits)),
        derive_policy_targets=lambda _: object(),
    )
    administration._lease_owner_id = "owner"
    administration._authority_freshness = None
    administration._clock = task_http._utc_now
    administration._final_output_sink = shown.append if with_sink else None
    administration._failure_reason_sink = None
    administration._authority = lambda _: object()
    administration._configuration = lambda: (
        SimpleNamespace(model=lambda _: object(), workspace=lambda _: object()),
        SimpleNamespace(model_name="dev", workspace_name="project"),
    )
    administration._open_binding = open_binding
    administration._current_checkpoint = checkpoint
    administration._project = lambda _: summary

    resupply: Any = object.__new__(TaskResumeContextResupply)
    for field, value in {
        "request": SimpleNamespace(run_id=AgentRunId(UUID(_RUN_ID)), limits=limits),
        "task": object(),
        "provenance": object(),
        "budget_usage": object(),
        "plan": None,
    }.items():
        object.__setattr__(resupply, field, value)
    returned = await administration.resume(
        cast(Any, object()), run_id=_RUN_ID, context_resupply=resupply
    )
    return returned, summary, shown


@pytest.mark.asyncio
async def test_completed_resume_shows_its_answer_once(monkeypatch: pytest.MonkeyPatch) -> None:
    returned, summary, shown = await _resume(monkeypatch, _COMPLETED)
    assert returned is summary
    assert shown == ["Pronto."]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("result", "run_state", "run_id"),
    [
        (_FAILED, "failed", _RUN_ID),
        (_COMPLETED, "running", _RUN_ID),
        (_COMPLETED, "completed", _OTHER_ID),
    ],
)
async def test_unconfirmed_resume_shows_nothing(
    monkeypatch: pytest.MonkeyPatch, result: AgentRunResult, run_state: str, run_id: str
) -> None:
    _, _, shown = await _resume(monkeypatch, result, run_state=run_state, run_id=run_id)
    assert shown == []


@pytest.mark.asyncio
async def test_resume_without_a_sink_returns_only_the_summary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    returned, summary, shown = await _resume(monkeypatch, _COMPLETED, with_sink=False)
    assert returned is summary
    assert shown == []
