"""The name of a program in the durable record of its launch, or of a request to close a window.

When Phoenix stops after one of them started, nobody saw the result. The record has to say which
program to look for, so the name is written before the order, together with the call it belongs to.
"""

from __future__ import annotations

from collections.abc import Mapping

from phoenix_os.agent.contracts import ToolId, ToolInvocationRequest
from phoenix_os.agent.durable_contracts import CheckpointEnvelope, ExecutionAttemptStatus
from phoenix_os.host_automation.agent_control_tools import HOST_APPLICATION_LAUNCH_TOOL_ID
from phoenix_os.host_automation.authorization import HOST_WINDOW_CLOSE_ACTION

_LAUNCH = "rfc0040.launch"
_CLOSE = "rfc0041.close"
_RECORDED = {HOST_APPLICATION_LAUNCH_TOOL_ID: _LAUNCH, ToolId(HOST_WINDOW_CLOSE_ACTION): _CLOSE}


def launch_record(invocation: ToolInvocationRequest) -> Mapping[str, str]:
    """Return what a checkpoint keeps about one governed call, and nothing about any other tool."""

    kind = _RECORDED.get(invocation.tool_id)
    if kind is None:
        return {}
    return {
        f"{kind}.application": str(invocation.arguments["application_id"]),
        f"{kind}.call_id": str(invocation.call_id),
    }


def unconfirmed_launch(checkpoint: CheckpointEnvelope) -> str | None:
    """Name the program of a launch that started and has no known result.

    This is derived only from durable evidence. It never looks for a process.
    """

    return _unconfirmed(checkpoint, _LAUNCH)


def unconfirmed_close(checkpoint: CheckpointEnvelope) -> str | None:
    """Name the program of a close request that started and has no known result.

    It never looks for a window: after a stop, no window is known to be the same one.
    """

    return _unconfirmed(checkpoint, _CLOSE)


def _unconfirmed(checkpoint: CheckpointEnvelope, kind: str) -> str | None:
    attempt, metadata = checkpoint.metadata.active_attempt, checkpoint.metadata.metadata
    if (
        attempt is None
        or attempt.status
        not in {ExecutionAttemptStatus.STARTED, ExecutionAttemptStatus.INDETERMINATE}
        or metadata.get(f"{kind}.call_id") != str(attempt.tool_call_id)
    ):
        return None
    return metadata.get(f"{kind}.application")
