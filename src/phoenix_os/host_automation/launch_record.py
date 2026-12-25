"""The name of a program in the durable record of its launch.

When Phoenix stops after a launch started, nobody saw the result. The record has to say which
program may be open, so the name is written before the order, together with the call it belongs to.
"""

from __future__ import annotations

from collections.abc import Mapping

from phoenix_os.agent.contracts import ToolInvocationRequest
from phoenix_os.agent.durable_contracts import CheckpointEnvelope, ExecutionAttemptStatus
from phoenix_os.host_automation.agent_control_tools import HOST_APPLICATION_LAUNCH_TOOL_ID

_APPLICATION = "rfc0040.launch.application"
_CALL = "rfc0040.launch.call_id"


def launch_record(invocation: ToolInvocationRequest) -> Mapping[str, str]:
    """Return what a checkpoint keeps about one launch, and nothing about any other tool."""

    if invocation.tool_id != HOST_APPLICATION_LAUNCH_TOOL_ID:
        return {}
    return {
        _APPLICATION: str(invocation.arguments["application_id"]),
        _CALL: str(invocation.call_id),
    }


def unconfirmed_launch(checkpoint: CheckpointEnvelope) -> str | None:
    """Name the program of a launch that started and has no known result.

    This is derived only from durable evidence. It never looks for a process.
    """

    attempt, metadata = checkpoint.metadata.active_attempt, checkpoint.metadata.metadata
    if (
        attempt is None
        or attempt.status
        not in {ExecutionAttemptStatus.STARTED, ExecutionAttemptStatus.INDETERMINATE}
        or metadata.get(_CALL) != str(attempt.tool_call_id)
    ):
        return None
    return metadata.get(_APPLICATION)
