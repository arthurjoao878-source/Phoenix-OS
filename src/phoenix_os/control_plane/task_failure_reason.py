"""Content-free reasons why one task ended without completing, for the local operator."""

from __future__ import annotations

from enum import StrEnum

from phoenix_os.agent.contracts import AgentRunResult, AgentRunStatus
from phoenix_os.agent.errors import FAILURE_REASON_METADATA_KEY, AgentErrorCode


class TaskFailureReason(StrEnum):
    """One fixed sentence per reason; the value is the exact operator message."""

    CANCELLED = "it was cancelled"
    NOT_APPROVED = "the change was not approved, so nothing was changed"
    PATCH_FILE_NOT_READ = "the model proposed a change to a file it had not read in this task"
    PATCH_TARGET_CHANGED = "the file changed after the model read it, so the change was refused"
    TARGET_UNAVAILABLE = "the file is missing, protected, or not allowed"
    LAUNCH_NOT_APPROVED = "the program was not approved, so nothing was opened"
    LAUNCH_PERMISSION_MISSING = (
        "the operator may not open programs; run `phoenix operator permissions`"
    )
    LAUNCH_PROGRAM_NOT_READY = "the program is not ready; run `phoenix doctor`"
    LAUNCH_EXECUTOR_NOT_READY = "the executor is not ready; run `phoenix doctor`"
    LAUNCH_FILE_CHANGED = "the program file changed after the review, so it was not opened"
    LAUNCH_NOT_OPENED = "the program was not opened"
    LAUNCH_NOT_CONFIRMED = "Phoenix does not know whether the program opened; check the screen"
    CLOSE_NOT_APPROVED = "it was not approved, so no window was asked to close"
    CLOSE_PERMISSION_MISSING = (
        "the operator may not close windows; run `phoenix operator permissions`"
    )
    CLOSE_WINDOWS_UNREADABLE = "the open windows could not be read, so none was asked to close"
    CLOSE_NOT_ASKED = "no window was asked to close"
    CLOSE_NOT_CONFIRMED = "Phoenix does not know whether the window closed; check the screen"
    UNKNOWN_TOOL = "the model asked for a tool that does not exist"
    EMPTY_ANSWER = "the model gave an empty answer"
    INVALID_ANSWER = "the model gave an answer that Phoenix could not use"
    MODEL_UNREACHABLE = "the model provider did not answer; check that it is running"
    MODEL_TIMEOUT = "the model took too long to answer"
    MODEL_LIMIT = "the model request or answer was too large"
    TIME_LIMIT = "it ran out of time"
    RUN_LIMIT = "it reached the limit of model calls, tool calls, or size"
    NOT_AUTHORIZED = "it asked for something that is not allowed"
    TOOL_FAILED = "a tool failed or the proposed change was not valid"
    STATE_CONFLICT = "the task or its files changed while it was running"
    UNKNOWN = "Phoenix could not identify the reason"


_BY_REASON = {
    "patch_file_not_read": TaskFailureReason.PATCH_FILE_NOT_READ,
    "patch_target_changed": TaskFailureReason.PATCH_TARGET_CHANGED,
    "target_unavailable": TaskFailureReason.TARGET_UNAVAILABLE,
    "launch_not_approved": TaskFailureReason.LAUNCH_NOT_APPROVED,
    "launch_permission_missing": TaskFailureReason.LAUNCH_PERMISSION_MISSING,
    "launch_program_not_ready": TaskFailureReason.LAUNCH_PROGRAM_NOT_READY,
    "launch_executor_not_ready": TaskFailureReason.LAUNCH_EXECUTOR_NOT_READY,
    "launch_file_changed": TaskFailureReason.LAUNCH_FILE_CHANGED,
    "launch_not_opened": TaskFailureReason.LAUNCH_NOT_OPENED,
    "launch_not_confirmed": TaskFailureReason.LAUNCH_NOT_CONFIRMED,
    "close_not_approved": TaskFailureReason.CLOSE_NOT_APPROVED,
    "close_permission_missing": TaskFailureReason.CLOSE_PERMISSION_MISSING,
    "close_program_not_ready": TaskFailureReason.LAUNCH_PROGRAM_NOT_READY,
    "close_windows_unreadable": TaskFailureReason.CLOSE_WINDOWS_UNREADABLE,
    "close_executor_not_ready": TaskFailureReason.LAUNCH_EXECUTOR_NOT_READY,
    "close_not_asked": TaskFailureReason.CLOSE_NOT_ASKED,
    "close_not_confirmed": TaskFailureReason.CLOSE_NOT_CONFIRMED,
    "unknown_tool": TaskFailureReason.UNKNOWN_TOOL,
    "empty_answer": TaskFailureReason.EMPTY_ANSWER,
    "model_malformed_output": TaskFailureReason.INVALID_ANSWER,
    "model_provider_failed": TaskFailureReason.MODEL_UNREACHABLE,
    "model_timeout": TaskFailureReason.MODEL_TIMEOUT,
    "model_limit_exceeded": TaskFailureReason.MODEL_LIMIT,
}
_BY_CODE = {
    AgentErrorCode.CANCELLED.value: TaskFailureReason.CANCELLED,
    AgentErrorCode.APPROVAL_REJECTED.value: TaskFailureReason.NOT_APPROVED,
    AgentErrorCode.AUTHORIZATION_REJECTED.value: TaskFailureReason.NOT_AUTHORIZED,
    AgentErrorCode.TIMEOUT.value: TaskFailureReason.TIME_LIMIT,
    AgentErrorCode.LIMIT_EXCEEDED.value: TaskFailureReason.RUN_LIMIT,
    AgentErrorCode.TOOL_FAILED.value: TaskFailureReason.TOOL_FAILED,
    AgentErrorCode.TOOL_NOT_FOUND.value: TaskFailureReason.UNKNOWN_TOOL,
    AgentErrorCode.MALFORMED_PROPOSAL.value: TaskFailureReason.INVALID_ANSWER,
    AgentErrorCode.SCHEMA_INVALID.value: TaskFailureReason.INVALID_ANSWER,
    AgentErrorCode.STATE_CONFLICT.value: TaskFailureReason.STATE_CONFLICT,
}


def task_failure_reason(result: AgentRunResult) -> TaskFailureReason | None:
    """Return the fixed reason for one run result, or None when the run completed."""

    if not isinstance(result, AgentRunResult):
        raise TypeError("result must be AgentRunResult")
    if result.status is AgentRunStatus.COMPLETED:
        return None
    specific = _BY_REASON.get(result.metadata.get(FAILURE_REASON_METADATA_KEY, ""))
    if specific is not None:
        return specific
    return _BY_CODE.get(result.error_code or "", TaskFailureReason.UNKNOWN)
