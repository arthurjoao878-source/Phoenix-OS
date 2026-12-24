"""Content-free reasons why one stopped task cannot be resumed by the local operator."""

from __future__ import annotations

from enum import StrEnum

from phoenix_os.agent.errors import AgentStateConflictError


class TaskResumeRefusal(StrEnum):
    """One fixed reason per refusal; the value is the exact operator message."""

    DIFFERENT_TASK = "the text is not the exact task of this run"
    EXPIRED = "the time limit of this run is over"
    FINISHED = "this run has already ended"
    STILL_HELD = "this run is still in use; if it was stopped, try again in 30 seconds"
    UNKNOWN_RESULT = "a model or tool call was interrupted and its result is unknown"
    UNSUPPORTED = "this run stopped at a point that cannot be resumed"


class TaskResumeRefusedError(AgentStateConflictError):
    """Refuse one resume before any durable change, with a content-free reason."""

    def __init__(self, reason: TaskResumeRefusal) -> None:
        if not isinstance(reason, TaskResumeRefusal):
            raise TypeError("reason must be TaskResumeRefusal")
        super().__init__()
        self.reason = reason
