"""Messages between Phoenix and one governed external executor.

Every message is one strict JSON object. ``open`` carries the session key, and every later message
is signed with it. The signature binds a message to this session. It does not prove that the other
side is honest: that trust comes from the digest that the operator pinned.

Version 2 exists only for a session that may close windows. Every other session speaks version 1,
byte for byte as before, so an executor that only opens programs keeps working.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
from dataclasses import dataclass
from enum import StrEnum
from typing import NoReturn
from uuid import uuid4

from phoenix_os.host_automation.contracts import HostApplicationId
from phoenix_os.host_automation.window_view import WindowTarget
from phoenix_os.host_automation.windows_effects import WindowsApplicationProfile

EXECUTOR_PROTOCOL = "phoenix.governed-executor.v1"
EXECUTOR_CLOSING_PROTOCOL = "phoenix.governed-executor.v2"
MAX_EXECUTOR_CATALOGUE = 16
MAX_EXECUTOR_MESSAGE_BYTES = 262_144
MAX_EXECUTOR_ANSWER_BYTES = 4_096

_KEY_BYTES = 32
# Each version signs with names of its own, so a message of one is never valid in the other.
_DOMAINS = {
    EXECUTOR_PROTOCOL: (
        b"phoenix.governed-executor.message.v1\0",
        b"phoenix.governed-executor.catalogue.v1\0",
    ),
    EXECUTOR_CLOSING_PROTOCOL: (
        b"phoenix.governed-executor.message.v2\0",
        b"phoenix.governed-executor.catalogue.v2\0",
    ),
}
_LAUNCH = "launch"
_CLOSE_WINDOW = "close_window"
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_MAX_PROCESS_NUMBER = 2**32 - 1
_MAX_CREATION_TIME = 2**63 - 1


class ExecutorProtocolError(ValueError):
    """The executor sent something else. The content is never repeated."""

    def __init__(self) -> None:
        super().__init__("executor message is invalid")


class LaunchOutcome(StrEnum):
    CREATED = "created"
    NOT_CREATED = "not_created"
    UNKNOWN = "unknown"


class LaunchRefusal(StrEnum):
    """Closed list of reasons for an executor that created nothing."""

    ORDER_REFUSED = "order_refused"
    FILE_CHANGED = "file_changed"
    FILE_UNAVAILABLE = "file_unavailable"
    START_FAILED = "start_failed"
    ELEVATED = "elevated"


@dataclass(frozen=True, slots=True, repr=False)
class CreatedProcess:
    """Native identity of the created process. It stays inside the adapter."""

    number: int
    creation_time: int


@dataclass(frozen=True, slots=True)
class LaunchAnswer:
    outcome: LaunchOutcome
    process: CreatedProcess | None = None
    refusal: LaunchRefusal | None = None


class CloseOutcome(StrEnum):
    """What the executor did. None of these says that the window closed."""

    REQUESTED = "requested"
    NOT_REQUESTED = "not_requested"
    UNKNOWN = "unknown"


class CloseRefusal(StrEnum):
    """Closed list of reasons for an executor that asked nothing."""

    ORDER_REFUSED = "order_refused"
    WINDOW_CHANGED = "window_changed"
    WINDOW_PROTECTED = "window_protected"
    WINDOW_NOT_RESPONDING = "window_not_responding"
    QUESTION_OPEN = "question_open"
    WINDOWS_REFUSED = "windows_refused"


@dataclass(frozen=True, slots=True)
class CloseAnswer:
    outcome: CloseOutcome
    refusal: CloseRefusal | None = None


class ExecutorConversation:
    """Write and check the messages of one session, in the only order that is allowed."""

    def __init__(
        self,
        opens: tuple[WindowsApplicationProfile, ...],
        closes: tuple[WindowsApplicationProfile, ...] = (),
    ) -> None:
        self._opens = {profile.application_id: profile for profile in opens}
        self._closes = {profile.application_id: profile for profile in closes}
        catalogue = self._opens | self._closes
        if (
            not 1 <= len(catalogue) <= MAX_EXECUTOR_CATALOGUE
            or len(self._opens) != len(opens)
            or len(self._closes) != len(closes)
            or any(catalogue[name] != profile for name, profile in self._opens.items())
        ):
            raise ValueError("executor catalogue must list each application once")
        if any(profile.working_directory is None for profile in catalogue.values()):
            raise ValueError("executor catalogue needs a working directory")
        self._catalogue: list[dict[str, object]] = [
            {
                "application": str(name),
                "executable": profile.executable,
                "working_directory": profile.working_directory,
                **({"actions": self._actions(name)} if closes else {}),
            }
            for name, profile in sorted(catalogue.items())
        ]
        self._protocol = EXECUTOR_CLOSING_PROTOCOL if closes else EXECUTOR_PROTOCOL
        self._message_domain, self._catalogue_domain = _DOMAINS[self._protocol]
        self._key = secrets.token_bytes(_KEY_BYTES)
        self._session = str(uuid4())
        self._order_number = 0

    def __repr__(self) -> str:
        return "ExecutorConversation(<redacted>)"

    def _actions(self, application_id: HostApplicationId) -> list[str]:
        listed = ((_CLOSE_WINDOW, self._closes), (_LAUNCH, self._opens))
        return [action for action, applications in listed if application_id in applications]

    def open(self) -> bytes:
        return _encode(
            {
                "type": "open",
                "protocol": self._protocol,
                "session": self._session,
                "key": self._key.hex(),
                "catalogue": self._catalogue,
            }
        )

    def ready(self, data: bytes) -> bool:
        """Check the answer to ``open`` and return whether governed mode is on."""

        message = self._verified(data, "ready", {"protocol", "catalogue_sha256", "governed"})
        expected = hashlib.sha256(self._catalogue_domain + _canonical(self._catalogue)).hexdigest()
        governed = message["governed"]
        if (
            message["protocol"] != self._protocol
            or message["catalogue_sha256"] != expected
            or not isinstance(governed, bool)
        ):
            raise ExecutorProtocolError()
        return governed

    def order(self, application_id: HostApplicationId, sha256: str, *, expires_at_ms: int) -> bytes:
        if application_id not in self._opens:
            raise ValueError("application is not in the executor catalogue")
        if _SHA256.fullmatch(sha256) is None:
            raise ValueError("application digest must be a SHA-256 value")
        return self._order(_LAUNCH, application_id, {"sha256": sha256}, expires_at_ms)

    def close_order(
        self, application_id: HostApplicationId, target: WindowTarget, *, expires_at_ms: int
    ) -> bytes:
        """Order one close command for one exact window. No text of the program is included."""

        if application_id not in self._closes:
            raise ValueError("application may not be closed in this session")
        window = {
            "number": target.number,
            "thread": target.thread,
            "process": target.process,
            "creation_time": target.creation_time,
            "class_sha256": target.class_sha256,
            "title_sha256": target.title_sha256,
        }
        return self._order(_CLOSE_WINDOW, application_id, {"window": window}, expires_at_ms)

    def _order(
        self,
        action: str,
        application_id: HostApplicationId,
        details: dict[str, object],
        expires_at_ms: int,
    ) -> bytes:
        self._order_number += 1
        return self._signed(
            {
                "type": "order",
                "session": self._session,
                "number": self._order_number,
                "action": action,
                "application": str(application_id),
                "expires_at_ms": expires_at_ms,
                **details,
            }
        )

    def result(self, data: bytes) -> LaunchAnswer:
        """Check the answer to the last order, which was to open a program."""

        message = self._result(data)
        process, reason = message["process"], message["reason"]
        match message["outcome"]:
            case LaunchOutcome.CREATED if reason is None:
                return LaunchAnswer(LaunchOutcome.CREATED, process=_created_process(process))
            case LaunchOutcome.NOT_CREATED if process is None and isinstance(reason, str):
                try:
                    refusal = LaunchRefusal(reason)
                except ValueError:
                    raise ExecutorProtocolError() from None
                return LaunchAnswer(LaunchOutcome.NOT_CREATED, refusal=refusal)
            case LaunchOutcome.UNKNOWN if process is None and reason is None:
                return LaunchAnswer(LaunchOutcome.UNKNOWN)
        raise ExecutorProtocolError()

    def close_result(self, data: bytes) -> CloseAnswer:
        """Check the answer to the last order, which was to ask a window to close."""

        message = self._result(data)
        outcome, reason = message["outcome"], message["reason"]
        if message["process"] is None and reason is None:
            if outcome in (CloseOutcome.REQUESTED, CloseOutcome.UNKNOWN):
                return CloseAnswer(CloseOutcome(str(outcome)))
        elif message["process"] is None and outcome == CloseOutcome.NOT_REQUESTED:
            for refusal in CloseRefusal:
                if reason == refusal:
                    return CloseAnswer(CloseOutcome.NOT_REQUESTED, refusal)
        raise ExecutorProtocolError()

    def _result(self, data: bytes) -> dict[str, object]:
        message = self._verified(data, "result", {"number", "outcome", "process", "reason"})
        number = message["number"]
        if type(number) is not int or number != self._order_number:
            raise ExecutorProtocolError()
        return message

    def close(self) -> bytes:
        return self._signed({"type": "close", "session": self._session})

    def _signed(self, message: dict[str, object]) -> bytes:
        return _encode({"message": message, "signature": self._signature(message)})

    def _signature(self, message: object) -> str:
        return hmac.new(self._key, self._message_domain + _canonical(message), "sha256").hexdigest()

    def _verified(self, data: bytes, kind: str, fields: set[str]) -> dict[str, object]:
        envelope = _strict_object(_decode(data), {"message", "signature"})
        signature = envelope["signature"]
        if not isinstance(signature, str) or _SHA256.fullmatch(signature) is None:
            raise ExecutorProtocolError()
        if not hmac.compare_digest(signature, self._signature(envelope["message"])):
            raise ExecutorProtocolError()
        message = _strict_object(envelope["message"], {"type", "session", *fields})
        if message["type"] != kind or message["session"] != self._session:
            raise ExecutorProtocolError()
        return message


def _created_process(value: object) -> CreatedProcess:
    process = _strict_object(value, {"number", "creation_time"})
    number, creation_time = process["number"], process["creation_time"]
    if type(number) is not int or type(creation_time) is not int:
        raise ExecutorProtocolError()
    if not 1 <= number <= _MAX_PROCESS_NUMBER or not 1 <= creation_time <= _MAX_CREATION_TIME:
        raise ExecutorProtocolError()
    return CreatedProcess(number, creation_time)


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _encode(value: dict[str, object]) -> bytes:
    data = _canonical(value)
    if len(data) > MAX_EXECUTOR_MESSAGE_BYTES:
        raise ValueError("executor message exceeds the supported size")
    return len(data).to_bytes(4, "big") + data


def _decode(data: bytes) -> object:
    try:
        value: object = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_float=_refuse_number,
            parse_constant=_refuse_number,
        )
    except (ValueError, RecursionError):
        raise ExecutorProtocolError() from None
    return value


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ExecutorProtocolError()
    return result


def _refuse_number(_value: str) -> NoReturn:
    raise ExecutorProtocolError()


def _strict_object(value: object, fields: set[str]) -> dict[str, object]:
    if not isinstance(value, dict) or value.keys() != fields:
        raise ExecutorProtocolError()
    return value
