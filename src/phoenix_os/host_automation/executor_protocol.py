"""Messages between Phoenix and one governed external executor.

Every message is one strict JSON object. ``open`` carries the session key, and every later message
is signed with it. The signature binds a message to this session. It does not prove that the other
side is honest: that trust comes from the digest that the operator pinned.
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
from phoenix_os.host_automation.windows_effects import WindowsApplicationProfile

EXECUTOR_PROTOCOL = "phoenix.governed-executor.v1"
MAX_EXECUTOR_CATALOGUE = 16
MAX_EXECUTOR_MESSAGE_BYTES = 262_144
MAX_EXECUTOR_ANSWER_BYTES = 4_096

_KEY_BYTES = 32
_SIGNATURE_DOMAIN = b"phoenix.governed-executor.message.v1\0"
_CATALOGUE_DOMAIN = b"phoenix.governed-executor.catalogue.v1\0"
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


class ExecutorConversation:
    """Write and check the messages of one session, in the only order that is allowed."""

    def __init__(self, catalogue: tuple[WindowsApplicationProfile, ...]) -> None:
        names = {str(profile.application_id) for profile in catalogue}
        if not 1 <= len(catalogue) <= MAX_EXECUTOR_CATALOGUE or len(names) != len(catalogue):
            raise ValueError("executor catalogue must list each application once")
        if any(profile.working_directory is None for profile in catalogue):
            raise ValueError("executor catalogue needs a working directory")
        self._catalogue: list[dict[str, object]] = [
            {
                "application": str(profile.application_id),
                "executable": profile.executable,
                "working_directory": profile.working_directory,
            }
            for profile in sorted(catalogue, key=lambda item: item.application_id)
        ]
        self._names = names
        self._key = secrets.token_bytes(_KEY_BYTES)
        self._session = str(uuid4())
        self._order_number = 0

    def __repr__(self) -> str:
        return "ExecutorConversation(<redacted>)"

    def open(self) -> bytes:
        return _encode(
            {
                "type": "open",
                "protocol": EXECUTOR_PROTOCOL,
                "session": self._session,
                "key": self._key.hex(),
                "catalogue": self._catalogue,
            }
        )

    def ready(self, data: bytes) -> bool:
        """Check the answer to ``open`` and return whether governed mode is on."""

        message = self._verified(data, "ready", {"protocol", "catalogue_sha256", "governed"})
        expected = hashlib.sha256(_CATALOGUE_DOMAIN + _canonical(self._catalogue)).hexdigest()
        governed = message["governed"]
        if (
            message["protocol"] != EXECUTOR_PROTOCOL
            or message["catalogue_sha256"] != expected
            or not isinstance(governed, bool)
        ):
            raise ExecutorProtocolError()
        return governed

    def order(self, application_id: HostApplicationId, sha256: str, *, expires_at_ms: int) -> bytes:
        if str(application_id) not in self._names:
            raise ValueError("application is not in the executor catalogue")
        if _SHA256.fullmatch(sha256) is None:
            raise ValueError("application digest must be a SHA-256 value")
        self._order_number += 1
        return self._signed(
            {
                "type": "order",
                "session": self._session,
                "number": self._order_number,
                "action": "launch",
                "application": str(application_id),
                "sha256": sha256,
                "expires_at_ms": expires_at_ms,
            }
        )

    def result(self, data: bytes) -> LaunchAnswer:
        """Check the answer to the last order."""

        message = self._verified(data, "result", {"number", "outcome", "process", "reason"})
        number = message["number"]
        if type(number) is not int or number != self._order_number:
            raise ExecutorProtocolError()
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

    def close(self) -> bytes:
        return self._signed({"type": "close", "session": self._session})

    def _signed(self, message: dict[str, object]) -> bytes:
        return _encode({"message": message, "signature": self._signature(message)})

    def _signature(self, message: object) -> str:
        return hmac.new(self._key, _SIGNATURE_DOMAIN + _canonical(message), "sha256").hexdigest()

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
