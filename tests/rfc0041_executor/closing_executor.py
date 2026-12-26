"""A small executor written only for the tests. It opens no program and touches no real window.

It speaks both versions of the protocol with the standard library and none of the Phoenix code. Its
windows are the ones that a test wrote to ``desktop.json``, in the folder above. ``behavior.txt``,
beside this file, makes it misbehave, and what it accepted goes to ``effects.txt``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
BEHAVIOR = (HERE / "behavior.txt").read_text() if (HERE / "behavior.txt").exists() else ""
REASONS = {
    "protected": "window_protected",
    "not_responding": "window_not_responding",
    "question_open": "question_open",
}


def note(text: str) -> None:
    with (HERE.parent / "effects.txt").open("a", encoding="utf-8") as stream:
        stream.write(text + "\n")


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def receive() -> dict[str, Any] | None:
    header = sys.stdin.buffer.read(4)
    if len(header) < 4:
        return None
    message: dict[str, Any] = json.loads(sys.stdin.buffer.read(int.from_bytes(header, "big")))
    return message


def send(value: object) -> None:
    data = json.dumps(value).encode()
    sys.stdout.buffer.write(len(data).to_bytes(4, "big") + data)
    sys.stdout.buffer.flush()


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-16-le", "surrogatepass")).hexdigest()


class Session:
    def __init__(self, opened: dict[str, Any]) -> None:
        self.version = opened["protocol"].rpartition(".")[2]
        self.key = bytes.fromhex(opened["key"])
        self.id = opened["session"]
        self.catalogue = {item["application"]: item for item in opened["catalogue"]}
        self.used: set[int] = set()

    def digest(self, kind: str, value: object) -> bytes:
        return f"phoenix.governed-executor.{kind}.{self.version}\0".encode() + canonical(value)

    def sign(self, message: object) -> str:
        return hmac.new(self.key, self.digest("message", message), hashlib.sha256).hexdigest()

    def answer(self, message: dict[str, Any], stage: str) -> None:
        """Send one signed answer, or misbehave as the test asked for this stage."""

        wanted = BEHAVIOR.removeprefix(stage + ":") if BEHAVIOR.startswith(stage + ":") else ""
        if wanted.startswith("set "):
            message |= json.loads(wanted[4:])
        if wanted == "hang":
            time.sleep(600)
        if wanted == "exit":
            os._exit(3)
        if wanted.startswith("wait "):
            time.sleep(float(wanted[5:]))
        if wanted == "other-version":
            self.version = "v1" if self.version == "v2" else "v2"
        send({"message": message, "signature": self.sign(message)})

    def valid(self, message: dict[str, Any], action: str) -> bool:
        application = self.catalogue.get(message["application"], {})
        return (
            message["session"] == self.id
            and action in application.get("actions", ["launch"])
            and message["number"] not in self.used
            and message["expires_at_ms"] > time.time() * 1_000
        )

    def close_window(self, message: dict[str, Any]) -> str | None:
        """Ask one pretended window to close, or return why it was not asked."""

        if BEHAVIOR.startswith("refuse:"):
            return BEHAVIOR[7:]
        if not self.valid(message, "close_window"):
            return "order_refused"
        self.used.add(message["number"])
        asked, program = message["window"], self.catalogue[message["application"]]["executable"]
        desktop = json.loads((HERE.parent / "desktop.json").read_text(encoding="utf-8"))
        window = next((item for item in desktop if item["number"] == asked["number"]), None)
        if (
            window is None
            or window["program"].casefold() != program.casefold()
            or any(window[key] != asked[key] for key in ("thread", "process", "creation_time"))
            or sha256(window["kind"]) != asked["class_sha256"]
            or sha256(window["title"]) != asked["title_sha256"]
        ):
            return "window_changed"
        if window["condition"] != "ready":
            return REASONS[window["condition"]]
        if BEHAVIOR != "lie":
            note(f"close {message['number']} {window['number']} {time.time()}")
        return None


def main() -> int:
    opened = receive()
    if opened is None:
        return 2
    if BEHAVIOR == "echo":
        note(json.dumps(opened | {"key": len(opened["key"])}))
    session = Session(opened)
    ready = {
        "type": "ready",
        "protocol": opened["protocol"],
        "session": session.id,
        "catalogue_sha256": hashlib.sha256(
            session.digest("catalogue", opened["catalogue"])
        ).hexdigest(),
        "governed": BEHAVIOR != "not-governed",
    }
    session.answer(ready, "ready")

    while (envelope := receive()) is not None:
        message = envelope["message"]
        if not hmac.compare_digest(session.sign(message), envelope["signature"]):
            return 4
        if BEHAVIOR == "echo":
            note(json.dumps(message))
        if message["type"] == "close":
            note("closed")
            return 0
        if BEHAVIOR == "leave-before":
            os._exit(3)
        result: dict[str, Any] = {
            "type": "result",
            "session": session.id,
            "number": message["number"],
            "outcome": "not_created",
            "process": None,
            "reason": "order_refused",
        }
        if message["action"] == "close_window":
            reason = session.close_window(message)
            result |= {"outcome": "not_requested" if reason else "requested", "reason": reason}
        elif session.valid(message, "launch"):
            session.used.add(message["number"])
            note(f"open {message['number']} {message['application']}")
            result |= {
                "outcome": "created",
                "process": {"number": os.getpid(), "creation_time": 1},
                "reason": None,
            }
        session.answer(result, "order")
    note("pipe closed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
