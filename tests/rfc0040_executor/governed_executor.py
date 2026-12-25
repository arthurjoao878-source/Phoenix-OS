"""A small executor written only for the tests. It opens no program.

It uses the standard library and none of the Phoenix code, so it also proves that the protocol can
be implemented from its description. ``behavior.txt``, beside this file, makes it misbehave.
Accepted orders are written to ``effects.txt`` in the folder above.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
BEHAVIOR = (HERE / "behavior.txt").read_text() if (HERE / "behavior.txt").exists() else ""
PROTOCOL = "phoenix.governed-executor.v1"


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


def send_raw(data: bytes) -> None:
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()


def send_text(text: str) -> None:
    send_raw(len(text.encode()).to_bytes(4, "big") + text.encode())


def sign(key: bytes, message: object) -> str:
    domain = b"phoenix.governed-executor.message.v1\0"
    return hmac.new(key, domain + canonical(message), hashlib.sha256).hexdigest()


def answer(key: bytes, message: dict[str, Any], stage: str) -> None:
    """Send one signed answer, or one of the wrong ones on request."""

    wanted = BEHAVIOR.removeprefix(stage + ":") if BEHAVIOR.startswith(stage + ":") else ""
    if wanted.startswith("set "):
        message |= json.loads(wanted[4:])
    if wanted.startswith("remove "):
        del message[wanted[7:]]
    envelope = {"message": message, "signature": sign(key, message)}
    match wanted:
        case "hang":
            time.sleep(600)
        case "exit":
            os._exit(3)
        case "close-pipe":
            os.close(1)
            time.sleep(600)
        case "part":
            send_raw((500).to_bytes(4, "big") + b'{"message":')
            os._exit(3)
        case "empty":
            send_raw(bytes(4))
        case "too-big":
            send_text(json.dumps(envelope) + " " * 5_000)
        case "not-json":
            send_text("ready")
        case "not-utf8":
            send_raw((2).to_bytes(4, "big") + b"\xff\xfe")
        case "deep":
            send_text("[" * 4_000)
        case "list":
            send_text(json.dumps([envelope]))
        case "unsigned":
            send_text(json.dumps(message))
        case "wrong-key":
            send_text(json.dumps(envelope | {"signature": sign(b"x" * 32, message)}))
        case "wrong-signature":
            send_text(json.dumps(envelope | {"signature": "é" * 64}))
        case "extra-envelope":
            send_text(json.dumps(envelope | {"note": 1}))
        case "changed-after-signing":
            send_text(json.dumps(envelope | {"message": message | {"note": 1}}))
        case "duplicate":
            text = json.dumps(envelope)
            send_text(text.replace('"type":', '"type": "x", "type":', 1))
        case "huge-number":
            send_text(json.dumps(envelope).replace('"type":', '"size": 1e999, "type":', 1))
        case "twice":
            send_text(json.dumps(envelope))
            send_text(json.dumps(envelope))
        case _:
            if wanted.startswith("wait "):
                time.sleep(float(wanted[5:]))
            send_text(json.dumps(envelope, indent=1))


def main() -> int:
    if BEHAVIOR == "import-helper":
        sys.path.insert(0, str(HERE))
        import helper  # type: ignore[import-not-found]

        note(helper.WHO)
    if BEHAVIOR == "opened program":
        # What an executor does with a program that must stay open after the task.
        code = (
            "import pathlib, sys, time; folder = pathlib.Path(sys.argv[1]); time.sleep(4); "
            "(folder / 'survived.txt').write_text('yes')"
        )
        subprocess.Popen(
            [sys.executable, "-I", "-S", "-c", code, str(HERE.parent)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            creationflags=0x01000000 | 0x08000000,  # Outside the job, and without a window.
        )
    if BEHAVIOR.startswith("child"):
        subprocess.Popen(
            [sys.executable, "-I", "-S", "-c", "import time; time.sleep(600)", str(HERE)],
            stdout=subprocess.DEVNULL if BEHAVIOR == "child quiet" else None,
        )
    if BEHAVIOR == "environment":
        note(json.dumps({"names": sorted(os.environ), "argv": sys.argv, "cwd": os.getcwd()}))
        note(
            json.dumps(
                {"flags": [sys.flags.isolated, sys.flags.dont_write_bytecode], "path": sys.path}
            )
        )

    opened = receive()
    if opened is None:
        return 2
    session, key = opened["session"], bytes.fromhex(opened["key"])
    if BEHAVIOR == "echo-open":
        note(json.dumps(opened | {"key": len(key)}))
    domain = b"phoenix.governed-executor.catalogue.v1\0"
    ready = {
        "type": "ready",
        "protocol": PROTOCOL,
        "session": session,
        "catalogue_sha256": hashlib.sha256(domain + canonical(opened["catalogue"])).hexdigest(),
        "governed": BEHAVIOR != "not-governed",
    }
    answer(key, ready, "ready")

    catalogue = {item["application"]: item for item in opened["catalogue"]}
    used: set[int] = set()
    while (envelope := receive()) is not None:
        message = envelope["message"]
        if not hmac.compare_digest(sign(key, message), envelope["signature"]):
            return 4
        if message["type"] == "close":
            if BEHAVIOR == "ignore-close":
                time.sleep(600)
            note("closed")
            return 0
        result: dict[str, Any] = {
            "type": "result",
            "session": session,
            "number": message["number"],
            "outcome": "not_created",
            "process": None,
            "reason": "order_refused",
        }
        if (
            message["session"] == session
            and message["action"] == "launch"
            and message["application"] in catalogue
            and message["number"] not in used
            and message["expires_at_ms"] > time.time() * 1_000
        ):
            used.add(message["number"])
            note(f"order {message['number']} {message['application']} {message['sha256']}")
            result |= {
                "outcome": "created",
                "process": {"number": os.getpid(), "creation_time": 1},
                "reason": None,
            }
        answer(key, result, "order")
    note("pipe closed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
