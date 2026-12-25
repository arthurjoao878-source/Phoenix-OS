"""The conversation with an executor: every wrong answer ends it, and nothing survives it."""

from __future__ import annotations

import asyncio
import dataclasses
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from datetime import timedelta
from pathlib import Path
from threading import Event

import pytest

from phoenix_os.host_automation import executor_session
from phoenix_os.host_automation.contracts import HostApplicationId
from phoenix_os.host_automation.executor_process import ExecutorProcess, executor_environment
from phoenix_os.host_automation.executor_protocol import (
    ExecutorConversation,
    LaunchAnswer,
    LaunchOutcome,
    LaunchRefusal,
)
from phoenix_os.host_automation.executor_session import (
    ExecutorDefinition,
    ExecutorNotEndedError,
    ExecutorProblem,
    ExecutorSession,
    ExecutorTimes,
    ExecutorUnavailableError,
)
from phoenix_os.host_automation.file_identity import executor_package_digest
from phoenix_os.host_automation.windows_effects import WindowsApplicationProfile

_SOURCE = Path(__file__).with_name("rfc0040_executor") / "governed_executor.py"
_PYTHON = sys.executable if sys.platform == "win32" else os.path.realpath(sys.executable)
_NOTEPAD, _CALC = HostApplicationId("notepad"), HostApplicationId("calc")
_SHA = "0123456789abcdef" * 4
_QUICK = ExecutorTimes(
    start=timedelta(seconds=10), order=timedelta(seconds=1), shutdown=timedelta(seconds=3)
)
_CATALOGUE = (
    WindowsApplicationProfile(_NOTEPAD, "C:/Windows/System32/notepad.exe", "C:/Windows"),
    WindowsApplicationProfile(_CALC, "C:/Programas/Edição 3/calc.exe", "C:/Programas"),
)


@pytest.fixture(autouse=True)
def not_elevated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(executor_session, "process_is_elevated", lambda: False)


@pytest.fixture
def processes(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[ExecutorProcess]]:
    """Remember every process, and prove that each session was seen to end by itself."""

    created: list[ExecutorProcess] = []
    released: list[ExecutorProcess] = []
    original = executor_session._start_process

    def start(executor: ExecutorDefinition) -> ExecutorProcess:
        process = original(executor)
        release = process.release

        def released_once() -> None:
            assert process.active_processes() == 0
            released.append(process)
            release()

        monkeypatch.setattr(process, "release", released_once)
        created.append(process)
        return process

    monkeypatch.setattr(executor_session, "_start_process", start)
    yield created
    assert released == created


def _executor(
    tmp_path: Path, behavior: str = "", *, interpreter: str = _PYTHON
) -> ExecutorDefinition:
    root = tmp_path / "hands"
    root.mkdir()
    shutil.copy(_SOURCE, root)
    (root / "behavior.txt").write_text(behavior, encoding="utf-8")
    return ExecutorDefinition(
        interpreter=interpreter,
        package_root=str(root),
        expected_digest=executor_package_digest(str(root)),
    )


def _notes(tmp_path: Path) -> list[str]:
    path = tmp_path / "effects.txt"
    return path.read_text(encoding="utf-8").splitlines() if path.exists() else []


def _problem(executor: ExecutorDefinition, times: ExecutorTimes = _QUICK) -> ExecutorProblem:
    with pytest.raises(ExecutorUnavailableError) as caught:
        asyncio.run(ExecutorSession.start(executor, _CATALOGUE, times=times))
    assert executor.package_root not in str(caught.value)
    return caught.value.problem


def _launch(
    executor: ExecutorDefinition, *applications: HostApplicationId
) -> tuple[list[LaunchAnswer | ExecutorProblem], bool]:
    async def run() -> tuple[list[LaunchAnswer | ExecutorProblem], bool]:
        session = await ExecutorSession.start(executor, _CATALOGUE, times=_QUICK)
        answers: list[LaunchAnswer | ExecutorProblem] = []
        for application in applications:
            try:
                answers.append(await session.launch(application, _SHA))
            except ExecutorUnavailableError as exception:
                answers.append(exception.problem)
        ended = session.ended
        await session.close()
        assert session.ended
        return answers, ended

    return asyncio.run(run())


def test_orders_are_accepted_by_an_independent_executor(
    tmp_path: Path, processes: list[ExecutorProcess]
) -> None:
    answers, ended = _launch(_executor(tmp_path), _CALC, _NOTEPAD)

    assert [answer.outcome for answer in answers if isinstance(answer, LaunchAnswer)] == [
        LaunchOutcome.CREATED,
        LaunchOutcome.CREATED,
    ]
    assert not ended
    assert _notes(tmp_path) == [f"order 1 calc {_SHA}", f"order 2 notepad {_SHA}", "closed"]
    assert len(processes) == 1


def test_open_message_carries_only_the_catalogue(
    tmp_path: Path, processes: list[ExecutorProcess]
) -> None:
    _launch(_executor(tmp_path, "echo-open"))

    opened = json.loads(_notes(tmp_path)[0])
    assert set(opened) == {"type", "protocol", "session", "key", "catalogue"}
    assert opened["key"] == 32
    assert opened["catalogue"] == [
        {
            "application": "calc",
            "executable": "C:\\Programas\\Edição 3\\calc.exe",
            "working_directory": "C:\\Programas",
        },
        {
            "application": "notepad",
            "executable": "C:\\Windows\\System32\\notepad.exe",
            "working_directory": "C:\\Windows",
        },
    ]
    assert len(processes) == 1


_WRONG = [
    "empty",
    "too-big",
    "not-json",
    "not-utf8",
    "deep",
    "list",
    "unsigned",
    "wrong-key",
    "wrong-signature",
    "extra-envelope",
    "changed-after-signing",
    "duplicate",
    "huge-number",
    'set {"note": NaN}',
    'set {"note": 1}',
    'set {"session": "00000000-0000-4000-8000-000000000001"}',
    "remove session",
]


@pytest.mark.parametrize(
    "behavior",
    [
        *_WRONG,
        'set {"protocol": "phoenix.governed-executor.v2"}',
        'set {"type": "result"}',
        'set {"governed": 1}',
        'set {"governed": null}',
        f'set {{"catalogue_sha256": "{_SHA}"}}',
        "remove governed",
    ],
)
def test_wrong_handshake_ends_the_executor(
    tmp_path: Path, processes: list[ExecutorProcess], behavior: str
) -> None:
    problem = _problem(_executor(tmp_path, f"ready:{behavior}"))

    assert problem is ExecutorProblem.WRONG_ANSWER
    assert _notes(tmp_path) == []


@pytest.mark.parametrize(
    "behavior",
    [
        *_WRONG,
        'set {"number": 2}',
        'set {"number": true}',
        'set {"number": 1.0}',
        'set {"type": "ready"}',
        'set {"outcome": "opened"}',
        'set {"process": null}',
        'set {"process": {"number": 0, "creation_time": 1}}',
        'set {"process": {"number": 4294967296, "creation_time": 1}}',
        'set {"process": {"number": 7, "creation_time": 0}}',
        'set {"process": {"number": "7", "creation_time": 1}}',
        'set {"process": {"number": 7}}',
        'set {"process": {"number": 7, "creation_time": 1, "path": "x"}}',
        'set {"reason": "start_failed"}',
        'set {"outcome": "not_created"}',
        'set {"outcome": "not_created", "reason": "start_failed"}',
        'set {"outcome": "not_created", "process": null}',
        'set {"outcome": "not_created", "process": null, "reason": "because"}',
        'set {"outcome": "unknown"}',
        'set {"outcome": "unknown", "process": null, "reason": "start_failed"}',
        "part",
        "exit",
        "close-pipe",
        "hang",
    ],
)
def test_every_doubt_after_an_order_is_unknown_and_ends_the_executor(
    tmp_path: Path, processes: list[ExecutorProcess], behavior: str
) -> None:
    answers, ended = _launch(_executor(tmp_path, f"order:{behavior}"), _NOTEPAD, _NOTEPAD)

    assert answers == [LaunchAnswer(LaunchOutcome.UNKNOWN), ExecutorProblem.ENDED]
    assert ended
    assert _notes(tmp_path) == [f"order 1 notepad {_SHA}"]


@pytest.mark.parametrize("reason", list(LaunchRefusal))
def test_executor_that_created_nothing_says_why(
    tmp_path: Path, processes: list[ExecutorProcess], reason: LaunchRefusal
) -> None:
    change = {"outcome": "not_created", "process": None, "reason": reason.value}
    answers, ended = _launch(_executor(tmp_path, f"order:set {json.dumps(change)}"), _NOTEPAD)

    assert answers == [LaunchAnswer(LaunchOutcome.NOT_CREATED, refusal=reason)]
    assert not ended


def test_executor_may_say_that_it_does_not_know(
    tmp_path: Path, processes: list[ExecutorProcess]
) -> None:
    change = {"outcome": "unknown", "process": None}
    answers, _ended = _launch(_executor(tmp_path, f"order:set {json.dumps(change)}"), _NOTEPAD)

    assert answers == [LaunchAnswer(LaunchOutcome.UNKNOWN)]


def test_an_answer_sent_twice_is_not_accepted_for_the_next_order(
    tmp_path: Path, processes: list[ExecutorProcess]
) -> None:
    answers, ended = _launch(_executor(tmp_path, "order:twice"), _NOTEPAD, _CALC)

    first, second = answers
    assert isinstance(first, LaunchAnswer) and first.outcome is LaunchOutcome.CREATED
    assert second == LaunchAnswer(LaunchOutcome.UNKNOWN)
    assert ended


@pytest.mark.parametrize(
    ("behavior", "problem"),
    [
        ("ready:exit", ExecutorProblem.ENDED),
        ("ready:part", ExecutorProblem.ENDED),
        ("not-governed", ExecutorProblem.NOT_GOVERNED),
    ],
)
def test_failed_start_has_a_reason_and_leaves_nothing(
    tmp_path: Path, processes: list[ExecutorProcess], behavior: str, problem: ExecutorProblem
) -> None:
    assert _problem(_executor(tmp_path, behavior)) is problem
    assert len(processes) == 1


@pytest.mark.parametrize("behavior", ["ready:hang", "ready:close-pipe"])
def test_silent_start_is_ended_at_the_deadline(
    tmp_path: Path, processes: list[ExecutorProcess], behavior: str
) -> None:
    executor = _executor(tmp_path, behavior)
    times = dataclasses.replace(_QUICK, start=timedelta(seconds=1.5))
    before = time.monotonic()

    problem = _problem(executor, times)
    if behavior == "ready:close-pipe" and sys.platform != "win32":
        # Nobody else holds the pipe there. A virtual environment on Windows keeps it open.
        assert problem is ExecutorProblem.ENDED
        return
    assert problem is ExecutorProblem.NO_ANSWER
    assert 1.5 <= time.monotonic() - before < 4.5
    assert len(processes) == 1


@pytest.mark.parametrize("behavior", ["child", "child quiet"])
def test_second_process_of_the_session_is_also_seen_to_end(
    tmp_path: Path, processes: list[ExecutorProcess], behavior: str
) -> None:
    """The executor leaves when asked, but the process that it started does not."""

    async def run() -> None:
        session = await ExecutorSession.start(
            _executor(tmp_path, behavior), _CATALOGUE, times=_QUICK
        )
        assert processes[0].active_processes() >= (2 if sys.platform == "win32" else 1)
        await session.close()
        assert session.ended

    before = time.monotonic()
    asyncio.run(run())
    assert time.monotonic() - before < 9
    assert _notes(tmp_path) == ["closed"]


def test_executor_that_ignores_the_goodbye_is_ended(
    tmp_path: Path, processes: list[ExecutorProcess]
) -> None:
    before = time.monotonic()
    _launch(_executor(tmp_path, "ignore-close"))
    assert 3 <= time.monotonic() - before < 9
    assert _notes(tmp_path) == []


@pytest.mark.parametrize("behavior", ["ready:hang", "order:hang", "ignore-close"])
def test_cancelled_task_still_sees_the_executor_end(
    tmp_path: Path, processes: list[ExecutorProcess], behavior: str
) -> None:
    executor = _executor(tmp_path, behavior)

    async def work() -> None:
        session = await ExecutorSession.start(executor, _CATALOGUE)
        try:
            if behavior == "order:hang":
                await session.launch(_NOTEPAD, _SHA)
        finally:
            await session.close()

    async def run() -> None:
        task = asyncio.create_task(work())
        await asyncio.sleep(2)
        for _ in range(3):
            task.cancel()
            await asyncio.sleep(0.05)
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(run())


class _FakeProcess:
    """A process that does not end, or whose output pipe somebody else still holds."""

    def __init__(self, *, alive: int, pipe_held: bool = False) -> None:
        self.alive = alive
        self.pipe_held = pipe_held
        self.released = False
        self.terminated = 0
        self.gate = Event()

    def write(self, data: bytes) -> None:
        pass

    def read(self, size: int) -> bytes:
        if self.pipe_held:
            self.gate.wait(20)
        return b""

    def active_processes(self) -> int:
        return self.alive

    def terminate(self) -> None:
        self.terminated += 1

    def release(self) -> None:
        self.released = True


@pytest.mark.parametrize(
    "process",
    [_FakeProcess(alive=1), _FakeProcess(alive=0, pipe_held=True)],
    ids=["process", "pipe"],
)
def test_session_never_claims_an_end_that_it_did_not_see(process: _FakeProcess) -> None:
    times = ExecutorTimes(*(timedelta(seconds=0.2),) * 3)

    async def run() -> None:
        session = ExecutorSession(process, ExecutorConversation(_CATALOGUE), times)
        for _ in range(2):
            with pytest.raises(ExecutorNotEndedError):
                await session.close()
            assert not session.ended
        with pytest.raises(ExecutorUnavailableError):
            await session.launch(_NOTEPAD, _SHA)

    try:
        asyncio.run(run())
    finally:
        process.gate.set()
    assert process.terminated == 2
    assert not process.released


def test_cancellation_never_interrupts_the_end() -> None:
    process = _FakeProcess(alive=1)

    async def run() -> None:
        session = ExecutorSession(process, ExecutorConversation(_CATALOGUE), ExecutorTimes())
        task = asyncio.create_task(session.close())
        for _ in range(4):
            await asyncio.sleep(0.05)
            task.cancel()
        await asyncio.sleep(0.05)
        assert not task.done()
        process.alive = 0
        with pytest.raises(asyncio.CancelledError):
            await task
        assert session.ended

    asyncio.run(run())
    assert process.terminated == 1
    assert process.released


def test_silent_order_is_ended_at_the_deadline(
    tmp_path: Path, processes: list[ExecutorProcess]
) -> None:
    async def run() -> None:
        session = await ExecutorSession.start(
            _executor(tmp_path, "order:hang"), _CATALOGUE, times=_QUICK
        )
        before = time.monotonic()
        assert await session.launch(_NOTEPAD, _SHA) == LaunchAnswer(LaunchOutcome.UNKNOWN)
        assert 1 <= time.monotonic() - before < 5

    asyncio.run(run())
    assert len(processes) == 1


def test_order_is_not_sent_to_an_executor_that_already_left(
    tmp_path: Path, processes: list[ExecutorProcess]
) -> None:
    async def run() -> None:
        session = await ExecutorSession.start(_executor(tmp_path), _CATALOGUE, times=_QUICK)
        processes[0].terminate()
        _wait_until(lambda: processes[0].active_processes() == 0)
        with pytest.raises(ExecutorUnavailableError) as caught:
            await session.launch(_NOTEPAD, _SHA)
        assert caught.value.problem is ExecutorProblem.ENDED
        await session.close()

    asyncio.run(run())
    assert _notes(tmp_path) == []


def test_expired_order_is_refused_by_the_executor(
    tmp_path: Path, processes: list[ExecutorProcess], monkeypatch: pytest.MonkeyPatch
) -> None:
    now = time.time()
    monkeypatch.setattr(time, "time", lambda: now - 60)
    answers, _ended = _launch(_executor(tmp_path), _NOTEPAD)

    assert answers == [LaunchAnswer(LaunchOutcome.NOT_CREATED, refusal=LaunchRefusal.ORDER_REFUSED)]
    assert _notes(tmp_path) == ["closed"]


def test_files_are_checked_before_anything_starts(
    tmp_path: Path, processes: list[ExecutorProcess], monkeypatch: pytest.MonkeyPatch
) -> None:
    executor = _executor(tmp_path)
    unpinned = dataclasses.replace(executor, expected_digest=None)
    other = dataclasses.replace(executor, expected_digest=_SHA)
    missing = dataclasses.replace(executor, interpreter=str(tmp_path / "python.exe"))

    assert _problem(unpinned) is ExecutorProblem.UNPINNED
    assert _problem(other) is ExecutorProblem.CHANGED
    assert _problem(missing) is ExecutorProblem.UNAVAILABLE
    root = Path(executor.package_root)
    (root / "governed_executor.py").rename(root / "main.py")
    renamed = dataclasses.replace(executor, expected_digest=executor_package_digest(str(root)))
    assert _problem(renamed) is ExecutorProblem.NO_ENTRYPOINT
    if sys.platform == "win32":
        for elevated in (True, None):
            monkeypatch.setattr(executor_session, "process_is_elevated", lambda e=elevated: e)
            assert _problem(executor) is ExecutorProblem.ELEVATED
    assert processes == []


def test_file_that_is_not_a_program_cannot_be_the_interpreter(tmp_path: Path) -> None:
    text = tmp_path / "python.exe"
    text.write_text("not a program", encoding="utf-8")

    assert _problem(_executor(tmp_path, interpreter=str(text))) is ExecutorProblem.UNAVAILABLE


def test_interpreter_behind_a_link_is_refused(
    tmp_path: Path, processes: list[ExecutorProcess]
) -> None:
    link = tmp_path / "tools"
    python = Path(_PYTHON)
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(python.parent), str(link))
    else:
        link.symlink_to(python.parent, target_is_directory=True)
    try:
        linked = str(link / python.name)
        assert _problem(_executor(tmp_path, interpreter=linked)) is ExecutorProblem.UNAVAILABLE
        assert processes == []
    finally:
        link.rmdir() if sys.platform == "win32" else link.unlink()


def test_replaced_compiled_file_is_never_read(
    tmp_path: Path, processes: list[ExecutorProcess]
) -> None:
    root = tmp_path / "hands"
    executor = _executor(tmp_path, "import-helper")
    helper, wrong = root / "helper.py", tmp_path / "wrong.py"
    helper.write_text("WHO = 'reviewed'\n", encoding="utf-8")
    wrong.write_text("WHO = 'replaced'\n", encoding="utf-8")
    shutil.copystat(helper, wrong)
    pinned = dataclasses.replace(executor, expected_digest=executor_package_digest(str(root)))
    tag = subprocess.run(
        [_PYTHON, "-c", "import sys; print(sys.implementation.cache_tag)"],
        capture_output=True,
        check=True,
        text=True,
    ).stdout.strip()
    compiled = root / "__pycache__" / f"helper.{tag}.pyc"
    compiled.parent.mkdir()
    code = "import py_compile, sys; py_compile.compile(sys.argv[1], cfile=sys.argv[2])"
    subprocess.run([_PYTHON, "-c", code, str(wrong), str(compiled)], check=True)
    show = f"import sys; sys.path.insert(0, {str(root)!r}); import helper; print(helper.WHO)"
    normal = subprocess.run([_PYTHON, "-I", "-c", show], capture_output=True, check=True, text=True)
    assert normal.stdout.strip() == "replaced"

    _launch(pinned)
    assert _notes(tmp_path)[0] == "reviewed"


def test_executor_receives_no_phoenix_value_and_no_key_outside_the_pipe(
    tmp_path: Path, processes: list[ExecutorProcess], monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("PHOENIX_TOKEN", "Phoenix_Other", "PYTHONPATH", "VIRTUAL_ENV"):
        monkeypatch.setenv(name, "private")
    monkeypatch.setenv("ORDINARY_VALUE", "kept é")
    keys: list[str] = []
    original = ExecutorConversation.open

    def remember(self: ExecutorConversation) -> bytes:
        message = original(self)
        keys.append(json.loads(message[4:])["key"])
        assert keys[-1] not in repr(self)
        return message

    monkeypatch.setattr(ExecutorConversation, "open", remember)
    executor = _executor(tmp_path, "environment")
    _launch(executor)

    first, second = (json.loads(note) for note in _notes(tmp_path)[:2])
    assert "ORDINARY_VALUE" in first["names"]
    assert not any(name.upper().startswith(("PHOENIX", "PYTHON")) for name in first["names"])
    assert "VIRTUAL_ENV" not in first["names"]
    assert first["argv"] == [str(Path(executor.package_root) / "governed_executor.py")]
    assert second["flags"] == [1, 1]
    assert executor.package_root not in second["path"]
    assert keys and keys[0] not in "\n".join(_notes(tmp_path))


def test_environment_filter_ignores_letter_case() -> None:
    kept = executor_environment(
        {"Path": "p", "phoenix_x": "1", "PythonHome": "2", "virtual_env": "3", "APPDATA": "a"}
    )
    assert kept == {"Path": "p", "APPDATA": "a"}


def test_executor_does_not_outlive_phoenix(tmp_path: Path) -> None:
    """Phoenix is killed without a chance to clean anything."""

    executor = _executor(tmp_path, "child")
    code = f"""
import asyncio, os
from phoenix_os.host_automation import executor_session as module
from phoenix_os.host_automation.contracts import HostApplicationId
from phoenix_os.host_automation.windows_effects import WindowsApplicationProfile
module.process_is_elevated = lambda: False
async def run():
    session = await module.ExecutorSession.start(
        module.ExecutorDefinition({executor.interpreter!r}, {executor.package_root!r},
                                  {executor.expected_digest!r}),
        (WindowsApplicationProfile(HostApplicationId("notepad"), "C:/a/b.exe", "C:/a"),))
    print(os.getpid(), flush=True)
    await asyncio.sleep(600)
asyncio.run(run())
"""
    phoenix = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)
    assert phoenix.stdout is not None
    number = int(phoenix.stdout.readline())
    alive = _executors_of(executor)
    assert len(alive) >= (2 if sys.platform == "win32" else 1)
    # Only Phoenix is killed. In a virtual environment its number is not the one that was started.
    if sys.platform == "win32":
        os.kill(number, signal.SIGTERM)
    else:
        os.kill(number, signal.SIGKILL)
    phoenix.wait(timeout=10)
    phoenix.stdout.close()
    if sys.platform == "win32":
        _wait_until(lambda: not _executors_of(executor))
    else:
        # Elsewhere only the closed pipe tells the executor, which is enough for these tests.
        _wait_until(lambda: _notes(tmp_path) == ["pipe closed"])


def _wait_until(condition: Callable[[], bool]) -> None:
    deadline = time.monotonic() + 10
    while not condition():
        assert time.monotonic() < deadline
        time.sleep(0.1)


def _executors_of(executor: ExecutorDefinition) -> list[str]:
    """Every process that names the package folder: the executor and the one that it started."""

    if sys.platform == "win32":
        query = (
            "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like "
            f"'*{executor.package_root}*' -and $_.ProcessId -ne $PID }} "
            "| ForEach-Object ProcessId"
        )
        command = ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", query]
        return [
            number
            for number in subprocess.run(command, capture_output=True, text=True).stdout.split()
            if number
        ]
    return [
        entry.name
        for entry in Path("/proc").iterdir()
        if entry.name.isdigit() and executor.package_root.encode() in _command_line(entry)
    ]


def _command_line(entry: Path) -> bytes:
    try:
        return (entry / "cmdline").read_bytes()
    except OSError:
        return b""


@pytest.mark.skipif(sys.platform != "win32", reason="programs are opened only on Windows")
def test_opened_program_does_not_depend_on_the_executor(
    tmp_path: Path, processes: list[ExecutorProcess]
) -> None:
    _launch(_executor(tmp_path, "opened program"))

    survived = tmp_path / "survived.txt"
    assert not survived.exists()
    _wait_until(survived.exists)


def test_conversation_refuses_what_phoenix_must_never_send() -> None:
    conversation = ExecutorConversation(_CATALOGUE)
    with pytest.raises(ValueError, match="not in the executor catalogue"):
        conversation.order(HostApplicationId("paint"), _SHA, expires_at_ms=1)
    with pytest.raises(ValueError, match="SHA-256"):
        conversation.order(_NOTEPAD, "abc", expires_at_ms=1)
    with pytest.raises(ValueError, match="once"):
        ExecutorConversation((_CATALOGUE[0], _CATALOGUE[0]))
    with pytest.raises(ValueError, match="once"):
        ExecutorConversation(())
    with pytest.raises(ValueError, match="working directory"):
        ExecutorConversation((WindowsApplicationProfile(_NOTEPAD, "C:/a.exe"),))
    first, second = ExecutorConversation(_CATALOGUE).open(), ExecutorConversation(_CATALOGUE).open()
    keys = {json.loads(message[4:])["key"] for message in (first, second)}
    assert len(keys) == 2


def test_times_are_bounded() -> None:
    assert ExecutorTimes() == ExecutorTimes(
        timedelta(seconds=10), timedelta(seconds=15), timedelta(seconds=5)
    )
    for wrong in (timedelta(0), timedelta(minutes=2)):
        with pytest.raises(ValueError, match="executor times"):
            ExecutorTimes(order=wrong)
