"""One conversation with one governed external executor, from its start to its observed end."""

from __future__ import annotations

import asyncio
import os
import sys
import tempfile
import time
from collections.abc import Callable, Coroutine
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import timedelta
from enum import StrEnum
from functools import partial
from pathlib import Path
from threading import Lock, Thread
from typing import Any
from uuid import uuid4

from phoenix_os.host_automation.contracts import HostApplicationId
from phoenix_os.host_automation.executor_process import (
    ExecutorProcess,
    executor_environment,
    start_executor_process,
)
from phoenix_os.host_automation.executor_protocol import (
    MAX_EXECUTOR_ANSWER_BYTES,
    CloseAnswer,
    CloseOutcome,
    ExecutorConversation,
    ExecutorProtocolError,
    LaunchAnswer,
    LaunchOutcome,
)
from phoenix_os.host_automation.file_identity import (
    HostFileError,
    executor_package_digest,
    process_is_elevated,
    require_exact_path,
)
from phoenix_os.host_automation.window_view import WindowTarget
from phoenix_os.host_automation.windows_effects import WindowsApplicationProfile

EXECUTOR_ENTRYPOINT = "governed_executor.py"

_POLL_SECONDS = 0.02


class ExecutorProblem(StrEnum):
    """Why an executor cannot be used. No order was sent in any of these cases."""

    UNAVAILABLE = "unavailable"
    UNPINNED = "unpinned"
    CHANGED = "changed"
    ELEVATED = "elevated"
    NO_ENTRYPOINT = "no_entrypoint"
    NO_ANSWER = "no_answer"
    WRONG_ANSWER = "wrong_answer"
    NOT_GOVERNED = "not_governed"
    ENDED = "ended"


class ExecutorUnavailableError(RuntimeError):
    def __init__(self, problem: ExecutorProblem) -> None:
        super().__init__(f"executor cannot be used: {problem.value}")
        self.problem = problem


class ExecutorNotEndedError(RuntimeError):
    """A process of the session was still seen after Phoenix ended it."""

    def __init__(self) -> None:
        super().__init__("executor was not seen to end")


@dataclass(frozen=True, slots=True)
class ExecutorDefinition:
    interpreter: str = field(repr=False)
    package_root: str = field(repr=False)
    expected_digest: str | None = field(repr=False)


@dataclass(frozen=True, slots=True)
class ExecutorTimes:
    start: timedelta = timedelta(seconds=10)
    order: timedelta = timedelta(seconds=15)
    shutdown: timedelta = timedelta(seconds=5)

    def __post_init__(self) -> None:
        if not all(
            timedelta(0) < value <= timedelta(minutes=1)
            for value in (self.start, self.order, self.shutdown)
        ):
            raise ValueError("executor times must be between zero and one minute")


class _ExchangeError(Exception):
    def __init__(self, problem: ExecutorProblem) -> None:
        self.problem = problem


class ExecutorSession:
    """Owns the child process. One order at a time, and no restart."""

    def __init__(
        self, process: ExecutorProcess, conversation: ExecutorConversation, times: ExecutorTimes
    ) -> None:
        self._process = process
        self._conversation = conversation
        self._times = times
        self._lock = asyncio.Lock()
        self._pipes = Lock()
        self._usable = True
        self._ended = False

    @classmethod
    async def start(
        cls,
        executor: ExecutorDefinition,
        opens: tuple[WindowsApplicationProfile, ...],
        closes: tuple[WindowsApplicationProfile, ...] = (),
        *,
        times: ExecutorTimes | None = None,
    ) -> ExecutorSession:
        """Check the pinned files, start them, and complete the handshake without any effect."""

        selected = times or ExecutorTimes()
        conversation = ExecutorConversation(opens, closes)
        await asyncio.to_thread(_require_pinned_executor, executor)
        deadline = time.monotonic() + selected.start.total_seconds()
        try:
            # No await may come between the creation and its owner.
            session = cls(_start_process(executor), conversation, selected)
        except OSError as exception:
            raise ExecutorUnavailableError(ExecutorProblem.UNAVAILABLE) from exception
        try:
            answer = await session._exchange(conversation.open(), deadline)
            governed = conversation.ready(answer)
        except _ExchangeError as exception:
            await session._end()
            raise ExecutorUnavailableError(exception.problem) from None
        except ExecutorProtocolError:
            await session._end()
            raise ExecutorUnavailableError(ExecutorProblem.WRONG_ANSWER) from None
        except BaseException:
            await session._end()
            raise
        if not governed:
            await session.close()
            raise ExecutorUnavailableError(ExecutorProblem.NOT_GOVERNED)
        return session

    @property
    def ended(self) -> bool:
        """Whether every process of the session was seen to end."""

        return self._ended

    @property
    def usable(self) -> bool:
        """Whether the executor still can receive an order. A session is never restarted."""

        return self._usable and self._process.active_processes() > 0

    async def launch(self, application_id: HostApplicationId, sha256: str) -> LaunchAnswer:
        """Order the executor to open one program. See ``_ordered`` for every doubt."""

        return await self._ordered(
            lambda expires: self._conversation.order(application_id, sha256, expires_at_ms=expires),
            self._conversation.result,
            LaunchAnswer(LaunchOutcome.UNKNOWN),
        )

    async def close_window(
        self, application_id: HostApplicationId, target: WindowTarget
    ) -> CloseAnswer:
        """Order the executor to ask one exact window to close, once."""

        return await self._ordered(
            lambda expires: self._conversation.close_order(
                application_id, target, expires_at_ms=expires
            ),
            self._conversation.close_result,
            CloseAnswer(CloseOutcome.UNKNOWN),
        )

    async def _ordered[T](
        self, write: Callable[[int], bytes], check: Callable[[bytes], T], unknown: T
    ) -> T:
        """Send one order and return what is known about it.

        ``ExecutorUnavailableError`` means that nothing was sent. After the order leaves, silence, a
        closed pipe, and an invalid answer are all ``unknown``, and the executor is ended first.
        """

        async with self._lock:
            if not self.usable:
                self._usable = False
                raise ExecutorUnavailableError(ExecutorProblem.ENDED)
            seconds = self._times.order.total_seconds()
            order = write(int((time.time() + seconds) * 1_000))
            try:
                return check(await self._exchange(order, time.monotonic() + seconds))
            except (_ExchangeError, ExecutorProtocolError):
                await self._end()
                return unknown
            except BaseException:
                await self._end()
                raise

    async def close(self) -> None:
        """Ask the executor to leave, end it if it does not, and see that all of it is gone."""

        async with self._lock:
            try:
                if self._usable:
                    self._usable = False
                    await finished(self._leave(self._conversation.close()))
            finally:
                await self._end()

    async def _leave(self, message: bytes) -> None:
        deadline = time.monotonic() + self._times.shutdown.total_seconds()
        with suppress(_ExchangeError):
            await self._in_thread(lambda: self._process.write(message), deadline)
            await self._gone(deadline)

    async def _gone(self, deadline: float) -> bool:
        while True:
            if self._process.active_processes() == 0:
                return True
            if time.monotonic() >= deadline:
                return False
            await asyncio.sleep(_POLL_SECONDS)

    async def _exchange(self, message: bytes, deadline: float) -> bytes:
        def conversation() -> bytes:
            self._process.write(message)
            size = int.from_bytes(self._read_exactly(4), "big")
            if not 1 <= size <= MAX_EXECUTOR_ANSWER_BYTES:
                raise ExecutorProtocolError()
            return self._read_exactly(size)

        return await self._in_thread(conversation, deadline)

    def _read_exactly(self, size: int) -> bytes:
        data = b""
        while len(data) < size:
            part = self._process.read(size - len(data))
            if not part:
                raise EOFError
            data += part
        return data

    async def _in_thread[T](self, work: Callable[[], T], deadline: float) -> T:
        """Run blocking pipe work. When this gives up, the caller must end the session."""

        try:
            async with asyncio.timeout(max(0.0, deadline - time.monotonic())):
                return await _daemon(partial(self._alone, work))
        except TimeoutError:
            raise _ExchangeError(ExecutorProblem.NO_ANSWER) from None
        except (OSError, EOFError):
            raise _ExchangeError(ExecutorProblem.ENDED) from None

    def _alone[T](self, work: Callable[[], T]) -> T:
        # An abandoned thread leaves only after the pipes break, so nobody closes them under it.
        with self._pipes:
            return work()

    async def _end(self) -> None:
        """End every process and do not return before that is seen, also when cancelled."""

        self._usable = False
        if not self._ended:
            await finished(self._terminate())

    async def _terminate(self) -> None:
        deadline = time.monotonic() + self._times.shutdown.total_seconds()
        try:
            self._process.terminate()
            if not await self._gone(deadline):
                raise ExecutorNotEndedError()
            # The output pipe ends only when no process holds it any more.
            await self._in_thread(self._drain_and_release, deadline)
        except (OSError, _ExchangeError):
            raise ExecutorNotEndedError() from None
        self._ended = True

    def _drain_and_release(self) -> None:
        while self._process.read(65_536):
            pass
        self._process.release()


def _require_pinned_executor(executor: ExecutorDefinition) -> None:
    if executor.expected_digest is None:
        raise ExecutorUnavailableError(ExecutorProblem.UNPINNED)
    if sys.platform == "win32" and process_is_elevated() is not False:
        raise ExecutorUnavailableError(ExecutorProblem.ELEVATED)
    try:
        require_exact_path(Path(executor.interpreter), directory=False)
        digest = executor_package_digest(executor.package_root)
    except HostFileError as exception:
        raise ExecutorUnavailableError(ExecutorProblem.UNAVAILABLE) from exception
    if digest != executor.expected_digest:
        raise ExecutorUnavailableError(ExecutorProblem.CHANGED)
    if not (Path(executor.package_root) / EXECUTOR_ENTRYPOINT).is_file():
        raise ExecutorUnavailableError(ExecutorProblem.NO_ENTRYPOINT)


def _start_process(executor: ExecutorDefinition) -> ExecutorProcess:
    # Python would run a replaced compiled file even when its source is intact, and the digest does
    # not cover those files. This folder does not exist, so none is ever found.
    no_cache = os.path.join(tempfile.gettempdir(), f"phoenix-no-cache-{uuid4().hex}")
    return start_executor_process(
        [
            executor.interpreter,
            "-I",
            "-B",
            "-X",
            f"pycache_prefix={no_cache}",
            os.path.join(executor.package_root, EXECUTOR_ENTRYPOINT),
        ],
        directory=executor.package_root,
        environment=executor_environment(os.environ),
    )


async def _daemon[T](work: Callable[[], T]) -> T:
    """Run work in a thread that cannot keep Phoenix alive if a pipe never answers."""

    loop = asyncio.get_running_loop()
    future: asyncio.Future[T] = loop.create_future()

    def deliver(result: T | None, error: BaseException | None) -> None:
        if future.done():
            return
        if error is not None:
            future.set_exception(error)
        else:
            future.set_result(result)  # type: ignore[arg-type]

    def run() -> None:
        result: T | None = None
        failure: BaseException | None = None
        try:
            result = work()
        except BaseException as exception:
            failure = exception
        with suppress(RuntimeError):  # The loop may be closed already.
            loop.call_soon_threadsafe(deliver, result, failure)

    Thread(target=run, name="phoenix-executor-pipe", daemon=True).start()
    return await future


async def finished[T](work: Coroutine[Any, Any, T]) -> T:
    """Wait for work that a cancellation may delay but not interrupt."""

    task = asyncio.ensure_future(work)
    cancelled = False
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            cancelled = True
        except Exception:
            break
    result = task.result()  # A failure of the work is more important than the cancellation.
    if cancelled:
        raise asyncio.CancelledError
    return result
