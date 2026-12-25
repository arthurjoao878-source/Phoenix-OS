"""One executor child process, owned as a group from the moment it is created.

On Windows the interpreter of a virtual environment runs the real interpreter as a second process.
Ending or observing only the first one proves nothing, so the whole session lives in one job object.
Closing the job ends every process in it, also when Phoenix itself ends. A program opened by the
executor must be created outside the job, or it would be closed together with the task.
"""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Mapping, Sequence
from typing import Protocol

_REMOVED_VARIABLES = ("PHOENIX", "PYTHON", "VIRTUAL_ENV", "__PYVENV_LAUNCHER__")


class ExecutorProcess(Protocol):
    def write(self, data: bytes) -> None: ...

    def read(self, size: int) -> bytes:
        """Return up to ``size`` bytes, or nothing after every writer is gone."""
        ...

    def active_processes(self) -> int:
        """Return how many processes of the session are alive, or at least whether one is."""
        ...

    def terminate(self) -> None: ...

    def release(self) -> None:
        """Close the handles. No thread may be using them."""
        ...


def executor_environment(environment: Mapping[str, str]) -> dict[str, str]:
    """Return the user's environment without any variable of Phoenix or of its interpreter."""

    return {
        name: value
        for name, value in environment.items()
        if not name.upper().startswith(_REMOVED_VARIABLES)
    }


class _Pipes:
    """The two parent ends. They are never inherited by a child."""

    def __init__(self, writer: int, reader: int) -> None:
        self._writer = writer
        self._reader = reader

    def write(self, data: bytes) -> None:
        remaining = memoryview(data)
        while remaining:
            remaining = remaining[os.write(self._writer, remaining) :]

    def read(self, size: int) -> bytes:
        return os.read(self._reader, size)

    def close(self) -> None:
        for descriptor in (self._writer, self._reader):
            try:
                os.close(descriptor)
            except OSError:
                pass


if sys.platform == "win32":
    import ctypes
    import msvcrt
    from ctypes import wintypes

    _CREATE_NO_WINDOW = 0x08000000
    _CREATE_UNICODE_ENVIRONMENT = 0x00000400
    _EXTENDED_STARTUPINFO_PRESENT = 0x00080000
    _STARTF_USESTDHANDLES = 0x00000100
    _ATTRIBUTE_HANDLE_LIST = 0x00020002
    _ATTRIBUTE_JOB_LIST = 0x0002000D
    _PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    _SYNCHRONIZE = 0x00100000
    _WAIT_TIMEOUT = 0x102
    _JOB_ACCOUNTING = 1
    _JOB_EXTENDED_LIMITS = 9
    _JOB_BREAKAWAY_OK = 0x0800
    _JOB_DIE_ON_UNHANDLED_EXCEPTION = 0x0400
    _JOB_KILL_ON_CLOSE = 0x2000

    class _StartupInfo(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("lpReserved", wintypes.LPWSTR),
            ("lpDesktop", wintypes.LPWSTR),
            ("lpTitle", wintypes.LPWSTR),
            ("dwX", wintypes.DWORD),
            ("dwY", wintypes.DWORD),
            ("dwXSize", wintypes.DWORD),
            ("dwYSize", wintypes.DWORD),
            ("dwXCountChars", wintypes.DWORD),
            ("dwYCountChars", wintypes.DWORD),
            ("dwFillAttribute", wintypes.DWORD),
            ("dwFlags", wintypes.DWORD),
            ("wShowWindow", wintypes.WORD),
            ("cbReserved2", wintypes.WORD),
            ("lpReserved2", ctypes.c_void_p),
            ("hStdInput", wintypes.HANDLE),
            ("hStdOutput", wintypes.HANDLE),
            ("hStdError", wintypes.HANDLE),
            ("lpAttributeList", ctypes.c_void_p),
        ]

    class _ProcessInformation(ctypes.Structure):
        _fields_ = [
            ("hProcess", wintypes.HANDLE),
            ("hThread", wintypes.HANDLE),
            ("dwProcessId", wintypes.DWORD),
            ("dwThreadId", wintypes.DWORD),
        ]

    class _JobLimits(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
            ("IoInfo", ctypes.c_uint64 * 6),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    class _JobAccounting(ctypes.Structure):
        _fields_ = [
            ("TotalUserTime", ctypes.c_int64),
            ("TotalKernelTime", ctypes.c_int64),
            ("ThisPeriodTotalUserTime", ctypes.c_int64),
            ("ThisPeriodTotalKernelTime", ctypes.c_int64),
            ("TotalPageFaultCount", wintypes.DWORD),
            ("TotalProcesses", wintypes.DWORD),
            ("ActiveProcesses", wintypes.DWORD),
            ("TotalTerminatedProcesses", wintypes.DWORD),
        ]

    _KERNEL32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _KERNEL32.CreateJobObjectW.restype = wintypes.HANDLE
    _KERNEL32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    _KERNEL32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    _KERNEL32.QueryInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
    ]
    _KERNEL32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    _KERNEL32.CloseHandle.argtypes = [wintypes.HANDLE]
    _KERNEL32.InitializeProcThreadAttributeList.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    _KERNEL32.UpdateProcThreadAttribute.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    _KERNEL32.DeleteProcThreadAttributeList.argtypes = [ctypes.c_void_p]
    _KERNEL32.CreateProcessW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.BOOL,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.LPCWSTR,
        ctypes.c_void_p,
        ctypes.POINTER(_ProcessInformation),
    ]

    _KERNEL32.OpenProcess.restype = wintypes.HANDLE
    _KERNEL32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _KERNEL32.GetProcessTimes.argtypes = [
        wintypes.HANDLE,
        *(ctypes.POINTER(wintypes.FILETIME),) * 4,
    ]
    _KERNEL32.WaitForSingleObject.restype = wintypes.DWORD
    _KERNEL32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]

    def process_stays_open(number: int, creation_time: int, *, seconds: float) -> bool:
        """Look for exactly this process for a short time. Its number alone could be reused."""

        process = _KERNEL32.OpenProcess(
            _PROCESS_QUERY_LIMITED_INFORMATION | _SYNCHRONIZE, False, number
        )
        if not process:
            return False
        try:
            times = [wintypes.FILETIME() for _ in range(4)]
            if not _KERNEL32.GetProcessTimes(process, *(ctypes.byref(value) for value in times)):
                return False
            created = times[0].dwHighDateTime << 32 | times[0].dwLowDateTime
            if created != creation_time:
                return False
            wait = _KERNEL32.WaitForSingleObject(process, round(seconds * 1_000))
            return bool(wait == _WAIT_TIMEOUT)
        finally:
            _KERNEL32.CloseHandle(process)

    def _require(succeeded: object) -> None:
        if not succeeded:
            raise OSError("executor process operation failed")

    def _create_job() -> int:
        job = _KERNEL32.CreateJobObjectW(None, None)
        _require(job)
        limits = _JobLimits()
        limits.LimitFlags = _JOB_KILL_ON_CLOSE | _JOB_BREAKAWAY_OK | _JOB_DIE_ON_UNHANDLED_EXCEPTION
        try:
            _require(
                _KERNEL32.SetInformationJobObject(
                    job, _JOB_EXTENDED_LIMITS, ctypes.byref(limits), ctypes.sizeof(limits)
                )
            )
        except BaseException:
            _KERNEL32.CloseHandle(job)
            raise
        return int(job)

    class _WindowsExecutorProcess(_Pipes):
        def __init__(self, writer: int, reader: int, job: int) -> None:
            super().__init__(writer, reader)
            self._job = job

        def active_processes(self) -> int:
            accounting = _JobAccounting()
            _require(
                _KERNEL32.QueryInformationJobObject(
                    self._job,
                    _JOB_ACCOUNTING,
                    ctypes.byref(accounting),
                    ctypes.sizeof(accounting),
                    None,
                )
            )
            return int(accounting.ActiveProcesses)

        def terminate(self) -> None:
            _require(_KERNEL32.TerminateJobObject(self._job, 1))

        def release(self) -> None:
            _KERNEL32.CloseHandle(self._job)
            self.close()

    def start_executor_process(
        arguments: Sequence[str], *, directory: str, environment: Mapping[str, str]
    ) -> ExecutorProcess:
        """Create the process already inside its job, with only its own pipe ends."""

        job = _create_job()
        child_input, writer = os.pipe()
        reader, child_output = os.pipe()
        child_errors = os.open(os.devnull, os.O_WRONLY)
        child_ends = (child_input, child_output, child_errors)
        try:
            _create_in_job(arguments, directory, environment, job, child_ends)
        except BaseException:
            _KERNEL32.CloseHandle(job)
            os.close(writer)
            os.close(reader)
            raise
        finally:
            for descriptor in child_ends:
                os.close(descriptor)
        return _WindowsExecutorProcess(writer, reader, job)

    def _create_in_job(
        arguments: Sequence[str],
        directory: str,
        environment: Mapping[str, str],
        job: int,
        child_ends: tuple[int, int, int],
    ) -> None:
        inherited = [msvcrt.get_osfhandle(descriptor) for descriptor in child_ends]
        for handle in inherited:
            os.set_handle_inheritable(handle, True)
        handles = (wintypes.HANDLE * 3)(*inherited)
        jobs = (wintypes.HANDLE * 1)(job)
        size = ctypes.c_size_t()
        _KERNEL32.InitializeProcThreadAttributeList(None, 2, 0, ctypes.byref(size))
        attributes = ctypes.create_string_buffer(size.value)
        _require(_KERNEL32.InitializeProcThreadAttributeList(attributes, 2, 0, ctypes.byref(size)))
        try:
            for kind, values in ((_ATTRIBUTE_HANDLE_LIST, handles), (_ATTRIBUTE_JOB_LIST, jobs)):
                _require(
                    _KERNEL32.UpdateProcThreadAttribute(
                        attributes, 0, kind, values, ctypes.sizeof(values), None, None
                    )
                )
            startup = _StartupInfo()
            startup.cb = ctypes.sizeof(startup)
            startup.dwFlags = _STARTF_USESTDHANDLES
            startup.hStdInput, startup.hStdOutput, startup.hStdError = inherited
            startup.lpAttributeList = ctypes.addressof(attributes)
            block = ctypes.create_unicode_buffer(
                "".join(f"{name}={value}\0" for name, value in sorted(environment.items())) + "\0"
            )
            created = _ProcessInformation()
            _require(
                _KERNEL32.CreateProcessW(
                    arguments[0],
                    ctypes.create_unicode_buffer(subprocess.list2cmdline(arguments)),
                    None,
                    None,
                    True,
                    _CREATE_NO_WINDOW | _CREATE_UNICODE_ENVIRONMENT | _EXTENDED_STARTUPINFO_PRESENT,
                    block,
                    directory,
                    ctypes.byref(startup),
                    ctypes.byref(created),
                )
            )
            # The job owns the process. These two handles are not needed.
            _KERNEL32.CloseHandle(created.hThread)
            _KERNEL32.CloseHandle(created.hProcess)
        finally:
            _KERNEL32.DeleteProcThreadAttributeList(attributes)

else:
    import signal

    def process_stays_open(number: int, creation_time: int, *, seconds: float) -> bool:
        """Programs are opened only on Windows, so nothing is ever seen here."""

        return False

    class _PosixExecutorProcess(_Pipes):
        """A process group. Launching is not supported here, but the conversation is tested."""

        def __init__(self, process: subprocess.Popen[bytes], writer: int, reader: int) -> None:
            super().__init__(writer, reader)
            self._process = process

        def active_processes(self) -> int:
            self._process.poll()
            try:
                os.killpg(self._process.pid, 0)
            except ProcessLookupError:
                return 0
            return 1

        def terminate(self) -> None:
            try:
                os.killpg(self._process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

        def release(self) -> None:
            self.terminate()
            self.close()

    def start_executor_process(
        arguments: Sequence[str], *, directory: str, environment: Mapping[str, str]
    ) -> ExecutorProcess:
        child_input, writer = os.pipe()
        reader, child_output = os.pipe()
        try:
            process = subprocess.Popen(
                arguments,
                stdin=child_input,
                stdout=child_output,
                stderr=subprocess.DEVNULL,
                cwd=directory,
                env=dict(environment),
                start_new_session=True,
            )
        except BaseException:
            os.close(writer)
            os.close(reader)
            raise
        finally:
            os.close(child_input)
            os.close(child_output)
        return _PosixExecutorProcess(process, writer, reader)
