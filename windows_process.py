"""Windows ConPTY (pseudo console) support for real interactive terminals.

Uses Windows CreatePseudoConsole API so child processes see a real terminal
on stdin/stdout/stderr. This fixes "Error: stdin is not a terminal" for
interactive tools like Codex, python input(), PowerShell Read-Host, CMD, etc.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes as w
import subprocess
import threading


# ---------------------------------------------------------------------------
# ConPTY structures and constants
# ---------------------------------------------------------------------------

class COORD(ctypes.Structure):
    _fields_ = [("X", ctypes.c_short), ("Y", ctypes.c_short)]


class SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", w.DWORD),
        ("lpSecurityDescriptor", w.LPVOID),
        ("bInheritHandle", w.BOOL),
    ]


class STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", w.DWORD),
        ("lpReserved", w.LPWSTR),
        ("lpDesktop", w.LPWSTR),
        ("lpTitle", w.LPWSTR),
        ("dwX", w.DWORD),
        ("dwY", w.DWORD),
        ("dwXSize", w.DWORD),
        ("dwYSize", w.DWORD),
        ("dwXCountChars", w.DWORD),
        ("dwYCountChars", w.DWORD),
        ("dwFillAttribute", w.DWORD),
        ("dwFlags", w.DWORD),
        ("wShowWindow", w.WORD),
        ("cbReserved2", w.WORD),
        ("lpReserved2", w.LPBYTE),
        ("hStdInput", w.HANDLE),
        ("hStdOutput", w.HANDLE),
        ("hStdError", w.HANDLE),
    ]


class STARTUPINFOEXW(ctypes.Structure):
    _fields_ = [
        ("StartupInfo", STARTUPINFOW),
        ("lpAttributeList", ctypes.c_void_p),
    ]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", w.HANDLE),
        ("hThread", w.HANDLE),
        ("dwProcessId", w.DWORD),
        ("dwThreadId", w.DWORD),
    ]


class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", w.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", w.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", w.DWORD),
        ("SchedulingClass", w.DWORD),
    ]


class IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


# Process / ConPTY constants
PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE = 0x00020016
EXTENDED_STARTUPINFO_PRESENT = 0x00080000
STARTF_USESTDHANDLES = 0x00000100
CREATE_UNICODE_ENVIRONMENT = 0x00000400
CREATE_SUSPENDED = 0x00000004
INFINITE = 0xFFFFFFFF
WAIT_OBJECT_0 = 0x00000000
STILL_ACTIVE = 259
ERROR_BROKEN_PIPE = 109
ERROR_NO_DATA = 232

JobObjectExtendedLimitInformation = 9
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000


def _configure_kernel32(api: ctypes.WinDLL) -> None:
    """Declare explicit ctypes signatures for 64-bit pointer safety."""
    HPCON = ctypes.c_void_p

    api.CreatePipe.argtypes = [
        ctypes.POINTER(w.HANDLE),
        ctypes.POINTER(w.HANDLE),
        ctypes.POINTER(SECURITY_ATTRIBUTES),
        w.DWORD,
    ]
    api.CreatePipe.restype = w.BOOL

    api.CreatePseudoConsole.argtypes = [
        COORD,
        w.HANDLE,
        w.HANDLE,
        w.DWORD,
        ctypes.POINTER(HPCON),
    ]
    api.CreatePseudoConsole.restype = ctypes.c_long  # HRESULT

    api.ResizePseudoConsole.argtypes = [HPCON, COORD]
    api.ResizePseudoConsole.restype = ctypes.c_long

    api.ClosePseudoConsole.argtypes = [HPCON]
    api.ClosePseudoConsole.restype = None

    api.InitializeProcThreadAttributeList.argtypes = [
        ctypes.c_void_p,
        w.DWORD,
        w.DWORD,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    api.InitializeProcThreadAttributeList.restype = w.BOOL

    api.UpdateProcThreadAttribute.argtypes = [
        ctypes.c_void_p,
        w.DWORD,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    api.UpdateProcThreadAttribute.restype = w.BOOL

    api.DeleteProcThreadAttributeList.argtypes = [ctypes.c_void_p]
    api.DeleteProcThreadAttributeList.restype = None

    api.CreateProcessW.argtypes = [
        w.LPCWSTR,
        w.LPWSTR,
        ctypes.c_void_p,
        ctypes.c_void_p,
        w.BOOL,
        w.DWORD,
        ctypes.c_void_p,
        w.LPCWSTR,
        ctypes.POINTER(STARTUPINFOEXW),
        ctypes.POINTER(PROCESS_INFORMATION),
    ]
    api.CreateProcessW.restype = w.BOOL

    api.WriteFile.argtypes = [
        w.HANDLE,
        ctypes.c_void_p,
        w.DWORD,
        ctypes.POINTER(w.DWORD),
        ctypes.c_void_p,
    ]
    api.WriteFile.restype = w.BOOL

    api.ReadFile.argtypes = [
        w.HANDLE,
        ctypes.c_void_p,
        w.DWORD,
        ctypes.POINTER(w.DWORD),
        ctypes.c_void_p,
    ]
    api.ReadFile.restype = w.BOOL

    api.PeekNamedPipe.argtypes = [
        w.HANDLE,
        ctypes.c_void_p,
        w.DWORD,
        ctypes.POINTER(w.DWORD),
        ctypes.POINTER(w.DWORD),
        ctypes.POINTER(w.DWORD),
    ]
    api.PeekNamedPipe.restype = w.BOOL

    api.GetExitCodeProcess.argtypes = [w.HANDLE, ctypes.POINTER(w.DWORD)]
    api.GetExitCodeProcess.restype = w.BOOL

    api.WaitForSingleObject.argtypes = [w.HANDLE, w.DWORD]
    api.WaitForSingleObject.restype = w.DWORD

    api.TerminateProcess.argtypes = [w.HANDLE, w.UINT]
    api.TerminateProcess.restype = w.BOOL

    api.CloseHandle.argtypes = [w.HANDLE]
    api.CloseHandle.restype = w.BOOL

    api.CreateJobObjectW.argtypes = [ctypes.c_void_p, w.LPCWSTR]
    api.CreateJobObjectW.restype = w.HANDLE

    api.SetInformationJobObject.argtypes = [
        w.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        w.DWORD,
    ]
    api.SetInformationJobObject.restype = w.BOOL

    api.AssignProcessToJobObject.argtypes = [w.HANDLE, w.HANDLE]
    api.AssignProcessToJobObject.restype = w.BOOL

    api.TerminateJobObject.argtypes = [w.HANDLE, w.UINT]
    api.TerminateJobObject.restype = w.BOOL


def _build_env_block(env: dict | None) -> ctypes.Array | None:
    """Build a Windows UTF-16 double-null-terminated environment block."""
    if not env:
        return None
    items: list[str] = []
    for key, value in env.items():
        if key and "=" not in key[1:] and "\x00" not in key and "\x00" not in str(value):
            items.append(f"{key}={value}")
    if not items:
        return None
    # Sort case-insensitively as required by CreateProcessW.
    items.sort(key=lambda entry: entry.split("=", 1)[0].casefold())
    block = "\x00".join(items) + "\x00\x00"
    return ctypes.create_unicode_buffer(block, len(block))


class ConPTY:
    """A Windows pseudo console (ConPTY) that makes stdin/stdout/stderr a real terminal."""

    def __init__(self, width: int = 120, height: int = 40) -> None:
        self.width = max(20, int(width))
        self.height = max(5, int(height))
        self.api = ctypes.WinDLL("kernel32", use_last_error=True)
        _configure_kernel32(self.api)
        self.hPC: ctypes.c_void_p | None = None
        self.hProcess: w.HANDLE | None = None
        self.hJob: w.HANDLE | None = None
        self.hInWrite: w.HANDLE | None = None
        self.hOutRead: w.HANDLE | None = None
        self.pid: int | None = None
        self.exit_code: int | None = None
        self._closed = False
        self._attr_buf = None
        self._attr_list = None
        self._env_buf = None
        self._lock = threading.RLock()

    # ------------------------------------------------------------------
    def _create_kill_job(self) -> w.HANDLE | None:
        """Create a Job Object that terminates all child processes on stop/close."""
        h_job = self.api.CreateJobObjectW(None, None)
        if not h_job:
            return None
        info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok = self.api.SetInformationJobObject(
            h_job,
            JobObjectExtendedLimitInformation,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            self.api.CloseHandle(h_job)
            return None
        return h_job

    def spawn(self, argv: list[str], cwd: str | None = None, env: dict | None = None) -> int:
        """Spawn argv attached to the pseudo console. Returns the PID."""
        api = self.api

        # Pipes do not need inheritance when attached via ConPTY attribute list.
        h_in_read = w.HANDLE()
        h_in_write = w.HANDLE()
        if not api.CreatePipe(ctypes.byref(h_in_read), ctypes.byref(h_in_write), None, 0):
            raise ctypes.WinError(ctypes.get_last_error())

        h_out_read = w.HANDLE()
        h_out_write = w.HANDLE()
        if not api.CreatePipe(ctypes.byref(h_out_read), ctypes.byref(h_out_write), None, 0):
            api.CloseHandle(h_in_read)
            api.CloseHandle(h_in_write)
            raise ctypes.WinError(ctypes.get_last_error())

        h_pc = ctypes.c_void_p()
        coord = COORD(X=self.width, Y=self.height)
        hr = api.CreatePseudoConsole(coord, h_in_read, h_out_write, 0, ctypes.byref(h_pc))
        # ConPTY has duplicated what it needs; close our copies of its pipe ends.
        api.CloseHandle(h_in_read)
        api.CloseHandle(h_out_write)
        if hr != 0:
            api.CloseHandle(h_in_write)
            api.CloseHandle(h_out_read)
            raise ctypes.WinError(hr)

        self.hPC = h_pc
        self.hInWrite = h_in_write
        self.hOutRead = h_out_read

        # Build PROC_THREAD_ATTRIBUTE_LIST with the pseudo console handle.
        size = ctypes.c_size_t(0)
        api.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(size))
        buf = ctypes.create_string_buffer(size.value)
        attr_list = ctypes.c_void_p(ctypes.addressof(buf))
        if not api.InitializeProcThreadAttributeList(attr_list, 1, 0, ctypes.byref(size)):
            err = ctypes.get_last_error()
            self.close()
            raise ctypes.WinError(err)

        self._attr_buf = buf
        self._attr_list = attr_list

        # IMPORTANT: pass hPC directly (NOT a pointer to hPC).
        if not api.UpdateProcThreadAttribute(
            attr_list,
            0,
            PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
            h_pc,
            ctypes.sizeof(ctypes.c_void_p),
            None,
            None,
        ):
            err = ctypes.get_last_error()
            self.close()
            raise ctypes.WinError(err)

        cmd_line = subprocess.list2cmdline(argv)
        cmd_buf = ctypes.create_unicode_buffer(cmd_line)

        env_buf = _build_env_block(env)
        self._env_buf = env_buf
        env_ptr = ctypes.c_void_p(ctypes.addressof(env_buf)) if env_buf is not None else None

        si = STARTUPINFOEXW()
        si.StartupInfo.cb = ctypes.sizeof(STARTUPINFOEXW)
        # Required when the parent process itself has redirected stdio handles;
        # leaving hStd* NULL tells Windows to wire stdio to the pseudo console.
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES
        si.lpAttributeList = attr_list

        pi = PROCESS_INFORMATION()
        creation_flags = EXTENDED_STARTUPINFO_PRESENT
        if env_ptr is not None:
            creation_flags |= CREATE_UNICODE_ENVIRONMENT

        ok = api.CreateProcessW(
            None,
            cmd_buf,
            None,
            None,
            False,
            creation_flags,
            env_ptr,
            cwd or None,
            ctypes.byref(si),
            ctypes.byref(pi),
        )
        if not ok:
            err = ctypes.get_last_error()
            self.close()
            raise ctypes.WinError(err)

        # Attach child to a kill-on-close job so child trees terminate on cancel.
        h_job = self._create_kill_job()
        if h_job is not None:
            if api.AssignProcessToJobObject(h_job, pi.hProcess):
                self.hJob = h_job
            else:
                api.CloseHandle(h_job)

        api.CloseHandle(pi.hThread)
        self.hProcess = pi.hProcess
        self.pid = pi.dwProcessId
        self.exit_code = None
        return self.pid

    # ------------------------------------------------------------------
    def resize(self, width: int, height: int) -> bool:
        """Resize the pseudo console dimensions."""
        with self._lock:
            if self._closed or self.hPC is None:
                return False
            self.width = max(20, int(width))
            self.height = max(5, int(height))
            hr = self.api.ResizePseudoConsole(self.hPC, COORD(X=self.width, Y=self.height))
            return hr == 0

    def write_input(self, text: str) -> bool:
        """Send UTF-8 text to the child process stdin via the pseudo console."""
        data = text.encode("utf-8")
        if not data:
            return True
        written = w.DWORD(0)
        with self._lock:
            if self._closed or self.hInWrite is None:
                return False
            try:
                ok = self.api.WriteFile(
                    self.hInWrite,
                    data,
                    len(data),
                    ctypes.byref(written),
                    None,
                )
            except OSError:
                return False
        return bool(ok) and written.value == len(data)

    def send_ctrl_c(self) -> bool:
        """Send Ctrl+C (ETX) to the pseudo console input stream."""
        return self.write_input("\x03")

    def close_input(self) -> None:
        """Close the input pipe handle to signal EOF to the child process."""
        with self._lock:
            if self.hInWrite is not None:
                try:
                    self.api.CloseHandle(self.hInWrite)
                except OSError:
                    pass
                self.hInWrite = None

    def is_running(self) -> bool:
        """Return True if the child process is still running."""
        with self._lock:
            if self.hProcess is None:
                return False
            code = w.DWORD(0)
            ok = self.api.GetExitCodeProcess(self.hProcess, ctypes.byref(code))
            if not ok:
                return False
            return code.value == STILL_ACTIVE

    def read_available(self, size: int = 4096) -> bytes | None:
        """Read available output bytes from the pseudo console.

        Returns bytes if data was read, None if no data is available yet,
        or b"" on EOF (pipe broken / closed).
        """
        with self._lock:
            if self._closed or self.hOutRead is None:
                return b""
            h_out = self.hOutRead
            avail = w.DWORD(0)
            left = w.DWORD(0)
            ok = self.api.PeekNamedPipe(
                h_out, None, 0, None, ctypes.byref(avail), ctypes.byref(left)
            )
            if not ok:
                err = ctypes.get_last_error()
                if err in (ERROR_BROKEN_PIPE, ERROR_NO_DATA):
                    return b""
                return None
            if avail.value == 0:
                return None
            to_read = min(avail.value, max(1, size))
            buf = ctypes.create_string_buffer(to_read)
            read = w.DWORD(0)
            ok = self.api.ReadFile(h_out, buf, to_read, ctypes.byref(read), None)
            if not ok:
                err = ctypes.get_last_error()
                if err in (ERROR_BROKEN_PIPE, ERROR_NO_DATA):
                    return b""
                return None
            if read.value == 0:
                return b""
            return bytes(buf.raw[:read.value])

    def wait(self, timeout_ms: int = INFINITE) -> int:
        """Wait for the child process to exit. Returns exit code or -1 if timed out."""
        with self._lock:
            h_proc = self.hProcess
        if h_proc is None:
            return self.exit_code if self.exit_code is not None else -1
        result = self.api.WaitForSingleObject(h_proc, timeout_ms)
        if result == WAIT_OBJECT_0:
            code = w.DWORD(0)
            self.api.GetExitCodeProcess(h_proc, ctypes.byref(code))
            self.exit_code = int(code.value)
            return self.exit_code
        return -1

    def stop(self) -> None:
        """Terminate the child process and its descendant tree."""
        with self._lock:
            h_job = self.hJob
            h_proc = self.hProcess
        if h_job is not None:
            try:
                self.api.TerminateJobObject(h_job, 1)
            except OSError:
                pass
        if h_proc is not None:
            try:
                self.api.TerminateProcess(h_proc, 1)
            except OSError:
                pass

    def close(self) -> None:
        """Release all handles and close the pseudo console cleanly."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            h_in = self.hInWrite
            self.hInWrite = None
            h_pc = self.hPC
            self.hPC = None
            h_out = self.hOutRead
            self.hOutRead = None
            h_job = self.hJob
            self.hJob = None
            h_proc = self.hProcess
            self.hProcess = None
            attr_list = self._attr_list
            self._attr_list = None
            self._attr_buf = None
            self._env_buf = None

        if h_in is not None:
            try:
                self.api.CloseHandle(h_in)
            except OSError:
                pass
        if h_pc is not None:
            try:
                self.api.ClosePseudoConsole(h_pc)
            except OSError:
                pass
        if h_out is not None:
            try:
                self.api.CloseHandle(h_out)
            except OSError:
                pass
        if h_job is not None:
            try:
                self.api.CloseHandle(h_job)
            except OSError:
                pass
        if h_proc is not None:
            try:
                self.api.CloseHandle(h_proc)
            except OSError:
                pass
        if attr_list is not None:
            try:
                self.api.DeleteProcThreadAttributeList(attr_list)
            except OSError:
                pass
