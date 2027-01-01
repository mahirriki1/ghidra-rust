"""Windows x64 observer for the opt-in measurement scripts. No process injection."""

from contextlib import contextmanager
import ctypes as c
from ctypes import wintypes as w
import time
from typing import NamedTuple


class ProcessEntry(c.Structure):
    _fields_ = [("size", w.DWORD), ("usage", w.DWORD), ("pid", w.DWORD),
                ("heap", c.c_size_t), ("module", w.DWORD), ("threads", w.DWORD),
                ("parent", w.DWORD), ("priority", w.LONG), ("flags", w.DWORD),
                ("exe", w.WCHAR * 260)]


class Counters(c.Structure):
    _fields_ = [("size", w.DWORD), ("page_faults", w.DWORD),
                ("peak_ws", c.c_size_t), ("working_set", c.c_size_t),
                ("peak_paged", c.c_size_t), ("paged", c.c_size_t),
                ("peak_nonpaged", c.c_size_t), ("nonpaged", c.c_size_t),
                ("pagefile", c.c_size_t), ("peak_pagefile", c.c_size_t),
                ("private", c.c_size_t)]


class Sample(NamedTuple):
    phase: str
    start: int
    end: int
    ticks: dict
    working_set: int
    private: int
    root_working_set: int
    root_private: int


kernel = c.WinDLL("kernel32", use_last_error=True)


def function(name, result, *args):
    api = getattr(kernel, name)
    api.argtypes, api.restype = args, result
    return api


snapshot = function("CreateToolhelp32Snapshot", w.HANDLE, w.DWORD, w.DWORD)
first = function("Process32FirstW", w.BOOL, w.HANDLE, c.POINTER(ProcessEntry))
next_entry = function("Process32NextW", w.BOOL, w.HANDLE, c.POINTER(ProcessEntry))
close = function("CloseHandle", w.BOOL, w.HANDLE)
open_process = function("OpenProcess", w.HANDLE, w.DWORD, w.BOOL, w.DWORD)
wait = function("WaitForSingleObject", w.DWORD, w.HANDLE, w.DWORD)
times = function("GetProcessTimes", w.BOOL, w.HANDLE, *([c.POINTER(w.FILETIME)] * 4))
system_times = function("GetSystemTimes", w.BOOL, *([c.POINTER(w.FILETIME)] * 3))
memory = function("K32GetProcessMemoryInfo", w.BOOL, w.HANDLE, c.POINTER(Counters), w.DWORD)


def ticks(value):
    return value.dwHighDateTime << 32 | value.dwLowDateTime


def cpu_times():
    idle, system, user = w.FILETIME(), w.FILETIME(), w.FILETIME()
    if not system_times(idle, system, user):
        raise c.WinError(c.get_last_error())
    # Windows includes idle in the kernel count.
    return ticks(system) + ticks(user), ticks(idle)


def children():
    handle = snapshot(2, 0)  # TH32CS_SNAPPROCESS
    if handle == w.HANDLE(-1).value:
        raise c.WinError(c.get_last_error())
    try:
        result = {}
        entry = ProcessEntry(size=c.sizeof(ProcessEntry))
        ok = first(handle, entry)
        for _ in range(65536):
            if not ok:
                if c.get_last_error() != 18:  # ERROR_NO_MORE_FILES
                    raise c.WinError(c.get_last_error())
                return result
            result.setdefault(entry.parent, []).append(entry.pid)
            ok = next_entry(handle, entry)
        raise ValueError("too many processes to sample")
    finally:
        close(handle)


@contextmanager
def process(pid):
    # SYNCHRONIZE | PROCESS_QUERY_INFORMATION | PROCESS_VM_READ
    handle = open_process(0x100000 | 0x400 | 0x10, False, pid)
    if not handle and c.get_last_error() != 87:  # ERROR_INVALID_PARAMETER after exit
        raise c.WinError(c.get_last_error())
    try:
        yield handle
    finally:
        if handle:
            close(handle)


def alive(handle):
    result = wait(handle, 0)
    if result not in (0, 258):  # WAIT_OBJECT_0 / WAIT_TIMEOUT
        raise c.WinError(c.get_last_error())
    return result == 258


def stat(pid):
    with process(pid) as handle:
        if not handle or not alive(handle):
            return None
        birth, exit_time, system, user = [w.FILETIME() for _ in range(4)]
        if not times(handle, birth, exit_time, system, user):
            raise c.WinError(c.get_last_error())
        counters = Counters(size=c.sizeof(Counters))
        ok = memory(handle, counters, counters.size)
        error = c.get_last_error()
        if not alive(handle):
            return None
        if not ok:
            raise c.WinError(error)
        return (ticks(birth), ticks(system) + ticks(user),
                counters.working_set // 1024, counters.private // 1024)


def sample(root, phase):
    start = time.perf_counter_ns()
    tree = children()
    pending = [(root, 0)]
    cpu = {}
    resident = private = root_ws = root_commit = 0
    while pending:
        pid, parent_birth = pending.pop()
        data = stat(pid)
        if not data or data[0] < parent_birth:
            continue  # A stale parent ID may now refer to a newer process.
        birth, used, ws, commit = data
        if (pid, birth) in cpu or len(cpu) >= 64:
            raise ValueError("unexpected measured process tree")
        cpu[pid, birth] = used
        if pid == root:
            root_ws, root_commit = ws, commit
        resident += ws
        private += commit
        pending.extend((p, birth) for p in tree.get(pid, ()))
    return Sample(phase, start, time.perf_counter_ns(), cpu, resident, private, root_ws, root_commit)


@contextmanager
def child_job(child):
    """Contain only the freshly launched headless process and its descendants."""
    create = function("CreateJobObjectW", w.HANDLE, c.c_void_p, w.LPCWSTR)
    assign = function("AssignProcessToJobObject", w.BOOL, w.HANDLE, w.HANDLE)
    terminate = function("TerminateJobObject", w.BOOL, w.HANDLE, w.UINT)
    job = create(None, None)
    if not job:
        raise c.WinError(c.get_last_error())
    try:
        # The Popen process handle stays open throughout assignment, pinning
        # the PID. PROCESS_SET_QUOTA | PROCESS_TERMINATE, no other processes.
        handle = open_process(0x100 | 0x1, False, child.pid)
        if not handle:
            raise c.WinError(c.get_last_error())
        try:
            if not assign(job, handle):
                raise c.WinError(c.get_last_error())
        finally:
            close(handle)
        try:
            yield
        finally:
            # No-op after a clean exit. Also reap the native decompiler
            # if the JVM times out or an observation fails.
            if not terminate(job, 1):
                raise c.WinError(c.get_last_error())
    finally:
        close(job)
