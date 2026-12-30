"""Ties a child process to this one: if ThreatLoop is killed, Windows ends the child too."""

import ctypes
from ctypes import wintypes

_KILL_ON_CLOSE, _LIMIT_INFORMATION = 0x2000, 9


class _Basic(ctypes.Structure):
    _fields_ = [("a", ctypes.c_int64), ("b", ctypes.c_int64), ("LimitFlags", wintypes.DWORD),
                ("c", ctypes.c_size_t), ("d", ctypes.c_size_t), ("e", wintypes.DWORD),
                ("f", ctypes.c_size_t), ("g", wintypes.DWORD), ("h", wintypes.DWORD)]


class _Extended(ctypes.Structure):
    _fields_ = [("Basic", _Basic), ("io", ctypes.c_uint64 * 6), ("memory", ctypes.c_size_t * 4)]


def end_with_us(process) -> int:
    """Returns a handle to keep. Windows closes it when this process ends, however it ends."""
    windows = ctypes.WinDLL("kernel32", use_last_error=True)
    windows.CreateJobObjectW.restype = wintypes.HANDLE
    windows.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    windows.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                                wintypes.DWORD]
    windows.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    job = windows.CreateJobObjectW(None, None)
    limits = _Extended()
    limits.Basic.LimitFlags = _KILL_ON_CLOSE
    if not (job and windows.SetInformationJobObject(job, _LIMIT_INFORMATION, ctypes.byref(limits),
                                                    ctypes.sizeof(limits))
            and windows.AssignProcessToJobObject(job, int(process._handle))):
        raise ctypes.WinError(ctypes.get_last_error())
    return job
