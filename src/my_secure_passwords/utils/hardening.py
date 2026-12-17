"""Make it harder to read the secrets from outside the application.

* Windows: other programs cannot read or write the memory of the process
  (the access control list of the process denies it), crash dumps are not
  offered, and the windows are kept out of screenshots and screen sharing
  (``SetWindowDisplayAffinity``).
* Linux: the process is marked as not dumpable (no core file, no ``ptrace``
  or ``/proc/<pid>/mem`` reads by other programs of the same user) and core
  files are turned off. A program on X11 can still grab the screen; that is
  not something an application can prevent there.

Everything is best effort: a measure the system refuses is skipped, never
an error. ``MSP_NO_PROTECTION=1`` in the environment turns it all off, for
development and for taking screenshots of the application.
"""

import os
import sys

_WDA_NONE = 0x0
_WDA_MONITOR = 0x1
_WDA_EXCLUDEFROMCAPTURE = 0x11


def disabled_by_environment() -> bool:
    """Tell whether the environment asks to leave the process alone."""
    return os.environ.get("MSP_NO_PROTECTION", "") not in ("", "0")


def protect_process() -> list[str]:
    """Apply the process-wide measures; return the names of those applied."""
    if disabled_by_environment():
        return []
    if sys.platform == "win32":
        return _protect_windows()
    if sys.platform.startswith("linux"):
        return _protect_linux()
    return []


def _protect_linux() -> list[str]:
    applied = []
    try:
        import ctypes
        import resource

        libc = ctypes.CDLL(None, use_errno=True)
        # PR_SET_DUMPABLE = 4
        if libc.prctl(4, 0, 0, 0, 0) == 0:
            applied.append("dumpable")
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        applied.append("core-limit")
    except (OSError, ValueError, ImportError, AttributeError):
        pass
    return applied


def _protect_windows() -> list[str]:
    applied = []
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.windll.kernel32
        # No crash dialog or report that could write the memory to a file.
        kernel32.SetErrorMode(0x0001 | 0x0002)
        applied.append("error-mode")

        advapi32 = ctypes.windll.advapi32
        # Deny reading, writing and operating on the memory (0x38) to every
        # account; everything else stays allowed.
        sddl = "D:(D;;0x38;;;WD)(A;;0x1FFFFF;;;WD)"
        descriptor = ctypes.c_void_p()
        if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, 1, ctypes.byref(descriptor), None
        ):
            return applied
        present = wintypes.BOOL()
        defaulted = wintypes.BOOL()
        acl = ctypes.c_void_p()
        if advapi32.GetSecurityDescriptorDacl(
            descriptor,
            ctypes.byref(present),
            ctypes.byref(acl),
            ctypes.byref(defaulted),
        ):
            kernel32.GetCurrentProcess.restype = wintypes.HANDLE
            advapi32.SetSecurityInfo.argtypes = (
                wintypes.HANDLE,
                ctypes.c_int,
                wintypes.DWORD,
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_void_p,
            )
            # SE_KERNEL_OBJECT = 6, DACL_SECURITY_INFORMATION = 4
            status = advapi32.SetSecurityInfo(
                kernel32.GetCurrentProcess(), 6, 4, None, None, acl, None
            )
            if status == 0:
                applied.append("process-acl")
        kernel32.LocalFree(descriptor)
    except (OSError, AttributeError, ValueError):
        pass
    return applied


def set_capture_protection(window_id: int, enabled: bool) -> bool:
    """Keep a window out of screen captures (Windows only).

    Returns whether the system accepted the change.
    """
    if sys.platform != "win32" or disabled_by_environment():
        return False
    try:
        import ctypes

        affinity = ctypes.windll.user32.SetWindowDisplayAffinity
        if not enabled:
            return bool(affinity(window_id, _WDA_NONE))
        # Windows 10 2004 and later hide the window from every capture; an
        # older one can only show it black, which is the next best thing.
        return bool(
            affinity(window_id, _WDA_EXCLUDEFROMCAPTURE)
            or affinity(window_id, _WDA_MONITOR)
        )
    except (OSError, AttributeError):
        return False
