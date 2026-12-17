"""Type the user name and the password into the window that has the focus.

Nothing goes through the clipboard. On Windows the characters are sent with
``SendInput`` as Unicode key events; on Linux the ``xdotool`` program types
them on X11, reading the text from its standard input so that it never
shows in the list of processes. Wayland does not let a program type into
another one, so Auto-Type is off there.
"""

import os
import shutil
import subprocess
import sys
import time
from collections.abc import Mapping
from typing import Protocol

# Pause between two characters, so slow programs do not drop any.
_CHAR_DELAY_SECONDS = 0.004


class AutoTypeError(Exception):
    """The text could not be typed."""


class Backend(Protocol):
    """Something that can type text and the Tab key."""

    def text(self, value: str) -> None:
        """Type the characters of ``value``."""

    def tab(self) -> None:
        """Press and release the Tab key."""


def availability(
    platform: str | None = None,
    environ: Mapping[str, str] | None = None,
    which=shutil.which,
) -> tuple[bool, str]:
    """Tell whether Auto-Type works here, and if not, why (in English).

    The reason is a fixed text so that the interface can translate it.
    """
    platform = sys.platform if platform is None else platform
    env = os.environ if environ is None else environ
    if platform == "win32":
        return True, ""
    if platform.startswith("linux"):
        session = env.get("XDG_SESSION_TYPE", "").lower()
        if session == "wayland" or (
            env.get("WAYLAND_DISPLAY") and not env.get("DISPLAY")
        ):
            return False, "wayland"
        if not env.get("DISPLAY"):
            return False, "no-display"
        if which("xdotool") is None:
            return False, "no-xdotool"
        return True, ""
    return False, "unsupported"


def type_credential(
    username: str, password: str, backend: Backend | None = None
) -> None:
    """Type the user name, Tab and the password. Enter is never pressed.

    Raises:
        AutoTypeError: The keys could not be sent.
    """
    backend = backend or _default_backend()
    backend.text(username)
    backend.tab()
    backend.text(password)


def _default_backend() -> Backend:
    available, reason = availability()
    if not available:
        raise AutoTypeError(reason)
    if sys.platform == "win32":
        return _WindowsBackend()
    return _XdotoolBackend()


class _XdotoolBackend:
    """Type on X11 with the xdotool program."""

    def text(self, value: str) -> None:
        if not value:
            return
        self._run(
            [
                "xdotool",
                "type",
                "--clearmodifiers",
                "--delay",
                "12",
                "--file",
                "-",
            ],
            value.encode("utf-8"),
        )

    def tab(self) -> None:
        self._run(["xdotool", "key", "--clearmodifiers", "Tab"], None)

    @staticmethod
    def _run(command: list[str], data: bytes | None) -> None:
        try:
            subprocess.run(
                command,
                input=data,
                check=True,
                timeout=30,
                capture_output=True,
            )
        except (OSError, subprocess.SubprocessError) as error:
            raise AutoTypeError("xdotool failed") from error


class _WindowsBackend:
    """Type on Windows with SendInput."""

    def __init__(self) -> None:
        import ctypes
        from ctypes import wintypes

        self._ctypes = ctypes
        ulong_ptr = ctypes.c_size_t

        class KeyboardInput(ctypes.Structure):
            _fields_ = (
                ("wVk", wintypes.WORD),
                ("wScan", wintypes.WORD),
                ("dwFlags", wintypes.DWORD),
                ("time", wintypes.DWORD),
                ("dwExtraInfo", ulong_ptr),
            )

        class MouseInput(ctypes.Structure):
            _fields_ = (
                ("dx", wintypes.LONG),
                ("dy", wintypes.LONG),
                ("mouseData", wintypes.DWORD),
                ("dwFlags", wintypes.DWORD),
                ("time", wintypes.DWORD),
                ("dwExtraInfo", ulong_ptr),
            )

        class HardwareInput(ctypes.Structure):
            _fields_ = (
                ("uMsg", wintypes.DWORD),
                ("wParamL", wintypes.WORD),
                ("wParamH", wintypes.WORD),
            )

        class InputUnion(ctypes.Union):
            _fields_ = (
                ("ki", KeyboardInput),
                ("mi", MouseInput),
                ("hi", HardwareInput),
            )

        class Input(ctypes.Structure):
            _fields_ = (("type", wintypes.DWORD), ("u", InputUnion))

        self._input = Input
        self._keyboard = KeyboardInput
        self._send = ctypes.windll.user32.SendInput
        self._send.argtypes = (
            wintypes.UINT,
            ctypes.POINTER(Input),
            ctypes.c_int,
        )
        self._send.restype = wintypes.UINT

    _KEYEVENTF_KEYUP = 0x0002
    _KEYEVENTF_UNICODE = 0x0004
    _VK_TAB = 0x09

    def _key(self, vk: int, scan: int, flags: int) -> None:
        event = self._input(
            1,
            self._input._fields_[1][1](
                ki=self._keyboard(vk, scan, flags, 0, 0)
            ),
        )
        if (
            self._send(
                1, self._ctypes.byref(event), self._ctypes.sizeof(event)
            )
            != 1
        ):
            raise AutoTypeError("SendInput failed")

    def text(self, value: str) -> None:
        data = value.encode("utf-16-le")
        for index in range(0, len(data), 2):
            unit = int.from_bytes(data[index : index + 2], "little")
            self._key(0, unit, self._KEYEVENTF_UNICODE)
            self._key(0, unit, self._KEYEVENTF_UNICODE | self._KEYEVENTF_KEYUP)
            time.sleep(_CHAR_DELAY_SECONDS)

    def tab(self) -> None:
        self._key(self._VK_TAB, 0, 0)
        self._key(self._VK_TAB, 0, self._KEYEVENTF_KEYUP)
