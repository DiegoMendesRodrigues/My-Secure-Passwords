"""Tests of Auto-Type: availability, the order of the keys and the backends.

No key is ever sent here: the Windows and xdotool calls are replaced by
fakes that record what would have been typed.
"""

import ctypes
import subprocess
import sys

import pytest

from my_secure_passwords.utils import autotype
from my_secure_passwords.utils.autotype import AutoTypeError

USER = "ana@example.com"
SECRET = "p@ss wörd 😀"

# Windows key event flags and virtual keys used by the backend.
KEYEVENTF_KEYUP = 0x0002
KEYEVENTF_UNICODE = 0x0004
VK_TAB = 0x09


def _yes(name: str) -> str:
    return f"/usr/bin/{name}"


def _no(name: str) -> None:
    return None


class _RecordingBackend:
    """Stand-in backend that records the calls in order."""

    def __init__(self) -> None:
        self.calls: list[tuple] = []

    def text(self, value: str) -> None:
        self.calls.append(("text", value))

    def tab(self) -> None:
        self.calls.append(("tab",))


# Availability


@pytest.mark.parametrize(
    ("platform", "environ", "which", "expected"),
    [
        ("win32", {}, _no, (True, "")),
        ("win32", {"DISPLAY": ""}, _no, (True, "")),
        (
            "linux",
            {"XDG_SESSION_TYPE": "wayland", "DISPLAY": ":0"},
            _yes,
            (False, "wayland"),
        ),
        (
            "linux",
            {"XDG_SESSION_TYPE": "Wayland"},
            _yes,
            (False, "wayland"),
        ),
        ("linux", {"WAYLAND_DISPLAY": "wayland-0"}, _yes, (False, "wayland")),
        (
            "linux",
            {"WAYLAND_DISPLAY": "wayland-0", "DISPLAY": ":0"},
            _yes,
            (True, ""),
        ),
        ("linux", {}, _yes, (False, "no-display")),
        ("linux", {"DISPLAY": ":0"}, _no, (False, "no-xdotool")),
        ("linux", {"DISPLAY": ":0"}, _yes, (True, "")),
        ("darwin", {"DISPLAY": ":0"}, _yes, (False, "unsupported")),
    ],
)
def test_availability_tells_whether_and_why(
    platform, environ, which, expected
):
    assert autotype.availability(platform, environ, which) == expected


def test_availability_looks_for_xdotool_only_on_x11():
    asked = []

    def which(name):
        asked.append(name)
        return _yes(name)

    autotype.availability("linux", {"DISPLAY": ":0"}, which)
    autotype.availability("linux", {"XDG_SESSION_TYPE": "wayland"}, which)

    assert asked == ["xdotool"]


def test_type_credential_refuses_when_unavailable(monkeypatch):
    monkeypatch.setattr(autotype, "availability", lambda: (False, "wayland"))

    with pytest.raises(AutoTypeError) as error:
        autotype.type_credential(USER, SECRET)

    assert str(error.value) == "wayland"


# The order of the keys


def test_user_name_tab_and_password_are_typed_in_that_order():
    backend = _RecordingBackend()

    autotype.type_credential(USER, SECRET, backend)

    assert backend.calls == [
        ("text", USER),
        ("tab",),
        ("text", SECRET),
    ]


def test_enter_is_never_pressed():
    backend = _RecordingBackend()

    autotype.type_credential(USER, SECRET, backend)

    assert all(call != ("text", "\n") for call in backend.calls)
    assert all("\r" not in str(call) for call in backend.calls)
    assert all("\n" not in str(call) for call in backend.calls)


# xdotool backend


@pytest.fixture
def xdotool_calls(monkeypatch):
    """Record the programs run by the xdotool backend instead of running."""
    calls = []

    def fake_run(command, **kwargs):
        calls.append((list(command), kwargs))
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(autotype.subprocess, "run", fake_run)
    return calls


def test_xdotool_types_the_text_from_standard_input(xdotool_calls):
    autotype._XdotoolBackend().text(SECRET)

    command, kwargs = xdotool_calls[0]
    assert command == [
        "xdotool",
        "type",
        "--clearmodifiers",
        "--delay",
        "12",
        "--file",
        "-",
    ]
    assert kwargs["input"] == SECRET.encode("utf-8")


def test_xdotool_text_never_appears_in_the_arguments(xdotool_calls):
    autotype._XdotoolBackend().text(SECRET)
    autotype._XdotoolBackend().text(USER)
    autotype._XdotoolBackend().tab()

    for command, _kwargs in xdotool_calls:
        assert all(SECRET not in arg for arg in command)
        assert all(USER not in arg for arg in command)


def test_xdotool_empty_text_runs_nothing(xdotool_calls):
    autotype._XdotoolBackend().text("")

    assert xdotool_calls == []


def test_xdotool_tab_presses_tab_only(xdotool_calls):
    autotype._XdotoolBackend().tab()

    command, kwargs = xdotool_calls[0]
    assert command == ["xdotool", "key", "--clearmodifiers", "Tab"]
    assert kwargs.get("input") is None


@pytest.mark.parametrize(
    "error",
    [
        subprocess.CalledProcessError(1, "xdotool"),
        OSError("xdotool is missing"),
        subprocess.TimeoutExpired("xdotool", 30),
    ],
)
def test_xdotool_failures_raise_autotype_error(monkeypatch, error):
    def failing_run(*args, **kwargs):
        raise error

    monkeypatch.setattr(autotype.subprocess, "run", failing_run)

    with pytest.raises(AutoTypeError):
        autotype._XdotoolBackend().text(USER)
    with pytest.raises(AutoTypeError):
        autotype._XdotoolBackend().tab()


# Windows backend

windows_only = pytest.mark.skipif(
    sys.platform != "win32", reason="SendInput exists only on Windows"
)


class _FakeSendInput:
    """Record the INPUT structures instead of sending them."""

    def __init__(self, result: int = 1) -> None:
        self.result = result
        self.events: list[tuple[int, int, int]] = []

    def __call__(self, count, pointer, size) -> int:
        assert count == 1
        event = pointer._obj  # the structure behind ctypes.byref
        keyboard = event.u.ki
        self.events.append((keyboard.wVk, keyboard.wScan, keyboard.dwFlags))
        return self.result


@pytest.fixture
def send_input(monkeypatch):
    """Replace SendInput and the pause between characters."""
    fake = _FakeSendInput()
    monkeypatch.setattr(ctypes.windll.user32, "SendInput", fake)
    monkeypatch.setattr(autotype.time, "sleep", lambda seconds: None)
    return fake


@windows_only
def test_windows_text_sends_one_unicode_key_per_utf16_unit(send_input):
    autotype._WindowsBackend().text("aé😀")

    # The emoji is a surrogate pair: two UTF-16 units, each pressed and
    # released with the Unicode flag.
    units = [0x0061, 0x00E9, 0xD83D, 0xDE00]
    expected = []
    for unit in units:
        expected.append((0, unit, KEYEVENTF_UNICODE))
        expected.append((0, unit, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP))
    assert send_input.events == expected


@windows_only
def test_windows_key_up_has_the_key_up_flag(send_input):
    autotype._WindowsBackend().text("x")

    down, up = send_input.events
    assert down[2] & KEYEVENTF_KEYUP == 0
    assert up[2] & KEYEVENTF_KEYUP == KEYEVENTF_KEYUP


@windows_only
def test_windows_tab_presses_virtual_tab(send_input):
    autotype._WindowsBackend().tab()

    assert send_input.events == [
        (VK_TAB, 0, 0),
        (VK_TAB, 0, KEYEVENTF_KEYUP),
    ]


@windows_only
def test_windows_refused_input_raises_autotype_error(monkeypatch):
    refused = _FakeSendInput(result=0)
    monkeypatch.setattr(ctypes.windll.user32, "SendInput", refused)
    monkeypatch.setattr(autotype.time, "sleep", lambda seconds: None)

    with pytest.raises(AutoTypeError):
        autotype._WindowsBackend().text("a")
    with pytest.raises(AutoTypeError):
        autotype._WindowsBackend().tab()


@windows_only
def test_default_backend_is_the_windows_one_on_windows(
    send_input, monkeypatch
):
    monkeypatch.setattr(autotype, "availability", lambda: (True, ""))

    assert isinstance(autotype._default_backend(), autotype._WindowsBackend)
