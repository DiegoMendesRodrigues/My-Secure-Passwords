"""Tests of the process hardening and of the screen capture protection.

The real measures would change the pytest process itself, so every system
call is replaced by a fake. The fakes record the calls instead of making
them.
"""

import ctypes
import sys
import types

import pytest

from my_secure_passwords.utils import hardening

ENVIRONMENT = "MSP_NO_PROTECTION"
PRCTL_SET_DUMPABLE = 4
RLIMIT_CORE = 4


@pytest.fixture
def protection_on(monkeypatch):
    """Remove the variable that turns the protection off in the suite."""
    monkeypatch.delenv(ENVIRONMENT, raising=False)


@pytest.fixture
def linux(monkeypatch, protection_on):
    """Pretend to be on Linux, with a fake libc and a fake resource module.

    Returns a namespace with the recorded calls of both fakes.
    """
    recorded = types.SimpleNamespace(prctl=[], rlimits=[], prctl_result=0)

    class FakeLibc:
        def prctl(self, *args):
            recorded.prctl.append(args)
            return recorded.prctl_result

    fake_resource = types.ModuleType("resource")
    fake_resource.RLIMIT_CORE = RLIMIT_CORE

    def setrlimit(kind, limits):
        recorded.rlimits.append((kind, limits))

    fake_resource.setrlimit = setrlimit
    monkeypatch.setitem(sys.modules, "resource", fake_resource)
    monkeypatch.setattr(ctypes, "CDLL", lambda *args, **kwargs: FakeLibc())
    monkeypatch.setattr(sys, "platform", "linux")
    return recorded


class _FakeUser32:
    """Stand-in for user32.SetWindowDisplayAffinity."""

    def __init__(self, results=(), error=None) -> None:
        self.results = list(results)
        self.error = error
        self.calls: list[tuple[int, int]] = []

    def SetWindowDisplayAffinity(self, window_id, affinity) -> int:
        self.calls.append((window_id, affinity))
        if self.error is not None:
            raise self.error
        return self.results.pop(0)


@pytest.fixture
def windows(monkeypatch, protection_on):
    """Pretend to be on Windows, with a fake user32 that is set later."""
    monkeypatch.setattr(sys, "platform", "win32")

    def install(user32: _FakeUser32) -> _FakeUser32:
        fake_windll = types.SimpleNamespace(user32=user32)
        monkeypatch.setattr(ctypes, "windll", fake_windll, raising=False)
        return user32

    return install


# Environment switch


def test_the_switch_is_on_when_the_variable_is_not_set(monkeypatch):
    monkeypatch.delenv(ENVIRONMENT, raising=False)

    assert hardening.disabled_by_environment() is False


@pytest.mark.parametrize(
    ("value", "disabled"),
    [("", False), ("0", False), ("1", True)],
)
def test_the_switch_follows_the_variable(monkeypatch, value, disabled):
    monkeypatch.setenv(ENVIRONMENT, value)

    assert hardening.disabled_by_environment() is disabled


# Process protection


def test_nothing_is_applied_when_disabled(linux, monkeypatch):
    monkeypatch.setenv(ENVIRONMENT, "1")

    assert hardening.protect_process() == []
    assert linux.prctl == []
    assert linux.rlimits == []


def test_linux_protection_makes_the_process_not_dumpable(linux):
    applied = hardening.protect_process()

    assert linux.prctl == [(PRCTL_SET_DUMPABLE, 0, 0, 0, 0)]
    assert linux.rlimits == [(RLIMIT_CORE, (0, 0))]
    assert applied == ["dumpable", "core-limit"]


def test_linux_protection_reports_a_refused_prctl(linux):
    linux.prctl_result = -1

    assert hardening.protect_process() == ["core-limit"]


def test_linux_protection_keeps_what_was_applied_before_an_error(linux):
    def refused(kind, limits):
        raise ValueError("not allowed")

    # The fake module is removed again when the test ends.
    sys.modules["resource"].setrlimit = refused

    assert hardening.protect_process() == ["dumpable"]


def test_other_platforms_apply_nothing(monkeypatch, protection_on):
    monkeypatch.setattr(sys, "platform", "darwin")

    assert hardening.protect_process() == []


# Screen capture protection


def test_capture_protection_is_refused_when_disabled(windows, monkeypatch):
    monkeypatch.setenv(ENVIRONMENT, "1")
    user32 = windows(_FakeUser32(results=[1]))

    assert hardening.set_capture_protection(42, True) is False
    assert user32.calls == []


def test_capture_protection_is_refused_outside_windows(
    monkeypatch, protection_on
):
    monkeypatch.setattr(sys, "platform", "linux")

    assert hardening.set_capture_protection(42, True) is False
    assert hardening.set_capture_protection(42, False) is False


def test_enabled_uses_the_exclude_from_capture_flag(windows):
    user32 = windows(_FakeUser32(results=[1]))

    assert hardening.set_capture_protection(42, True) is True
    assert user32.calls == [(42, 0x11)]


def test_enabled_falls_back_to_the_monitor_flag(windows):
    user32 = windows(_FakeUser32(results=[0, 1]))

    assert hardening.set_capture_protection(42, True) is True
    assert user32.calls == [(42, 0x11), (42, 0x1)]


def test_enabled_reports_when_both_flags_are_refused(windows):
    user32 = windows(_FakeUser32(results=[0, 0]))

    assert hardening.set_capture_protection(42, True) is False
    assert user32.calls == [(42, 0x11), (42, 0x1)]


def test_disabled_clears_the_affinity(windows):
    user32 = windows(_FakeUser32(results=[1]))

    assert hardening.set_capture_protection(42, False) is True
    assert user32.calls == [(42, 0)]


def test_disabled_reports_a_refused_change(windows):
    windows(_FakeUser32(results=[0]))

    assert hardening.set_capture_protection(42, False) is False


def test_a_system_error_is_reported_as_not_applied(windows):
    windows(_FakeUser32(error=OSError("no such window")))

    assert hardening.set_capture_protection(42, True) is False
