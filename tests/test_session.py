"""Tests of the inactivity lock, with simulated clocks."""

import pytest

from my_secure_passwords.core.errors import LockedError
from my_secure_passwords.core.session import LOCK_TIMEOUT_SECONDS, Session
from my_secure_passwords.core.vault_service import VaultService


class FakeClock:
    """A clock moved by the test."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def parts(repository, kdf):
    """Return a session, its service and its two clocks."""
    service = VaultService.create(repository, "password", kdf)
    clock, wall = FakeClock(), FakeClock()
    return Session(service, clock=clock, wall_clock=wall), service, clock, wall


def test_timeout_is_three_minutes():
    assert LOCK_TIMEOUT_SECONDS == 180


def test_locks_only_at_the_deadline(parts):
    session, service, clock, wall = parts
    clock.now += 179.9
    wall.now += 179.9
    assert not session.check()
    clock.now += 0.1
    assert session.check()
    assert session.service is None
    with pytest.raises(LockedError):
        service.categories()


def test_activity_restarts_the_period(parts):
    session, service, clock, wall = parts
    for _ in range(3):
        clock.now += 100
        wall.now += 100
        session.activity()
    assert session.service is service


@pytest.mark.parametrize("which", [2, 3], ids=["monotonic", "wall"])
def test_either_clock_can_expire_the_session(parts, which):
    """Covers a suspended computer and a wall clock set back."""
    parts[which].now += 200
    assert parts[0].check()


def test_late_activity_does_not_revive(parts):
    session, _service, clock, _wall = parts
    clock.now += 200
    session.activity()
    assert session.is_locked


def test_listeners_run_once(parts):
    session, *_ = parts
    calls = []
    session.add_lock_listener(lambda: calls.append(1))
    session.lock()
    session.lock()
    assert calls == [1]
