"""Lock the vault after a period without user activity."""

import time
from collections.abc import Callable

from my_secure_passwords.core.vault_service import VaultService

LOCK_TIMEOUT_SECONDS = 3 * 60

Clock = Callable[[], float]


class Session:
    """The unlocked state of a vault and its inactivity deadline.

    The interface reports user input with :meth:`activity` and calls
    :meth:`check` periodically.

    Two clocks are compared because the monotonic clock can stand still
    while the computer is suspended, and the wall clock can be set back.
    The longest of the two idle times wins.
    """

    def __init__(
        self,
        service: VaultService,
        timeout: float = LOCK_TIMEOUT_SECONDS,
        clock: Clock = time.monotonic,
        wall_clock: Clock = time.time,
    ) -> None:
        """Start the inactivity period now."""
        self._service: VaultService | None = service
        self._timeout = timeout
        self._clock = clock
        self._wall_clock = wall_clock
        self._listeners: list[Callable[[], None]] = []
        self._mark()

    @property
    def is_locked(self) -> bool:
        """Tell whether the session ended."""
        return self._service is None

    @property
    def service(self) -> VaultService | None:
        """Return the vault service, or ``None`` once locked."""
        self.check()
        return self._service

    def add_lock_listener(self, listener: Callable[[], None]) -> None:
        """Call ``listener`` once, when the session locks."""
        self._listeners.append(listener)

    def activity(self) -> None:
        """Restart the inactivity period.

        Input that arrives after the deadline locks the session instead of
        reviving it.
        """
        if not self.check():
            self._mark()

    def check(self) -> bool:
        """Lock if the deadline passed and tell whether it is locked."""
        if not self.is_locked:
            idle = max(
                self._clock() - self._last,
                self._wall_clock() - self._last_wall,
            )
            if idle >= self._timeout:
                self.lock()
        return self.is_locked

    def lock(self) -> None:
        """Drop the data key and notify the listeners."""
        if self._service is None:
            return
        self._service.lock()
        self._service = None
        listeners, self._listeners = self._listeners, []
        for listener in listeners:
            listener()

    def _mark(self) -> None:
        """Remember the moment of the latest activity."""
        self._last = self._clock()
        self._last_wall = self._wall_clock()
