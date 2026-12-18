"""The local channel where the native host reaches the bridge (no GUI).

One conversation per host process, each with its own state (handshake,
keys, counters). The channel is the one of the SSH agent (pipe on Windows,
socket on Linux, both open only to the current user), with its own name.
"""

from my_secure_passwords.core.browser_bridge import (
    MAX_FRAME,
    BridgeServer,
    Connection,
)
from my_secure_passwords.native_host import default_location
from my_secure_passwords.utils import agent_channel

# A conversation may rest this long (the vault locks sooner anyway).
IDLE_SECONDS = 15 * 60
# Room for the base64 and the envelope around a frame.
MAX_MESSAGE = MAX_FRAME * 2


class _Answerer:
    """Gives the frames of one host to its conversation."""

    def __init__(self, connection: Connection) -> None:
        self._connection = connection

    def __call__(self, frame: bytes) -> bytes:
        return self._connection.handle(frame)

    @property
    def closed(self) -> bool:
        return self._connection.closed

    def close(self) -> None:
        self._connection.close()


def open_bridge_channel(server: BridgeServer, location: str | None = None):
    """Return the channel (not started) that serves the bridge."""
    return agent_channel.open_channel(
        None,
        location or default_location(),
        factory=lambda _peer: _Answerer(server.connection()),
        max_message=MAX_MESSAGE,
        idle_seconds=IDLE_SECONDS,
        name="msp-browser",
    )
