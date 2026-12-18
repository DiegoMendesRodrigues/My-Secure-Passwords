"""The native messaging host that Firefox starts for the extension.

The host is a thin relay and uses only the standard library, so that the
program Firefox launches is small and easy to audit. It reads one message
from the browser (a 4-byte length in the byte order of the machine, then
JSON), sends it to the application through the local channel (a 4-byte
big-endian length, then the same bytes) and writes the answer back to the
browser. It never looks inside the messages, which are encrypted between
the extension and the application, and it keeps nothing.

If the application is not running, the host answers
``{"t":"error","code":"app_not_running"}`` and keeps waiting, so the
extension can try again. If the channel breaks, it answers ``app_closed``
and exits; the browser then tells the extension, which connects again.
"""

import contextlib
import json
import os
import socket
import struct
import sys
import tempfile
from pathlib import Path
from typing import BinaryIO, Protocol

HOST_NAME = "my_secure_passwords"
EXTENSION_ID = "msp@mysecurepasswords.aplicativoia.online"
PIPE_NAME = r"\\.\pipe\msp-browser"
SOCKET_NAME = "msp-browser.sock"
# What the extension may send, and what the application may answer.
MAX_FROM_BROWSER = 128 * 1024
MAX_TO_BROWSER = 512 * 1024
CONNECT_SECONDS = 2.0


def default_location() -> str:
    """Return the pipe name or the socket path of the application."""
    if sys.platform == "win32":
        return PIPE_NAME
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    folder = (
        Path(runtime)
        if runtime
        else Path(tempfile.gettempdir()) / f"msp-{os.getuid()}"
    )
    return str(folder / SOCKET_NAME)


class _Link(Protocol):
    def read(self, count: int) -> bytes: ...

    def write(self, data: bytes) -> None: ...

    def close(self) -> None: ...


class _PipeLink:
    """A Windows named pipe, opened as a file."""

    def __init__(self, location: str) -> None:
        self._file = open(location, "r+b", buffering=0)  # noqa: SIM115

    def read(self, count: int) -> bytes:
        return self._file.read(count) or b""

    def write(self, data: bytes) -> None:
        self._file.write(data)

    def close(self) -> None:
        self._file.close()


class _SocketLink:
    """A Unix socket."""

    def __init__(self, location: str) -> None:
        self._socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._socket.settimeout(CONNECT_SECONDS)
        try:
            self._socket.connect(location)
        except OSError:
            self._socket.close()
            raise
        self._socket.settimeout(None)

    def read(self, count: int) -> bytes:
        return self._socket.recv(count)

    def write(self, data: bytes) -> None:
        self._socket.sendall(data)

    def close(self) -> None:
        self._socket.close()


def connect(location: str) -> _Link:
    """Open the channel of the application; ``OSError`` if it is closed."""
    if sys.platform == "win32":
        return _PipeLink(location)
    return _SocketLink(location)


def _read_exactly(source: BinaryIO | _Link, count: int) -> bytes:
    data = b""
    while len(data) < count:
        chunk = source.read(count - len(data))
        if not chunk:
            break
        data += chunk
    return data


def read_browser_message(stdin: BinaryIO) -> bytes | None:
    """Return the next message of the browser, or ``None`` at the end."""
    header = _read_exactly(stdin, 4)
    if len(header) < 4:
        return None
    (size,) = struct.unpack("=I", header)
    if size == 0 or size > MAX_FROM_BROWSER:
        return None
    body = _read_exactly(stdin, size)
    return body if len(body) == size else None


def write_browser_message(stdout: BinaryIO, body: bytes) -> None:
    """Send a message to the browser."""
    stdout.write(struct.pack("=I", len(body)) + body)
    stdout.flush()


def _error(code: str) -> bytes:
    return json.dumps({"t": "error", "code": code}).encode()


def _exchange(link: _Link, body: bytes) -> bytes | None:
    """Send a message to the application and return its answer."""
    link.write(struct.pack(">I", len(body)) + body)
    header = _read_exactly(link, 4)
    if len(header) < 4:
        return None
    (size,) = struct.unpack(">I", header)
    if size == 0 or size > MAX_TO_BROWSER:
        return None
    answer = _read_exactly(link, size)
    return answer if len(answer) == size else None


def run(stdin: BinaryIO, stdout: BinaryIO, location: str | None = None) -> int:
    """Relay messages until the browser or the application leaves."""
    location = location or default_location()
    link: _Link | None = None
    try:
        while True:
            message = read_browser_message(stdin)
            if message is None:
                return 0
            if link is None:
                try:
                    link = connect(location)
                except OSError:
                    write_browser_message(stdout, _error("app_not_running"))
                    continue
            try:
                answer = _exchange(link, message)
            except OSError:
                answer = None
            if answer is None:
                write_browser_message(stdout, _error("app_closed"))
                return 0
            write_browser_message(stdout, answer)
    finally:
        if link is not None:
            with contextlib.suppress(OSError):
                link.close()


def main() -> int:
    """Entry point: Firefox passes the manifest path and the extension id."""
    if sys.platform == "win32":
        import msvcrt

        msvcrt.setmode(sys.stdin.fileno(), os.O_BINARY)
        msvcrt.setmode(sys.stdout.fileno(), os.O_BINARY)
    return run(sys.stdin.buffer, sys.stdout.buffer)


if __name__ == "__main__":
    sys.exit(main())
