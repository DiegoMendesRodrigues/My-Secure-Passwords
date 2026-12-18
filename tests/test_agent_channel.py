"""Tests of the channel where SSH clients reach the agent.

The Windows pipe tests use a pipe name of their own, never the real one.
The Unix socket tests need ``socket.AF_UNIX``; they are skipped where the
system does not have it.
"""

import os
import socket
import struct
import sys
import threading
import time
import uuid
from pathlib import Path

import pytest

from my_secure_passwords.core.ssh_agent import MAX_MESSAGE
from my_secure_passwords.utils import agent_channel
from my_secure_passwords.utils.agent_channel import (
    MAX_CLIENTS,
    PIPE_NAME,
    ChannelError,
    PipeChannel,
    UnixChannel,
    default_location,
    open_channel,
)

WINDOWS = sys.platform == "win32"
HAS_UNIX_SOCKETS = hasattr(socket, "AF_UNIX")
needs_windows = pytest.mark.skipif(not WINDOWS, reason="needs Windows pipes")
needs_unix = pytest.mark.skipif(
    not HAS_UNIX_SOCKETS, reason="this system has no Unix sockets"
)
not_windows = pytest.mark.skipif(WINDOWS, reason="needs a Unix system")
TIMEOUT = 5


def _bounded(function, seconds: float = TIMEOUT):
    """Run ``function`` and fail the test instead of hanging on it."""
    result = {}

    def run() -> None:
        try:
            result["value"] = function()
        except BaseException as error:  # reported to the test below
            result["error"] = error

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(seconds)
    if thread.is_alive():
        pytest.fail("the channel did not answer in time")
    if "error" in result:
        raise result["error"]
    return result.get("value")


def _read_exact(read, count: int) -> bytes:
    data = b""
    while len(data) < count:
        chunk = read(count - len(data))
        if not chunk:
            break
        data += chunk
    return data


def _frame(message: bytes) -> bytes:
    return struct.pack(">I", len(message)) + message


def _echo_handler(seen: list):
    def handle(message: bytes, peer: str) -> bytes:
        seen.append((message, peer))
        return b"answer:" + message

    return handle


@pytest.fixture
def pipe_location() -> str:
    return rf"\\.\pipe\msp-test-{uuid.uuid4()}"


@pytest.fixture
def pipe_channel(pipe_location):
    """Return a pipe channel of the test's own name, stopped afterwards."""
    seen: list = []
    channel = PipeChannel(_echo_handler(seen), pipe_location)
    channel.seen = seen
    yield channel
    channel.stop()


def _connect(path: str, deadline: float = TIMEOUT):
    """Open the pipe as a client, waiting while the server gets ready."""
    end = time.monotonic() + deadline
    while True:
        try:
            return open(path, "r+b", buffering=0)
        except OSError:
            if time.monotonic() > end:
                raise
            time.sleep(0.02)


def _ask(client, message: bytes) -> bytes:
    client.write(_frame(message))
    header = _bounded(lambda: _read_exact(client.read, 4))
    assert len(header) == 4
    (size,) = struct.unpack(">I", header)
    return _bounded(lambda: _read_exact(client.read, size))


def _gone(client) -> bool:
    """Tell whether the server closed the client: no answer ever comes."""

    def read() -> bytes:
        try:
            return client.read(4)
        except OSError:
            return b""

    return _bounded(read) == b""


# Pipe channel: answers and framing


@needs_windows
def test_pipe_answers_a_message_with_the_handler_result(pipe_channel):
    pipe_channel.start()
    client = _connect(pipe_channel.location)
    try:
        assert _ask(client, b"hello") == b"answer:hello"
    finally:
        client.close()


@needs_windows
def test_pipe_serves_several_messages_on_one_connection(pipe_channel):
    pipe_channel.start()
    client = _connect(pipe_channel.location)
    try:
        answers = [_ask(client, bytes([letter])) for letter in b"abc"]
    finally:
        client.close()

    assert answers == [b"answer:a", b"answer:b", b"answer:c"]


@needs_windows
def test_pipe_hands_the_handler_the_message_and_a_str_peer(pipe_channel):
    pipe_channel.start()
    client = _connect(pipe_channel.location)
    try:
        _ask(client, b"who")
    finally:
        client.close()

    ((message, peer),) = pipe_channel.seen
    assert message == b"who"
    assert isinstance(peer, str)


@needs_windows
def test_pipe_drops_a_client_that_sends_an_empty_message(pipe_channel):
    pipe_channel.start()
    client = _connect(pipe_channel.location)
    try:
        client.write(struct.pack(">I", 0))

        assert _gone(client)
    finally:
        client.close()
    assert pipe_channel.seen == []


@needs_windows
def test_pipe_drops_a_client_that_sends_more_than_the_limit(pipe_channel):
    pipe_channel.start()
    client = _connect(pipe_channel.location)
    try:
        client.write(struct.pack(">I", MAX_MESSAGE + 1))

        assert _gone(client)
    finally:
        client.close()
    assert pipe_channel.seen == []


@needs_windows
def test_pipe_answers_a_message_of_exactly_the_limit(pipe_channel):
    pipe_channel.start()
    client = _connect(pipe_channel.location)
    try:
        body = b"x" * MAX_MESSAGE
        client.write(_frame(body))
        size = struct.unpack(
            ">I", _bounded(lambda: _read_exact(client.read, 4))
        )[0]
        assert size == len(b"answer:") + MAX_MESSAGE
    finally:
        client.close()


# Pipe channel: lifetime


@needs_windows
def test_pipe_running_follows_start_and_stop(pipe_location):
    channel = PipeChannel(_echo_handler([]), pipe_location)
    assert channel.running is False

    channel.start()
    assert channel.running is True
    channel.stop()

    assert channel.running is False


@needs_windows
def test_pipe_stop_closes_the_channel_for_new_clients(pipe_location):
    channel = PipeChannel(_echo_handler([]), pipe_location)
    channel.start()
    channel.stop()

    with pytest.raises(OSError):
        open(pipe_location, "r+b", buffering=0)


@needs_windows
def test_pipe_start_twice_does_not_start_a_second_server(pipe_channel):
    pipe_channel.start()
    thread = pipe_channel._thread
    pipe_channel.start()

    assert pipe_channel._thread is thread
    client = _connect(pipe_channel.location)
    try:
        assert _ask(client, b"once") == b"answer:once"
    finally:
        client.close()


@needs_windows
def test_pipe_start_and_stop_can_repeat(pipe_channel):
    for round_number in range(3):
        pipe_channel.start()
        client = _connect(pipe_channel.location)
        try:
            message = f"round{round_number}".encode()
            assert _ask(client, message) == b"answer:" + message
        finally:
            client.close()
        pipe_channel.stop()
        assert pipe_channel.running is False


@needs_windows
def test_pipe_stop_without_start_is_safe(pipe_location):
    channel = PipeChannel(_echo_handler([]), pipe_location)

    channel.stop()
    channel.stop()

    assert channel.running is False


@needs_windows
def test_pipe_refuses_clients_beyond_the_limit_without_blocking(pipe_channel):
    pipe_channel.start()
    busy = []
    try:
        for index in range(MAX_CLIENTS):
            client = _connect(pipe_channel.location)
            busy.append(client)
            assert _ask(client, bytes([65 + index])) == (
                b"answer:" + bytes([65 + index])
            )

        extra_refused = False
        try:
            extra = open(pipe_channel.location, "r+b", buffering=0)
        except OSError:
            extra_refused = True
        else:
            extra_refused = _gone(extra)
            extra.close()
        assert extra_refused

        # The channel still answers the clients it already serves.
        assert _ask(busy[0], b"still") == b"answer:still"
    finally:
        for client in busy:
            client.close()

    time.sleep(0.2)
    newcomer = _connect(pipe_channel.location)
    try:
        assert _ask(newcomer, b"later") == b"answer:later"
    finally:
        newcomer.close()


# Unix socket channel


def _short_dir() -> Path:
    """A folder with a short path, since socket paths are length-limited."""
    import tempfile

    return Path(tempfile.mkdtemp(prefix="msp"))


@pytest.fixture
def socket_dir():
    import shutil

    folder = _short_dir()
    yield folder
    shutil.rmtree(folder, ignore_errors=True)


@pytest.fixture
def unix_channel(socket_dir):
    seen: list = []
    channel = UnixChannel(_echo_handler(seen), str(socket_dir / "a.sock"))
    channel.seen = seen
    yield channel
    channel.stop()


def _unix_client(path: str):
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(TIMEOUT)
    client.connect(path)
    return client


def _unix_ask(client, message: bytes) -> bytes:
    client.sendall(_frame(message))
    header = _read_exact(client.recv, 4)
    (size,) = struct.unpack(">I", header)
    return _read_exact(client.recv, size)


@needs_unix
def test_unix_socket_answers_and_serves_several_messages(unix_channel):
    unix_channel.start()
    client = _unix_client(unix_channel.location)
    try:
        assert _unix_ask(client, b"one") == b"answer:one"
        assert _unix_ask(client, b"two") == b"answer:two"
    finally:
        client.close()

    assert [message for message, _peer in unix_channel.seen] == [
        b"one",
        b"two",
    ]


@needs_unix
def test_unix_socket_is_removed_when_stopped(unix_channel):
    unix_channel.start()
    assert os.path.exists(unix_channel.location)

    unix_channel.stop()

    assert unix_channel.running is False
    assert not os.path.exists(unix_channel.location)


@needs_unix
def test_unix_socket_drops_a_connected_client_when_stopped(unix_channel):
    unix_channel.start()
    client = _unix_client(unix_channel.location)
    try:
        assert _unix_ask(client, b"one") == b"answer:one"

        unix_channel.stop()

        # The conversation ends at once, without another message.
        assert client.recv(1) == b""
    finally:
        client.close()


@needs_unix
def test_unix_socket_replaces_a_dead_socket_file(socket_dir):
    path = str(socket_dir / "dead.sock")
    leftover = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    leftover.bind(path)
    leftover.close()
    channel = UnixChannel(_echo_handler([]), path)
    try:
        channel.start()
        client = _unix_client(path)
        try:
            assert _unix_ask(client, b"fresh") == b"answer:fresh"
        finally:
            client.close()
    finally:
        channel.stop()


@needs_unix
def test_unix_socket_refuses_to_start_over_a_live_socket(socket_dir):
    path = str(socket_dir / "live.sock")
    alive = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    alive.bind(path)
    alive.listen(1)
    channel = UnixChannel(_echo_handler([]), path)
    try:
        with pytest.raises(ChannelError):
            channel.start()
        assert channel.running is False
    finally:
        alive.close()


@needs_unix
def test_unix_stop_without_start_is_safe(socket_dir):
    channel = UnixChannel(_echo_handler([]), str(socket_dir / "idle.sock"))

    channel.stop()

    assert channel.running is False


@needs_unix
@not_windows
def test_unix_socket_file_is_private_to_the_user(socket_dir):
    path = str(socket_dir / "mode.sock")
    channel = UnixChannel(_echo_handler([]), path)
    try:
        channel.start()

        assert (os.stat(path).st_mode & 0o777) == 0o600
        assert (os.stat(socket_dir).st_mode & 0o777) == 0o700
    finally:
        channel.stop()


# Choosing the channel and its location


@needs_windows
def test_default_location_on_windows_is_the_pipe_name():
    assert default_location() == PIPE_NAME


def test_default_location_on_other_systems_is_a_socket_file(monkeypatch):
    monkeypatch.setattr(agent_channel.sys, "platform", "linux")
    monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/1000")

    assert default_location() == str(
        Path("/run/user/1000") / agent_channel.SOCKET_NAME
    )


@pytest.mark.skipif(
    sys.platform != "win32", reason="the pipe needs ctypes.WinDLL (Windows)"
)
def test_open_channel_picks_the_pipe_on_windows(monkeypatch):
    monkeypatch.setattr(agent_channel.sys, "platform", "win32")
    location = rf"\\.\pipe\msp-test-{uuid.uuid4()}"

    channel = open_channel(_echo_handler([]), location)

    assert isinstance(channel, PipeChannel)
    assert channel.location == location
    assert channel.running is False


def test_open_channel_picks_the_socket_elsewhere(monkeypatch, socket_dir):
    monkeypatch.setattr(agent_channel.sys, "platform", "linux")
    path = str(socket_dir / "pick.sock")

    channel = open_channel(_echo_handler([]), path)

    assert isinstance(channel, UnixChannel)
    assert channel.location == path


@pytest.mark.skipif(
    sys.platform != "win32", reason="the pipe needs ctypes.WinDLL (Windows)"
)
def test_open_channel_without_a_location_uses_the_default(monkeypatch):
    monkeypatch.setattr(agent_channel.sys, "platform", "win32")

    channel = open_channel(_echo_handler([]))

    assert isinstance(channel, PipeChannel)
    assert channel.location == PIPE_NAME
