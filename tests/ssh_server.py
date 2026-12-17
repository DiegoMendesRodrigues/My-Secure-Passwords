"""A fake SSH server for the tests of the SSH terminal.

It listens on 127.0.0.1 only. The user ``tester`` logs in with the password
given to :func:`start` or with the public key given to it. The shell prints
a prompt, echoes what is typed and answers ``you said: <line>``; the line
``exit`` closes the channel. What arrives from the client is kept in the
log, and so is every login attempt, so the tests can tell what was sent.
"""

import io
import socket
import threading
import time
from collections.abc import Callable

import paramiko
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

USER = "tester"


class Server(paramiko.ServerInterface):
    """The server side of one connection."""

    def __init__(
        self,
        password: str,
        key: paramiko.PKey | None,
        attempts: list,
    ) -> None:
        self.password = password
        self.key = key
        self.attempts = attempts
        self.event = threading.Event()
        self.pty: tuple[int, int] | None = None

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_auth_password(self, user, password):
        self.attempts.append(("password", password))
        if user == USER and password == self.password:
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, user, key):
        self.attempts.append(("publickey", key.get_name()))
        if (
            self.key is not None
            and user == USER
            and key.asbytes() == self.key.asbytes()
        ):
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password,publickey"

    def check_channel_pty_request(self, channel, term, width, height, *rest):
        self.pty = (width, height)
        return True

    def check_channel_shell_request(self, channel):
        self.event.set()
        return True

    def check_channel_window_change_request(
        self, channel, width, height, pixelwidth, pixelheight
    ):
        self.pty = (width, height)
        return True


def _shell(channel: paramiko.Channel, log: dict) -> None:
    """Run the echo shell on a channel until ``exit`` or the client leaves."""
    channel.send(b"\x1b[32mWelcome to the fake server\x1b[0m\r\n$ ")
    buffer = b""
    while True:
        data = channel.recv(1024)
        if not data:
            break
        log["typed"] += data
        for byte in data:
            if byte == 13:
                line = buffer.decode()
                buffer = b""
                if line == "exit":
                    channel.close()
                    return
                channel.send(
                    b"\r\n" + f"you said: {line}".encode() + b"\r\n$ "
                )
            else:
                buffer += bytes([byte])
                channel.send(bytes([byte]))


def _handle(
    client: socket.socket,
    host_key: paramiko.PKey,
    password: str,
    key: paramiko.PKey | None,
    log: dict,
) -> None:
    """Serve one client connection, in its own thread."""
    transport = paramiko.Transport(client)
    transport.add_server_key(host_key)
    server = Server(password, key, log["auth"])
    log["server"] = server
    try:
        transport.start_server(server=server)
        channel = transport.accept(20)
        if channel is None:
            return
        server.event.wait(5)
        _shell(channel, log)
    except (OSError, EOFError, paramiko.SSHException):
        pass
    finally:
        transport.close()


def start(
    password: str = "secret",
    pubkey: paramiko.PKey | None = None,
    host_key: paramiko.PKey | None = None,
    port: int = 0,
) -> tuple[int, dict, socket.socket, paramiko.PKey]:
    """Start a fake server and return ``(port, log, socket, host_key)``.

    Close the returned socket to stop accepting connections. ``port`` 0
    takes a free port; a given port is reused, which tests use to simulate
    a server that was replaced.
    """
    if host_key is None:
        host_key = paramiko.RSAKey.generate(2048)
    listener = socket.socket()
    if port:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    # A listener closed a moment ago may still be held by its accept loop.
    deadline = time.monotonic() + 5
    while True:
        try:
            listener.bind(("127.0.0.1", port))
            break
        except OSError:
            if not port or time.monotonic() > deadline:
                raise
            time.sleep(0.05)
    listener.listen(5)
    log: dict = {"typed": b"", "server": None, "auth": []}

    # A timeout lets the loop notice a closed listener and let go of the
    # port (on Linux a blocked accept keeps the port bound after close).
    listener.settimeout(0.1)

    def accept_loop() -> None:
        while True:
            try:
                client, _address = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            client.settimeout(None)
            threading.Thread(
                target=_handle,
                args=(client, host_key, password, pubkey, log),
                daemon=True,
            ).start()

    threading.Thread(target=accept_loop, daemon=True).start()
    return listener.getsockname()[1], log, listener, host_key


def make_key(
    kind: str, passphrase: str | None = None
) -> tuple[str, paramiko.PKey]:
    """Create an OpenSSH private key.

    Returns the text of the key (as a user would paste it) and the same key
    as the server reads it, to accept it at login. ``kind`` is ``ed25519``
    or ``rsa``.
    """
    if kind == "ed25519":
        private = ed25519.Ed25519PrivateKey.generate()
    elif kind == "rsa":
        private = rsa.generate_private_key(65537, 2048)
    else:
        raise ValueError(kind)
    encryption = (
        serialization.BestAvailableEncryption(passphrase.encode())
        if passphrase
        else serialization.NoEncryption()
    )
    text = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.OpenSSH,
        encryption,
    ).decode()
    key_class = paramiko.Ed25519Key if kind == "ed25519" else paramiko.RSAKey
    server_side = key_class(
        file_obj=io.StringIO(text), password=passphrase or None
    )
    return text, server_side


def wait_for(predicate: Callable[[], bool], seconds: float = 10.0) -> bool:
    """Poll ``predicate`` until it is true or the time is over."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()
