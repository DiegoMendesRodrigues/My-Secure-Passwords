"""An SSH connection to a server, for the terminal window of the app.

The connection uses the data of a credential of the "SSH keys" structure:
the server (``host``), the user name and either the private key or the
password. When the credential has a private key, only the key is used (the
Password field is then taken as its passphrase and is never sent to the
server); without a key, the password logs in.

The first time a server is seen its host key is shown to the user, who must
accept it; the accepted keys are kept in a small file of the application. A
key that changed is refused unless the user replaces it knowingly.

This module has no GUI. Nothing it handles (keys, passwords, what goes
through the terminal) is written to a file or a log.
"""

import io
import json
import os
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import paramiko

from my_secure_passwords.models.entities import Credential

DEFAULT_PORT = 22
CONNECT_TIMEOUT = 15
KEEPALIVE_SECONDS = 30
TERM = "xterm-256color"

# Reasons a connection fails, for the interface to explain.
BAD_TARGET = "target"
BAD_KEY = "key"
NETWORK = "network"
HOST_KEY = "host_key"
AUTH = "auth"


class SshError(Exception):
    """The connection could not be made; ``reason`` says why."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(reason)
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class SshTarget:
    """Where to connect and as whom."""

    host: str
    port: int
    user: str

    def __str__(self) -> str:
        port = "" if self.port == DEFAULT_PORT else f":{self.port}"
        return f"{self.user}@{self.host}{port}"


@dataclass(frozen=True)
class HostKeyInfo:
    """The key a server showed, for the user to check."""

    host: str
    port: int
    key_type: str
    fingerprint: str
    changed: bool


# Asks whether to trust a host key.
ConfirmHost = Callable[[HostKeyInfo], bool]


def target_for(credential: Credential) -> SshTarget:
    """Read the server and the user of an SSH keys credential.

    The Server field may be ``host``, ``host:port`` or ``user@host:port``;
    a user in it wins over the User name field, and the Port field wins over
    a port in the Server field. Without any port, 22 is used.

    Raises:
        SshError: The credential has no usable server or user.
    """
    text = credential.fields.get("host", "").strip()
    user = credential.username.strip()
    if "@" in text:
        user, _, text = text.rpartition("@")
    port = DEFAULT_PORT
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        if rest.startswith(":"):
            text_port = rest[1:]
        else:
            text_port = ""
    else:
        host, _, text_port = text.partition(":")
        if text_port and ":" in text_port:
            host, text_port = text, ""
    # The Port field, when filled in, wins over a port written in the server.
    field_port = credential.fields.get("port", "").strip()
    if field_port:
        text_port = field_port
    if text_port:
        if not text_port.isdigit() or not 0 < int(text_port) < 65536:
            raise SshError(BAD_TARGET)
        port = int(text_port)
    host, user = host.strip(), user.strip()
    if not host or not user or any(c.isspace() for c in host + user):
        raise SshError(BAD_TARGET)
    return SshTarget(host, port, user)


class KnownHosts:
    """The host keys the user accepted, in a small JSON file."""

    # One lock for every file: connections open from several threads.
    _lock = threading.Lock()

    def __init__(self, path: Path) -> None:
        self._path = path

    def _read(self) -> dict[str, dict[str, str]]:
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    @staticmethod
    def _name(host: str, port: int) -> str:
        return f"{host.lower()}:{port}"

    def status(
        self, host: str, port: int, key_type: str, fingerprint: str
    ) -> str:
        """Return ``known``, ``new`` or ``changed``."""
        saved = self._read().get(self._name(host, port))
        if not isinstance(saved, dict):
            return "new"
        same = (
            saved.get("type") == key_type
            and saved.get("fingerprint") == fingerprint
        )
        return "known" if same else "changed"

    def remember(
        self, host: str, port: int, key_type: str, fingerprint: str
    ) -> None:
        """Keep a key as trusted, replacing the older one of the server."""
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            data = self._read()
            data[self._name(host, port)] = {
                "type": key_type,
                "fingerprint": fingerprint,
            }
            temporary = self._path.with_name(
                f"{self._path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
            )
            temporary.write_text(json.dumps(data, indent=1), encoding="utf-8")
            os.replace(temporary, self._path)


def _fingerprint(key: paramiko.PKey) -> str:
    import base64
    import hashlib

    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


class _HostPolicy(paramiko.MissingHostKeyPolicy):
    """Check every host key against the known ones and the user."""

    def __init__(
        self, target: SshTarget, known: KnownHosts, confirm: ConfirmHost
    ) -> None:
        self._target = target
        self._known = known
        self._confirm = confirm

    def missing_host_key(
        self, client: paramiko.SSHClient, hostname: str, key: paramiko.PKey
    ) -> None:
        target = self._target
        key_type = key.get_name()
        fingerprint = _fingerprint(key)
        status = self._known.status(
            target.host, target.port, key_type, fingerprint
        )
        if status == "known":
            return
        info = HostKeyInfo(
            target.host,
            target.port,
            key_type,
            fingerprint,
            status == "changed",
        )
        if not self._confirm(info):
            raise paramiko.SSHException("the host key was refused")
        self._known.remember(target.host, target.port, key_type, fingerprint)


class SshConnection:
    """One interactive shell on a server."""

    def __init__(
        self,
        target: SshTarget,
        credential: Credential,
        known_hosts: KnownHosts,
        confirm_host: ConfirmHost,
        on_data: Callable[[bytes], None],
        on_close: Callable[[], None],
    ) -> None:
        self.target = target
        self._password = credential.password
        self._key_text = credential.fields.get("private_key", "").strip()
        self._known = known_hosts
        self._confirm = confirm_host
        self._on_data = on_data
        self._on_close = on_close
        self._client: paramiko.SSHClient | None = None
        self._channel: paramiko.Channel | None = None
        self._closed = threading.Event()

    def _load_key(self) -> paramiko.PKey | None:
        if not self._key_text:
            return None
        for kind in (
            paramiko.Ed25519Key,
            paramiko.RSAKey,
            paramiko.ECDSAKey,
        ):
            try:
                return kind.from_private_key(
                    io.StringIO(self._key_text), self._password or None
                )
            except (paramiko.SSHException, ValueError, TypeError):
                continue
        raise SshError(BAD_KEY)

    def open(self, columns: int, rows: int) -> None:
        """Connect, log in and start the shell (blocks until done).

        Raises:
            SshError: The connection failed.
        """
        key = self._load_key()
        target = self.target
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(
            _HostPolicy(target, self._known, self._confirm)
        )
        try:
            client.connect(
                target.host,
                port=target.port,
                username=target.user,
                password=None if key is not None else (self._password or None),
                pkey=key,
                look_for_keys=False,
                allow_agent=False,
                timeout=CONNECT_TIMEOUT,
                banner_timeout=CONNECT_TIMEOUT,
                auth_timeout=CONNECT_TIMEOUT,
            )
            transport = client.get_transport()
            if transport is not None:
                transport.set_keepalive(KEEPALIVE_SECONDS)
            channel = client.invoke_shell(
                term=TERM, width=columns, height=rows
            )
        except paramiko.AuthenticationException:
            client.close()
            raise SshError(AUTH) from None
        except paramiko.BadHostKeyException:
            client.close()
            raise SshError(HOST_KEY) from None
        except paramiko.SSHException as error:
            client.close()
            if "host key" in str(error):
                raise SshError(HOST_KEY) from None
            raise SshError(NETWORK, type(error).__name__) from None
        except (OSError, EOFError) as error:
            client.close()
            raise SshError(NETWORK, type(error).__name__) from None
        self._client, self._channel = client, channel
        threading.Thread(
            target=self._read, name="msp-ssh-terminal", daemon=True
        ).start()

    def _read(self) -> None:
        channel = self._channel
        try:
            while channel is not None and not self._closed.is_set():
                data = channel.recv(32768)
                if not data:
                    break
                self._on_data(data)
        except (OSError, EOFError, paramiko.SSHException):
            pass
        finally:
            was_open = not self._closed.is_set()
            self.close()
            if was_open:
                self._on_close()

    def send(self, data: bytes) -> None:
        """Send what the user typed."""
        channel = self._channel
        if channel is None or self._closed.is_set():
            return
        try:
            channel.sendall(data)
        except (OSError, EOFError, paramiko.SSHException):
            pass

    def resize(self, columns: int, rows: int) -> None:
        """Tell the server the terminal changed size."""
        channel = self._channel
        if channel is not None and not self._closed.is_set():
            try:
                channel.resize_pty(width=columns, height=rows)
            except (OSError, EOFError, paramiko.SSHException):
                pass

    def close(self) -> None:
        """End the connection."""
        self._closed.set()
        client, self._client = self._client, None
        self._channel = None
        if client is not None:
            client.close()
