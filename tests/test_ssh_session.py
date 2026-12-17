"""Tests of the SSH connection: targets, known host keys and the shell.

The connections go to a fake server on 127.0.0.1 (see ``ssh_server``). No
real server, no network and no real known-hosts file are used: every file
lives in a temporary folder.
"""

import json
import socket
import uuid

import pytest

from my_secure_passwords.core import ssh_session
from my_secure_passwords.core.ssh_session import (
    AUTH,
    BAD_KEY,
    BAD_TARGET,
    HOST_KEY,
    NETWORK,
    KnownHosts,
    SshConnection,
    SshError,
    SshTarget,
    target_for,
)
from my_secure_passwords.models.entities import Credential
from ssh_server import make_key, start, wait_for

PASSWORD = "secret"


def _cred(
    server: str,
    username: str = "tester",
    password: str = "",
    private_key: str = "",
    port: str | None = None,
) -> Credential:
    """Return an SSH keys credential that points at ``server``."""
    fields = {"host": server}
    if port is not None:
        fields["port"] = port
    if private_key:
        fields["private_key"] = private_key
    return Credential(
        id=uuid.uuid4(),
        category_id=uuid.uuid4(),
        icon="terminal",
        name="server",
        username=username,
        password=password,
        kind="ssh_key",
        fields=fields,
    )


@pytest.fixture
def servers():
    """Start fake servers; every listening socket is closed afterwards."""
    started = []

    def run(**kwargs):
        result = start(**kwargs)
        started.append(result[2])
        return result

    yield run
    for listener in started:
        listener.close()


class _Session:
    """One connection, with what it received and whether it closed."""

    def __init__(self, credential, known, confirm=None, port=None):
        self.data: list[bytes] = []
        self.closed: list[bool] = []
        self.asked = []
        self.connection = SshConnection(
            target_for(credential),
            credential,
            known,
            self._confirm(confirm),
            self.data.append,
            lambda: self.closed.append(True),
        )

    def _confirm(self, confirm):
        def ask(info):
            self.asked.append(info)
            return True if confirm is None else confirm(info)

        return ask

    def received(self) -> bytes:
        return b"".join(self.data)


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


# target_for


@pytest.mark.parametrize(
    ("server", "username", "expected"),
    [
        ("203.0.113.5", "ana", ("203.0.113.5", 22, "ana")),
        ("example.com:2200", "ana", ("example.com", 2200, "ana")),
        ("tester@example.com:2222", "ana", ("example.com", 2222, "tester")),
        ("ana@example.com", "", ("example.com", 22, "ana")),
        ("[::1]:2222", "ana", ("::1", 2222, "ana")),
        ("[::1]", "ana", ("::1", 22, "ana")),
        ("  example.com  ", " ana ", ("example.com", 22, "ana")),
    ],
)
def test_target_for_reads_host_port_and_user(server, username, expected):
    target = target_for(_cred(server, username=username))
    assert (target.host, target.port, target.user) == expected


@pytest.mark.parametrize(
    ("server", "username"),
    [
        ("host:0", "ana"),
        ("host:70000", "ana"),
        ("host:abc", "ana"),
        ("host:-1", "ana"),
        ("", "ana"),
        ("   ", "ana"),
        ("@host", "ana"),
        ("host@", "ana"),
        ("my host", "ana"),
        ("host", ""),
        ("host", "   "),
        ("host", "an a"),
    ],
)
def test_target_for_refuses_bad_servers_and_users(server, username):
    with pytest.raises(SshError) as error:
        target_for(_cred(server, username=username))
    assert error.value.reason == BAD_TARGET == "target"


@pytest.mark.parametrize(
    ("server", "port", "expected"),
    [
        ("example.com", "2200", 2200),
        ("example.com:22", "2200", 2200),
        ("example.com:2222", "2200", 2200),
        ("[::1]:2222", "2200", 2200),
        ("example.com", " 2200 ", 2200),
        ("example.com:2222", "", 2222),
        ("example.com:2222", "   ", 2222),
        ("example.com", "", 22),
        ("example.com", "65535", 65535),
    ],
)
def test_port_field_wins_over_the_port_in_the_server(server, port, expected):
    target = target_for(_cred(server, port=port))
    assert target.port == expected


@pytest.mark.parametrize("port", ["0", "70000", "abc", "22x", "-1", "2.5"])
def test_bad_port_field_is_refused(port):
    with pytest.raises(SshError) as error:
        target_for(_cred("example.com", port=port))
    assert error.value.reason == BAD_TARGET


def test_bad_port_field_is_refused_even_with_a_good_port_in_the_server():
    with pytest.raises(SshError) as error:
        target_for(_cred("example.com:2222", port="70000"))
    assert error.value.reason == BAD_TARGET


def test_str_of_target_leaves_out_the_default_port():
    assert str(SshTarget("host", 22, "ana")) == "ana@host"
    assert str(SshTarget("host", 2222, "ana")) == "ana@host:2222"


# KnownHosts


def test_known_hosts_of_a_missing_file_is_new(tmp_path):
    known = KnownHosts(tmp_path / "known_hosts.json")
    assert known.status("example.com", 22, "ssh-ed25519", "SHA256:a") == "new"


def test_remembered_key_is_known_and_another_one_is_changed(tmp_path):
    known = KnownHosts(tmp_path / "known_hosts.json")
    known.remember("example.com", 22, "ssh-ed25519", "SHA256:a")
    assert known.status("example.com", 22, "ssh-ed25519", "SHA256:a") == (
        "known"
    )
    assert known.status("example.com", 22, "ssh-ed25519", "SHA256:b") == (
        "changed"
    )
    assert known.status("example.com", 22, "ssh-rsa", "SHA256:a") == "changed"


def test_port_is_part_of_the_host_key_name(tmp_path):
    known = KnownHosts(tmp_path / "known_hosts.json")
    known.remember("example.com", 22, "ssh-ed25519", "SHA256:a")
    assert known.status("example.com", 2222, "ssh-ed25519", "SHA256:a") == (
        "new"
    )


def test_remember_replaces_the_older_key_of_the_server(tmp_path):
    path = tmp_path / "known_hosts.json"
    known = KnownHosts(path)
    known.remember("example.com", 22, "ssh-ed25519", "SHA256:old")
    known.remember("example.com", 22, "ssh-ed25519", "SHA256:new")
    assert known.status("example.com", 22, "ssh-ed25519", "SHA256:new") == (
        "known"
    )
    assert known.status("example.com", 22, "ssh-ed25519", "SHA256:old") == (
        "changed"
    )
    saved = json.loads(path.read_text(encoding="utf-8"))
    assert list(saved) == ["example.com:22"]


@pytest.mark.parametrize("content", ["{not json", "[1, 2, 3]", '"text"', ""])
def test_corrupted_file_counts_as_no_known_keys(tmp_path, content):
    path = tmp_path / "known_hosts.json"
    path.write_text(content, encoding="utf-8")
    known = KnownHosts(path)
    assert known.status("example.com", 22, "ssh-ed25519", "SHA256:a") == "new"
    known.remember("example.com", 22, "ssh-ed25519", "SHA256:a")
    assert known.status("example.com", 22, "ssh-ed25519", "SHA256:a") == (
        "known"
    )


def test_remember_writes_atomically_without_leftovers(tmp_path):
    folder = tmp_path / "data" / "nested"
    known = KnownHosts(folder / "known_hosts.json")
    known.remember("example.com", 22, "ssh-ed25519", "SHA256:a")
    known.remember("other.example", 22, "ssh-ed25519", "SHA256:b")
    assert sorted(item.name for item in folder.iterdir()) == [
        "known_hosts.json"
    ]


def test_host_names_are_not_case_sensitive(tmp_path):
    known = KnownHosts(tmp_path / "known_hosts.json")
    known.remember("Example.COM", 22, "ssh-ed25519", "SHA256:a")
    assert known.status("example.com", 22, "ssh-ed25519", "SHA256:a") == (
        "known"
    )
    assert known.status("EXAMPLE.com", 22, "ssh-ed25519", "SHA256:a") == (
        "known"
    )


# SshConnection against the fake server


def test_password_login_opens_the_shell(servers, tmp_path):
    port, log, _listener, _key = servers(password=PASSWORD)
    session = _Session(
        _cred(f"127.0.0.1:{port}", password=PASSWORD),
        KnownHosts(tmp_path / "kh.json"),
    )
    try:
        session.connection.open(100, 30)
        assert wait_for(lambda: b"Welcome" in session.received())
    finally:
        session.connection.close()
    assert ("password", PASSWORD) in log["auth"]


@pytest.mark.parametrize("kind", ["ed25519", "rsa"])
def test_key_login_uses_the_key(servers, tmp_path, kind):
    text, server_key = make_key(kind)
    port, log, _listener, _key = servers(pubkey=server_key)
    session = _Session(
        _cred(f"127.0.0.1:{port}", private_key=text),
        KnownHosts(tmp_path / "kh.json"),
    )
    try:
        session.connection.open(100, 30)
        assert wait_for(lambda: b"Welcome" in session.received())
    finally:
        session.connection.close()
    assert any(kind_ == "publickey" for kind_, _ in log["auth"])


def test_password_is_not_sent_when_there_is_a_key(servers, tmp_path):
    text, server_key = make_key("ed25519")
    port, log, _listener, _key = servers(
        password="other-password", pubkey=server_key
    )
    session = _Session(
        _cred(f"127.0.0.1:{port}", password=PASSWORD, private_key=text),
        KnownHosts(tmp_path / "kh.json"),
    )
    try:
        session.connection.open(100, 30)
    finally:
        session.connection.close()
    assert log["auth"]
    assert all(kind_ == "publickey" for kind_, _ in log["auth"])
    assert ("password", PASSWORD) not in log["auth"]


def test_encrypted_key_uses_the_password_as_passphrase(servers, tmp_path):
    passphrase = "ana-passphrase-7"
    text, server_key = make_key("rsa", passphrase)
    port, _log, _listener, _key = servers(pubkey=server_key)
    session = _Session(
        _cred(f"127.0.0.1:{port}", password=passphrase, private_key=text),
        KnownHosts(tmp_path / "kh.json"),
    )
    try:
        session.connection.open(100, 30)
        assert wait_for(lambda: b"Welcome" in session.received())
    finally:
        session.connection.close()


def test_unreadable_key_is_a_key_error(servers, tmp_path):
    port, _log, _listener, _key = servers()
    session = _Session(
        _cred(f"127.0.0.1:{port}", private_key="this is not a key"),
        KnownHosts(tmp_path / "kh.json"),
    )
    with pytest.raises(SshError) as error:
        session.connection.open(100, 30)
    assert error.value.reason == BAD_KEY == "key"


def test_wrong_passphrase_is_a_key_error(servers, tmp_path):
    text, server_key = make_key("rsa", "right-passphrase")
    port, _log, _listener, _key = servers(pubkey=server_key)
    session = _Session(
        _cred(
            f"127.0.0.1:{port}", password="wrong-passphrase", private_key=text
        ),
        KnownHosts(tmp_path / "kh.json"),
    )
    with pytest.raises(SshError) as error:
        session.connection.open(100, 30)
    assert error.value.reason == BAD_KEY


def test_wrong_password_is_an_auth_error(servers, tmp_path):
    port, _log, _listener, _key = servers(password=PASSWORD)
    session = _Session(
        _cred(f"127.0.0.1:{port}", password="wrong"),
        KnownHosts(tmp_path / "kh.json"),
    )
    with pytest.raises(SshError) as error:
        session.connection.open(100, 30)
    assert error.value.reason == AUTH == "auth"


def test_closed_port_is_a_network_error(tmp_path):
    port = _free_port()
    session = _Session(
        _cred(f"127.0.0.1:{port}", password=PASSWORD),
        KnownHosts(tmp_path / "kh.json"),
    )
    with pytest.raises(SshError) as error:
        session.connection.open(100, 30)
    assert error.value.reason == NETWORK == "network"


def test_refused_host_key_is_an_error_and_nothing_is_saved(servers, tmp_path):
    port, _log, _listener, _key = servers(password=PASSWORD)
    path = tmp_path / "kh.json"
    session = _Session(
        _cred(f"127.0.0.1:{port}", password=PASSWORD),
        KnownHosts(path),
        confirm=lambda info: False,
    )
    with pytest.raises(SshError) as error:
        session.connection.open(100, 30)
    assert error.value.reason == HOST_KEY == "host_key"
    assert len(session.asked) == 1
    assert not path.exists()


def test_accepted_host_key_is_saved_and_not_asked_again(servers, tmp_path):
    port, _log, _listener, _key = servers(password=PASSWORD)
    path = tmp_path / "kh.json"
    credential = _cred(f"127.0.0.1:{port}", password=PASSWORD)
    first = _Session(credential, KnownHosts(path))
    second = _Session(credential, KnownHosts(path))
    try:
        first.connection.open(100, 30)
        assert len(first.asked) == 1
        assert first.asked[0].host == "127.0.0.1"
        assert first.asked[0].port == port
        assert first.asked[0].changed is False
        assert path.exists()
        second.connection.open(100, 30)
        assert second.asked == []
    finally:
        first.connection.close()
        second.connection.close()


def test_replaced_server_key_is_flagged_as_changed(servers, tmp_path):
    path = tmp_path / "kh.json"
    old_port, _log, old_listener, _key = servers(password=PASSWORD)
    credential = _cred(f"127.0.0.1:{old_port}", password=PASSWORD)
    first = _Session(credential, KnownHosts(path))
    try:
        first.connection.open(100, 30)
    finally:
        first.connection.close()
        old_listener.close()
    new_port, _log, new_listener, _key = servers(
        password=PASSWORD, port=old_port
    )
    assert new_port == old_port
    refused = _Session(
        credential, KnownHosts(path), confirm=lambda info: False
    )
    with pytest.raises(SshError) as error:
        refused.connection.open(100, 30)
    assert error.value.reason == HOST_KEY
    assert refused.asked[0].changed is True
    accepted = _Session(credential, KnownHosts(path))
    try:
        accepted.connection.open(100, 30)
        assert accepted.asked[0].changed is True
        assert accepted.asked[0].fingerprint.startswith("SHA256:")
        assert wait_for(lambda: b"Welcome" in accepted.received())
    finally:
        accepted.connection.close()
        new_listener.close()


def test_data_from_the_server_reaches_on_data(servers, tmp_path):
    port, _log, _listener, _key = servers(password=PASSWORD)
    session = _Session(
        _cred(f"127.0.0.1:{port}", password=PASSWORD),
        KnownHosts(tmp_path / "kh.json"),
    )
    try:
        session.connection.open(100, 30)
        assert wait_for(lambda: b"Welcome" in session.received())
        assert b"$ " in session.received()
    finally:
        session.connection.close()


def test_send_reaches_the_server_and_the_answer_comes_back(servers, tmp_path):
    port, log, _listener, _key = servers(password=PASSWORD)
    session = _Session(
        _cred(f"127.0.0.1:{port}", password=PASSWORD),
        KnownHosts(tmp_path / "kh.json"),
    )
    try:
        session.connection.open(100, 30)
        session.connection.send(b"hello\r")
        assert wait_for(lambda: log["typed"].endswith(b"hello\r"))
        assert wait_for(lambda: b"you said: hello" in session.received())
    finally:
        session.connection.close()


def test_resize_reaches_the_server_pty(servers, tmp_path):
    port, log, _listener, _key = servers(password=PASSWORD)
    session = _Session(
        _cred(f"127.0.0.1:{port}", password=PASSWORD),
        KnownHosts(tmp_path / "kh.json"),
    )
    try:
        session.connection.open(100, 30)
        assert wait_for(lambda: log["server"].pty == (100, 30))
        session.connection.resize(120, 40)
        assert wait_for(lambda: log["server"].pty == (120, 40))
        session.connection.resize(90, 25)
        assert wait_for(lambda: log["server"].pty == (90, 25))
    finally:
        session.connection.close()


def test_client_close_ends_the_connection_without_on_close(servers, tmp_path):
    port, _log, _listener, _key = servers(password=PASSWORD)
    session = _Session(
        _cred(f"127.0.0.1:{port}", password=PASSWORD),
        KnownHosts(tmp_path / "kh.json"),
    )
    session.connection.open(100, 30)
    assert wait_for(lambda: b"Welcome" in session.received())
    session.connection.close()
    assert session.closed == []
    session.connection.send(b"after close")
    session.connection.resize(10, 10)
    session.connection.close()
    assert session.closed == []


def test_server_exit_calls_on_close_once(servers, tmp_path):
    port, _log, _listener, _key = servers(password=PASSWORD)
    session = _Session(
        _cred(f"127.0.0.1:{port}", password=PASSWORD),
        KnownHosts(tmp_path / "kh.json"),
    )
    session.connection.open(100, 30)
    assert wait_for(lambda: b"Welcome" in session.received())
    session.connection.send(b"exit\r")
    assert wait_for(lambda: session.closed == [True])
    session.connection.send(b"ignored\r")
    session.connection.close()
    assert session.closed == [True]


def test_module_reasons_are_the_documented_strings():
    assert (
        ssh_session.BAD_TARGET,
        ssh_session.BAD_KEY,
        ssh_session.NETWORK,
        ssh_session.HOST_KEY,
        ssh_session.AUTH,
    ) == ("target", "key", "network", "host_key", "auth")


def test_port_field_is_the_port_used_to_connect(servers, tmp_path):
    port, log, _listener, _key = servers(password=PASSWORD)
    session = _Session(
        _cred("127.0.0.1", password=PASSWORD, port=str(port)),
        KnownHosts(tmp_path / "kh.json"),
    )
    try:
        session.connection.open(100, 30)
        assert session.connection.target.port == port
        assert wait_for(lambda: b"Welcome" in session.received())
    finally:
        session.connection.close()
