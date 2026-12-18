"""Tests of the native host, its channel and the Firefox registration.

A fake Firefox talks to the host through pipes, the host to a real channel
(a pipe of its own name on Windows, a socket in a temporary folder on
Linux) and the channel to the bridge of the application.
"""

import io
import json
import os
import struct
import sys
import threading
import uuid
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from browser_client import Client
from my_secure_passwords import native_host
from my_secure_passwords.core import browser_bridge as bb
from my_secure_passwords.utils import browser_channel, native_host_install
from my_secure_passwords.utils.native_host_install import InstallError

WINDOWS = sys.platform == "win32"
TIMEOUT = 10


class Backend(bb.Backend):
    def handle(self, request: dict) -> dict:
        return {"echo": request.get("type")}


def _location(tmp_path: Path) -> str:
    if WINDOWS:
        return rf"\\.\pipe\msp-browser-test-{uuid.uuid4().hex}"
    return str(tmp_path / "browser.sock")


@pytest.fixture
def bridge(tmp_path: Path):
    """Yield ``(server, location)`` with the channel open."""
    server = bb.BridgeServer(
        Ed25519PrivateKey.generate(),
        bb.PairingRegistry(),
        Backend(),
        lambda name, code: True,
    )
    location = _location(tmp_path)
    channel = browser_channel.open_bridge_channel(server, location)
    channel.start()
    yield server, location
    channel.stop()


class FakeFirefox:
    """Runs the host with pipes for stdin and stdout, like Firefox."""

    def __init__(self, location: str) -> None:
        in_r, self._in_w = os.pipe()
        self._out_r, out_w = os.pipe()
        self._stdin = os.fdopen(in_r, "rb")
        self._stdout = os.fdopen(out_w, "wb")
        self._to_host = os.fdopen(self._in_w, "wb")
        self._from_host = os.fdopen(self._out_r, "rb")
        self.code: list[int] = []
        self._thread = threading.Thread(
            target=lambda: self.code.append(
                native_host.run(self._stdin, self._stdout, location)
            ),
            daemon=True,
        )
        self._thread.start()

    def handle(self, frame: bytes) -> bytes:
        """Send a message and return the host's answer."""
        native_host.write_browser_message(self._to_host, frame)
        answer = native_host.read_browser_message(self._from_host)
        assert answer is not None
        return answer

    def quit(self) -> None:
        self._to_host.close()
        self._thread.join(TIMEOUT)
        assert not self._thread.is_alive()
        self._stdout.close()
        self._from_host.close()
        self._stdin.close()


@pytest.fixture
def firefox(bridge):
    browser = FakeFirefox(bridge[1])
    yield browser
    browser.quit()


def test_a_full_conversation_goes_through_the_host(bridge, firefox) -> None:
    client = Client()
    assert client.connect(firefox, pair=True)["ok"] is True
    assert client.ask(firefox, id=1, type="status")["echo"] == "status"
    assert len(bridge[0].registry.all()) == 1


def test_a_second_host_is_a_second_conversation(bridge, firefox) -> None:
    client = Client()
    client.connect(firefox, pair=True)
    other = FakeFirefox(bridge[1])
    try:
        again = Client(key=client.key, server_key=client.server_key)
        assert again.connect(other)["ok"] is True
        assert again.ask(other, id=1, type="status")["ok"] is True
        assert client.ask(firefox, id=2, type="status")["ok"] is True
    finally:
        other.quit()


def test_without_the_application_the_host_says_so(tmp_path: Path) -> None:
    browser = FakeFirefox(_location(tmp_path))
    try:
        for _ in range(2):
            reply = json.loads(browser.handle(b'{"t":"hello"}'))
            assert reply == {"t": "error", "code": "app_not_running"}
    finally:
        browser.quit()


def test_the_host_finds_the_application_when_it_starts_later(
    tmp_path: Path,
) -> None:
    location = _location(tmp_path)
    browser = FakeFirefox(location)
    try:
        first = json.loads(browser.handle(b'{"t":"hello"}'))
        assert first["code"] == "app_not_running"
        server = bb.BridgeServer(
            Ed25519PrivateKey.generate(),
            bb.PairingRegistry(),
            Backend(),
            lambda n, c: True,
        )
        channel = browser_channel.open_bridge_channel(server, location)
        channel.start()
        try:
            client = Client()
            assert client.connect(browser, pair=True)["ok"] is True
        finally:
            channel.stop()
    finally:
        browser.quit()


def test_the_host_leaves_when_the_application_closes(tmp_path: Path) -> None:
    server = bb.BridgeServer(
        Ed25519PrivateKey.generate(),
        bb.PairingRegistry(),
        Backend(),
        lambda n, c: True,
    )
    location = _location(tmp_path)
    channel = browser_channel.open_bridge_channel(server, location)
    channel.start()
    browser = FakeFirefox(location)
    try:
        client = Client()
        client.connect(browser, pair=True)
        channel.stop()
        reply = json.loads(
            browser.handle(client.frame({"id": 1, "type": "status"}))
        )
        assert reply["code"] == "app_closed"
        browser._thread.join(TIMEOUT)
        assert browser.code == [0]
    finally:
        channel.stop()
        browser.quit()


def test_a_broken_conversation_closes_the_channel_side(
    bridge, firefox
) -> None:
    reply = json.loads(firefox.handle(b"not json"))
    assert reply == {"t": "error", "code": "bad_frame"}
    # The channel dropped this client, so the host reports it and leaves.
    reply = json.loads(firefox.handle(b'{"t":"hello"}'))
    assert reply["code"] == "app_closed"


def test_oversized_and_empty_browser_messages_end_the_host() -> None:
    big = struct.pack("=I", native_host.MAX_FROM_BROWSER + 1) + b"x"
    assert native_host.read_browser_message(io.BytesIO(big)) is None
    assert (
        native_host.read_browser_message(io.BytesIO(struct.pack("=I", 0)))
        is None
    )
    assert native_host.read_browser_message(io.BytesIO(b"\x05\x00")) is None
    short = struct.pack("=I", 10) + b"abc"
    assert native_host.read_browser_message(io.BytesIO(short)) is None


def test_the_app_and_the_host_use_the_same_channel() -> None:
    assert browser_channel.default_location() == native_host.default_location()
    if WINDOWS:
        assert native_host.default_location() == native_host.PIPE_NAME


# Registration with Firefox


@pytest.fixture
def test_name() -> str:
    return f"msp_test_{uuid.uuid4().hex[:8]}"


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    return tmp_path / "home"


def test_manifest_names_only_our_extension() -> None:
    document = native_host_install.manifest("/x/host")
    assert document["allowed_extensions"] == [native_host.EXTENSION_ID]
    assert document["type"] == "stdio" and document["path"] == "/x/host"


def test_install_registers_and_uninstall_removes(
    tmp_path: Path, home: Path, test_name: str
) -> None:
    folder = tmp_path / "browser"
    assert not native_host_install.is_installed(test_name)
    path = native_host_install.install(folder, name=test_name)
    try:
        assert native_host_install.is_installed(test_name)
        document = json.loads(path.read_text(encoding="utf-8"))
        assert document["name"] == test_name
        assert Path(document["path"]).is_file()
        assert Path(document["path"]).parent == folder
    finally:
        native_host_install.uninstall(folder, test_name)
    assert not native_host_install.is_installed(test_name)
    assert not path.exists()
    native_host_install.uninstall(folder, test_name)  # nothing left: fine


def test_a_manifest_of_another_extension_is_not_ours(
    tmp_path: Path, home: Path, test_name: str
) -> None:
    folder = tmp_path / "browser"
    path = native_host_install.install(folder, name=test_name)
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
        document["allowed_extensions"] = ["other@example.org"]
        path.write_text(json.dumps(document), encoding="utf-8")
        assert not native_host_install.is_installed(test_name)
    finally:
        native_host_install.uninstall(folder, test_name)


def test_install_reports_a_folder_it_cannot_use(
    tmp_path: Path, home: Path, test_name: str
) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x")
    with pytest.raises(InstallError):
        native_host_install.install(blocker / "sub", name=test_name)
