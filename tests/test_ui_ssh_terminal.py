"""Tests of the SSH terminal window and of its use from the main window.

The servers are the fake ones of ``ssh_server``, on 127.0.0.1. The host key
questions are answered by a fake, and the known hosts file lives in a
temporary folder. No message box is shown and the clipboard is never used.
"""

import threading
import uuid
from pathlib import Path

import pytest
from PySide6.QtCore import QSettings
from PySide6.QtGui import QKeySequence
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QMessageBox
from shiboken6 import isValid

from my_secure_passwords.core import ssh_agent, ssh_session
from my_secure_passwords.core.session import Session
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models.entities import Credential
from my_secure_passwords.models.sqlite_repository import SqliteRepository
from my_secure_passwords.ui.i18n import install_translators
from my_secure_passwords.ui.icons import ICON_NAMES
from my_secure_passwords.ui.shortcuts import DEFAULTS, shortcuts
from my_secure_passwords.ui.views import main_window
from my_secure_passwords.ui.views.help_dialogs import ShortcutsDialog
from my_secure_passwords.ui.views.main_window import MainWindow
from my_secure_passwords.ui.views.ssh_terminal_window import SshTerminalWindow
from my_secure_passwords.utils.clipboard import SecretClipboard
from ssh_server import start

PASSWORD = "correct horse battery"
SERVER_PASSWORD = "secret"


class _FakeBoard:
    """Stand-in for the system clipboard, which is never touched."""

    def __init__(self) -> None:
        self.value = ""

    def setMimeData(self, data) -> None:
        self.value = data.text()

    def setText(self, text: str) -> None:
        self.value = text

    def text(self) -> str:
        return self.value

    def clear(self) -> None:
        self.value = ""


def _text(window: SshTerminalWindow) -> str:
    """Return what the terminal of the window shows."""
    return "\n".join(line.rstrip() for line in window.terminal.screen.display)


def _credential(
    server: str,
    username: str = "tester",
    password: str = SERVER_PASSWORD,
) -> Credential:
    """Return an SSH keys credential that points at ``server``."""
    return Credential(
        id=uuid.uuid4(),
        category_id=uuid.uuid4(),
        icon="terminal",
        name="server",
        username=username,
        password=password,
        kind=ssh_agent.SSH_KIND,
        fields={"host": server},
    )


@pytest.fixture
def servers():
    """Start fake servers; their listening sockets are closed afterwards."""
    started = []

    def run(**kwargs):
        result = start(**kwargs)
        started.append(result[2])
        return result

    yield run
    for listener in started:
        listener.close()


@pytest.fixture
def known_hosts(tmp_path: Path) -> ssh_session.KnownHosts:
    return ssh_session.KnownHosts(tmp_path / "known_hosts.json")


@pytest.fixture
def asked(monkeypatch) -> dict:
    """Answer the host key questions of every window, and record them."""
    record = {"answer": True, "infos": []}

    def ask(self, info):
        record["infos"].append(info)
        return record["answer"]

    monkeypatch.setattr(SshTerminalWindow, "ask_host_key", ask)
    return record


@pytest.fixture
def make_window(qtbot, known_hosts, asked):
    """Return a factory of terminal windows for a fake server."""
    windows = []

    def build(
        port: int,
        password: str = SERVER_PASSWORD,
        username: str = "tester",
    ) -> SshTerminalWindow:
        credential = _credential(
            f"127.0.0.1:{port}", username=username, password=password
        )
        window = SshTerminalWindow(
            ssh_session.target_for(credential),
            credential,
            known_hosts,
        )
        qtbot.addWidget(window)
        windows.append(window)
        return window

    yield build
    for window in windows:
        window.shutdown()


# The terminal window


def test_window_shows_the_command_and_then_connects(
    qtbot, servers, make_window
):
    port, _log, _listener, _key = servers()
    window = make_window(port)
    window.show()
    window.start()
    assert f"$ ssh tester@127.0.0.1:{port}" in _text(window)
    assert f"Connecting to 127.0.0.1 port {port}" in _text(window)
    qtbot.waitUntil(lambda: window.connected, timeout=10000)
    assert "Connected." in _text(window)
    qtbot.waitUntil(lambda: "Welcome to the fake server" in _text(window))


def test_typed_text_reaches_the_server_and_the_answer_is_shown(
    qtbot, servers, make_window
):
    port, log, _listener, _key = servers()
    window = make_window(port)
    window.show()
    window.start()
    qtbot.waitUntil(lambda: window.connected, timeout=10000)
    window.terminal.typed.emit(b"hi there\r")
    qtbot.waitUntil(
        lambda: "you said: hi there" in _text(window), timeout=5000
    )
    assert log["typed"].endswith(b"hi there\r")


def test_first_connection_asks_and_a_refused_key_stops_it(
    qtbot, servers, make_window, asked, known_hosts
):
    asked["answer"] = False
    port, _log, _listener, _key = servers()
    window = make_window(port)
    window.show()
    window.start()
    qtbot.waitUntil(lambda: "was not accepted" in _text(window), timeout=10000)
    assert window.connected is False
    assert len(asked["infos"]) == 1
    assert asked["infos"][0].host == "127.0.0.1"
    assert asked["infos"][0].port == port
    assert asked["infos"][0].changed is False
    assert (
        known_hosts.status(
            "127.0.0.1",
            port,
            asked["infos"][0].key_type,
            asked["infos"][0].fingerprint,
        )
        == "new"
    )


def test_an_accepted_key_is_not_asked_again(
    qtbot, servers, make_window, asked
):
    port, _log, _listener, _key = servers()
    first = make_window(port)
    first.show()
    first.start()
    qtbot.waitUntil(lambda: first.connected, timeout=10000)
    second = make_window(port)
    second.show()
    second.start()
    qtbot.waitUntil(lambda: second.connected, timeout=10000)
    assert len(asked["infos"]) == 1


def test_wrong_password_is_reported_in_the_terminal(
    qtbot, servers, make_window
):
    port, _log, _listener, _key = servers()
    window = make_window(port, password="wrong")
    window.show()
    window.start()
    qtbot.waitUntil(
        lambda: "refused the login" in _text(window), timeout=10000
    )
    assert window.connected is False


def test_server_exit_shows_connection_closed(qtbot, servers, make_window):
    port, _log, _listener, _key = servers()
    window = make_window(port)
    window.show()
    window.start()
    qtbot.waitUntil(lambda: window.connected, timeout=10000)
    window.terminal.typed.emit(b"exit\r")
    qtbot.waitUntil(
        lambda: "Connection closed." in _text(window), timeout=5000
    )
    assert window.connected is False


def test_shutdown_ends_the_connection(qtbot, servers, make_window):
    port, _log, _listener, _key = servers()
    window = make_window(port)
    window.start()
    qtbot.waitUntil(lambda: window.connected, timeout=10000)
    connection = window.connection
    window.shutdown()
    assert window.connection is None
    assert window.connected is False
    assert connection._closed.is_set()


def test_close_event_ends_the_connection(qtbot, servers, make_window):
    port, _log, _listener, _key = servers()
    window = make_window(port)
    window.show()
    window.start()
    qtbot.waitUntil(lambda: window.connected, timeout=10000)
    connection = window.connection
    window.close()
    assert connection._closed.is_set()
    assert not window.isVisible()


def test_closing_during_the_connection_does_not_hang(
    qtbot, servers, make_window
):
    port, _log, _listener, _key = servers()
    window = make_window(port)
    window.start()
    window.shutdown()
    qtbot.waitUntil(
        lambda: (
            not any(
                thread.name == "msp-ssh-connect"
                for thread in threading.enumerate()
            )
        ),
        timeout=20000,
    )
    assert window.connected is False


def test_resizing_the_window_resizes_the_server_terminal(
    qtbot, servers, make_window
):
    port, log, _listener, _key = servers()
    window = make_window(port)
    window.show()
    window.start()
    qtbot.waitUntil(lambda: window.connected, timeout=10000)
    window.resize(1400, 900)
    qtbot.waitUntil(
        lambda: (
            log["server"].pty
            == (window.terminal.columns, window.terminal.rows)
        ),
        timeout=5000,
    )
    assert window.terminal.rows > 30


@pytest.mark.parametrize(
    (
        "language",
        "connecting",
        "connected",
        "refused",
        "closed",
    ),
    [
        (
            "pt_BR",
            "Conectando a 127.0.0.1 porta",
            "Conectado.",
            "O servidor recusou o login",
            "Conexão encerrada.",
        ),
        (
            "es",
            "Conectando a 127.0.0.1 puerto",
            "Conectado.",
            "El servidor rechazó el inicio de sesión",
            "Conexión cerrada.",
        ),
    ],
)
def test_window_texts_are_translated(
    qtbot,
    qapp,
    servers,
    make_window,
    language,
    connecting,
    connected,
    refused,
    closed,
):
    translators = install_translators(qapp, language)
    try:
        port, _log, _listener, _key = servers()
        refused_window = make_window(port, password="wrong")
        refused_window.show()
        refused_window.start()
        assert connecting in _text(refused_window)
        assert "Connecting to" not in _text(refused_window)
        qtbot.waitUntil(
            lambda: refused in _text(refused_window), timeout=10000
        )

        port2, _log2, _listener2, _key2 = servers()
        window = make_window(port2)
        window.show()
        window.start()
        qtbot.waitUntil(lambda: window.connected, timeout=10000)
        assert connected in _text(window)
        window.terminal.typed.emit(b"exit\r")
        qtbot.waitUntil(lambda: closed in _text(window), timeout=5000)
    finally:
        for translator in translators:
            qapp.removeTranslator(translator)


# The main window


@pytest.fixture(autouse=True)
def bound(tmp_path: Path, qapp):
    """Keep the shortcuts in a temporary settings file, never the registry."""
    settings = QSettings(
        str(tmp_path / "settings.ini"), QSettings.Format.IniFormat
    )
    shortcuts.bind(settings)
    yield settings
    shortcuts.bind(None)


@pytest.fixture(autouse=True)
def temporary_known_hosts(monkeypatch, tmp_path: Path) -> None:
    """Keep the known hosts of the main window in a temporary folder."""
    path = tmp_path / "main_known_hosts.json"
    monkeypatch.setattr(
        MainWindow,
        "_known_hosts",
        lambda self: ssh_session.KnownHosts(path),
    )


@pytest.fixture
def messages(monkeypatch):
    """Record the message boxes; questions are answered with No."""
    recorded = {"information": [], "warning": [], "question": []}

    class RecordingBox(QMessageBox):
        @staticmethod
        def information(parent, title, text, *args, **kwargs):
            recorded["information"].append(text)
            return QMessageBox.StandardButton.Ok

        @staticmethod
        def warning(parent, title, text, *args, **kwargs):
            recorded["warning"].append(text)
            return QMessageBox.StandardButton.Ok

        @staticmethod
        def question(parent, title, text, *args, **kwargs):
            recorded["question"].append(text)
            return QMessageBox.StandardButton.No

    monkeypatch.setattr(main_window, "QMessageBox", RecordingBox)
    return recorded


@pytest.fixture
def service(tmp_path: Path, kdf) -> VaultService:
    repository = SqliteRepository.create(tmp_path / "vault.msp")
    yield VaultService.create(repository, PASSWORD, kdf)
    repository.close()


@pytest.fixture
def make_main(qtbot, service):
    """Return a factory of main windows over one vault."""
    created = []

    def build() -> MainWindow:
        window = MainWindow(
            Session(service), SecretClipboard(clipboard=_FakeBoard())
        )
        qtbot.addWidget(window)
        created.append(window)
        return window

    yield build
    for window in created:
        window.wipe()


def _add(service, category_name: str, name: str, **fields) -> Credential:
    """Create a credential in a new category, and return it."""
    category = service.add_category(category_name, ICON_NAMES[0])
    return service.add_credential(category.id, name, ICON_NAMES[0], **fields)


def _select(window: MainWindow, category_name: str, name: str) -> None:
    """Select a credential of a category, as the user would."""
    tree = window.category_tree
    for row in range(tree.topLevelItemCount()):
        item = tree.topLevelItem(row)
        if item.text(0) == category_name:
            tree.setCurrentItem(item)
            break
    else:
        raise AssertionError(category_name)
    window.reload_credentials()
    items = window.credential_list
    for row in range(items.topLevelItemCount()):
        item = items.topLevelItem(row)
        if item.text(0) == name:
            items.setCurrentItem(item)
            return
    raise AssertionError(name)


def _connect_action(menu) -> object:
    return next(
        action
        for action in menu.actions()
        if action.text() == "Connect with SSH"
    )


def test_menu_enables_connect_only_for_ssh_key_with_a_host(service, make_main):
    _add(
        service,
        "Server",
        "Box",
        username="tester",
        password="secret",
        kind=ssh_agent.SSH_KIND,
        fields={"host": "127.0.0.1:22"},
    )
    _add(
        service,
        "No host",
        "Blank",
        username="tester",
        password="secret",
        kind=ssh_agent.SSH_KIND,
        fields={"host": "  "},
    )
    _add(service, "Site", "Login", username="ana", password="x")
    window = make_main()

    _select(window, "Server", "Box")
    assert _connect_action(window.credential_menu()).isEnabled()
    _select(window, "No host", "Blank")
    assert not _connect_action(window.credential_menu()).isEnabled()
    _select(window, "Site", "Login")
    assert not _connect_action(window.credential_menu()).isEnabled()


def test_connect_with_another_structure_warns(service, make_main, messages):
    _add(service, "Site", "Login", username="ana", password="x")
    window = make_main()
    _select(window, "Site", "Login")

    window.connect_ssh()

    assert len(messages["information"]) == 1
    assert "SSH keys" in messages["information"][0]
    assert window._terminals == []


def test_connect_without_a_server_warns(service, make_main, messages):
    _add(
        service,
        "Server",
        "Box",
        username="tester",
        password="secret",
        kind=ssh_agent.SSH_KIND,
        fields={"host": ""},
    )
    window = make_main()
    _select(window, "Server", "Box")

    window.connect_ssh()

    assert len(messages["warning"]) == 1
    assert window._terminals == []


def test_connect_without_a_user_warns(service, make_main, messages):
    _add(
        service,
        "Server",
        "Box",
        username="",
        password="secret",
        kind=ssh_agent.SSH_KIND,
        fields={"host": "127.0.0.1:22"},
    )
    window = make_main()
    _select(window, "Server", "Box")

    window.connect_ssh()

    assert len(messages["warning"]) == 1
    assert window._terminals == []


def test_connect_opens_a_terminal_window_and_registers_it(
    qtbot, service, make_main, servers, asked
):
    port, _log, _listener, _key = servers()
    _add(
        service,
        "Server",
        "Box",
        username="tester",
        password=SERVER_PASSWORD,
        kind=ssh_agent.SSH_KIND,
        fields={"host": f"127.0.0.1:{port}"},
    )
    window = make_main()
    _select(window, "Server", "Box")

    window.connect_ssh()

    assert len(window._terminals) == 1
    terminal = window._terminals[0]
    assert isinstance(terminal, SshTerminalWindow)
    assert terminal.target == ssh_session.SshTarget(
        "127.0.0.1", port, "tester"
    )
    qtbot.waitUntil(lambda: terminal.connected, timeout=10000)
    assert len(asked["infos"]) == 1


def test_closing_a_terminal_removes_it_from_the_list(
    qtbot, service, make_main, servers, asked
):
    port, _log, _listener, _key = servers()
    _add(
        service,
        "Server",
        "Box",
        username="tester",
        password=SERVER_PASSWORD,
        kind=ssh_agent.SSH_KIND,
        fields={"host": f"127.0.0.1:{port}"},
    )
    window = make_main()
    _select(window, "Server", "Box")
    window.connect_ssh()
    terminal = window._terminals[0]
    qtbot.waitUntil(lambda: terminal.connected, timeout=10000)

    terminal.close()

    qtbot.waitUntil(lambda: not window._terminals, timeout=5000)


def test_wipe_closes_every_terminal(qtbot, service, make_main, servers, asked):
    port, _log, _listener, _key = servers()
    _add(
        service,
        "Server",
        "Box",
        username="tester",
        password=SERVER_PASSWORD,
        kind=ssh_agent.SSH_KIND,
        fields={"host": f"127.0.0.1:{port}"},
    )
    window = make_main()
    _select(window, "Server", "Box")
    # One at a time: two first connections at once race on the known hosts
    # file (see the report), which is not what this test is about.
    window.connect_ssh()
    first = window._terminals[0]
    qtbot.waitUntil(lambda: first.connected, timeout=10000)
    window.connect_ssh()
    terminals = list(window._terminals)
    assert len(terminals) == 2
    qtbot.waitUntil(
        lambda: all(terminal.connected for terminal in terminals),
        timeout=10000,
    )
    connections = [terminal.connection for terminal in terminals]

    window.wipe()

    assert window._terminals == []
    assert all(terminal.connection is None for terminal in terminals)
    assert all(not terminal.connected for terminal in terminals)
    assert all(connection._closed.is_set() for connection in connections)
    assert all(
        not (isValid(terminal) and terminal.isVisible())
        for terminal in terminals
    )


def test_closing_the_main_window_closes_its_terminals(
    qtbot, service, make_main, servers, asked
):
    port, _log, _listener, _key = servers()
    _add(
        service,
        "Server",
        "Box",
        username="tester",
        password=SERVER_PASSWORD,
        kind=ssh_agent.SSH_KIND,
        fields={"host": f"127.0.0.1:{port}"},
    )
    window = make_main()
    _select(window, "Server", "Box")
    window.connect_ssh()
    terminal = window._terminals[0]
    qtbot.waitUntil(lambda: terminal.connected, timeout=10000)
    connection = terminal.connection

    window.close()

    assert connection._closed.is_set()
    assert terminal.connection is None


def test_ctrl_shift_h_opens_the_connection(
    qtbot, service, make_main, servers, asked
):
    port, _log, _listener, _key = servers()
    _add(
        service,
        "Server",
        "Box",
        username="tester",
        password=SERVER_PASSWORD,
        kind=ssh_agent.SSH_KIND,
        fields={"host": f"127.0.0.1:{port}"},
    )
    window = make_main()
    _select(window, "Server", "Box")
    window.show()
    qtbot.waitExposed(window)
    window.activateWindow()
    qtbot.waitUntil(window.isActiveWindow, timeout=2000)

    assert window.ssh_connect_action.shortcut() == QKeySequence("Ctrl+Shift+H")
    QTest.keySequence(window, QKeySequence("Ctrl+Shift+H"))

    qtbot.waitUntil(lambda: len(window._terminals) == 1, timeout=3000)


def test_ssh_connect_shortcut_is_ctrl_shift_h_and_not_shared():
    assert DEFAULTS["ssh_connect"] == "Ctrl+Shift+H"
    assert shortcuts.key("ssh_connect") == "Ctrl+Shift+H"
    assert [
        name for name, key in DEFAULTS.items() if key == "Ctrl+Shift+H"
    ] == ["ssh_connect"]


def test_shortcuts_window_lists_connect_with_ssh(qtbot):
    dialog = ShortcutsDialog()
    qtbot.addWidget(dialog)
    table = dialog.table
    names = [table.item(row, 0).text() for row in range(table.rowCount())]
    assert "Connect with SSH" in names
    assert (
        dialog.editors["ssh_connect"].keySequence().toString()
        == "Ctrl+Shift+H"
    )
