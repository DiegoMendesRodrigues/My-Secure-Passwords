"""A terminal window that connects to a server over SSH.

The window shows the commands it runs (the connection and the login), then
the shell of the server. It is a window of its own, so several servers can
be open at once; closing it ends the connection.
"""

import threading
from collections.abc import Callable
from dataclasses import dataclass, field

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import QMessageBox, QVBoxLayout, QWidget

from my_secure_passwords.config import APP_NAME
from my_secure_passwords.core import ssh_session
from my_secure_passwords.models.entities import Credential
from my_secure_passwords.ui.components.terminal import TerminalWidget

ANSWER_SECONDS = 120
GREY = "\x1b[90m"
RED = "\x1b[91m"
GREEN = "\x1b[92m"
RESET = "\x1b[0m"


@dataclass
class _Question:
    info: ssh_session.HostKeyInfo
    done: threading.Event = field(default_factory=threading.Event)
    trusted: bool = False


class SshTerminalWindow(QWidget):
    """Connect to the server of a credential and show its shell."""

    _data = Signal(bytes)
    _ended = Signal()
    _failed = Signal(str, str)
    _connected = Signal()
    _asked = Signal(object)

    def __init__(
        self,
        target: ssh_session.SshTarget,
        credential: Credential,
        known_hosts: ssh_session.KnownHosts,
        parent: QWidget | None = None,
        *,
        connection_factory: Callable[..., ssh_session.SshConnection]
        | None = None,
    ) -> None:
        super().__init__(parent)
        self.target = target
        self._credential = credential
        self._known_hosts = known_hosts
        self._factory = connection_factory or ssh_session.SshConnection
        self.connection: ssh_session.SshConnection | None = None
        self.connected = False
        self._closing = False
        self.setWindowTitle(f"{target} - {APP_NAME}")
        self.setWindowFlag(Qt.WindowType.Window, True)
        self.terminal = TerminalWidget(100, 30)
        width, height = self.terminal.size_hint_for(100, 30)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(self.terminal)
        self.resize(width, height)
        self.terminal.typed.connect(self._send)
        self.terminal.resized.connect(self._resize)
        self._data.connect(self.terminal.feed)
        self._ended.connect(self._on_ended)
        self._failed.connect(self._on_failed)
        self._connected.connect(self._on_connected)
        self._asked.connect(self._show_question)

    def start(self) -> None:
        """Show the command and connect in the background."""
        target = self.target
        self.terminal.feed_text(
            f"{GREY}$ ssh {target}{RESET}\n"
            + self.tr("Connecting to {0} port {1}…").format(
                target.host, target.port
            )
            + "\n"
        )
        threading.Thread(
            target=self._connect, name="msp-ssh-connect", daemon=True
        ).start()
        self.terminal.setFocus()

    # Runs in the worker thread.
    def _connect(self) -> None:
        connection = self._factory(
            self.target,
            self._credential,
            self._known_hosts,
            self._confirm_host,
            self._data.emit,
            self._ended.emit,
        )
        self.connection = connection
        try:
            connection.open(self.terminal.columns, self.terminal.rows)
        except ssh_session.SshError as error:
            self._failed.emit(error.reason, error.detail)
            return
        if self._closing:
            connection.close()
            return
        self._connected.emit()

    def _confirm_host(self, info: ssh_session.HostKeyInfo) -> bool:
        question = _Question(info)
        try:
            self._asked.emit(question)
        except RuntimeError:
            # The window is gone: refuse without asking.
            return False
        if not question.done.wait(ANSWER_SECONDS):
            return False
        return question.trusted

    # Runs in the interface thread.
    def _show_question(self, question: _Question) -> None:
        try:
            if not self._closing:
                question.trusted = self.ask_host_key(question.info)
        finally:
            question.done.set()

    def ask_host_key(self, info: ssh_session.HostKeyInfo) -> bool:
        """Ask the user whether to trust the key a server showed."""
        where = f"{info.host}:{info.port}"
        if info.changed:
            text = self.tr(
                "WARNING: the key of {0} is not the one you accepted before.\n"
                "Someone may be pretending to be the server, or the server "
                "was reinstalled.\n\nNew key ({1}):\n{2}\n\nReplace the saved "
                "key and connect anyway?"
            ).format(where, info.key_type, info.fingerprint)
            icon = QMessageBox.Icon.Warning
        else:
            text = self.tr(
                "This is the first connection to {0}.\n\nThe key of the "
                "server ({1}) is:\n{2}\n\nCheck it with the administrator of "
                "the server if you can. Trust it and connect?"
            ).format(where, info.key_type, info.fingerprint)
            icon = QMessageBox.Icon.Question
        box = QMessageBox(self)
        box.setIcon(icon)
        box.setWindowTitle(APP_NAME)
        box.setText(text)
        box.setStandardButtons(
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        box.setDefaultButton(QMessageBox.StandardButton.No)
        answer = box.exec()
        box.deleteLater()
        return answer == QMessageBox.StandardButton.Yes

    def _on_connected(self) -> None:
        self.connected = True
        text = self.tr("Connected.")
        self.terminal.feed_text(f"{GREEN}{text}{RESET}\n")

    def _on_failed(self, reason: str, detail: str) -> None:
        messages = {
            ssh_session.AUTH: self.tr(
                "The server refused the login. Check the user name and the "
                "password or the key."
            ),
            ssh_session.BAD_KEY: self.tr(
                "The private key could not be read. Check the key and its "
                "passphrase (the Password field)."
            ),
            ssh_session.HOST_KEY: self.tr(
                "The connection was stopped: the key of the server was not "
                "accepted."
            ),
            ssh_session.NETWORK: self.tr(
                "Could not connect to the server. Check the address, the "
                "port and the network."
            ),
            ssh_session.BAD_TARGET: self.tr(
                "The server or the user name of the credential is not valid."
            ),
        }
        text = messages.get(reason, self.tr("The connection failed."))
        self.terminal.feed_text(f"{RED}{text}{RESET}\n")

    def _on_ended(self) -> None:
        self.connected = False
        text = self.tr("Connection closed.")
        self.terminal.feed_text(f"\n{GREY}{text}{RESET}\n")

    def _send(self, data: bytes) -> None:
        if self.connection is not None and self.connected:
            self.connection.send(data)

    def _resize(self, columns: int, rows: int) -> None:
        if self.connection is not None and self.connected:
            self.connection.resize(columns, rows)

    def closeEvent(self, event: QCloseEvent) -> None:
        """End the connection with the window."""
        self.shutdown()
        super().closeEvent(event)

    def shutdown(self) -> None:
        """End the connection without waiting."""
        self._closing = True
        connection, self.connection = self.connection, None
        self.connected = False
        if connection is not None:
            connection.close()
