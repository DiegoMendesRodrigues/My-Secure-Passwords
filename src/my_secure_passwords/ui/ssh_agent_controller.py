"""Runs the SSH agent while the vault is open and asks before each use."""

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from PySide6.QtCore import QObject, Signal
from PySide6.QtWidgets import QMessageBox, QWidget

from my_secure_passwords.config import APP_NAME
from my_secure_passwords.core import ssh_agent
from my_secure_passwords.models.entities import Credential
from my_secure_passwords.utils import agent_channel

# How long a client waits for the user to answer.
ANSWER_SECONDS = 60

ONCE = "once"
TIMED = "timed"
DENY = "deny"


@dataclass
class _Request:
    key: ssh_agent.AgentKey
    peer: str
    done: threading.Event = field(default_factory=threading.Event)
    answer: str = DENY
    abandoned: bool = False


class SshAgentController(QObject):
    """Own the agent and its channel; ask the user before every signature."""

    state_changed = Signal(bool)
    _asked = Signal(object)

    def __init__(
        self,
        credentials: Callable[[], list[Credential]],
        minutes: Callable[[], int],
        parent: QWidget | None = None,
        *,
        location: str | None = None,
    ) -> None:
        super().__init__(parent)
        self._credentials = credentials
        self._minutes = minutes
        self._location = location
        self._parent = parent
        self._agent: ssh_agent.Agent | None = None
        self._channel = None
        self._allowed: dict[bytes, float] = {}
        self._asked.connect(self._show_request)

    @property
    def running(self) -> bool:
        """Tell whether the agent is serving."""
        return self._channel is not None and self._channel.running

    @property
    def location(self) -> str:
        """Return the pipe name or the socket path."""
        return self._location or agent_channel.default_location()

    def start(self) -> ssh_agent.LoadResult:
        """Load the keys and open the channel.

        Raises:
            agent_channel.ChannelError: The channel could not be opened.
        """
        if self.running:
            return self.refresh()
        result = ssh_agent.load_keys(self._credentials())
        self._agent = ssh_agent.Agent(result.keys, self._confirm)
        channel = agent_channel.open_channel(
            self._handle, self._location or None
        )
        channel.start()
        self._channel = channel
        self.state_changed.emit(True)
        return result

    def refresh(self) -> ssh_agent.LoadResult:
        """Read the keys again, after the credentials changed."""
        result = ssh_agent.load_keys(self._credentials())
        if self._agent is not None:
            self._agent.replace(result.keys)
        return result

    def stop(self) -> None:
        """Close the channel and forget the keys and the permissions."""
        channel, self._channel = self._channel, None
        agent, self._agent = self._agent, None
        if channel is not None:
            channel.stop()
        if agent is not None:
            agent.clear()
        self._allowed.clear()
        if channel is not None:
            self.state_changed.emit(False)

    def _handle(self, message: bytes, peer: str) -> bytes:
        agent = self._agent
        if agent is None:
            return bytes([ssh_agent.FAILURE])
        return agent.handle(message, peer)

    def _confirm(self, key: ssh_agent.AgentKey, peer: str) -> bool:
        """Runs in a client thread: wait for the user in the window."""
        until = self._allowed.get(key.blob)
        if until is not None and time.monotonic() < until:
            return True
        request = _Request(key, peer)
        self._asked.emit(request)
        if not request.done.wait(ANSWER_SECONDS):
            request.abandoned = True
            return False
        if request.answer == TIMED:
            self._allowed[key.blob] = time.monotonic() + self._minutes() * 60
        return request.answer in (ONCE, TIMED)

    def _show_request(self, request: _Request) -> None:
        """Runs in the interface thread."""
        try:
            if request.abandoned or self._channel is None:
                return
            request.answer = self.ask_user(request.key, request.peer)
        finally:
            request.done.set()

    def ask_user(self, key: ssh_agent.AgentKey, peer: str) -> str:
        """Ask whether a program may sign with a key."""
        minutes = self._minutes()
        who = peer or self.tr("a program")
        box = QMessageBox(self._parent)
        box.setIcon(QMessageBox.Icon.Question)
        box.setWindowTitle(APP_NAME)
        box.setText(
            self.tr('{0} wants to sign in with the SSH key "{1}".').format(
                who, key.name
            )
        )
        box.setInformativeText(self.tr("Key {0}").format(key.fingerprint))
        once = box.addButton(
            self.tr("Allow once"), QMessageBox.ButtonRole.AcceptRole
        )
        timed = box.addButton(
            self.tr("Allow for {0} minutes").format(minutes),
            QMessageBox.ButtonRole.AcceptRole,
        )
        deny = box.addButton(
            self.tr("Deny"), QMessageBox.ButtonRole.RejectRole
        )
        box.setDefaultButton(deny)
        box.setEscapeButton(deny)
        box.exec()
        clicked = box.clickedButton()
        box.deleteLater()
        if clicked is once:
            return ONCE
        if clicked is timed:
            return TIMED
        return DENY
