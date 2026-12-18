"""Runs the browser bridge while the vault is open and asks before acting.

The channel serves each browser in its own thread, but the vault and the
dialogs belong to the interface thread, so every request is handed over to
it and the thread of the browser waits for the answer. Nothing runs while
the vault is locked: locking the window stops the channel.
"""

import base64
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)
from PySide6.QtCore import QObject, Qt, QThread, QTimer, Signal
from PySide6.QtWidgets import QMessageBox, QWidget

from my_secure_passwords.config import APP_NAME
from my_secure_passwords.core import browser_bridge as bridge
from my_secure_passwords.core.credential_store import (
    CredentialStore,
    KeyringCredentialStore,
)
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.utils import browser_channel

IDENTITY_ACCOUNT = "browser-identity"
PAIRINGS_ACCOUNT = "browser-pairings"
MAX_PAIRINGS = 8
# How long the user has to answer a question, and how long a browser
# waits for the interface thread (a little longer, so the answer wins).
ANSWER_SECONDS = 60
WAIT_SECONDS = 90


@dataclass
class _Call:
    """Work for the interface thread, with its result for the waiter."""

    work: Callable[[], Any]
    done: threading.Event = field(default_factory=threading.Event)
    result: Any = None
    error: BaseException | None = None
    abandoned: bool = False


class _GuiBackend(bridge.Backend):
    """Runs the requests in the interface thread."""

    def __init__(
        self, inner: bridge.Backend, run: Callable[[Callable[[], Any]], Any]
    ) -> None:
        self._inner = inner
        self._run = run

    def handle(self, request: dict) -> dict:
        return self._run(lambda: self._inner.handle(request))


class BrowserBridgeController(QObject):
    """Own the bridge and its channel; ask the user before acting."""

    state_changed = Signal(bool)
    pairings_changed = Signal()
    _called = Signal(object)

    def __init__(
        self,
        service: Callable[[], VaultService | None],
        confirm_fill: Callable[[], bool],
        activity: Callable[[], None],
        parent: QWidget | None = None,
        *,
        store: CredentialStore | None = None,
        location: str | None = None,
    ) -> None:
        super().__init__(parent)
        self._service = service
        self._parent = parent
        self._store = store
        self._location = location
        self._channel = None
        self._server: bridge.BridgeServer | None = None
        self._registry: bridge.PairingRegistry | None = None
        self._backend = bridge.VaultBackend(
            service=service,
            confirm=self._ask,
            confirm_fill=confirm_fill,
            activity=activity,
        )
        self._called.connect(self._run_call)

    @property
    def running(self) -> bool:
        """Tell whether the browsers can connect."""
        return self._channel is not None and self._channel.running

    @property
    def location(self) -> str:
        """Return the pipe name or the socket path."""
        from my_secure_passwords.native_host import default_location

        return self._location or default_location()

    def start(self) -> None:
        """Open the channel.

        Raises:
            agent_channel.ChannelError: The channel could not be opened.
            SecretStoreError: The identity or the pairings cannot be kept
                in the credential store of the system.
        """
        if self.running:
            return
        server = self._build_server()
        channel = browser_channel.open_bridge_channel(
            server, self._location or None
        )
        channel.start()
        self._server, self._channel = server, channel
        self.state_changed.emit(True)

    def stop(self) -> None:
        """Close the channel; the browsers lose their conversations."""
        channel, self._channel = self._channel, None
        self._server = None
        if channel is not None:
            channel.stop()
            self.state_changed.emit(False)

    def pairings(self) -> list[bridge.Pairing]:
        """Return the browsers that were approved."""
        return self._load_registry().all()

    def revoke(self, identifier: str) -> None:
        """Forget a browser; it must be paired again."""
        self._load_registry().remove(identifier)
        self.pairings_changed.emit()

    # Keys and pairings in the credential store of the system

    def _secrets(self) -> CredentialStore:
        if self._store is None:
            self._store = KeyringCredentialStore()
        return self._store

    def _identity(self) -> Ed25519PrivateKey:
        store = self._secrets()
        stored = store.get(IDENTITY_ACCOUNT)
        if stored:
            try:
                return Ed25519PrivateKey.from_private_bytes(
                    base64.b64decode(stored, validate=True)
                )
            except ValueError:
                pass
        key = Ed25519PrivateKey.generate()
        raw = key.private_bytes(
            Encoding.Raw, PrivateFormat.Raw, NoEncryption()
        )
        store.set(IDENTITY_ACCOUNT, base64.b64encode(raw).decode("ascii"))
        return key

    def _load_registry(self) -> bridge.PairingRegistry:
        if self._registry is None:
            store = self._secrets()
            self._registry = bridge.PairingRegistry.from_json(
                store.get(PAIRINGS_ACCOUNT) or "[]",
                lambda text: store.set(PAIRINGS_ACCOUNT, text),
            )
        return self._registry

    def _build_server(self) -> bridge.BridgeServer:
        identity = self._identity()
        registry = self._load_registry()
        return bridge.BridgeServer(
            identity,
            registry,
            _GuiBackend(self._backend, self._in_interface),
            self._approve_pairing,
        )

    # Handing work over to the interface thread

    def _in_interface(self, work: Callable[[], Any]) -> Any:
        """Run ``work`` in the interface thread and return its result."""
        if QThread.currentThread() is self.thread():
            return work()
        call = _Call(work)
        self._called.emit(call)
        if not call.done.wait(WAIT_SECONDS):
            call.abandoned = True
            raise bridge.BridgeError("busy")
        if call.error is not None:
            raise call.error
        return call.result

    def _run_call(self, call: _Call) -> None:
        try:
            if not call.abandoned and self._channel is not None:
                call.result = call.work()
        except BaseException as error:  # handed to the waiting thread
            call.error = error
        finally:
            call.done.set()

    # Questions to the user (always in the interface thread)

    def _approve_pairing(self, name: str, code: str) -> bool:
        """Runs in a browser thread during the handshake."""
        return bool(self._in_interface(lambda: self._ask_pairing(name, code)))

    def _ask_pairing(self, name: str, code: str) -> bool:
        if self._service() is None or (
            len(self._load_registry().all()) >= MAX_PAIRINGS
        ):
            return False
        approved = self._question(
            self.tr('Allow "{0}" to connect?').format(_clip(name)),
            self.tr(
                "Check that the browser shows this code: {0}\n\n"
                "If it does not, or you did not start this, choose Deny."
            ).format(code),
            self.tr("Allow"),
        )
        if approved:
            self.pairings_changed.emit()
        return approved

    def _ask(self, kind: str, info: dict[str, str]) -> bool:
        """Ask about a fill, a save, an update or a new site."""
        name = _clip(info["name"])
        user = _clip(info["username"])
        host = _clip(info["host"])
        if kind == "fill":
            title = self.tr('Fill "{0}" on {1}?').format(name, host)
            detail = self.tr("User name: {0}").format(user)
            allow = self.tr("Fill")
        elif kind == "save":
            title = self.tr("Save a new credential for {0}?").format(host)
            detail = self.tr('Name: "{0}"\nUser name: {1}').format(name, user)
            allow = self.tr("Save")
        elif kind == "update":
            title = self.tr(
                'Replace the password of "{0}" with the one used on {1}?'
            ).format(name, host)
            detail = self.tr("User name: {0}").format(user)
            allow = self.tr("Replace")
        elif kind == "associate":
            title = self.tr('Also use "{0}" on {1}?').format(name, host)
            detail = self.tr(
                "The site will be added to the credential, so the browser "
                "can fill it there. User name: {0}"
            ).format(user)
            allow = self.tr("Add the site")
        else:
            return False
        return self._question(title, detail, allow)

    def _question(self, text: str, detail: str, allow: str) -> bool:
        box = QMessageBox(self._parent)
        box.setIcon(QMessageBox.Icon.Question)
        box.setWindowTitle(APP_NAME)
        box.setTextFormat(Qt.TextFormat.PlainText)
        box.setText(text)
        box.setInformativeText(detail)
        yes = box.addButton(allow, QMessageBox.ButtonRole.AcceptRole)
        deny = box.addButton(
            self.tr("Deny"), QMessageBox.ButtonRole.RejectRole
        )
        box.setDefaultButton(deny)
        box.setEscapeButton(deny)
        timer = QTimer(box)
        timer.setSingleShot(True)
        timer.timeout.connect(box.reject)
        timer.start(ANSWER_SECONDS * 1000)
        box.exec()
        clicked = box.clickedButton()
        box.deleteLater()
        return clicked is yes


def _clip(text: str, limit: int = 80) -> str:
    """Make text from a web page fit a dialog: one line, no controls."""
    text = "".join(c if c.isprintable() else " " for c in text).strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"
