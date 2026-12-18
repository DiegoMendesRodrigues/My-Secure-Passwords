"""Tests of the SSH agent in the interface: controller, window and settings.

Every test uses a pipe name of its own. The real pipe of the application is
never opened, and no message box or dialog is ever shown.
"""

import shutil
import socket
import struct
import sys
import tempfile
import threading
import time
import types
import uuid
from pathlib import Path

import pytest
from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QDialog, QMessageBox

from my_secure_passwords.core import ssh_agent
from my_secure_passwords.core.session import Session
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models.sqlite_repository import SqliteRepository
from my_secure_passwords.ui import ssh_agent_controller
from my_secure_passwords.ui.icons import ICON_NAMES
from my_secure_passwords.ui.preferences import (
    SSH_CHOICES,
    SSH_MINUTES,
    Preferences,
)
from my_secure_passwords.ui.ssh_agent_controller import (
    DENY,
    ONCE,
    TIMED,
    SshAgentController,
)
from my_secure_passwords.ui.views import main_window
from my_secure_passwords.ui.views.main_window import MainWindow
from my_secure_passwords.ui.views.preferences_dialog import PreferencesDialog
from my_secure_passwords.utils import agent_channel
from my_secure_passwords.utils.agent_channel import ChannelError
from my_secure_passwords.utils.clipboard import SecretClipboard
from test_ssh_agent import (
    _blob_of,
    _identities_request,
    _parse_identities,
    _parse_signature,
    _sign_request,
    _text,
    _verify,
)

PASSWORD = "correct horse battery"
KEY_PASSWORD = "ana-passphrase-7"
TIMEOUT_MS = 10000
FAILURE = bytes([ssh_agent.FAILURE])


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


@pytest.fixture(autouse=True)
def pipe_name(monkeypatch, request) -> str:
    """Give every test a channel of its own, and never the real one.

    On Windows it is a named pipe; elsewhere a Unix socket in a folder of
    its own (short, as the length of a socket path is limited).
    """
    if sys.platform == "win32":
        name = rf"\\.\pipe\msp-test-{uuid.uuid4()}"
        monkeypatch.setattr(agent_channel, "PIPE_NAME", name)
        return name
    folder = tempfile.mkdtemp(prefix="msp")
    request.addfinalizer(lambda: shutil.rmtree(folder, ignore_errors=True))
    monkeypatch.setenv("XDG_RUNTIME_DIR", folder)
    monkeypatch.setattr(agent_channel, "SOCKET_NAME", "a.sock")
    return str(Path(folder) / "a.sock")


@pytest.fixture(autouse=True)
def no_real_message_box(monkeypatch):
    """A real message box would wait for a person: fail instead."""

    def refuse(self, *args, **kwargs):
        pytest.fail("a message box must be replaced in this test")

    monkeypatch.setattr(QMessageBox, "exec", refuse)


@pytest.fixture
def settings(tmp_path: Path) -> QSettings:
    return QSettings(
        str(tmp_path / "settings.ini"), QSettings.Format.IniFormat
    )


@pytest.fixture
def service(tmp_path: Path, kdf) -> VaultService:
    repository = SqliteRepository.create(tmp_path / "vault.msp")
    yield VaultService.create(repository, PASSWORD, kdf)
    repository.close()


@pytest.fixture
def messages(monkeypatch):
    """Record the warnings shown by the window."""
    recorded = {"warning": []}

    class RecordingBox(QMessageBox):
        @staticmethod
        def warning(parent, title, text, *args, **kwargs):
            recorded["warning"].append(text)
            return QMessageBox.StandardButton.Ok

    monkeypatch.setattr(main_window, "QMessageBox", RecordingBox)
    return recorded


# Helpers


class _SocketClient:
    """The client side of a Unix socket, with the file-like calls used here."""

    def __init__(self, path: str) -> None:
        self._socket = socket.socket(socket.AF_UNIX)
        self._socket.settimeout(5)
        try:
            self._socket.connect(path)
        except OSError:
            self._socket.close()
            raise

    def write(self, data: bytes) -> None:
        self._socket.sendall(data)

    def read(self, count: int) -> bytes:
        return self._socket.recv(count)

    def close(self) -> None:
        self._socket.close()


def _connect(path: str, deadline: float = 5.0):
    """Open the channel as a client, waiting while the server gets ready."""
    end = time.monotonic() + deadline
    while True:
        try:
            if sys.platform == "win32":
                return open(path, "r+b", buffering=0)
            return _SocketClient(path)
        except OSError:
            if time.monotonic() > end:
                raise
            time.sleep(0.02)


def _read_exact(client, count: int) -> bytes:
    data = b""
    while len(data) < count:
        chunk = client.read(count - len(data))
        if not chunk:
            break
        data += chunk
    return data


def _exchange(qtbot, location: str, messages: list[bytes]) -> list[bytes]:
    """Send messages over the pipe from a client thread; wait for answers.

    The client runs in its own thread, as a real ssh program does. The
    interface thread keeps processing events meanwhile, so that a request
    for the user can be answered.
    """
    answers: list[bytes] = []

    def run() -> None:
        client = _connect(location)
        try:
            for message in messages:
                client.write(struct.pack(">I", len(message)) + message)
                size = struct.unpack(">I", _read_exact(client, 4))[0]
                answers.append(_read_exact(client, size))
        finally:
            client.close()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    qtbot.waitUntil(lambda: not thread.is_alive(), timeout=TIMEOUT_MS)
    return answers


def _key_credential(service, name: str, text: str, password: str = ""):
    categories = service.categories()
    category = (
        categories[0]
        if categories
        else service.add_category("Keys", ICON_NAMES[0])
    )
    return service.add_credential(
        category.id,
        name,
        ICON_NAMES[0],
        password=password,
        kind=ssh_agent.SSH_KIND,
        fields={ssh_agent.PRIVATE_KEY_FIELD: text},
    )


def _ed25519_text(password: str = "") -> tuple[str, bytes]:
    from cryptography.hazmat.primitives.asymmetric import ed25519

    private = ed25519.Ed25519PrivateKey.generate()
    text = _text(private, "openssh", password or None)
    return text, _blob_of(private)


def _answers(monkeypatch, controller, *answers):
    """Make the user answer the questions, in order; record them."""
    asked = []
    remaining = list(answers)

    def ask(key, peer):
        asked.append((key, peer))
        return remaining.pop(0) if remaining else DENY

    monkeypatch.setattr(controller, "ask_user", ask)
    return asked


def _sign(qtbot, location: str, blob: bytes, data: bytes = b"session"):
    (answer,) = _exchange(qtbot, location, [_sign_request(blob, data)])
    return answer


# The controller: starting, answering and stopping


@pytest.fixture
def credentials():
    return []


@pytest.fixture
def controller(pipe_name, credentials):
    instance = SshAgentController(
        lambda: list(credentials), lambda: 5, None, location=pipe_name
    )
    yield instance
    instance.stop()


def test_start_loads_the_keys_and_opens_the_channel(
    qtbot, controller, credentials, pipe_name, service
):
    text, _blob = _ed25519_text()
    credentials.append(_key_credential(service, "Work", text))

    with qtbot.waitSignal(controller.state_changed, timeout=1000) as blocker:
        result = controller.start()

    assert [key.name for key in result.keys] == ["Work"]
    assert result.skipped == []
    assert controller.running is True
    assert blocker.args == [True]
    assert controller.location == pipe_name


def test_identities_over_the_pipe_list_the_loaded_keys(
    qtbot, controller, credentials, pipe_name, service
):
    text, blob = _ed25519_text()
    credentials.append(_key_credential(service, "Work", text))
    controller.start()

    (answer,) = _exchange(qtbot, pipe_name, [_identities_request()])

    assert _parse_identities(answer) == [(blob, b"Work")]


def test_a_signature_after_allow_once_verifies(
    qtbot, controller, credentials, pipe_name, service, monkeypatch
):
    from cryptography.hazmat.primitives.serialization import (
        load_ssh_private_key,
    )

    text, blob = _ed25519_text()
    credentials.append(_key_credential(service, "Work", text))
    controller.start()
    asked = _answers(monkeypatch, controller, ONCE)

    answer = _sign(qtbot, pipe_name, blob, b"data-1")

    name, raw = _parse_signature(answer)
    private = load_ssh_private_key(text.encode(), None)
    assert _verify(private, b"data-1", name, raw)
    assert len(asked) == 1
    assert asked[0][0].name == "Work"


def test_allow_once_asks_again_for_the_next_signature(
    qtbot, controller, credentials, pipe_name, service, monkeypatch
):
    text, blob = _ed25519_text()
    credentials.append(_key_credential(service, "Work", text))
    controller.start()
    asked = _answers(monkeypatch, controller, ONCE, ONCE)

    first = _sign(qtbot, pipe_name, blob)
    second = _sign(qtbot, pipe_name, blob)

    assert first[0] == ssh_agent.SIGN_RESPONSE
    assert second[0] == ssh_agent.SIGN_RESPONSE
    assert len(asked) == 2


def test_deny_answers_failure_and_signs_nothing(
    qtbot, controller, credentials, pipe_name, service, monkeypatch
):
    text, blob = _ed25519_text()
    credentials.append(_key_credential(service, "Work", text))
    controller.start()
    asked = _answers(monkeypatch, controller, DENY)

    assert _sign(qtbot, pipe_name, blob) == FAILURE
    assert len(asked) == 1
    assert isinstance(asked[0][1], str)


def test_timed_permission_skips_the_question_until_it_expires(
    qtbot, controller, credentials, pipe_name, service, monkeypatch
):
    text, blob = _ed25519_text()
    credentials.append(_key_credential(service, "Work", text))
    controller.start()
    clock = [1000.0]
    monkeypatch.setattr(
        ssh_agent_controller,
        "time",
        types.SimpleNamespace(monotonic=lambda: clock[0]),
    )
    asked = _answers(monkeypatch, controller, TIMED, DENY)

    # The fixture allows for 5 minutes: 300 seconds after the answer.
    first = _sign(qtbot, pipe_name, blob)
    clock[0] = 1299.0
    second = _sign(qtbot, pipe_name, blob)

    assert first[0] == ssh_agent.SIGN_RESPONSE
    assert second[0] == ssh_agent.SIGN_RESPONSE
    assert len(asked) == 1

    clock[0] = 1301.0
    third = _sign(qtbot, pipe_name, blob)

    assert third == FAILURE
    assert len(asked) == 2


def test_timed_permission_lasts_the_minutes_of_the_preference(
    qtbot, pipe_name, credentials, service, monkeypatch
):
    text, blob = _ed25519_text()
    credentials.append(_key_credential(service, "Work", text))
    controller = SshAgentController(
        lambda: list(credentials), lambda: 15, None, location=pipe_name
    )
    controller.start()
    clock = [0.0]
    monkeypatch.setattr(
        ssh_agent_controller,
        "time",
        types.SimpleNamespace(monotonic=lambda: clock[0]),
    )
    asked = _answers(monkeypatch, controller, TIMED)
    try:
        _sign(qtbot, pipe_name, blob)
        clock[0] = 14 * 60
        _sign(qtbot, pipe_name, blob)
        assert len(asked) == 1
        clock[0] = 15 * 60 + 1
        _sign(qtbot, pipe_name, blob)
        assert len(asked) == 2
    finally:
        controller.stop()


def test_stop_forgets_the_keys_and_the_permissions_and_closes_the_pipe(
    qtbot, controller, credentials, pipe_name, service, monkeypatch
):
    text, blob = _ed25519_text()
    credentials.append(_key_credential(service, "Work", text))
    controller.start()
    _answers(monkeypatch, controller, TIMED)
    _sign(qtbot, pipe_name, blob)
    assert controller._allowed

    with qtbot.waitSignal(controller.state_changed, timeout=1000) as blocker:
        controller.stop()

    assert controller.running is False
    assert controller._allowed == {}
    assert controller._agent is None
    assert blocker.args == [False]
    with pytest.raises(OSError):
        open(pipe_name, "r+b", buffering=0)


def test_stop_without_start_is_safe(controller):
    controller.stop()
    controller.stop()

    assert controller.running is False


def test_start_twice_keeps_one_channel(controller, credentials, service):
    controller.start()
    channel = controller._channel

    controller.start()

    assert controller._channel is channel
    assert controller.running is True


def test_refresh_replaces_the_keys_after_the_credentials_change(
    qtbot, controller, credentials, pipe_name, service
):
    text, blob = _ed25519_text()
    controller.start()
    assert (
        _parse_identities(
            _exchange(qtbot, pipe_name, [_identities_request()])[0]
        )
        == []
    )

    credentials.append(_key_credential(service, "Late", text))
    result = controller.refresh()

    assert [key.name for key in result.keys] == ["Late"]
    assert _parse_identities(
        _exchange(qtbot, pipe_name, [_identities_request()])[0]
    ) == [(blob, b"Late")]


def test_refresh_before_start_only_reads_the_keys(
    controller, credentials, service
):
    text, _blob = _ed25519_text()
    credentials.append(_key_credential(service, "Only", text))

    result = controller.refresh()

    assert [key.name for key in result.keys] == ["Only"]
    assert controller.running is False


def test_start_with_a_location_in_use_is_a_channel_error(pipe_name):
    first = SshAgentController(lambda: [], lambda: 5, None, location=pipe_name)
    second = SshAgentController(
        lambda: [], lambda: 5, None, location=pipe_name
    )
    first.start()
    try:
        with pytest.raises(ChannelError):
            second.start()
        assert second.running is False
    finally:
        second.stop()
        first.stop()


def test_unreadable_keys_are_reported_by_name(
    controller, credentials, service
):
    credentials.append(_key_credential(service, "Damaged", "not a key"))

    result = controller.start()

    assert result.keys == []
    assert result.skipped == ["Damaged"]
    assert controller.running is True


# The question asked to the user


def _fake_box(monkeypatch, clicked_text: str):
    """Replace the message box: it shows nothing and clicks a button."""
    seen = {}

    def run(self, *args, **kwargs):
        seen["text"] = self.text()
        seen["informative"] = self.informativeText()
        seen["buttons"] = [button.text() for button in self.buttons()]
        chosen = next(
            button
            for button in self.buttons()
            if button.text() == clicked_text
        )
        monkeypatch.setattr(QMessageBox, "clickedButton", lambda box: chosen)
        return 0

    monkeypatch.setattr(QMessageBox, "exec", run)
    return seen


def test_question_names_the_program_the_key_and_its_fingerprint(
    controller, credentials, service, monkeypatch
):
    text, blob = _ed25519_text()
    key = ssh_agent.AgentKey(
        uuid.uuid4(), "Deploy key", "ssh-ed25519", blob, object()
    )
    seen = _fake_box(monkeypatch, "Deny")

    controller.ask_user(key, "ssh.exe")

    assert "ssh.exe" in seen["text"]
    assert "Deploy key" in seen["text"]
    assert key.fingerprint in seen["informative"]


def test_question_offers_once_timed_and_deny(controller, monkeypatch):
    _text_value, blob = _ed25519_text()
    key = ssh_agent.AgentKey(
        uuid.uuid4(), "Deploy key", "ssh-ed25519", blob, object()
    )
    seen = _fake_box(monkeypatch, "Deny")

    controller.ask_user(key, "")

    assert seen["buttons"] == [
        "Allow once",
        "Allow for 5 minutes",
        "Deny",
    ]


@pytest.mark.parametrize(
    ("label", "answer"),
    [("Allow once", ONCE), ("Allow for 5 minutes", TIMED), ("Deny", DENY)],
)
def test_each_button_gives_its_answer(controller, monkeypatch, label, answer):
    _text_value, blob = _ed25519_text()
    key = ssh_agent.AgentKey(
        uuid.uuid4(), "Deploy key", "ssh-ed25519", blob, object()
    )
    _fake_box(monkeypatch, label)

    assert controller.ask_user(key, "") == answer


def test_question_without_a_program_name_says_a_program(
    controller, monkeypatch
):
    _text_value, blob = _ed25519_text()
    key = ssh_agent.AgentKey(
        uuid.uuid4(), "Deploy key", "ssh-ed25519", blob, object()
    )
    seen = _fake_box(monkeypatch, "Deny")

    controller.ask_user(key, "")

    assert "a program" in seen["text"]


# The window: the Tools menu, the status bar and the closing


@pytest.fixture
def prefs(settings) -> Preferences:
    return Preferences(settings)


@pytest.fixture
def window(qtbot, service, prefs):
    main = MainWindow(
        Session(service),
        SecretClipboard(clipboard=_FakeBoard()),
        preferences=prefs,
    )
    qtbot.addWidget(main)
    yield main
    main.wipe()


def test_ssh_agent_item_follows_a_separator_in_tools(window):
    actions = window.tools_menu.actions()

    assert actions[-2] is window.ssh_agent_action
    assert actions[-3].isSeparator()
    assert actions[-1] is window.browser_action
    assert window.ssh_agent_action.text() == "SSH agent"
    assert window.ssh_agent_action.isCheckable()


def test_ssh_agent_is_off_by_default(window, prefs):
    assert window.ssh_agent_action.isChecked() is False
    assert prefs.ssh_agent() is False
    assert window.statusBar().isHidden()
    assert window._ssh_agent.running is False


def test_turning_the_item_on_starts_the_agent_and_shows_the_status(
    window, prefs, pipe_name
):
    window.ssh_agent_action.trigger()

    assert window.ssh_agent_action.isChecked() is True
    assert prefs.ssh_agent() is True
    assert window._ssh_agent.running is True
    assert not window.statusBar().isHidden()
    assert window._ssh_label.text() == "SSH agent running"


def test_turning_the_item_off_stops_the_agent_and_hides_the_status(
    window, prefs
):
    window.ssh_agent_action.trigger()
    window.ssh_agent_action.trigger()

    assert window.ssh_agent_action.isChecked() is False
    assert prefs.ssh_agent() is False
    assert window._ssh_agent.running is False
    assert window.statusBar().isHidden()


def test_wipe_stops_the_agent(window):
    window.ssh_agent_action.trigger()

    window.wipe()

    assert window._ssh_agent.running is False


def test_closing_the_window_stops_the_agent(window):
    window.ssh_agent_action.trigger()

    window.close()

    assert window._ssh_agent.running is False


def test_a_channel_that_fails_to_start_unchecks_the_item_and_warns(
    window, prefs, messages, monkeypatch
):
    class BrokenChannel:
        running = False

        def start(self):
            raise ChannelError("address in use")

        def stop(self):
            pass

    monkeypatch.setattr(
        agent_channel,
        "open_channel",
        lambda handler, location: BrokenChannel(),
    )

    window.ssh_agent_action.trigger()

    assert window.ssh_agent_action.isChecked() is False
    assert prefs.ssh_agent() is False
    assert window._ssh_agent.running is False
    assert messages["warning"] == [
        "The SSH agent could not be started: the address is already in use "
        "or not allowed."
    ]


def test_unreadable_keys_are_warned_with_their_names(
    window, service, messages
):
    _key_credential(service, "Broken key", "not a key")
    window.reload()

    window.ssh_agent_action.trigger()

    assert window._ssh_agent.running is True
    assert len(messages["warning"]) == 1
    assert "Broken key" in messages["warning"][0]


def test_readable_keys_are_not_warned(window, service, messages):
    text, _blob = _ed25519_text()
    _key_credential(service, "Work", text)
    window.reload()

    window.ssh_agent_action.trigger()

    assert messages["warning"] == []
    assert [key.name for key in window._ssh_agent._agent.keys] == ["Work"]


def test_reload_refreshes_the_keys_of_a_running_agent(window, service):
    window.ssh_agent_action.trigger()
    assert window._ssh_agent._agent.keys == []
    text, _blob = _ed25519_text()
    _key_credential(service, "Added", text)

    window.reload()

    assert [key.name for key in window._ssh_agent._agent.keys] == ["Added"]


def test_preference_on_at_start_starts_the_agent(qtbot, service, settings):
    prefs = Preferences(settings)
    prefs.set_ssh_agent(True)
    main = MainWindow(
        Session(service),
        SecretClipboard(clipboard=_FakeBoard()),
        preferences=prefs,
    )
    qtbot.addWidget(main)
    try:
        qtbot.waitUntil(lambda: main._ssh_agent.running, timeout=TIMEOUT_MS)
        assert main.ssh_agent_action.isChecked() is True
    finally:
        main.wipe()


def test_saving_the_preferences_turns_the_agent_on_with_the_minutes(
    window, prefs, monkeypatch
):
    def accept(self, *args, **kwargs):
        self.ssh_agent.setChecked(True)
        self.ssh_minutes.setCurrentIndex(self.ssh_minutes.findData(15))
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(PreferencesDialog, "exec", accept)

    window.show_preferences()

    assert prefs.ssh_agent() is True
    assert prefs.ssh_minutes() == 15
    assert window._ssh_agent.running is True


# Preferences of the SSH agent


def test_ssh_agent_defaults_are_off_and_five_minutes(prefs):
    assert prefs.ssh_agent() is False
    assert prefs.ssh_minutes() == 5


def test_ssh_agent_flag_survives_a_reopened_file(tmp_path, settings):
    Preferences(settings).set_ssh_agent(True)
    settings.sync()

    reopened = QSettings(
        str(tmp_path / "settings.ini"), QSettings.Format.IniFormat
    )
    assert Preferences(reopened).ssh_agent() is True


def test_minutes_are_limited_to_one_and_sixty():
    assert SSH_MINUTES == (1, 60, 5)
    assert all(1 <= minutes <= 60 for minutes in SSH_CHOICES)
    assert 5 in SSH_CHOICES


@pytest.mark.parametrize(
    ("stored", "expected"),
    [
        (0, 1),
        (-5, 1),
        (1, 1),
        (12, 12),
        (60, 60),
        (61, 60),
        (1000, 60),
        ("junk", 5),
        ("", 5),
    ],
)
def test_stored_minutes_are_clamped_or_default(settings, stored, expected):
    settings.setValue("ssh_agent/minutes", stored)

    assert Preferences(settings).ssh_minutes() == expected


def test_set_ssh_minutes_clamps_the_value(settings):
    prefs = Preferences(settings)

    prefs.set_ssh_minutes(0)
    assert prefs.ssh_minutes() == 1
    prefs.set_ssh_minutes(99)
    assert prefs.ssh_minutes() == 60
    prefs.set_ssh_minutes(30)
    assert prefs.ssh_minutes() == 30


def test_dialog_shows_the_defaults_and_the_read_only_address(qtbot, prefs):
    dialog = PreferencesDialog(prefs)
    qtbot.addWidget(dialog)

    assert dialog.ssh_agent.isChecked() is False
    assert dialog.ssh_minutes.currentData() == 5
    assert [
        dialog.ssh_minutes.itemData(index)
        for index in range(dialog.ssh_minutes.count())
    ] == list(SSH_CHOICES)
    assert dialog.ssh_location.isReadOnly() is True
    assert dialog.ssh_location.text() == agent_channel.default_location()


def test_dialog_shows_the_stored_choices(qtbot, prefs):
    prefs.set_ssh_agent(True)
    prefs.set_ssh_minutes(30)

    dialog = PreferencesDialog(prefs)
    qtbot.addWidget(dialog)

    assert dialog.ssh_agent.isChecked() is True
    assert dialog.ssh_minutes.currentData() == 30


# The texts of the SSH agent in the catalogs

I18N = Path(__file__).resolve().parents[1] / "assets" / "i18n"
SSH_TEXTS = (
    "SSH agent",
    "SSH agent running",
    "Serve my SSH keys while the vault is open",
    "Allow a key for",
    "Agent address",
    "Allow once",
    "Allow for {0} minutes",
    "Deny",
    "Key {0}",
    "a program",
    "{0} minutes",
    "The SSH agent could not be started: the address is already in use or "
    "not allowed.",
    '{0} wants to sign in with the SSH key "{1}".',
)
SSH_TEXT_PREFIXES = (
    "These SSH keys could not be read",
    "Programs such as ssh and git",
    "Point the SSH client here",
)


def _catalog_entries(language: str):
    import xml.etree.ElementTree as ET

    entries = []
    for context in ET.parse(I18N / f"{language}.ts").getroot().iter("context"):
        name = context.findtext("name")
        for message in context.iter("message"):
            translation = message.find("translation")
            entries.append(
                (
                    name,
                    message.findtext("source"),
                    translation.text or "",
                    translation.get("type", ""),
                )
            )
    return entries


@pytest.mark.parametrize("language", ["pt_BR", "es"])
def test_ssh_agent_texts_are_translated_and_not_in_english(language):
    entries = _catalog_entries(language)
    problems = []
    for source in SSH_TEXTS:
        found = [e for e in entries if e[1] == source]
        if not found:
            problems.append(("missing", source))
        for _context, _src, translation, kind in found:
            if kind == "unfinished" or not translation.strip():
                problems.append(("unfinished", source))
            elif translation == source:
                problems.append(("english", source))
    for prefix in SSH_TEXT_PREFIXES:
        found = [e for e in entries if e[1].startswith(prefix)]
        if not found:
            problems.append(("missing", prefix))
        for _context, _src, translation, kind in found:
            if kind == "unfinished" or not translation.strip():
                problems.append(("unfinished", prefix))
            elif translation.startswith(prefix):
                problems.append(("english", prefix))
    assert problems == []
