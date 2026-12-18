"""Tests of the browser integration in the interface."""

import json
import sys
import threading
import time
import uuid
from pathlib import Path

import pytest
from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication, QMessageBox

from browser_client import Client, FakeFirefox
from my_secure_passwords.core.credential_store import MemoryCredentialStore
from my_secure_passwords.core.vault_format import KdfParams
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models.entities import Credential
from my_secure_passwords.models.sqlite_repository import SqliteRepository
from my_secure_passwords.ui.browser_bridge_controller import (
    MAX_PAIRINGS,
    BrowserBridgeController,
    _clip,
)
from my_secure_passwords.ui.preferences import Preferences
from my_secure_passwords.ui.views.browser_dialog import BrowserDialog
from my_secure_passwords.ui.views.credential_dialog import CredentialDialog
from my_secure_passwords.utils import native_host_install

PASSWORD = "correct horse battery staple"
SITE = "https://www.example.com/login"
SECRET = "x7#Qp!2vLm$9Rt&Wz4Nb^Kd"
WINDOWS = sys.platform == "win32"


@pytest.fixture
def vault(vault_path: Path, kdf: KdfParams):
    storage = SqliteRepository.create(vault_path)
    service = VaultService.create(storage, PASSWORD, kdf)
    yield service
    storage.close()


class Env:
    """A controller on a real channel, and the questions it was asked."""

    def __init__(self, vault: VaultService, location: str) -> None:
        self.vault = vault
        self.location = location
        self.store = MemoryCredentialStore()
        self.asked: list[tuple[str, str, str]] = []
        self.answer = True
        self.activity = 0
        self.confirm_fill = True
        self.controller = self.make()

    def make(self) -> BrowserBridgeController:
        controller = BrowserBridgeController(
            lambda: self.vault,
            lambda: self.confirm_fill,
            self._activity,
            store=self.store,
            location=self.location,
        )
        controller._question = self._question  # type: ignore[method-assign]
        return controller

    def _activity(self) -> None:
        self.activity += 1

    def _question(self, text: str, detail: str, allow: str) -> bool:
        self.asked.append((text, detail, allow))
        return self.answer

    def drive(self, work, seconds: float = 15):
        """Run ``work`` in a thread, like a browser, serving the window."""
        outcome: dict = {}

        def run() -> None:
            try:
                outcome["value"] = work()
            except BaseException as error:
                outcome["error"] = error

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        end = time.monotonic() + seconds
        while thread.is_alive() and time.monotonic() < end:
            QApplication.processEvents()
            time.sleep(0.005)
        assert not thread.is_alive(), "the browser got no answer"
        if "error" in outcome:
            raise outcome["error"]
        return outcome.get("value")


@pytest.fixture
def env(qapp, vault: VaultService, tmp_path: Path):
    location = (
        rf"\\.\pipe\msp-browser-ui-test-{uuid.uuid4().hex}"
        if WINDOWS
        else str(tmp_path / "ui.sock")
    )
    environment = Env(vault, location)
    environment.controller.start()
    yield environment
    environment.controller.stop()


def _browser(env: Env) -> FakeFirefox:
    return FakeFirefox(env.location)


def _pair(env: Env) -> tuple[Client, FakeFirefox]:
    browser = _browser(env)
    client = Client()
    reply = env.drive(lambda: client.connect(browser, pair=True))
    assert reply["ok"] is True
    return client, browser


def _add(vault: VaultService) -> Credential:
    category = vault.add_category("Web", "folder")
    return vault.add_credential(
        category.id,
        "Example",
        "key-round",
        url=SITE,
        username="ana",
        password=SECRET,
    )


def test_pairing_shows_the_code_and_remembers_the_browser(env: Env) -> None:
    client, browser = _pair(env)
    try:
        text, detail, _ = env.asked[0]
        assert client.sas in detail and "Firefox" in text
        assert len(env.controller.pairings()) == 1
        saved = json.loads(env.store.get("browser-pairings"))
        assert saved[0]["name"] == "Firefox"
    finally:
        browser.quit()


def test_a_refused_pairing_stores_nothing(env: Env) -> None:
    env.answer = False
    browser = _browser(env)
    try:
        reply = env.drive(lambda: Client().connect(browser, pair=True))
        assert reply["code"] == "denied"
        assert env.controller.pairings() == []
    finally:
        browser.quit()


def test_there_is_a_limit_of_paired_browsers(env: Env) -> None:
    registry = env.controller._load_registry()
    for number in range(MAX_PAIRINGS):
        registry.add(f"Browser {number}", bytes([number]) * 32)
    other = _browser(env)
    try:
        reply = env.drive(lambda: Client().connect(other, pair=True))
        assert reply["code"] == "denied"
    finally:
        other.quit()


def test_the_identity_survives_a_restart(env: Env) -> None:
    client, browser = _pair(env)
    browser.quit()
    env.controller.stop()
    env.controller = env.make()
    env.controller.start()
    again = _browser(env)
    try:
        client.n_send = client.n_recv = 0
        assert env.drive(lambda: client.connect(again))["ok"] is True
        assert len(env.asked) == 1  # no second question
    finally:
        again.quit()


def test_fill_asks_and_gives_the_secret(env: Env) -> None:
    item = _add(env.vault)
    client, browser = _pair(env)
    try:
        env.asked.clear()
        reply = env.drive(
            lambda: client.ask(
                browser,
                id=1,
                type="get_secret",
                credential=str(item.id),
                origin=SITE,
            )
        )
        assert reply["password"] == SECRET
        text, detail, _ = env.asked[0]
        assert "www.example.com" in text and "ana" in detail
        assert env.activity == 1
        env.answer = False
        denied = env.drive(
            lambda: client.ask(
                browser,
                id=2,
                type="get_secret",
                credential=str(item.id),
                origin=SITE,
            )
        )
        assert denied["denied"] is True
        env.asked.clear()
        env.answer, env.confirm_fill = True, False
        env.drive(
            lambda: client.ask(
                browser,
                id=3,
                type="get_secret",
                credential=str(item.id),
                origin=SITE,
            )
        )
        assert env.asked == []
    finally:
        browser.quit()


def test_save_from_the_page_goes_to_the_vault(env: Env) -> None:
    client, browser = _pair(env)
    try:
        reply = env.drive(
            lambda: client.ask(
                browser,
                id=1,
                type="save",
                origin=SITE,
                username="bob",
                password="pw-1",
            )
        )
        assert reply["ok"] is True
        assert [c.username for c in env.vault.all_credentials()] == ["bob"]
    finally:
        browser.quit()


def test_revoking_ends_the_conversation(env: Env) -> None:
    client, browser = _pair(env)
    try:
        env.controller.revoke(env.controller.pairings()[0].key_id)
        reply = env.drive(lambda: client.ask(browser, id=1, type="status"))
        assert reply["code"] == "revoked"
        assert env.controller.pairings() == []
    finally:
        browser.quit()


def test_stopping_closes_the_channel(env: Env) -> None:
    assert env.controller.running
    env.controller.stop()
    assert not env.controller.running
    browser = _browser(env)
    try:
        reply = env.drive(lambda: json.loads(browser.handle(b'{"t":"hello"}')))
        assert reply["code"] == "app_not_running"
    finally:
        browser.quit()


def test_text_from_a_page_is_cleaned_before_it_is_shown() -> None:
    assert _clip("a\nb\x00c") == "a b c"
    assert len(_clip("x" * 500)) == 80


def test_the_questions_are_plain_text(
    qapp, vault: VaultService, monkeypatch: pytest.MonkeyPatch
) -> None:
    shown: list[QMessageBox] = []
    monkeypatch.setattr(
        QMessageBox, "exec", lambda self: shown.append(self) or 0
    )
    controller = BrowserBridgeController(
        lambda: vault,
        lambda: True,
        lambda: None,
        store=MemoryCredentialStore(),
    )
    answer = controller._ask(
        "save", {"name": "<b>x</b>", "username": "u\nv", "host": "h.example"}
    )
    assert answer is False
    box = shown[0]
    assert box.textFormat().name == "PlainText"
    assert "\n" not in box.informativeText().split(": ")[-1]
    assert (
        controller._ask("nonsense", {"name": "", "username": "", "host": ""})
        is False
    )


# Dialogs


def test_the_dialog_lists_and_revokes_browsers(
    env: Env, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, browser = _pair(env)
    browser.quit()
    settings = QSettings(str(tmp_path / "s.ini"), QSettings.Format.IniFormat)
    preferences = Preferences(settings)
    applied: list[int] = []
    monkeypatch.setattr(native_host_install, "is_installed", lambda *a: False)
    dialog = BrowserDialog(
        preferences,
        env.controller,
        tmp_path / "files",
        lambda: applied.append(1),
    )
    assert dialog.list.count() == 1
    dialog.enabled.setChecked(True)
    dialog.confirm.setChecked(False)
    assert preferences.browser() and not preferences.browser_confirm_fill()
    assert applied
    dialog.list.setCurrentRow(0)
    monkeypatch.setattr(
        QMessageBox,
        "question",
        staticmethod(lambda *a, **k: QMessageBox.StandardButton.Yes),
    )
    dialog.revoke_button.click()
    assert dialog.list.count() == 0
    dialog.deleteLater()


def test_the_dialog_installs_and_removes_the_files(
    env: Env, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []
    state = {"on": False}
    monkeypatch.setattr(
        native_host_install, "is_installed", lambda *a: state["on"]
    )

    def install(folder: Path, *a) -> Path:
        calls.append("install")
        state["on"] = True
        return folder

    def uninstall(folder: Path, *a) -> None:
        calls.append("uninstall")
        state["on"] = False

    monkeypatch.setattr(native_host_install, "install", install)
    monkeypatch.setattr(native_host_install, "uninstall", uninstall)
    settings = QSettings(str(tmp_path / "s.ini"), QSettings.Format.IniFormat)
    dialog = BrowserDialog(
        Preferences(settings), env.controller, tmp_path, lambda: None
    )
    dialog.files_button.click()
    dialog.files_button.click()
    assert calls == ["install", "uninstall"]
    dialog.deleteLater()


def test_preferences_default_to_off_and_asking() -> None:
    settings = QSettings("msp-test-browser", "x")
    settings.clear()
    preferences = Preferences(settings)
    assert not preferences.browser() and preferences.browser_confirm_fill()
    settings.clear()


# Credential dialog: the sites of the browser


def _credential(**kw) -> Credential:
    return Credential(
        id=uuid.uuid4(),
        category_id=uuid.uuid4(),
        name="Site",
        icon="key-round",
        url=SITE,
        username="ana",
        password=SECRET,
        **kw,
    )


def test_credential_dialog_keeps_the_sites(qapp) -> None:
    item = _credential(sites="a.example.org\nb.example.org", site_match="host")
    dialog = CredentialDialog(item, [(item.category_id, "Web")])
    assert dialog.sites.toPlainText() == "a.example.org\nb.example.org"
    assert dialog.site_exact.isChecked()
    dialog.sites.setPlainText("C.Example.org\nnot a host\n")
    dialog.site_exact.setChecked(False)
    result = dialog.result_credential()
    assert (result.sites, result.site_match) == ("c.example.org", "")
    dialog.deleteLater()


def test_the_sites_are_hidden_without_a_password_field(qapp) -> None:
    item = _credential(sites="a.example.org")
    dialog = CredentialDialog(item, [(item.category_id, "Web")])
    dialog.show()
    assert dialog._sites_box.isVisible()
    index = dialog.info_type.findData("notes")
    assert index >= 0
    dialog.info_type.setCurrentIndex(index)
    assert not dialog._sites_box.isVisible()
    assert dialog.result_credential().sites == "a.example.org"
    dialog.deleteLater()
