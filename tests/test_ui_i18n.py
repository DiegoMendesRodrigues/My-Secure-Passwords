"""Tests of the translations: language choice, catalogs and texts."""

import re
import shutil
import subprocess
import sysconfig
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import NamedTuple

import pytest
from PySide6.QtCore import QCoreApplication, QTranslator
from PySide6.QtWidgets import QLabel, QSystemTrayIcon

from my_secure_passwords.config import (
    APP_NAME,
    APP_VERSION,
    MIN_MASTER_PASSWORD_LENGTH,
)
from my_secure_passwords.core import errors
from my_secure_passwords.core.session import Session
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models.entities import Credential
from my_secure_passwords.models.sqlite_repository import SqliteRepository
from my_secure_passwords.ui import messages, resources_rc  # noqa: F401
from my_secure_passwords.ui.i18n import install_translators, language_for
from my_secure_passwords.ui.views.credential_dialog import CredentialDialog
from my_secure_passwords.ui.views.generator_dialog import GeneratorDialog
from my_secure_passwords.ui.views.help_dialogs import (
    AboutDialog,
    ShortcutsDialog,
)
from my_secure_passwords.ui.views.main_window import MainWindow
from my_secure_passwords.ui.views.trash_dialog import TrashDialog
from my_secure_passwords.ui.views.unlock_dialog import UnlockDialog
from my_secure_passwords.utils.clipboard import SecretClipboard

ROOT = Path(__file__).resolve().parents[1]
I18N = ROOT / "assets" / "i18n"
UI = ROOT / "src" / "my_secure_passwords" / "ui"
LANGUAGES = ("en", "pt_BR", "pt_PT", "es", "fr", "de")
PLACEHOLDER = re.compile(r"\{\d+\}")
PASSWORD = "correct horse battery"


class Entry(NamedTuple):
    """One message of a .ts file."""

    context: str
    source: str
    translation: str
    kind: str


def read_ts(path: Path) -> list[Entry]:
    """Return every message of a .ts file, in file order."""
    entries = []
    for context in ET.parse(path).getroot().iter("context"):
        name = context.findtext("name")
        for message in context.iter("message"):
            translation = message.find("translation")
            entries.append(
                Entry(
                    name,
                    message.findtext("source"),
                    translation.text or "",
                    translation.get("type", ""),
                )
            )
    return entries


@pytest.fixture
def install(qapp):
    """Install translators through the test, and remove them afterwards."""
    installed = []

    def run(language):
        translators = install_translators(qapp, language)
        installed.extend(translators)
        return translators

    yield run
    for translator in installed:
        qapp.removeTranslator(translator)


@pytest.fixture
def repository(tmp_path: Path):
    storage = SqliteRepository.create(tmp_path / "vault.msp")
    yield storage
    storage.close()


@pytest.fixture
def service(repository, kdf) -> VaultService:
    return VaultService.create(repository, PASSWORD, kdf)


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


# Choosing the language


@pytest.mark.parametrize(
    ("preferences", "expected"),
    [
        (["pt-BR"], "pt_BR"),
        (["pt-PT"], "pt_PT"),
        (["pt_PT"], "pt_PT"),
        (["pt_BR"], "pt_BR"),
        (["pt"], "pt_BR"),
        (["es-MX"], "es"),
        (["en-US"], "en"),
        (["EN-us"], "en"),
        (["fr"], "fr"),
        (["fr-FR"], "fr"),
        (["fr-FR", "en-GB"], "fr"),
        (["de"], "de"),
        (["de-DE"], "de"),
        (["ja-JP", "de-AT"], "de"),
        ([], "en"),
        (["it-IT"], "en"),
        (["fr-FR", "es-MX"], "fr"),
        (["de-DE", "pt-BR", "en-US"], "de"),
        (["es-MX", "pt-BR"], "es"),
        (["pt-BR", "es-MX"], "pt_BR"),
        (["pt-PT", "pt-BR"], "pt_PT"),
    ],
)
def test_language_for_follows_the_preference_order(preferences, expected):
    assert language_for(preferences) == expected


# Installing the translators


def test_install_translators_translates_dialogs_and_qt(qapp, install):
    translators = install("pt_BR")

    assert len(translators) == 2
    assert (
        QCoreApplication.translate("UnlockDialog", "Unlock") == "Desbloquear"
    )
    assert QCoreApplication.translate("QPlatformTheme", "Save") == "Salvar"


def test_install_translators_in_spanish(qapp, install):
    assert len(install("es")) == 2

    assert (
        QCoreApplication.translate("UnlockDialog", "Unlock") == "Desbloquear"
    )
    assert (
        QCoreApplication.translate("UnlockDialog", "Open vault")
        == "Abrir bóveda"
    )


@pytest.mark.parametrize(
    ("language", "unlock", "file_menu"),
    [
        ("pt_PT", "Desbloquear", "Ficheiro"),
        ("fr", "Déverrouiller", "Fichier"),
        ("de", "Entsperren", "Datei"),
    ],
)
def test_install_translators_loads_the_new_languages(
    qapp, install, language, unlock, file_menu
):
    assert len(install(language)) == 2

    assert QCoreApplication.translate("UnlockDialog", "Unlock") == unlock
    assert QCoreApplication.translate("MainWindow", "File") == file_menu


@pytest.mark.parametrize("language", LANGUAGES)
def test_install_translators_loads_every_language(qapp, install, language):
    translators = install(language)
    unlock = QCoreApplication.translate("UnlockDialog", "Unlock")

    if language == "en":
        assert translators == []
        assert unlock == "Unlock"
    else:
        assert len(translators) == 2
        assert unlock != "Unlock", f"{language} does not translate the dialogs"


def test_install_translators_installs_nothing_in_english(qapp, install):
    assert install("en") == []

    assert QCoreApplication.translate("UnlockDialog", "Unlock") == "Unlock"
    assert QCoreApplication.translate("QPlatformTheme", "Save") == "Save"


# Catalogs of the six languages


def test_catalogs_have_the_same_texts():
    texts = {
        language: [
            (e.context, e.source) for e in read_ts(I18N / f"{language}.ts")
        ]
        for language in LANGUAGES
    }

    for language, keys in texts.items():
        assert len(keys) == len(set(keys)), f"duplicate text in {language}"
    for language in LANGUAGES:
        assert set(texts[language]) == set(texts["en"]), language


@pytest.mark.parametrize("language", LANGUAGES)
def test_catalog_has_no_empty_or_unfinished_translation(language):
    problems = [
        entry.source
        for entry in read_ts(I18N / f"{language}.ts")
        if entry.kind == "unfinished" or not entry.translation.strip()
    ]

    assert problems == []


@pytest.mark.parametrize("language", LANGUAGES)
def test_catalog_keeps_the_placeholders(language):
    problems = [
        (entry.source, entry.translation)
        for entry in read_ts(I18N / f"{language}.ts")
        if sorted(PLACEHOLDER.findall(entry.source))
        != sorted(PLACEHOLDER.findall(entry.translation))
    ]

    assert problems == []


def test_english_catalog_is_the_source_text():
    problems = [
        entry.source
        for entry in read_ts(I18N / "en.ts")
        if entry.translation != entry.source
    ]

    assert problems == []


def _extract_texts(tmp_path: Path) -> set[tuple[str, str]]:
    """Run pyside6-lupdate over the interface and return its texts."""
    output = tmp_path / "extracted.ts"
    output.write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<!DOCTYPE TS>\n<TS version="2.1" language="pt_BR"></TS>\n',
        encoding="utf-8",
    )
    # The files are listed one by one because lupdate hangs on a folder
    # on Windows.
    sources = sorted(
        path.relative_to(ROOT).as_posix()
        for path in UI.rglob("*.py")
        if path.name not in ("__init__.py", "resources_rc.py")
    )
    lupdate = shutil.which(
        "pyside6-lupdate", path=sysconfig.get_path("scripts")
    )
    result = subprocess.run(
        [
            lupdate,
            *sources,
            "-locations",
            "none",
            "-target-language",
            "pt_BR",
            "-ts",
            str(output),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return {(e.context, e.source) for e in read_ts(output)}


def test_every_text_of_the_interface_is_in_the_catalogs(tmp_path):
    extracted = _extract_texts(tmp_path)
    catalog = {(e.context, e.source) for e in read_ts(I18N / "en.ts")}

    assert extracted, "lupdate found no tr() or translate() texts"
    assert sorted(extracted - catalog) == []


@pytest.mark.parametrize("language", LANGUAGES)
def test_compiled_catalog_matches_the_ts_file(qapp, language):
    translator = QTranslator()
    assert translator.load(language, ":/i18n")
    qapp.installTranslator(translator)
    try:
        problems = [
            (entry.context, entry.source)
            for entry in read_ts(I18N / f"{language}.ts")
            if QCoreApplication.translate(entry.context, entry.source)
            != entry.translation
        ]
    finally:
        qapp.removeTranslator(translator)

    assert problems == [], f"{language}.qm is older than {language}.ts"


# Translated texts of the screens and the errors


def _create_vault(path, kdf) -> None:
    repository = SqliteRepository.create(path)
    try:
        VaultService.create(repository, PASSWORD, kdf)
    finally:
        repository.close()


def _menu_texts(dialog: UnlockDialog) -> set[str]:
    return {action.text() for action in dialog.files_menu.actions()}


def test_unlock_dialog_creating_a_vault_is_translated(
    qtbot, tmp_path, kdf, install
):
    install("pt_BR")

    dialog = UnlockDialog(tmp_path / "new.msp", kdf)
    qtbot.addWidget(dialog)

    labels = {label.text() for label in dialog.findChildren(QLabel)}
    assert dialog.title.text() == APP_NAME
    assert dialog.submit.text() == "Criar cofre"
    assert {"Senha mestra", "Repita a senha"} <= labels
    assert dialog.warning.text() == (
        "A senha mestra não pode ser recuperada. Se você esquecê-la, "
        "o cofre estará perdido. Use pelo menos "
        f"{MIN_MASTER_PASSWORD_LENGTH} caracteres."
    )


def test_unlock_dialog_opening_a_vault_is_translated(
    qtbot, tmp_path, kdf, install
):
    install("pt_BR")
    vault = tmp_path / "vault.msp"
    _create_vault(vault, kdf)

    dialog = UnlockDialog(vault, kdf)
    qtbot.addWidget(dialog)

    assert dialog.submit.text() == "Desbloquear"
    assert dialog.cancel.text() == "Cancelar"
    assert dialog.source_button.toolTip() == ("Escolher onde estão as senhas")
    assert {
        "Abrir outro arquivo…",
        "Novo cofre…",
        "Restaurar um backup…",
        "Usar o serviço web…",
    } == _menu_texts(dialog) - {""}


def test_unlock_dialog_is_translated_to_spanish(qtbot, tmp_path, kdf, install):
    install("es")
    vault = tmp_path / "vault.msp"
    _create_vault(vault, kdf)

    dialog = UnlockDialog(vault, kdf)
    qtbot.addWidget(dialog)

    assert dialog.submit.text() == "Desbloquear"
    assert dialog.cancel.text() == "Cancelar"
    assert dialog.source_button.toolTip() == (
        "Elegir dónde están las contraseñas"
    )
    assert {
        "Abrir otro archivo…",
        "Nueva bóveda…",
        "Restaurar una copia de seguridad…",
        "Usar el servicio web…",
    } == _menu_texts(dialog) - {""}


def test_unlock_dialog_creating_is_translated_to_spanish(
    qtbot, tmp_path, kdf, install
):
    install("es")

    dialog = UnlockDialog(tmp_path / "new.msp", kdf)
    qtbot.addWidget(dialog)

    labels = {label.text() for label in dialog.findChildren(QLabel)}
    assert dialog.submit.text() == "Crear bóveda"
    assert {"Contraseña maestra", "Repita la contraseña"} <= labels


def test_main_window_is_translated(qtbot, service, install):
    install("pt_BR")
    window = MainWindow(
        Session(service), SecretClipboard(clipboard=_FakeBoard())
    )
    qtbot.addWidget(window)

    assert window.category_tree.headerItem().text(0) == "Categorias"
    assert window.new_category_action.text() == "Nova categoria"
    assert window.new_credential_action.text() == "Nova credencial"
    assert window.lock_action.text() == "Bloquear"
    assert window.preferences_action.text() == "Preferências…"
    window.wipe()


def test_generator_dialog_is_translated(qtbot, install):
    install("es")
    dialog = GeneratorDialog()
    qtbot.addWidget(dialog)

    assert dialog.windowTitle() == "Generar contraseña"


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (
            errors.UnlockError(),
            "Senha incorreta, ou o arquivo do cofre foi modificado.",
        ),
        (
            errors.CategoryNotEmptyError(),
            "Só é possível excluir uma categoria vazia. Remova antes as "
            "credenciais e subcategorias.",
        ),
        (
            errors.HierarchyError(),
            "Essa alteração não é compatível com a árvore de categorias.",
        ),
        (
            errors.ConflictError(),
            "O item foi alterado nesse meio-tempo e foi recarregado.",
        ),
        (
            errors.ValidationError(),
            "Há um campo vazio, inválido ou longo demais.",
        ),
        (
            errors.VaultFormatError(),
            "O arquivo não é um cofre compatível.",
        ),
        (
            errors.IntegrityError(),
            "Os dados do cofre estão danificados ou foram modificados.",
        ),
        (errors.VaultError(), "A operação falhou."),
    ],
)
def test_describe_translates_the_errors(install, error, expected):
    install("pt_BR")

    assert messages.describe(error) == expected


def test_describe_keeps_english_without_translators(install):
    install("en")

    assert (
        messages.describe(errors.ValidationError())
        == "A field is empty, invalid or too long."
    )


# Help menu, shortcut and About windows, and the tray menu

SHORTCUT_ACTIONS = [
    "Lock",
    "New category",
    "New credential",
    "Copy user name",
    "Copy password",
    "Open URL",
    "Auto-Type",
    "Connect with SSH",
    "Search credentials",
    "Save (in the edit windows)",
    "Cancel (in the edit windows)",
    "File menu",
    "Tools menu",
    "Help menu",
    "User manual",
    "Minimize to the system tray",
    "Switch between the lists",
]
HELP_TEXTS = [
    ("MainWindow", "Help"),
    ("MainWindow", "User manual"),
    ("MainWindow", "Keyboard shortcuts"),
    ("MainWindow", "About"),
    ("MainWindow", "Check for updates"),
    ("MainWindow", "Restore"),
    ("MainWindow", "Lock"),
    ("MainWindow", "Quit"),
    ("MainWindow", "Minimize to the system tray"),
    ("ShortcutsDialog", "Keyboard shortcuts"),
    ("ShortcutsDialog", "Action"),
    ("ShortcutsDialog", "Shortcut"),
    *[("ShortcutsDialog", text) for text in SHORTCUT_ACTIONS],
    ("AboutDialog", "About"),
    ("AboutDialog", "Close"),
    ("AboutDialog", "Version {0}"),
    (
        "AboutDialog",
        "Free software under the GNU General Public License, version 3.",
    ),
    ("AboutDialog", "Your data is encrypted with AES-256."),
    ("AboutDialog", "Developer: {0}"),
]
# These texts may stay the same in some languages, as in Spanish.
# Texts whose translation is the English text on purpose: brand names,
# acronyms and words that are the same in every language.
SAME_AS_ENGLISH_OK = {
    "About",
    "Restore",
    "Open URL",
    "Auto-Type",
    "PIN",
    "IBAN",
    "Webmail",
    "E-mail",
    "Console",
}
HELP_MENU = {
    "pt_BR": (
        "Ajuda",
        [
            "Manual do usuário",
            "Atalhos do teclado",
            "-",
            "Sobre",
            "Verificar por atualizações",
        ],
    ),
    "es": (
        "Ayuda",
        [
            "Manual del usuario",
            "Atajos de teclado",
            "-",
            "Acerca de",
            "Buscar actualizaciones",
        ],
    ),
}
TRAY_MENU = {
    "pt_BR": ["Restaurar", "Bloquear", "-", "Sair"],
    "es": ["Restaurar", "Bloquear", "-", "Salir"],
}


def _catalog(language: str) -> dict[tuple[str, str], str]:
    """Return the translations of a .ts file, by context and source."""
    return {
        (entry.context, entry.source): entry.translation
        for entry in read_ts(I18N / f"{language}.ts")
    }


def _menu_items(menu) -> list[str]:
    return [
        "-" if action.isSeparator() else action.text()
        for action in menu.actions()
    ]


def _window(qtbot, service) -> MainWindow:
    window = MainWindow(
        Session(service), SecretClipboard(clipboard=_FakeBoard())
    )
    qtbot.addWidget(window)
    return window


@pytest.mark.parametrize("language", ["pt_BR", "es"])
def test_help_texts_are_translated(language):
    catalog = {
        (entry.context, entry.source): entry
        for entry in read_ts(I18N / f"{language}.ts")
    }
    problems = []
    for key in HELP_TEXTS:
        entry = catalog.get(key)
        if entry is None:
            problems.append(("missing", key))
        elif entry.kind == "unfinished" or not entry.translation.strip():
            problems.append(("unfinished", key))
        elif entry.translation == entry.source and (
            key[1] not in SAME_AS_ENGLISH_OK
        ):
            problems.append(("english", key))

    assert problems == []


@pytest.mark.parametrize("language", ["pt_BR", "es"])
def test_help_menu_is_translated(qtbot, service, install, language):
    install(language)
    title, items = HELP_MENU[language]
    window = _window(qtbot, service)

    assert window.menuBar().actions()[2].text() == title
    assert _menu_items(window.help_menu) == items
    window.wipe()


@pytest.mark.parametrize("language", ["pt_BR", "es"])
def test_shortcuts_window_is_translated(qtbot, install, language):
    install(language)
    catalog = _catalog(language)
    dialog = ShortcutsDialog()
    qtbot.addWidget(dialog)

    assert (
        dialog.windowTitle()
        == catalog[("ShortcutsDialog", "Keyboard shortcuts")]
    )
    headers = [
        dialog.table.horizontalHeaderItem(column).text() for column in range(2)
    ]
    assert headers == [
        catalog[("ShortcutsDialog", "Action")],
        catalog[("ShortcutsDialog", "Shortcut")],
    ]
    names = [
        dialog.table.item(row, 0).text()
        for row in range(dialog.table.rowCount())
    ]
    assert names == [
        catalog[("ShortcutsDialog", text)] for text in SHORTCUT_ACTIONS
    ]


@pytest.mark.parametrize("language", ["pt_BR", "es"])
def test_about_window_is_translated(qtbot, install, language):
    install(language)
    catalog = _catalog(language)
    dialog = AboutDialog()
    qtbot.addWidget(dialog)
    shown = dialog.text.text()

    assert dialog.windowTitle() == catalog[("AboutDialog", "About")]
    version = catalog[("AboutDialog", "Version {0}")].format(APP_VERSION)
    assert version in shown
    for text in (
        "Free software under the GNU General Public License, version 3.",
        "Your data is encrypted with AES-256.",
    ):
        assert catalog[("AboutDialog", text)] in shown
    developer = catalog[("AboutDialog", "Developer: {0}")]
    assert developer.format("Diego Mendes Rodrigues") in shown


@pytest.mark.parametrize("language", ["pt_BR", "es"])
def test_tray_menu_is_translated(
    qtbot, service, install, monkeypatch, language
):
    install(language)
    monkeypatch.setattr(
        QSystemTrayIcon,
        "isSystemTrayAvailable",
        staticmethod(lambda: True),
    )
    window = _window(qtbot, service)
    window.minimize_to_tray()

    assert _menu_items(window._tray.contextMenu()) == TRAY_MENU[language]
    window.wipe()


# Trash and expiry texts


NOTE = (
    "Deleted categories and credentials stay here until you delete them "
    "for good."
)
TRASH_TEXTS = (
    ("MainWindow", "Trash"),
    ("MainWindow", "Trash…"),
    ("MainWindow", 'Move "{0}" to the trash?'),
    ("TrashDialog", "Trash"),
    ("TrashDialog", "Restore"),
    ("TrashDialog", "Delete permanently"),
    ("TrashDialog", "Empty trash"),
    ("TrashDialog", NOTE),
    (
        "TrashDialog",
        "Delete the selected items for good? This cannot be undone.",
    ),
    ("TrashDialog", "Empty the trash? This cannot be undone."),
    ("CredentialDialog", "Expiration"),
    ("CredentialDialog", "Expires on"),
)


@pytest.mark.parametrize("language", ["pt_BR", "es"])
def test_trash_and_expiry_texts_are_translated(language):
    entries = {
        (entry.context, entry.source): entry
        for entry in read_ts(I18N / f"{language}.ts")
    }
    problems = []
    for key in TRASH_TEXTS:
        entry = entries.get(key)
        if entry is None:
            problems.append(("missing", key))
        elif entry.kind == "unfinished" or not entry.translation.strip():
            problems.append(("unfinished", key))
        elif entry.translation == entry.source:
            problems.append(("english", key))

    assert problems == []


@pytest.mark.parametrize("language", ["pt_BR", "es"])
def test_trash_menu_and_toolbar_are_translated(
    qtbot, service, install, language
):
    install(language)
    catalog = _catalog(language)
    window = _window(qtbot, service)

    assert window.trash_action.text() == catalog[("MainWindow", "Trash…")]
    assert (
        window.trash_button_action.text() == catalog[("MainWindow", "Trash")]
    )
    assert catalog[("MainWindow", "Trash…")] in _menu_items(window.file_menu)
    window.wipe()


@pytest.mark.parametrize("language", ["pt_BR", "es"])
def test_trash_window_is_translated(qtbot, service, install, language):
    install(language)
    catalog = _catalog(language)
    dialog = TrashDialog(service)
    qtbot.addWidget(dialog)

    assert dialog.windowTitle() == catalog[("TrashDialog", "Trash")]
    assert dialog.note.text() == catalog[("TrashDialog", NOTE)]
    assert dialog.restore_button.text() == catalog[("TrashDialog", "Restore")]
    assert (
        dialog.delete_button.text()
        == catalog[("TrashDialog", "Delete permanently")]
    )
    assert (
        dialog.empty_button.text() == catalog[("TrashDialog", "Empty trash")]
    )


@pytest.mark.parametrize("language", ["pt_BR", "es"])
def test_expiry_checkbox_is_translated(qtbot, service, install, language):
    install(language)
    catalog = _catalog(language)
    category = service.add_category("Bank", "folder")
    credential = Credential(
        id=uuid.uuid4(),
        category_id=category.id,
        name="Main",
        icon="key-round",
    )
    dialog = CredentialDialog(credential, [(category.id, "Bank")])
    qtbot.addWidget(dialog)

    assert dialog.expires.text() == catalog[("CredentialDialog", "Expires on")]


@pytest.mark.parametrize(
    "language, expected",
    [("pt_BR", "Salvando…"), ("es", "Guardando…")],
)
def test_saving_notice_is_translated(language, expected):
    entries = {
        entry.source: entry for entry in read_ts(I18N / f"{language}.ts")
    }
    entry = entries["Saving…"]
    assert entry.kind != "unfinished"
    assert entry.translation == expected


# Auto-Type and the screen capture protection

AUTOTYPE_TEXTS = (
    ("MainWindow", "Auto-Type"),
    (
        "MainWindow",
        "Auto-Type does not work on Wayland, which does not let a program "
        "type into another one. Log in to an X11 session to use it.",
    ),
    (
        "MainWindow",
        "Auto-Type needs the xdotool program. Install it with the package "
        "manager of your system.",
    ),
    ("MainWindow", "Auto-Type is not available on this system."),
    (
        "MainWindow",
        "This window will minimize and, after {0} seconds, the user name, a "
        "Tab and the password will be typed in the window that has the focus "
        "then. Switch to the right window and field. Continue?",
    ),
    (
        "MainWindow",
        "The user name and the password could not be typed.",
    ),
    ("ShortcutsDialog", "Auto-Type"),
    ("PreferencesDialog", "Security"),
    (
        "PreferencesDialog",
        "Block screen capture and reading of the memory",
    ),
    (
        "PreferencesDialog",
        "Keeps the windows out of screenshots and screen sharing and stops "
        "other programs from reading the memory of the application. The "
        "memory protection starts the next time the application opens.",
    ),
)


@pytest.mark.parametrize("language", ["pt_BR", "es"])
def test_autotype_and_protection_texts_are_translated(language):
    entries = {
        (entry.context, entry.source): entry
        for entry in read_ts(I18N / f"{language}.ts")
    }
    problems = []
    for key in AUTOTYPE_TEXTS:
        entry = entries.get(key)
        if entry is None:
            problems.append(("missing", key))
        elif entry.kind == "unfinished" or not entry.translation.strip():
            problems.append(("unfinished", key))
        elif entry.translation == entry.source and (
            key[1] not in SAME_AS_ENGLISH_OK
        ):
            problems.append(("english", key))

    assert problems == []


# Credential structures, information types and the security audit

NEW_TEXTS = (
    ("Structures", "Credit and debit cards"),
    ("Structures", "Website user name and password"),
    ("ImportDialog", "Credential structure"),
    ("ImportDialog", "Details"),
)


def _translated(language: str, context: str | None, source: str) -> list:
    """Return the entries with a source, in the given context if any."""
    return [
        entry
        for entry in read_ts(I18N / f"{language}.ts")
        if entry.source == source
        and (context is None or entry.context == context)
    ]


def _is_finished(entry: Entry) -> bool:
    return (
        entry.kind != "unfinished"
        and bool(entry.translation.strip())
        and entry.translation != entry.source
    )


@pytest.mark.parametrize("language", ["pt_BR", "es"])
@pytest.mark.parametrize(
    ("context", "source"),
    NEW_TEXTS,
    ids=[f"{context}:{source}" for context, source in NEW_TEXTS],
)
def test_new_texts_are_translated(language, context, source):
    entries = [
        entry
        for entry in read_ts(I18N / f"{language}.ts")
        if entry.context == context and entry.source == source
    ]
    assert entries, f"{source!r} is missing from {language}"
    assert all(_is_finished(entry) for entry in entries), source


@pytest.mark.parametrize("language", ["pt_BR", "es"])
@pytest.mark.parametrize(
    "source",
    [
        "Credential structure",
        "Information type",
        "Security audit",
        "Security audit…",
        "Details",
    ],
)
def test_sample_labels_have_a_finished_translation(language, source):
    entries = _translated(language, None, source)
    assert entries, f"{source!r} is missing from {language}"
    assert any(_is_finished(entry) for entry in entries), source


@pytest.mark.parametrize("language", ["pt_BR", "es"])
def test_no_structure_label_is_unfinished(language):
    catalog = [
        entry
        for entry in read_ts(I18N / f"{language}.ts")
        if entry.context == "Structures"
    ]
    assert catalog, "the Structures context is missing"
    problems = [
        entry.source
        for entry in catalog
        if not _is_finished(entry)
        and (
            entry.kind == "unfinished"
            or not entry.translation.strip()
            or entry.source not in SAME_AS_ENGLISH_OK
        )
    ]
    assert problems == []


def _structure_labels() -> set[str]:
    from my_secure_passwords.core import structures

    labels = {item.label for item in structures.TYPES}
    for item in structures.STRUCTURES:
        labels.add(item.label)
        labels.update(field.label for field in item.fields)
    return labels


@pytest.mark.parametrize("language", ["pt_BR", "es"])
def test_every_structure_label_of_the_code_is_in_the_catalog(language):
    catalog = {
        entry.source: entry
        for entry in read_ts(I18N / f"{language}.ts")
        if entry.context == "Structures"
    }
    missing = sorted(
        label for label in _structure_labels() if label not in catalog
    )
    assert missing == []


def test_portuguese_card_label_is_the_expected_translation():
    entries = [
        entry
        for entry in read_ts(I18N / "pt_BR.ts")
        if entry.context == "Structures"
        and entry.source == "Credit and debit cards"
    ]
    assert [entry.translation for entry in entries] == [
        "Cartões de crédito e débito"
    ]


@pytest.mark.parametrize(
    ("language", "source", "expected"),
    [
        ("pt_BR", "Account name", "Nome da conta"),
        ("pt_BR", "Password or passphrase", "Senha ou frase secreta"),
        ("pt_BR", "Record date", "Data do registro"),
        ("es", "Account name", "Nombre de la cuenta"),
        ("es", "Password or passphrase", "Contraseña o frase de contraseña"),
        ("es", "Record date", "Fecha del registro"),
    ],
)
def test_structure_fields_added_for_e_mail_ssh_and_medical(
    language, source, expected
):
    entries = _translated(language, "Structures", source)
    assert [entry.translation for entry in entries] == [expected]
    assert all(_is_finished(entry) for entry in entries)
