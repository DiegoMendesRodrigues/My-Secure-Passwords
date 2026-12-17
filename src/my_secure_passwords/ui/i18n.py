"""Choose the language of the interface from the one of the system."""

from PySide6.QtCore import QLibraryInfo, QLocale, QTranslator
from PySide6.QtWidgets import QApplication

from my_secure_passwords.ui import resources_rc  # noqa: F401

DEFAULT_LANGUAGE = "en"
_BY_PREFIX = {"en": "en", "pt": "pt_BR", "es": "es", "fr": "fr", "de": "de"}
#: Languages the user can choose, by code.
LANGUAGES = ("en", "pt_BR", "pt_PT", "es", "fr", "de")
#: The language whose Qt texts stand in for one Qt does not ship.
_QT_FALLBACK = {"pt_PT": "pt_BR"}
_installed: list[QTranslator] = []
_current = [DEFAULT_LANGUAGE]


def current_language() -> str:
    """Return the language the interface was last translated to."""
    return _current[0]


def language_for(preferences: list[str]) -> str:
    """Return the first supported language of a preference list.

    Args:
        preferences: Language tags, most wanted first, such as ``pt-BR``.
    """
    for tag in preferences:
        parts = tag.replace("_", "-").lower().split("-")
        prefix = parts[0]
        if prefix == "pt" and len(parts) > 1 and parts[1] == "pt":
            return "pt_PT"
        if prefix in _BY_PREFIX:
            return _BY_PREFIX[prefix]
    return DEFAULT_LANGUAGE


def install_translators(
    app: QApplication, language: str | None = None
) -> list[QTranslator]:
    """Translate the application and the texts of Qt itself.

    Args:
        app: The application to translate.
        language: One of the supported languages; the system one if omitted.

    Returns:
        The installed translators, which belong to the application.
    """
    if language is None:
        language = language_for(QLocale.system().uiLanguages())
    for old in _installed:
        app.removeTranslator(old)
    _installed.clear()
    _current[0] = language
    if language == DEFAULT_LANGUAGE:
        return []
    installed = []
    for name, folder in (
        # Buttons such as Save and Cancel and the menus of the text fields.
        (
            f"qtbase_{_QT_FALLBACK.get(language, language)}",
            QLibraryInfo.path(QLibraryInfo.LibraryPath.TranslationsPath),
        ),
        (language, ":/i18n"),
    ):
        translator = QTranslator(app)
        if translator.load(name, folder):
            app.installTranslator(translator)
            installed.append(translator)
    _installed.extend(installed)
    return installed
