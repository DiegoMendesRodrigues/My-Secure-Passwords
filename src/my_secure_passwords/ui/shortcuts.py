"""Keyboard shortcuts: the defaults and the ones the user changed."""

from PySide6.QtCore import QObject, QSettings, Signal

#: Identifier -> default key sequence, in the order they are listed.
DEFAULTS = {
    "lock": "Ctrl+L",
    "new_category": "Ctrl+Shift+N",
    "new_credential": "Ctrl+N",
    "copy_username": "Ctrl+B",
    "copy_password": "Ctrl+C",
    "open_url": "Ctrl+U",
    "autotype": "Ctrl+Shift+T",
    "ssh_connect": "Ctrl+Shift+H",
    "search": "Ctrl+F",
    "save": "Ctrl+S",
    "cancel": "Esc",
    "file_menu": "Alt+A",
    "tools_menu": "Ctrl+T",
    "help_menu": "Alt+H",
    "manual": "F1",
    "minimize": "Ctrl+M",
}
#: Shortcuts that are not edited: Tab moves between the lists.
FIXED = {"switch_lists": "Tab"}
_PREFIX = "shortcuts/"


class Shortcuts(QObject):
    """The shortcuts in use, kept in the settings of the user."""

    changed = Signal()

    def __init__(self) -> None:
        super().__init__()
        self._settings: QSettings | None = None

    def bind(self, settings: QSettings | None) -> None:
        """Read and write the shortcuts in ``settings``."""
        self._settings = settings
        self.changed.emit()

    def key(self, name: str) -> str:
        """Return the key sequence of a shortcut."""
        if self._settings is not None:
            value = self._settings.value(_PREFIX + name)
            if isinstance(value, str) and value:
                return value
        return DEFAULTS[name]

    def all(self) -> dict[str, str]:
        """Return every key sequence in use."""
        return {name: self.key(name) for name in DEFAULTS}

    def save(self, keys: dict[str, str]) -> None:
        """Store the key sequences; the defaults are not written."""
        if self._settings is not None:
            for name, default in DEFAULTS.items():
                value = keys.get(name, default)
                if value == default:
                    self._settings.remove(_PREFIX + name)
                else:
                    self._settings.setValue(_PREFIX + name, value)
        self.changed.emit()


shortcuts = Shortcuts()
