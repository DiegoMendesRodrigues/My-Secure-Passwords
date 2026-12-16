"""Application-wide constants and paths."""

from pathlib import Path

from PySide6.QtCore import QStandardPaths

APP_NAME = "My Secure Passwords"
APP_VERSION = "0.1.0"

# The default vault lives in Documents: an MSIX package redirects AppData
# and deletes it on uninstall.
VAULT_FILE_NAME = "vault.msp"
MIN_MASTER_PASSWORD_LENGTH = 8


def default_vault_path() -> Path:
    """Return where the vault is created unless the user chooses."""
    documents = QStandardPaths.writableLocation(
        QStandardPaths.StandardLocation.DocumentsLocation
    )
    return Path(documents) / APP_NAME / VAULT_FILE_NAME
