"""Texts shown to the user for the errors of the vault."""

from PySide6.QtCore import QCoreApplication

from my_secure_passwords.core import errors


def describe(error: Exception) -> str:
    """Return a translated explanation of an error."""
    if isinstance(error, errors.UnlockError):
        return QCoreApplication.translate(
            "Errors", "Wrong password, or the vault file was modified."
        )
    if isinstance(error, errors.CategoryNotEmptyError):
        return QCoreApplication.translate(
            "Errors",
            "Only an empty category can be deleted. Remove its credentials "
            "and subcategories first.",
        )
    if isinstance(error, errors.HierarchyError):
        return QCoreApplication.translate(
            "Errors", "This change does not fit the category tree."
        )
    if isinstance(error, errors.ConflictError):
        return QCoreApplication.translate(
            "Errors", "The item changed in the meantime. It was reloaded."
        )
    if isinstance(error, errors.ValidationError):
        return QCoreApplication.translate(
            "Errors", "A field is empty, invalid or too long."
        )
    if isinstance(error, errors.AuthError):
        return QCoreApplication.translate(
            "Errors",
            "The web service refused the access token or the invite code.",
        )
    if isinstance(error, errors.RateLimitedError):
        return QCoreApplication.translate(
            "Errors",
            "Too many attempts. Wait a while and try again.",
        )
    if isinstance(error, errors.RemoteError):
        return QCoreApplication.translate(
            "Errors", "The web service cannot be reached or answered wrongly."
        )
    if isinstance(error, errors.SecretStoreError):
        return QCoreApplication.translate(
            "Errors",
            "The credential store of the system is not available, so the "
            "access token cannot be kept safely.",
        )
    if isinstance(error, errors.BackupFormatError):
        return QCoreApplication.translate(
            "Errors", "The file is not a supported backup."
        )
    if isinstance(error, errors.ImportFormatError):
        return QCoreApplication.translate(
            "Errors",
            "The file could not be read as a list of credentials.",
        )
    if isinstance(error, errors.ExportFormatError):
        return QCoreApplication.translate(
            "Errors",
            "A text is too long or has characters that XLSX cannot hold. "
            "Export as CSV instead.",
        )
    if isinstance(error, errors.VaultFormatError):
        return QCoreApplication.translate(
            "Errors", "The file is not a supported vault."
        )
    if isinstance(error, errors.IntegrityError):
        return QCoreApplication.translate(
            "Errors", "The vault data is damaged or was modified."
        )
    return QCoreApplication.translate("Errors", "The operation failed.")
