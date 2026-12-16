"""Texts shown to the user for the errors of the vault."""

from PySide6.QtCore import QCoreApplication

from my_secure_passwords.core import errors


def describe(error: Exception) -> str:
    """Return a translated explanation of an error."""

    def tr(text: str) -> str:
        return QCoreApplication.translate("Errors", text)

    if isinstance(error, errors.UnlockError):
        return tr("Wrong password, or the vault file was modified.")
    if isinstance(error, errors.CategoryNotEmptyError):
        return tr(
            "Only an empty category can be deleted. Remove its credentials "
            "and subcategories first."
        )
    if isinstance(error, errors.HierarchyError):
        return tr("This change does not fit the category tree.")
    if isinstance(error, errors.ConflictError):
        return tr("The item changed in the meantime. It was reloaded.")
    if isinstance(error, errors.ValidationError):
        return tr("A field is empty, invalid or too long.")
    if isinstance(error, errors.VaultFormatError):
        return tr("The file is not a supported vault.")
    if isinstance(error, errors.IntegrityError):
        return tr("The vault data is damaged or was modified.")
    return tr("The operation failed.")
