"""Import, export, backup and restore, with the questions they need."""

import os
import uuid
from datetime import date, datetime
from pathlib import Path

from PySide6.QtCore import QCoreApplication, Qt
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QFileDialog,
    QInputDialog,
    QLineEdit,
    QMessageBox,
    QWidget,
)

from my_secure_passwords.config import APP_NAME, default_vault_path
from my_secure_passwords.core import credential_table
from my_secure_passwords.core.backup import FILE_EXTENSION
from my_secure_passwords.core.credential_table import ImportReport
from my_secure_passwords.core.errors import ImportFormatError, VaultError
from my_secure_passwords.core.vault_service import VaultService, sort_key
from my_secure_passwords.models.sqlite_repository import SqliteRepository
from my_secure_passwords.ui.messages import describe
from my_secure_passwords.ui.views.import_dialog import ImportMappingDialog

BACKUP_FILTER = f"{APP_NAME} (*{FILE_EXTENSION})"


def default_folder() -> Path:
    """Return where the file dialogs start."""
    return default_vault_path().parent


def _folder() -> str:
    """Return where the file dialogs start."""
    return str(default_vault_path().parent)


def _with_suffix(
    path: str, chosen_filter: str, suffixes: tuple[str, ...]
) -> Path:
    """Add the extension of the chosen filter when the name has none."""
    result = Path(path)
    if result.suffix:
        return result
    for suffix in suffixes:
        if suffix in chosen_filter:
            return result.with_suffix(suffix)
    return result.with_suffix(suffixes[0])


def _write_atomically(path: Path, data: bytes) -> None:
    """Write a file so that a failure never leaves half of it."""
    temporary = path.with_name(path.name + ".tmp")
    try:
        temporary.write_bytes(data)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


class _Waiting:
    """Show the wait cursor while a long operation runs."""

    def __enter__(self) -> None:
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)

    def __exit__(self, *_exc: object) -> None:
        QApplication.restoreOverrideCursor()


# Export ----------------------------------------------------------------------


def export_credentials(parent: QWidget, service: VaultService) -> int | None:
    """Warn, ask for a file and write every credential in clear text.

    Returns:
        The number of credentials written, or ``None`` if the user gave up
        or the export failed.
    """
    answer = QMessageBox.warning(
        parent,
        APP_NAME,
        QCoreApplication.translate(
            "Transfer",
            "The file will contain every password in clear text, and "
            "anyone who gets it can read them. Delete it as soon as you "
            "no longer need it.\n\nExport anyway?",
        ),
        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        QMessageBox.StandardButton.No,
    )
    if answer != QMessageBox.StandardButton.Yes:
        return None
    name, chosen = QFileDialog.getSaveFileName(
        parent,
        QCoreApplication.translate("Transfer", "Export credentials"),
        str(Path(_folder()) / "credentials.csv"),
        "CSV (*.csv);;Excel (*.xlsx)",
    )
    if not name:
        return None
    path = _with_suffix(name, chosen, (".csv", ".xlsx"))
    try:
        with _Waiting():
            count = credential_table.export_file(service, path)
    except (VaultError, OSError) as error:
        QMessageBox.warning(parent, APP_NAME, _failure(error))
        return None
    QMessageBox.information(
        parent,
        APP_NAME,
        QCoreApplication.translate(
            "Transfer", "{0} credentials were exported to {1}."
        ).format(count, path),
    )
    return count


# Import ----------------------------------------------------------------------


def import_credentials(
    parent: QWidget, service: VaultService
) -> ImportReport | None:
    """Ask for a CSV or XLSX file, map its columns and import it.

    A text report of what was and was not imported is written next to the
    file.

    Returns:
        What was imported, or ``None`` if the user gave up or the file
        could not be read.
    """
    name, _chosen = QFileDialog.getOpenFileName(
        parent,
        QCoreApplication.translate("Transfer", "Import credentials"),
        _folder(),
        "CSV, Excel, XML, KeePass, 1Password, LastPass, nPassword, "
        "CodeWallet, PassKeeper (*.csv *.tsv *.txt *.xlsx *.xml *.npw "
        "*.html *.htm *.1pux)",
    )
    if not name:
        return None
    path = Path(name)
    try:
        with _Waiting():
            rows, marked = credential_table.read_file_marked(path)
        if not rows or len(rows) < 2:
            raise ImportFormatError("the file has no rows")
    except (VaultError, OSError) as error:
        QMessageBox.warning(parent, APP_NAME, _failure(error))
        return None
    dialog = ImportMappingDialog(
        rows[0], rows[1], _category_choices(service), parent
    )
    if dialog.exec() != QDialog.DialogCode.Accepted:
        return None
    try:
        with _Waiting():
            report = credential_table.import_rows(
                service,
                rows,
                QCoreApplication.translate("Transfer", "Imported"),
                marked=marked,
                mapping=dialog.mapping(),
                fallback_id=dialog.fallback_id(),
            )
    except (VaultError, OSError) as error:
        QMessageBox.warning(parent, APP_NAME, _failure(error))
        return None
    try:
        report_path = write_import_report(path, report)
    except OSError:
        report_path = None
    QMessageBox.information(
        parent, APP_NAME, import_summary(report, report_path)
    )
    return report


def _category_choices(service: VaultService) -> list[tuple[uuid.UUID, str]]:
    """List the categories as ``(id, path)``, in order."""
    categories = {item.id: item for item in service.categories()}
    choices = []
    for category in categories.values():
        parent = categories.get(category.parent_id)
        label = f"{parent.name} / {category.name}" if parent else category.name
        choices.append((category.id, label))
    return sorted(choices, key=lambda item: sort_key(item[1]))


def _reason_text(reason: str) -> str:
    """Explain why a row was not imported."""
    return {
        credential_table.SKIPPED_NO_NAME: QCoreApplication.translate(
            "Transfer", "no name"
        ),
        credential_table.SKIPPED_NO_USERNAME: QCoreApplication.translate(
            "Transfer", "no user name"
        ),
        credential_table.SKIPPED_NO_PASSWORD: QCoreApplication.translate(
            "Transfer", "no password"
        ),
        credential_table.SKIPPED_DUPLICATE: QCoreApplication.translate(
            "Transfer", "already in the vault"
        ),
        credential_table.SKIPPED_INVALID: QCoreApplication.translate(
            "Transfer", "a field is too large"
        ),
    }.get(reason, reason)


def import_report_text(source: Path, report: ImportReport) -> str:
    """Write the text of the report of an import, without passwords."""
    file_label = QCoreApplication.translate("Transfer", "File")
    date_label = QCoreApplication.translate("Transfer", "Date")
    line_label = QCoreApplication.translate("Transfer", "line")
    lines = [
        QCoreApplication.translate("Transfer", "Import report"),
        f"{file_label}: {source}",
        f"{date_label}: {datetime.now():%Y-%m-%d %H:%M:%S}",
        "",
        QCoreApplication.translate(
            "Transfer", "{0} credentials imported, {1} categories created."
        ).format(report.credentials, report.categories),
        QCoreApplication.translate(
            "Transfer", "{0} rows not imported."
        ).format(len(report.skipped)),
        "",
        QCoreApplication.translate("Transfer", "Imported ({0})").format(
            len(report.imported)
        ),
    ]
    for item in report.imported:
        detail = [item.category, item.username]
        if item.url:
            detail.append(item.url)
        lines.append(
            f"  {line_label} {item.line}: {item.name} [{' | '.join(detail)}]"
        )
    lines += [
        "",
        QCoreApplication.translate("Transfer", "Not imported ({0})").format(
            len(report.skipped)
        ),
    ]
    for item in report.skipped:
        label = f" {item.name}" if item.name else ""
        lines.append(
            f"  {line_label} {item.line}:{label} - {_reason_text(item.reason)}"
        )
    lines += [
        "",
        QCoreApplication.translate(
            "Transfer", "Passwords are not written in this report."
        ),
    ]
    return "\n".join(lines) + "\n"


def write_import_report(source: Path, report: ImportReport) -> Path:
    """Save the report of an import next to the imported file.

    Returns:
        The path of the report.

    Raises:
        OSError: The folder cannot be written.
    """
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    path = source.with_name(f"{source.stem} - import report {stamp}.txt")
    credential_table.write_private(
        path, import_report_text(source, report).encode("utf-8")
    )
    return path


def import_summary(report: ImportReport, report_path: Path | None) -> str:
    """Describe the result of an import."""
    lines = [
        QCoreApplication.translate(
            "Transfer", "{0} credentials imported, {1} categories created."
        ).format(report.credentials, report.categories)
    ]
    if report.skipped:
        lines.append(
            QCoreApplication.translate(
                "Transfer", "{0} rows were not imported."
            ).format(len(report.skipped))
        )
    if report_path is not None:
        lines.append(
            QCoreApplication.translate(
                "Transfer", "A report was saved to {0}."
            ).format(report_path)
        )
    else:
        lines.append(
            QCoreApplication.translate(
                "Transfer", "The report could not be saved."
            )
        )
    lines.append(
        QCoreApplication.translate(
            "Transfer",
            "The file holds passwords in clear text; delete it if you no "
            "longer need it.",
        )
    )
    return "\n\n".join(lines)


# Backup ----------------------------------------------------------------------


def backup_vault(parent: QWidget, service: VaultService) -> Path | None:
    """Ask where to save an encrypted backup of the vault and write it.

    Returns:
        The path of the backup, or ``None`` if the user gave up or it
        failed.
    """
    suggestion = f"{APP_NAME} {date.today():%Y-%m-%d}{FILE_EXTENSION}"
    name, _chosen = QFileDialog.getSaveFileName(
        parent,
        QCoreApplication.translate("Transfer", "Back up the vault"),
        str(Path(_folder()) / suggestion),
        BACKUP_FILTER,
    )
    if not name:
        return None
    path = _with_suffix(name, "", (FILE_EXTENSION,))
    try:
        with _Waiting():
            _write_atomically(path, service.backup())
    except (VaultError, OSError) as error:
        QMessageBox.warning(parent, APP_NAME, _failure(error))
        return None
    QMessageBox.information(
        parent,
        APP_NAME,
        QCoreApplication.translate(
            "Transfer",
            "The backup was saved to {0}.\n\nTo restore it you will need "
            "the master password you have now.",
        ).format(path),
    )
    return path


# Restore ---------------------------------------------------------------------


def restore_backup(
    parent: QWidget, start_folder: Path | None = None
) -> Path | None:
    """Create a new vault file from an encrypted backup.

    An existing vault is never overwritten.

    Returns:
        The path of the new vault, or ``None`` if the user gave up or the
        restoration failed.
    """
    folder = str(start_folder or Path(_folder()))
    name, _chosen = QFileDialog.getOpenFileName(
        parent,
        QCoreApplication.translate("Transfer", "Restore a backup"),
        folder,
        BACKUP_FILTER,
    )
    if not name:
        return None
    try:
        data = Path(name).read_bytes()
    except OSError as error:
        QMessageBox.warning(parent, APP_NAME, _failure(error))
        return None
    password, accepted = QInputDialog.getText(
        parent,
        QCoreApplication.translate("Transfer", "Restore a backup"),
        QCoreApplication.translate(
            "Transfer", "Master password of the backup"
        ),
        QLineEdit.EchoMode.Password,
    )
    if not accepted or not password:
        return None
    target, _chosen = QFileDialog.getSaveFileName(
        parent,
        QCoreApplication.translate("Transfer", "Save the restored vault as"),
        str(Path(folder) / "vault.msp"),
        "My Secure Passwords (*.msp)",
        options=QFileDialog.Option.DontConfirmOverwrite,
    )
    if not target:
        return None
    path = _with_suffix(target, "", (".msp",))
    if path.exists():
        QMessageBox.warning(
            parent,
            APP_NAME,
            QCoreApplication.translate(
                "Transfer",
                "Choose a file name that does not exist yet. An existing "
                "vault is never overwritten.",
            ),
        )
        return None
    repository = None
    try:
        with _Waiting():
            repository = SqliteRepository.create(path)
            VaultService.restore_backup(repository, data, password)
    except (VaultError, OSError) as error:
        if repository is not None:
            repository.close()
            repository = None
            path.unlink(missing_ok=True)
        QMessageBox.warning(parent, APP_NAME, _failure(error))
        return None
    finally:
        if repository is not None:
            repository.close()
    QMessageBox.information(
        parent,
        APP_NAME,
        QCoreApplication.translate(
            "Transfer",
            "The backup was restored to {0}. Unlock it with the master "
            "password of the backup.",
        ).format(path),
    )
    return path


def _failure(error: Exception) -> str:
    """Explain an error to the user."""
    if isinstance(error, OSError):
        return QCoreApplication.translate(
            "Transfer", "The file could not be read or written."
        )
    return describe(error)
