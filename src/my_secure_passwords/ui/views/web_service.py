"""Flows that connect to the web service and move a vault to or from it."""

from dataclasses import dataclass
from datetime import date
from pathlib import Path

from PySide6.QtCore import QCoreApplication, Qt
from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox, QWidget

from my_secure_passwords.config import APP_NAME
from my_secure_passwords.core.credential_store import CredentialStore
from my_secure_passwords.core.errors import NotFoundError, VaultError
from my_secure_passwords.core.migration import copy_vault
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models.remote_repository import (
    RemoteRepository,
    new_token,
    normalize_url,
)
from my_secure_passwords.models.sqlite_repository import SqliteRepository
from my_secure_passwords.ui.messages import describe
from my_secure_passwords.ui.views.remote_dialog import (
    ConnectDialog,
    TokenDialog,
)
from my_secure_passwords.ui.views.transfer import default_folder


@dataclass(frozen=True)
class MoveResult:
    """Where a vault went after a migration.

    ``rename_after`` is the local file to rename once it is closed.
    """

    remote_url: str | None = None
    path: Path | None = None
    rename_after: Path | None = None


class _Waiting:
    def __enter__(self) -> None:
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)

    def __exit__(self, *_exc: object) -> None:
        QApplication.restoreOverrideCursor()


def connect_to_service(
    parent: QWidget, secrets: CredentialStore, url: str = ""
) -> tuple[str, bool] | None:
    """Ask for the service and the way in, and keep the token safe.

    For an existing vault the typed token is saved in the credential store;
    for a new one the app creates the vault, saves a generated token and
    shows it once.

    Returns:
        The normalized address of the service and whether its vault is
        still empty (a new one), or ``None`` if the user gave up or it
        failed.
    """
    try:
        saved = (secrets.get(url) if url else "") or ""
    except VaultError:
        saved = ""
    dialog = ConnectDialog(parent, url, token=saved)
    if dialog.exec() != dialog.DialogCode.Accepted:
        return None
    try:
        address = normalize_url(dialog.url())
        if dialog.creating:
            token = new_token()
            with _Waiting():
                RemoteRepository.create(
                    address, dialog.invite(), token
                ).close()
            secrets.set(address, token)
            TokenDialog(token, parent).exec()
            empty = True
        else:
            with _Waiting():
                empty = _check_token(address, dialog.token())
            secrets.set(address, dialog.token())
    except VaultError as error:
        QMessageBox.warning(parent, APP_NAME, describe(error))
        return None
    return address, empty


def _check_token(address: str, token: str) -> bool:
    """Make sure the service accepts the token.

    Returns:
        Whether the vault is still empty.
    """
    repository = RemoteRepository(address, token)
    try:
        repository.get_header()
    except NotFoundError:
        return True
    finally:
        repository.close()
    return False


def move_to_service(
    parent: QWidget, service: VaultService, secrets: CredentialStore
) -> MoveResult | None:
    """Copy the open local vault to a new vault on the web service.

    The local file is kept: it is renamed after the move, not deleted.
    """
    source = service.repository
    if not isinstance(source, SqliteRepository):
        return None
    if (
        QMessageBox.question(
            parent,
            APP_NAME,
            QCoreApplication.translate(
                "WebService",
                "The vault will be copied to the web service, which will "
                "keep it from now on. The local file is renamed, not "
                "deleted. Continue?",
            ),
        )
        != QMessageBox.StandardButton.Yes
    ):
        return None
    dialog = ConnectDialog(parent, create_only=True)
    if dialog.exec() != dialog.DialogCode.Accepted:
        return None
    target = None
    try:
        address = normalize_url(dialog.url())
        token = new_token()
        with _Waiting():
            target = RemoteRepository.create(address, dialog.invite(), token)
            count = copy_vault(source, target)
        secrets.set(address, token)
    except VaultError as error:
        if target is not None:
            try:
                target.revoke()
            except VaultError:
                pass
        QMessageBox.warning(parent, APP_NAME, describe(error))
        return None
    finally:
        if target is not None:
            target.close()
    TokenDialog(token, parent).exec()
    QMessageBox.information(
        parent,
        APP_NAME,
        QCoreApplication.translate(
            "WebService",
            "{0} records were copied and checked. The vault is now on the "
            "web service; unlock it again with the same master password.",
        ).format(count),
    )
    return MoveResult(remote_url=address, rename_after=source.path)


def move_to_local(parent: QWidget, service: VaultService) -> MoveResult | None:
    """Copy the open remote vault to a new local file.

    The copy on the service is not deleted.
    """
    source = service.repository
    if not isinstance(source, RemoteRepository):
        return None
    suggestion = f"{APP_NAME} {date.today():%Y-%m-%d}.msp"
    name, _chosen = QFileDialog.getSaveFileName(
        parent,
        QCoreApplication.translate(
            "WebService", "Move the vault to a local file"
        ),
        str(default_folder() / suggestion),
        "My Secure Passwords (*.msp)",
        options=QFileDialog.Option.DontConfirmOverwrite,
    )
    if not name:
        return None
    path = Path(name)
    if not path.suffix:
        path = path.with_suffix(".msp")
    if path.exists():
        QMessageBox.warning(
            parent,
            APP_NAME,
            QCoreApplication.translate(
                "WebService",
                "Choose a file name that does not exist yet. An existing "
                "vault is never overwritten.",
            ),
        )
        return None
    target = None
    try:
        with _Waiting():
            target = SqliteRepository.create(path)
            count = copy_vault(source, target)
    except (VaultError, OSError) as error:
        if target is not None:
            target.close()
            path.unlink(missing_ok=True)
        QMessageBox.warning(
            parent,
            APP_NAME,
            describe(error) if isinstance(error, VaultError) else str(error),
        )
        return None
    target.close()
    QMessageBox.information(
        parent,
        APP_NAME,
        QCoreApplication.translate(
            "WebService",
            "{0} records were copied and checked to {1}. The copy on the "
            "web service was not deleted. Unlock the vault again with the "
            "same master password.",
        ).format(count, path),
    )
    return MoveResult(path=path)
