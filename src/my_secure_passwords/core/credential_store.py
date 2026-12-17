"""Secrets kept in the credential vault of the operating system.

The access token of the web service is stored here (Credential Manager on
Windows, Secret Service on Linux) and never in the settings file or in
clear text on disk.
"""

from typing import Protocol

import keyring
from keyring.errors import KeyringError

from my_secure_passwords.core.errors import SecretStoreError

SERVICE_NAME = "My Secure Passwords"


class CredentialStore(Protocol):
    """A place for small secrets, indexed by an account name."""

    def get(self, account: str) -> str | None:
        """Return the secret of an account, or ``None``."""

    def set(self, account: str, secret: str) -> None:
        """Store or replace a secret."""

    def delete(self, account: str) -> None:
        """Forget a secret; missing ones are ignored."""


class KeyringCredentialStore:
    """``CredentialStore`` backed by the system credential vault.

    Raises:
        SecretStoreError: There is no usable secure store, for example a
            Linux session without a Secret Service. Nothing is ever saved in
            a plain file instead.
    """

    def __init__(self) -> None:
        backend = keyring.get_keyring()
        # The fail and null backends are what keyring picks when no secure
        # store exists; they would lose or refuse every secret.
        if backend.priority <= 0 or type(backend).__module__.startswith(
            ("keyring.backends.fail", "keyring.backends.null")
        ):
            raise SecretStoreError("no secure credential store is available")

    def get(self, account: str) -> str | None:
        try:
            return keyring.get_password(SERVICE_NAME, account)
        except KeyringError:
            raise SecretStoreError("the credential store failed") from None

    def set(self, account: str, secret: str) -> None:
        try:
            keyring.set_password(SERVICE_NAME, account, secret)
        except KeyringError:
            raise SecretStoreError("the credential store failed") from None

    def delete(self, account: str) -> None:
        try:
            keyring.delete_password(SERVICE_NAME, account)
        except keyring.errors.PasswordDeleteError:
            pass
        except KeyringError:
            raise SecretStoreError("the credential store failed") from None


class MemoryCredentialStore:
    """A store that lives only in memory, for tests."""

    def __init__(self) -> None:
        self._secrets: dict[str, str] = {}

    def get(self, account: str) -> str | None:
        return self._secrets.get(account)

    def set(self, account: str, secret: str) -> None:
        self._secrets[account] = secret

    def delete(self, account: str) -> None:
        self._secrets.pop(account, None)
