"""Tests of the stores for small secrets, such as the access token.

The operating system vault is replaced by a dictionary, so no test touches
the real Credential Manager or Secret Service.
"""

import keyring
import pytest
from keyring.backends import fail, null
from keyring.errors import KeyringError, PasswordDeleteError

from my_secure_passwords.core.credential_store import (
    SERVICE_NAME,
    KeyringCredentialStore,
    MemoryCredentialStore,
)
from my_secure_passwords.core.errors import SecretStoreError

SECRET = "leak-value-xyz"


class UsableBackend:
    """A backend that a real system vault would be ranked as."""

    priority = 5


class ZeroPriority:
    """A backend that keyring ranks as unusable."""

    priority = 0


class NegativePriority:
    """A backend that keyring ranks below every usable one."""

    priority = -1


@pytest.fixture
def system_vault(monkeypatch) -> dict[tuple[str, str], str]:
    """Replace the operating system vault with a dictionary."""
    stored: dict[tuple[str, str], str] = {}

    def get_password(service: str, account: str) -> str | None:
        return stored.get((service, account))

    def set_password(service: str, account: str, secret: str) -> None:
        stored[(service, account)] = secret

    def delete_password(service: str, account: str) -> None:
        if (service, account) not in stored:
            raise PasswordDeleteError("not found")
        del stored[(service, account)]

    monkeypatch.setattr(keyring, "get_keyring", lambda: UsableBackend())
    monkeypatch.setattr(keyring, "get_password", get_password)
    monkeypatch.setattr(keyring, "set_password", set_password)
    monkeypatch.setattr(keyring, "delete_password", delete_password)
    return stored


# Memory store


def test_memory_store_has_no_secret_for_a_new_account():
    assert MemoryCredentialStore().get("token") is None


def test_memory_store_keeps_and_replaces_a_secret():
    store = MemoryCredentialStore()
    store.set("token", "first")
    assert store.get("token") == "first"
    store.set("token", "second")
    assert store.get("token") == "second"


def test_memory_store_forgets_a_secret_and_ignores_missing_ones():
    store = MemoryCredentialStore()
    store.set("token", "first")
    store.delete("token")
    assert store.get("token") is None
    store.delete("token")
    store.delete("never-stored")


# Keyring store: the usable backend


def test_keyring_store_saves_under_the_application_name(system_vault):
    store = KeyringCredentialStore()
    store.set("token", "first")

    assert system_vault == {(SERVICE_NAME, "token"): "first"}
    assert store.get("token") == "first"


def test_keyring_store_forgets_a_secret(system_vault):
    store = KeyringCredentialStore()
    store.set("token", "first")
    store.delete("token")

    assert store.get("token") is None
    assert system_vault == {}


def test_deleting_a_missing_secret_is_ignored(system_vault):
    KeyringCredentialStore().delete("never-stored")


# Keyring store: no secure backend


@pytest.mark.parametrize(
    "backend",
    [fail.Keyring(), null.Keyring(), ZeroPriority(), NegativePriority()],
    ids=["fail", "null", "priority-zero", "priority-negative"],
)
def test_store_refuses_to_start_without_a_secure_backend(monkeypatch, backend):
    monkeypatch.setattr(keyring, "get_keyring", lambda: backend)
    with pytest.raises(SecretStoreError):
        KeyringCredentialStore()


# Keyring store: failures of the system vault


@pytest.mark.parametrize(
    ("operation", "call"),
    [
        ("get", lambda store: store.get("token")),
        ("set", lambda store: store.set("token", SECRET)),
        ("delete", lambda store: store.delete("token")),
    ],
)
def test_system_vault_failure_is_a_secret_store_error(
    monkeypatch, system_vault, operation: str, call
):
    def failing(*args):
        raise KeyringError(SECRET)

    monkeypatch.setattr(keyring, f"{operation}_password", failing)
    store = KeyringCredentialStore()

    with pytest.raises(SecretStoreError) as info:
        call(store)

    assert SECRET not in str(info.value)
    assert SECRET not in repr(info.value)
    assert info.value.__cause__ is None
