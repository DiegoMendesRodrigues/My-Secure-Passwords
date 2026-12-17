"""Business rules of an unlocked vault, the same for every storage."""

import dataclasses
import unicodedata
import uuid
from typing import Any

from my_secure_passwords.core import backup, crypto
from my_secure_passwords.core.errors import (
    AlreadyExistsError,
    IntegrityError,
    LockedError,
    NotFoundError,
    ValidationError,
)
from my_secure_passwords.core.repository import VaultRepository
from my_secure_passwords.core.vault_format import (
    KdfParams,
    RecordType,
    VaultHeader,
)
from my_secure_passwords.models.entities import (
    Category,
    Credential,
    EncryptedRecord,
)

PAYLOAD_VERSION = 1
DEFAULT_CATEGORY_ICON = "folder"
DEFAULT_CREDENTIAL_ICON = "key-round"
# The web service refuses larger records, so both storages do.
MAX_BLOB_SIZE = 64 * 1024

_CATEGORY_FIELDS = ("name", "icon")
_CREDENTIAL_FIELDS = (
    "name",
    "description",
    "url",
    "username",
    "password",
    "icon",
)


def sort_key(name: str) -> tuple[str, str]:
    """Return a key that orders names ignoring case and accents."""
    decomposed = unicodedata.normalize("NFKD", name)
    base = "".join(c for c in decomposed if not unicodedata.combining(c))
    return base.casefold(), name


class VaultService:
    """Operations on the categories and credentials of one vault.

    Use :meth:`create` or :meth:`unlock` to obtain an instance. The caller
    keeps ownership of the repository and closes it.

    Updates and deletions take the object that was read, and fail with
    ``ConflictError`` if the stored record changed in the meantime.
    """

    def __init__(
        self, repository: VaultRepository, header: VaultHeader, dek: bytes
    ) -> None:
        """Hold the data key of an unlocked vault."""
        self._repository = repository
        self._vault_id = header.vault_id
        self._dek: bytes | None = dek

    @classmethod
    def create(
        cls,
        repository: VaultRepository,
        password: str,
        kdf: KdfParams | None = None,
    ) -> "VaultService":
        """Create a vault in an empty repository.

        Raises:
            AlreadyExistsError: The repository already holds a vault.
        """
        try:
            repository.get_header()
        except NotFoundError:
            pass
        else:
            raise AlreadyExistsError("a vault already exists")
        header, dek = crypto.create_vault(password, kdf)
        repository.put_header(header, 0)
        return cls(repository, header, dek)

    @classmethod
    def unlock(
        cls, repository: VaultRepository, password: str
    ) -> "VaultService":
        """Open an existing vault.

        Raises:
            UnlockError: The password is wrong or the header was modified.
        """
        header, _version = repository.get_header()
        return cls(repository, header, crypto.unlock_vault(header, password))

    @classmethod
    def restore_backup(
        cls, repository: VaultRepository, data: bytes, password: str
    ) -> "VaultService":
        """Fill an empty repository from an encrypted backup.

        The vault keeps the master password of the backup. When this
        raises, the repository may hold part of the data and should be
        discarded.

        Raises:
            AlreadyExistsError: The repository already holds a vault.
            BackupFormatError: The data is not a supported backup.
            UnlockError: The password is wrong or the header was modified.
            IntegrityError: The backup or a record was modified.
        """
        try:
            repository.get_header()
        except NotFoundError:
            pass
        else:
            raise AlreadyExistsError("a vault already exists")
        contents = backup.open_backup(data, password)
        repository.put_header(contents.header, 0)
        # Roots first, then subcategories, then credentials.
        for record in sorted(
            contents.records,
            key=lambda item: (item.type == RecordType.CREDENTIAL, item.depth),
        ):
            repository.upsert(dataclasses.replace(record, version=0), 0)
        service = cls(repository, contents.header, contents.dek)
        service.check_integrity()
        return service

    @property
    def repository(self) -> VaultRepository:
        """The storage of the vault."""
        return self._repository

    @property
    def is_locked(self) -> bool:
        """Tell whether the data key was dropped."""
        return self._dek is None

    def lock(self) -> None:
        """Drop the data key; the instance cannot be used again."""
        self._dek = None

    def change_password(
        self,
        current_password: str,
        new_password: str,
        kdf: KdfParams | None = None,
    ) -> None:
        """Wrap the data key under a new master password.

        Raises:
            UnlockError: The current password is wrong.
        """
        self._key()
        header, version = self._repository.get_header()
        new_header = crypto.change_password(
            header, current_password, new_password, kdf
        )
        self._repository.put_header(new_header, version)

    def backup(self) -> bytes:
        """Return an encrypted backup of the whole vault.

        It is protected by the master password in use now; restoring it
        asks for that password, even after the password is changed.
        """
        dek = self._key()
        header, _version = self._repository.get_header()
        return backup.build_backup(
            header, dek, list(self._repository.list_records())
        )

    def check_integrity(self) -> int:
        """Decrypt every record and check the tree.

        Returns:
            The number of records.

        Raises:
            IntegrityError: A record or the category tree is damaged.
        """
        count = len(self.categories())
        for record in self._repository.list_records():
            if record.type == RecordType.CREDENTIAL:
                self._open_credential(record)
                count += 1
        return count

    # Reading

    def categories(self) -> list[Category]:
        """Return every category in ascending order of name."""
        self._key()
        records = {
            record.id: record
            for record in self._repository.list_records()
            if record.type == RecordType.CATEGORY
        }
        result = []
        for record in records.values():
            parent = records.get(record.parent_id)
            is_root = record.parent_id is None
            valid = (
                record.depth == 0
                if is_root
                else record.depth == 1
                and parent is not None
                and parent.parent_id is None
            )
            if not valid:
                raise IntegrityError("the category tree is damaged")
            result.append(self._open_category(record))
        return sorted(result, key=lambda item: sort_key(item.name))

    def credentials(self, category_id: uuid.UUID) -> list[Credential]:
        """Return the credentials of a category in ascending order."""
        self._key()
        result = [
            self._open_credential(record)
            for record in self._repository.list_records()
            if record.type == RecordType.CREDENTIAL
            and record.parent_id == category_id
        ]
        return sorted(result, key=lambda item: sort_key(item.name))

    def has_children(self, category_id: uuid.UUID) -> bool:
        """Tell whether a category holds credentials or subcategories."""
        self._key()
        return any(
            record.parent_id == category_id
            for record in self._repository.list_records()
        )

    # Categories

    def add_category(
        self, name: str, icon: str, parent_id: uuid.UUID | None = None
    ) -> Category:
        """Create a category, at the root or inside a root category."""
        category = Category(uuid.uuid4(), name, icon, parent_id)
        return self.save_category(category)

    def save_category(self, category: Category) -> Category:
        """Store a new or changed category; changing the parent moves it."""
        record = self._seal(
            RecordType.CATEGORY,
            category.id,
            category.parent_id,
            {name: getattr(category, name) for name in _CATEGORY_FIELDS},
        )
        stored = self._repository.upsert(record, category.version)
        return dataclasses.replace(
            category, version=stored.version, updated_at=stored.updated_at
        )

    def duplicate_category(self, category: Category) -> Category:
        """Copy the name and icon of a category next to it."""
        return self.add_category(
            category.name, category.icon, category.parent_id
        )

    def delete_category(self, category: Category) -> None:
        """Delete an empty category.

        Raises:
            CategoryNotEmptyError: It has credentials or subcategories.
        """
        self._key()
        self._repository.delete(category.id, category.version)

    # Credentials

    def add_credential(
        self,
        category_id: uuid.UUID,
        name: str,
        icon: str,
        description: str = "",
        url: str = "",
        username: str = "",
        password: str = "",
    ) -> Credential:
        """Create a credential inside a category."""
        credential = Credential(
            uuid.uuid4(),
            category_id,
            name,
            icon,
            description,
            url,
            username,
            password,
        )
        return self.save_credential(credential)

    def save_credential(self, credential: Credential) -> Credential:
        """Store a new or changed credential; a new category moves it."""
        record = self._seal(
            RecordType.CREDENTIAL,
            credential.id,
            credential.category_id,
            {name: getattr(credential, name) for name in _CREDENTIAL_FIELDS},
        )
        stored = self._repository.upsert(record, credential.version)
        return dataclasses.replace(
            credential, version=stored.version, updated_at=stored.updated_at
        )

    def duplicate_credential(self, credential: Credential) -> Credential:
        """Copy every field of a credential into the same category."""
        copy = dataclasses.replace(
            credential, id=uuid.uuid4(), version=0, updated_at=None
        )
        return self.save_credential(copy)

    def delete_credential(self, credential: Credential) -> None:
        """Delete a credential."""
        self._key()
        self._repository.delete(credential.id, credential.version)

    # Encryption

    def _key(self) -> bytes:
        """Return the data key of the unlocked vault."""
        if self._dek is None:
            raise LockedError("the vault is locked")
        return self._dek

    def _seal(
        self,
        record_type: RecordType,
        record_id: uuid.UUID,
        parent_id: uuid.UUID | None,
        fields: dict[str, Any],
    ) -> EncryptedRecord:
        """Validate the fields of a record and encrypt them."""
        for name, value in fields.items():
            if not isinstance(value, str):
                raise ValidationError(f"{name} must be text")
        for name in _CATEGORY_FIELDS:
            if not fields[name].strip():
                raise ValidationError(f"{name} is required")
        try:
            blob = crypto.seal_record(
                self._key(),
                self._vault_id,
                record_type,
                record_id,
                parent_id,
                {"v": PAYLOAD_VERSION, **fields},
            )
        except UnicodeEncodeError:
            raise ValidationError("a field has invalid characters") from None
        if len(blob) > MAX_BLOB_SIZE:
            raise ValidationError("the record is too large")
        depth = int(
            record_type == RecordType.CATEGORY and parent_id is not None
        )
        return EncryptedRecord(record_id, record_type, parent_id, depth, blob)

    def _open(
        self, record: EncryptedRecord, fields: tuple[str, ...]
    ) -> dict[str, str]:
        """Decrypt a record and check the shape of its payload."""
        payload = crypto.open_record(
            self._key(),
            self._vault_id,
            record.type,
            record.id,
            record.parent_id,
            record.blob,
        )
        if payload.get("v") != PAYLOAD_VERSION or not all(
            isinstance(payload.get(name), str) for name in fields
        ):
            raise IntegrityError(f"record {record.id} is unreadable")
        return {name: payload[name] for name in fields}

    def _open_category(self, record: EncryptedRecord) -> Category:
        """Decrypt a category."""
        return Category(
            id=record.id,
            parent_id=record.parent_id,
            version=record.version,
            updated_at=record.updated_at,
            **self._open(record, _CATEGORY_FIELDS),
        )

    def _open_credential(self, record: EncryptedRecord) -> Credential:
        """Decrypt a credential."""
        if record.parent_id is None:
            raise IntegrityError(f"record {record.id} has no category")
        return Credential(
            id=record.id,
            category_id=record.parent_id,
            version=record.version,
            updated_at=record.updated_at,
            **self._open(record, _CREDENTIAL_FIELDS),
        )
