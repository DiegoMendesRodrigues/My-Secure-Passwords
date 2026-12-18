"""Business rules of an unlocked vault, the same for every storage."""

import base64
import binascii
import dataclasses
import unicodedata
import uuid
from datetime import UTC, datetime
from typing import Any

from my_secure_passwords.core import backup, crypto
from my_secure_passwords.core.errors import (
    AlreadyExistsError,
    CategoryNotEmptyError,
    ConflictError,
    IntegrityError,
    LockedError,
    NotFoundError,
    ValidationError,
)
from my_secure_passwords.core.repository import VaultRepository
from my_secure_passwords.core.structures import DEFAULT_KIND
from my_secure_passwords.core.vault_format import (
    MAX_ATTACHMENT_BLOB,
    MAX_ATTACHMENT_BYTES,
    MAX_ATTACHMENTS,
    KdfParams,
    RecordType,
    VaultHeader,
)
from my_secure_passwords.models.entities import (
    Attachment,
    Category,
    Credential,
    EncryptedRecord,
    Report,
    format_time,
    parse_time,
)

PAYLOAD_VERSION = 1
DEFAULT_CATEGORY_ICON = "folder"
DEFAULT_CREDENTIAL_ICON = "key-round"
# The web service refuses larger records, so both storages do.
MAX_BLOB_SIZE = 64 * 1024
MAX_REPORT_BLOB = 256 * 1024

_CATEGORY_FIELDS = ("name", "icon")
_CREDENTIAL_FIELDS = (
    "name",
    "description",
    "url",
    "username",
    "password",
    "icon",
)
# Added later: records written before them simply lack the keys.
_OPTIONAL_CATEGORY_FIELDS = ("deleted_at",)
_OPTIONAL_CREDENTIAL_FIELDS = (
    "expires_at",
    "deleted_at",
    "kind",
    "password_changed_at",
    "sites",
    "site_match",
)
# A mapping of texts, also added later (the fields of the structure).
_CREDENTIAL_MAP = "fields"


def sort_key(name: str) -> tuple[str, str]:
    """Return a key that orders names ignoring case and accents."""
    decomposed = unicodedata.normalize("NFKD", name)
    base = "".join(c for c in decomposed if not unicodedata.combining(c))
    return base.casefold(), name


def _now() -> str:
    """Return the current time in the stored form."""
    return format_time(datetime.now(UTC))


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
        # Roots first, then subcategories, credentials and attachments.
        for record in sorted(
            contents.records,
            key=lambda item: (int(item.type), item.depth),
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
        count = len(self.categories(include_deleted=True))
        for record in self._repository.list_records(
            types=(
                RecordType.CREDENTIAL,
                RecordType.ATTACHMENT,
                RecordType.REPORT,
            )
        ):
            if record.type == RecordType.CREDENTIAL:
                self._open_credential(record)
            elif record.type == RecordType.REPORT:
                self._open_report(record)
            else:
                self._open_attachment(record)
            count += 1
        return count

    # Reading

    def categories(self, include_deleted: bool = False) -> list[Category]:
        """Return the categories in ascending order of name.

        Categories in the trash are left out unless asked for.
        """
        self._key()
        records = {
            record.id: record
            for record in self._repository.list_records(
                types=(RecordType.CATEGORY,)
            )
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
            category = self._open_category(record)
            if include_deleted or not category.deleted:
                result.append(category)
        return sorted(result, key=lambda item: sort_key(item.name))

    def credentials(
        self, category_id: uuid.UUID, include_deleted: bool = False
    ) -> list[Credential]:
        """Return the credentials of a category in ascending order.

        Credentials in the trash are left out unless asked for.
        """
        self._key()
        result = [
            credential
            for credential in (
                self._open_credential(record)
                for record in self._repository.list_records(
                    types=(RecordType.CREDENTIAL,), parent_id=category_id
                )
            )
            if include_deleted or not credential.deleted
        ]
        return sorted(result, key=lambda item: sort_key(item.name))

    def all_credentials(self) -> list[Credential]:
        """Return every credential outside the trash, in ascending order."""
        self._key()
        result = [
            credential
            for credential in (
                self._open_credential(record)
                for record in self._repository.list_records(
                    types=(RecordType.CREDENTIAL,)
                )
            )
            if not credential.deleted
        ]
        return sorted(result, key=lambda item: sort_key(item.name))

    def has_children(self, category_id: uuid.UUID) -> bool:
        """Tell whether a category holds credentials or subcategories.

        Items in the trash do not count: they are not in the category any
        more as far as the user is concerned.
        """
        self._key()
        for record in self._repository.list_records(
            types=(RecordType.CATEGORY, RecordType.CREDENTIAL),
            parent_id=category_id,
        ):
            if record.type == RecordType.CATEGORY:
                if not self._open_category(record).deleted:
                    return True
            elif record.type == RecordType.CREDENTIAL:
                if not self._open_credential(record).deleted:
                    return True
            else:
                return True
        return False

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
            {
                name: getattr(category, name)
                for name in _CATEGORY_FIELDS + _OPTIONAL_CATEGORY_FIELDS
            },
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
        """Delete an empty category for good (see :meth:`trash_category`).

        Raises:
            CategoryNotEmptyError: It has credentials or subcategories.
        """
        self._key()
        self._repository.delete(category.id, category.version)

    def trash_category(self, category: Category) -> Category:
        """Move an empty category to the trash.

        Raises:
            CategoryNotEmptyError: It has credentials or subcategories.
        """
        self._key()
        if self.has_children(category.id):
            raise CategoryNotEmptyError("the category is not empty")
        return self.save_category(
            dataclasses.replace(category, deleted_at=_now())
        )

    def restore_category(self, category: Category) -> Category:
        """Take a category out of the trash, and its parent if needed."""
        self._key()
        if category.parent_id is not None:
            for parent in self.categories(include_deleted=True):
                if parent.id == category.parent_id and parent.deleted:
                    self.restore_category(parent)
        current = self._current_category(category.id)
        return self.save_category(dataclasses.replace(current, deleted_at=""))

    def purge_category(self, category: Category) -> None:
        """Delete a category in the trash for good, with what is inside.

        What is inside is in the trash too, since a category with active
        items cannot be trashed.

        Raises:
            CategoryNotEmptyError: Something inside is not in the trash.
        """
        self._key()
        if self.has_children(category.id):
            raise CategoryNotEmptyError("the category is not empty")
        for record in list(
            self._repository.list_records(
                types=(RecordType.CATEGORY, RecordType.CREDENTIAL),
                parent_id=category.id,
            )
        ):
            if record.type == RecordType.CATEGORY:
                self.purge_category(self._open_category(record))
            else:
                self._delete_credential_record(record)
        current = self._repository.get(category.id)
        self._repository.delete(current.id, current.version)

    def _current_category(self, category_id: uuid.UUID) -> Category:
        return self._open_category(self._repository.get(category_id))

    def trash(self) -> tuple[list[Category], list[Credential]]:
        """Return what is in the trash: categories, then credentials."""
        self._key()
        categories = [
            item
            for item in self.categories(include_deleted=True)
            if item.deleted
        ]
        credentials = [
            credential
            for credential in (
                self._open_credential(record)
                for record in self._repository.list_records(
                    types=(RecordType.CREDENTIAL,)
                )
            )
            if credential.deleted
        ]
        key = lambda item: sort_key(item.name)  # noqa: E731
        return sorted(categories, key=key), sorted(credentials, key=key)

    def empty_trash(self) -> int:
        """Delete everything in the trash for good; return how many."""
        self._key()
        categories, credentials = self.trash()
        count = 0
        for credential in credentials:
            self._delete_credential_record(self._repository.get(credential.id))
            count += 1
        # Subcategories before their parents.
        for category in sorted(
            categories, key=lambda item: item.parent_id is None
        ):
            try:
                current = self._repository.get(category.id)
            except NotFoundError:
                continue
            self._repository.delete(current.id, current.version)
            count += 1
        return count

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
        kind: str = DEFAULT_KIND,
        fields: dict[str, str] | None = None,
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
            kind=kind,
            fields=dict(fields or {}),
        )
        return self.save_credential(credential)

    def save_credential(self, credential: Credential) -> Credential:
        """Store a new or changed credential; a new category moves it.

        The time the password last changed is kept up to date here.
        """
        credential = self._stamp_password(credential)
        record = self._seal(
            RecordType.CREDENTIAL,
            credential.id,
            credential.category_id,
            {
                **{
                    name: getattr(credential, name)
                    for name in (
                        _CREDENTIAL_FIELDS + _OPTIONAL_CREDENTIAL_FIELDS
                    )
                },
                _CREDENTIAL_MAP: dict(credential.fields),
            },
        )
        stored = self._repository.upsert(record, credential.version)
        return dataclasses.replace(
            credential, version=stored.version, updated_at=stored.updated_at
        )

    def _stamp_password(self, credential: Credential) -> Credential:
        """Date a new password, or a changed one, with the current time."""
        if not credential.password:
            return credential
        if credential.version == 0:
            changed = not credential.password_changed_at
        else:
            try:
                current = self._open_credential(
                    self._repository.get(credential.id)
                )
            except NotFoundError:
                return credential
            changed = current.password != credential.password
        if not changed:
            return credential
        return dataclasses.replace(credential, password_changed_at=_now())

    def duplicate_credential(self, credential: Credential) -> Credential:
        """Copy every field and attachment of a credential."""
        copy = dataclasses.replace(
            credential,
            id=uuid.uuid4(),
            version=0,
            updated_at=None,
            fields=dict(credential.fields),
        )
        saved = self.save_credential(copy)
        for attachment in self.attachments(credential.id):
            self.add_attachment(saved.id, attachment.name, attachment.data)
        return saved

    def delete_credential(self, credential: Credential) -> None:
        """Delete a credential and its attachments for good.

        See :meth:`trash_credential` for the way that can be undone.
        """
        self._key()
        current = self._repository.get(credential.id)
        if current.version != credential.version:
            raise ConflictError(f"record {credential.id} changed")
        self._delete_credential_record(current)

    def _delete_credential_record(self, record: EncryptedRecord) -> None:
        """Delete the attachments of a credential and then the record."""
        for attachment in list(
            self._repository.list_records(
                types=(RecordType.ATTACHMENT,), parent_id=record.id
            )
        ):
            self._repository.delete(attachment.id, attachment.version)
        self._repository.delete(record.id, record.version)

    # Attachments

    def attachments(self, credential_id: uuid.UUID) -> list[Attachment]:
        """Return the files attached to a credential, by name."""
        self._key()
        result = [
            self._open_attachment(record)
            for record in self._repository.list_records(
                types=(RecordType.ATTACHMENT,), parent_id=credential_id
            )
        ]
        return sorted(result, key=lambda item: sort_key(item.name))

    def add_attachment(
        self, credential_id: uuid.UUID, name: str, data: bytes
    ) -> Attachment:
        """Attach a file to a credential.

        Raises:
            ValidationError: The name is empty, the file is empty or larger
                than ``MAX_ATTACHMENT_BYTES``, or the credential already
                has ``MAX_ATTACHMENTS`` files.
        """
        key = self._key()
        name = name.strip()
        if not name or any(char in name for char in "/\\\0"):
            raise ValidationError("the file name is not valid")
        if not data:
            raise ValidationError("the file is empty")
        if len(data) > MAX_ATTACHMENT_BYTES:
            raise ValidationError("the file is too large")
        if len(self.attachments(credential_id)) >= MAX_ATTACHMENTS:
            raise ValidationError("too many attachments")
        attachment_id = uuid.uuid4()
        try:
            blob = crypto.seal_record(
                key,
                self._vault_id,
                RecordType.ATTACHMENT,
                attachment_id,
                credential_id,
                {
                    "v": PAYLOAD_VERSION,
                    "name": name,
                    "data": base64.b64encode(data).decode("ascii"),
                },
            )
        except UnicodeEncodeError:
            raise ValidationError("the file name is not valid") from None
        if len(blob) > MAX_ATTACHMENT_BLOB:
            raise ValidationError("the file is too large")
        stored = self._repository.upsert(
            EncryptedRecord(
                attachment_id,
                RecordType.ATTACHMENT,
                credential_id,
                0,
                blob,
            ),
            0,
        )
        return Attachment(
            attachment_id,
            credential_id,
            name,
            data,
            stored.version,
            stored.updated_at,
        )

    # Reports

    def save_report(self, kind: str, data: dict) -> Report:
        """Store a report in the vault, encrypted like everything else.

        Reports are records of their own: they are never part of a
        credential. They stay in the vault until the user deletes them.

        Raises:
            ValidationError: The report has no kind, or is not valid or
                too large.
        """
        key = self._key()
        if not kind:
            raise ValidationError("a report needs a kind")
        report_id = uuid.uuid4()
        created_at = _now()
        try:
            blob = crypto.seal_record(
                key,
                self._vault_id,
                RecordType.REPORT,
                report_id,
                None,
                {
                    "v": PAYLOAD_VERSION,
                    "kind": kind,
                    "created_at": created_at,
                    "data": data,
                },
            )
        except (UnicodeEncodeError, TypeError):
            raise ValidationError("the report is not valid") from None
        if len(blob) > MAX_REPORT_BLOB:
            raise ValidationError("the report is too large")
        stored = self._repository.upsert(
            EncryptedRecord(report_id, RecordType.REPORT, None, 0, blob), 0
        )
        return Report(
            report_id,
            kind,
            created_at,
            dict(data),
            stored.version,
            stored.updated_at,
        )

    def reports(self, kind: str | None = None) -> list[Report]:
        """Return the saved reports, the newest first."""
        self._key()
        found = [
            self._open_report(record)
            for record in self._repository.list_records(
                types=(RecordType.REPORT,)
            )
        ]
        return sorted(
            (item for item in found if kind is None or item.kind == kind),
            key=lambda item: item.created_at,
            reverse=True,
        )

    def delete_report(self, report: Report) -> None:
        """Delete a report for good."""
        self._key()
        self._repository.delete(report.id, report.version)

    def _open_report(self, record: EncryptedRecord) -> Report:
        """Decrypt a report."""
        if record.parent_id is not None or record.type != RecordType.REPORT:
            raise IntegrityError(f"record {record.id} is not a report")
        payload = crypto.open_record(
            self._key(),
            self._vault_id,
            record.type,
            record.id,
            record.parent_id,
            record.blob,
        )
        kind, created_at = payload.get("kind"), payload.get("created_at")
        data = payload.get("data")
        if (
            payload.get("v") != PAYLOAD_VERSION
            or not isinstance(kind, str)
            or not isinstance(created_at, str)
            or not isinstance(data, dict)
        ):
            raise IntegrityError(f"record {record.id} is unreadable")
        return Report(
            record.id,
            kind,
            created_at,
            data,
            record.version,
            record.updated_at,
        )

    def delete_attachment(self, attachment: Attachment) -> None:
        """Delete an attachment for good."""
        self._key()
        self._repository.delete(attachment.id, attachment.version)

    def trash_credential(self, credential: Credential) -> Credential:
        """Move a credential to the trash."""
        self._key()
        return self.save_credential(
            dataclasses.replace(credential, deleted_at=_now())
        )

    def restore_credential(self, credential: Credential) -> Credential:
        """Take a credential out of the trash, and its category if needed."""
        self._key()
        for category in self.categories(include_deleted=True):
            if category.id == credential.category_id and category.deleted:
                self.restore_category(category)
        current = self._open_credential(self._repository.get(credential.id))
        return self.save_credential(
            dataclasses.replace(current, deleted_at="")
        )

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
            if name == _CREDENTIAL_MAP:
                if not isinstance(value, dict) or not all(
                    isinstance(key, str) and isinstance(item, str)
                    for key, item in value.items()
                ):
                    raise ValidationError(f"{name} must be a mapping of text")
            elif not isinstance(value, str):
                raise ValidationError(f"{name} must be text")
        for name in _CATEGORY_FIELDS:
            if not fields[name].strip():
                raise ValidationError(f"{name} is required")
        if fields.get("site_match", "") not in ("", "host"):
            raise ValidationError("site_match must be empty or 'host'")
        for name in ("expires_at", "deleted_at"):
            text = fields.get(name, "")
            if text and parse_time(text) is None:
                raise ValidationError(f"{name} is not a valid time")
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
        self,
        record: EncryptedRecord,
        fields: tuple[str, ...],
        optional: tuple[str, ...] = (),
        mapping: str = "",
    ) -> dict:
        """Decrypt a record and check the shape of its payload.

        ``mapping`` names an optional key holding a mapping of texts.
        """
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
        if not all(
            isinstance(payload.get(name, ""), str) for name in optional
        ):
            raise IntegrityError(f"record {record.id} is unreadable")
        result: dict = {
            **{name: payload[name] for name in fields},
            **{name: payload.get(name, "") for name in optional},
        }
        if mapping:
            value = payload.get(mapping, {})
            if not isinstance(value, dict) or not all(
                isinstance(key, str) and isinstance(item, str)
                for key, item in value.items()
            ):
                raise IntegrityError(f"record {record.id} is unreadable")
            result[mapping] = dict(value)
        return result

    def _open_category(self, record: EncryptedRecord) -> Category:
        """Decrypt a category."""
        return Category(
            id=record.id,
            parent_id=record.parent_id,
            version=record.version,
            updated_at=record.updated_at,
            **self._open(record, _CATEGORY_FIELDS, _OPTIONAL_CATEGORY_FIELDS),
        )

    def _open_attachment(self, record: EncryptedRecord) -> Attachment:
        """Decrypt an attachment."""
        if record.parent_id is None or record.type != RecordType.ATTACHMENT:
            raise IntegrityError(f"record {record.id} has no credential")
        payload = crypto.open_record(
            self._key(),
            self._vault_id,
            record.type,
            record.id,
            record.parent_id,
            record.blob,
        )
        name, content = payload.get("name"), payload.get("data")
        if (
            payload.get("v") != PAYLOAD_VERSION
            or not isinstance(name, str)
            or not isinstance(content, str)
        ):
            raise IntegrityError(f"record {record.id} is unreadable")
        try:
            data = base64.b64decode(content, validate=True)
        except (binascii.Error, ValueError):
            raise IntegrityError(f"record {record.id} is unreadable") from None
        return Attachment(
            record.id,
            record.parent_id,
            name,
            data,
            record.version,
            record.updated_at,
        )

    def _open_credential(self, record: EncryptedRecord) -> Credential:
        """Decrypt a credential."""
        if record.parent_id is None:
            raise IntegrityError(f"record {record.id} has no category")
        values = self._open(
            record,
            _CREDENTIAL_FIELDS,
            _OPTIONAL_CREDENTIAL_FIELDS,
            _CREDENTIAL_MAP,
        )
        # Credentials saved before the structures were a web login.
        values["kind"] = values["kind"] or DEFAULT_KIND
        return Credential(
            id=record.id,
            category_id=record.parent_id,
            version=record.version,
            updated_at=record.updated_at,
            **values,
        )
