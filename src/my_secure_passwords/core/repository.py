"""Storage interface shared by the local file and the web service."""

import uuid
from collections.abc import Collection, Iterator
from typing import Protocol

from my_secure_passwords.core.vault_format import RecordType, VaultHeader
from my_secure_passwords.models.entities import EncryptedRecord


class VaultRepository(Protocol):
    """Storage of one vault.

    Every write is conditional on ``expected_version``; 0 means that the
    item must not exist yet. Implementations check the parts of the
    hierarchy that are stored in clear, atomically with the write:

    * the parent of a category or credential is an existing category, and
      the parent of an attachment is an existing credential;
    * categories have at most two levels;
    * a credential has at most ``MAX_ATTACHMENTS`` attachments;
    * a category with children cannot be deleted;
    * a record never changes type.
    """

    def get_header(self) -> tuple[VaultHeader, int]:
        """Return the header and its version.

        Raises:
            NotFoundError: There is no vault.
        """

    def put_header(self, header: VaultHeader, expected_version: int) -> int:
        """Store the header and return its new version.

        Raises:
            ConflictError: The stored version is not the expected one.
        """

    def list_records(
        self,
        types: Collection[RecordType] | None = None,
        parent_id: uuid.UUID | None = None,
    ) -> Iterator[EncryptedRecord]:
        """Yield the records in no particular order.

        Without arguments every record is returned; ``types`` keeps only
        those kinds and ``parent_id`` only the children of a record. Asking
        for the kinds that are needed keeps the large attachments away.
        """

    def get(self, record_id: uuid.UUID) -> EncryptedRecord:
        """Return one record.

        Raises:
            NotFoundError: The record does not exist.
        """

    def upsert(
        self, record: EncryptedRecord, expected_version: int
    ) -> EncryptedRecord:
        """Create or replace a record and return it as stored.

        Raises:
            ConflictError: The stored version is not the expected one.
            HierarchyError: The record does not fit the category tree.
        """

    def delete(self, record_id: uuid.UUID, expected_version: int) -> None:
        """Delete a record.

        Raises:
            NotFoundError: The record does not exist.
            ConflictError: The stored version is not the expected one.
            CategoryNotEmptyError: The category still has children.
        """

    def close(self) -> None:
        """Release the underlying resources."""
