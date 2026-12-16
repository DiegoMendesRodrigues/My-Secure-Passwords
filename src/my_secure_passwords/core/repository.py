"""Storage interface shared by the local file and the web service."""

import uuid
from collections.abc import Iterator
from typing import Protocol

from my_secure_passwords.core.vault_format import VaultHeader
from my_secure_passwords.models.entities import EncryptedRecord


class VaultRepository(Protocol):
    """Storage of one vault.

    Every write is conditional on ``expected_version``; 0 means that the
    item must not exist yet. Implementations check the parts of the
    hierarchy that are stored in clear, atomically with the write:

    * the parent of a record is an existing category;
    * categories have at most two levels;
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

    def list_records(self) -> Iterator[EncryptedRecord]:
        """Yield every record in no particular order."""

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
