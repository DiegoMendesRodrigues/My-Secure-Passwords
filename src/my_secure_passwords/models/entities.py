"""Stored and decrypted forms of the vault records."""

import uuid
from dataclasses import dataclass, field
from datetime import datetime

from my_secure_passwords.core.vault_format import RecordType


@dataclass(frozen=True)
class EncryptedRecord:
    """A record as a repository stores it.

    ``depth`` is the level of a category (0 for a root, 1 for a
    subcategory). It is always 0 for a credential, so that moving a
    category never changes the records inside it. ``version`` and
    ``updated_at`` are assigned by the repository.
    """

    id: uuid.UUID
    type: RecordType
    parent_id: uuid.UUID | None
    depth: int
    blob: bytes = field(repr=False)
    version: int = 0
    updated_at: datetime | None = None


@dataclass(frozen=True)
class Category:
    """A decrypted category."""

    id: uuid.UUID
    name: str
    icon: str
    parent_id: uuid.UUID | None = None
    version: int = 0
    updated_at: datetime | None = None


@dataclass(frozen=True)
class Credential:
    """A decrypted credential.

    Secret fields are left out of ``repr`` so they do not reach logs or
    tracebacks.
    """

    id: uuid.UUID
    category_id: uuid.UUID
    name: str
    icon: str
    description: str = field(default="", repr=False)
    url: str = field(default="", repr=False)
    username: str = field(default="", repr=False)
    password: str = field(default="", repr=False)
    version: int = 0
    updated_at: datetime | None = None
