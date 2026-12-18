"""Stored and decrypted forms of the vault records."""

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime

from my_secure_passwords.core.structures import DEFAULT_KIND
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


def parse_time(text: str) -> datetime | None:
    """Read a stored time (ISO 8601); empty or invalid text means none.

    A time without a zone is taken as UTC.
    """
    if not text:
        return None
    try:
        value = datetime.fromisoformat(text)
    except ValueError:
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def format_time(value: datetime | None) -> str:
    """Write a time the way it is stored: ISO 8601 in UTC, or empty."""
    if value is None:
        return ""
    if value.tzinfo is None:
        value = value.astimezone()
    return value.astimezone(UTC).replace(microsecond=0).isoformat()


@dataclass(frozen=True)
class Category:
    """A decrypted category.

    ``deleted_at`` is set while the category is in the trash.
    """

    id: uuid.UUID
    name: str
    icon: str
    parent_id: uuid.UUID | None = None
    version: int = 0
    updated_at: datetime | None = None
    deleted_at: str = ""

    @property
    def deleted(self) -> bool:
        """Tell whether the category is in the trash."""
        return bool(self.deleted_at)


@dataclass(frozen=True)
class Attachment:
    """A decrypted file attached to a credential.

    The content is left out of ``repr`` so it does not reach logs.
    """

    id: uuid.UUID
    credential_id: uuid.UUID
    name: str
    data: bytes = field(default=b"", repr=False)
    version: int = 0
    updated_at: datetime | None = None

    @property
    def size(self) -> int:
        """The size of the file in bytes."""
        return len(self.data)


@dataclass(frozen=True)
class Report:
    """A saved report, such as the result of a leak check.

    The ``data`` hold names and counts, never a password.
    """

    id: uuid.UUID
    kind: str
    created_at: str
    data: dict = field(default_factory=dict, repr=False)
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
    expires_at: str = ""
    deleted_at: str = ""
    # The credential structure (see core.structures) and the fields of it
    # that have no attribute of their own.
    kind: str = DEFAULT_KIND
    # When the password last changed (ISO 8601 UTC); empty for credentials
    # saved before it was kept, which the audit dates by ``updated_at``.
    password_changed_at: str = ""
    fields: dict[str, str] = field(default_factory=dict, repr=False)
    # Extra sites where the browser extension may offer this credential,
    # one host name per line, and how the page is compared with the
    # addresses of the credential ("" = same registrable domain, "host" =
    # same host only). See core.site_match.
    sites: str = field(default="", repr=False)
    site_match: str = ""

    @property
    def deleted(self) -> bool:
        """Tell whether the credential is in the trash."""
        return bool(self.deleted_at)

    def is_expired(self, now: datetime | None = None) -> bool:
        """Tell whether the expiry time, if there is one, has passed."""
        expires = parse_time(self.expires_at)
        if expires is None:
            return False
        return expires <= (now or datetime.now(UTC))
