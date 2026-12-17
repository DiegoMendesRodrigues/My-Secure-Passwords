"""Vault stored on the web service, reached over HTTPS.

The service is zero-knowledge: it receives only the opaque records and the
vault header, and the SHA-256 of an access token. The token is sent in a
header, never in the URL.
"""

import base64
import binascii
import hashlib
import ipaddress
import secrets
import uuid
from collections.abc import Collection, Iterator
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx

from my_secure_passwords.core.errors import (
    AlreadyExistsError,
    AuthError,
    CategoryNotEmptyError,
    ConflictError,
    HierarchyError,
    NotFoundError,
    RateLimitedError,
    RemoteError,
    ValidationError,
)
from my_secure_passwords.core.vault_format import RecordType, VaultHeader
from my_secure_passwords.models.entities import EncryptedRecord

API_PATH = "/api/v1/"
TIMEOUT_SECONDS = 60.0
PAGE_SIZE = 200
# A vault never needs more pages than this; it stops a looping server.
MAX_PAGES = 10_000
TOKEN_HEADER = "X-MSP-Token"


def new_token() -> str:
    """Return a random 256-bit access token."""
    return secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    """Return the SHA-256 of a token, which is all the service keeps."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def normalize_url(url: str) -> str:
    """Check the address of the service and return it without a slash.

    Only HTTPS is accepted; plain HTTP is allowed to the same computer, for
    development.

    Raises:
        ValidationError: The address is not usable.
    """
    parts = urlsplit(url.strip())
    host = parts.hostname or ""
    secure = parts.scheme == "https" or (
        parts.scheme == "http" and _is_loopback(host)
    )
    if (
        not secure
        or not host
        or parts.username is not None
        or parts.password is not None
        or parts.query
        or parts.fragment
    ):
        raise ValidationError("the service address must start with https://")
    path = parts.path.rstrip("/")
    return urlunsplit((parts.scheme, parts.netloc, path, "", ""))


class RemoteRepository:
    """``VaultRepository`` backed by the web service.

    Use :meth:`create` for a new vault or the constructor for an existing
    one. Every method raises ``RemoteError`` when the service cannot be
    reached.
    """

    def __init__(
        self,
        base_url: str,
        token: str,
        client: httpx.Client | None = None,
    ) -> None:
        self.base_url = normalize_url(base_url)
        self._token = token
        self._client = client or httpx.Client(
            timeout=TIMEOUT_SECONDS,
            # A redirect would send the token to another address.
            follow_redirects=False,
        )

    @classmethod
    def create(
        cls,
        base_url: str,
        invite: str,
        token: str,
        client: httpx.Client | None = None,
    ) -> "RemoteRepository":
        """Register a new empty vault with an invite code.

        Raises:
            AuthError: The invite code is not valid, expired or used.
        """
        repository = cls(base_url, token, client)
        try:
            repository._call(
                "vault.create",
                {"invite": invite, "token_hash": token_hash(token)},
                authenticated=False,
            )
        except BaseException:
            repository.close()
            raise
        return repository

    # VaultRepository -------------------------------------------------------

    def get_header(self) -> tuple[VaultHeader, int]:
        """Return the header and its version."""
        data = self._call("vault.header.get", {})
        return (
            VaultHeader.from_bytes(self._bytes(data, "header")),
            self._int(data, "version"),
        )

    def put_header(self, header: VaultHeader, expected_version: int) -> int:
        """Store the header and return its new version."""
        data = self._call(
            "vault.header.put",
            {
                "header": base64.b64encode(header.to_bytes()).decode("ascii"),
                "expected_version": expected_version,
            },
        )
        return self._int(data, "version")

    def list_records(
        self,
        types: Collection[RecordType] | None = None,
        parent_id: uuid.UUID | None = None,
    ) -> Iterator[EncryptedRecord]:
        """Yield the records, a page at a time."""
        cursor = None
        for _page in range(MAX_PAGES):
            request: dict[str, Any] = {"cursor": cursor, "limit": PAGE_SIZE}
            if types is not None:
                request["types"] = sorted(int(kind) for kind in types)
            if parent_id is not None:
                request["parent_id"] = str(parent_id)
            data = self._call("records.list", request)
            for item in self._items(data):
                record = self._record(item)
                # A service that predates the filters sends everything.
                if types is not None and record.type not in types:
                    continue
                if parent_id is not None and record.parent_id != parent_id:
                    continue
                yield record
            cursor = data.get("next_cursor")
            if cursor is None:
                return
            if not isinstance(cursor, str):
                raise RemoteError("the service sent an invalid page")
        raise RemoteError("the service sent too many pages")

    def get(self, record_id: uuid.UUID) -> EncryptedRecord:
        """Return one record."""
        data = self._call("records.get", {"id": str(record_id)})
        return self._record(data.get("record"))

    def upsert(
        self, record: EncryptedRecord, expected_version: int
    ) -> EncryptedRecord:
        """Create or replace a record."""
        data = self._call(
            "records.put",
            {
                "record": {
                    "id": str(record.id),
                    "type": int(record.type),
                    "parent_id": (
                        None
                        if record.parent_id is None
                        else str(record.parent_id)
                    ),
                    "depth": record.depth,
                    "blob": base64.b64encode(record.blob).decode("ascii"),
                },
                "expected_version": expected_version,
            },
        )
        return self._record(data.get("record"))

    def delete(self, record_id: uuid.UUID, expected_version: int) -> None:
        """Delete a record."""
        self._call(
            "records.delete",
            {"id": str(record_id), "expected_version": expected_version},
        )

    def close(self) -> None:
        """Close the connection."""
        self._client.close()

    # Access ----------------------------------------------------------------

    def rotate_token(self, new_token_value: str) -> None:
        """Replace the access token; the old one stops working."""
        self._call("token.rotate", {"token_hash": token_hash(new_token_value)})
        self._token = new_token_value

    def revoke(self) -> None:
        """Block every further access to the vault."""
        self._call("vault.revoke", {})

    # Internals -------------------------------------------------------------

    def _call(
        self,
        action: str,
        body: dict[str, Any],
        authenticated: bool = True,
    ) -> dict[str, Any]:
        headers = {TOKEN_HEADER: self._token} if authenticated else {}
        try:
            response = self._client.post(
                f"{self.base_url}{API_PATH}{action}",
                json=body,
                headers=headers,
            )
        except httpx.HTTPError:
            raise RemoteError("the web service cannot be reached") from None
        try:
            data = response.json()
        except ValueError:
            data = None
        if not isinstance(data, dict):
            raise RemoteError("the web service sent an invalid answer")
        if response.status_code == 200:
            return data
        raise self._error(response.status_code, data, response.headers)

    @staticmethod
    def _error(status: int, data: dict, headers: Any) -> Exception:
        """Translate an error answer into the matching vault error."""
        code = data.get("error")
        if status == 401:
            return AuthError(str(code))
        if status == 404:
            return NotFoundError("not found on the web service")
        if status == 409:
            if code == "conflict":
                return ConflictError("the stored version changed")
            if code == "category_not_empty":
                return CategoryNotEmptyError("the category is not empty")
            if code == "token_in_use":
                return AlreadyExistsError("the token is already in use")
        if status == 400 and code == "hierarchy":
            return HierarchyError(str(data.get("message", "")))
        if status == 400 or status == 413:
            return ValidationError(str(data.get("message", code)))
        if status == 429:
            try:
                wait = int(data.get("retry_after") or headers["Retry-After"])
            except (KeyError, TypeError, ValueError):
                wait = 0
            return RateLimitedError("too many requests", wait)
        return RemoteError(f"the web service answered {status}")

    @staticmethod
    def _int(data: dict, name: str) -> int:
        value = data.get(name)
        if not isinstance(value, int) or isinstance(value, bool):
            raise RemoteError("the web service sent an invalid answer")
        return value

    @staticmethod
    def _bytes(data: dict, name: str) -> bytes:
        value = data.get(name)
        if not isinstance(value, str):
            raise RemoteError("the web service sent invalid data")
        try:
            return base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError):
            raise RemoteError("the web service sent invalid data") from None

    @staticmethod
    def _items(data: dict) -> list[dict]:
        items = data.get("items")
        if not isinstance(items, list):
            raise RemoteError("the web service sent an invalid answer")
        return items

    @classmethod
    def _record(cls, item: Any) -> EncryptedRecord:
        """Convert the JSON of a record."""
        if not isinstance(item, dict):
            raise RemoteError("the web service sent an invalid record")
        try:
            parent = item["parent_id"]
            return EncryptedRecord(
                id=uuid.UUID(item["id"]),
                type=RecordType(item["type"]),
                parent_id=None if parent is None else uuid.UUID(parent),
                depth=int(item["depth"]),
                blob=cls._bytes(item, "blob"),
                version=int(item["version"]),
                updated_at=datetime.fromisoformat(item["updated_at"]),
            )
        except (KeyError, TypeError, ValueError):
            raise RemoteError(
                "the web service sent an invalid record"
            ) from None
