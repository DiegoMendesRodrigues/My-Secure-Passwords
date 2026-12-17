"""Leak check (BreachWatch) of the passwords of a vault.

The passwords are compared with the Have I Been Pwned list of leaked
passwords through its range API, which keeps the password private:

* only the first 5 characters of the SHA-1 hash of a password leave the
  computer, never the password or the whole hash;
* the service answers with every hash that starts with them, and the
  comparison with the rest of the hash is made here;
* ``Add-Padding`` makes the answers of a similar size, so their length does
  not hint at the prefix.

SHA-1 is what the service uses to name the passwords; it plays no part in
protecting anything here. The report holds names and counts, never a
password or a hash, and is saved only because the user asked for the check.
"""

import hashlib
import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

import httpx

from my_secure_passwords.core.audit import audits
from my_secure_passwords.models.entities import Credential

RANGE_URL = "https://api.pwnedpasswords.com/range/"
PREFIX_LENGTH = 5
TIMEOUT = 15.0
REPORT_KIND = "breach"

# Fetch the answer of the service for a hash prefix.
Fetch = Callable[[str], str]
# Called with (done, total) after each request.
Progress = Callable[[int, int], None]


class BreachError(Exception):
    """The check could not be made."""


class BreachCancelled(BreachError):
    """The user stopped the check."""


@dataclass(frozen=True)
class Finding:
    """A credential whose password was found in a leak."""

    credential_id: uuid.UUID
    name: str
    username: str
    kind: str
    count: int


@dataclass
class BreachReport:
    """What a leak check found."""

    checked: int = 0
    found: list[Finding] = field(default_factory=list)

    def to_data(self) -> dict:
        """Return the report as plain data, ready to be encrypted."""
        return {
            "source": "haveibeenpwned",
            "checked": self.checked,
            "found": [
                {
                    "id": str(item.credential_id),
                    "name": item.name,
                    "username": item.username,
                    "kind": item.kind,
                    "count": item.count,
                }
                for item in self.found
            ],
        }

    @classmethod
    def from_data(cls, data: dict) -> "BreachReport":
        """Read a report saved with ``to_data``.

        Raises:
            BreachError: The data are not a report.
        """
        try:
            checked = int(data["checked"])
            found = [
                Finding(
                    uuid.UUID(str(item["id"])),
                    str(item["name"]),
                    str(item.get("username", "")),
                    str(item.get("kind", "")),
                    int(item["count"]),
                )
                for item in data["found"]
            ]
        except (KeyError, TypeError, ValueError, AttributeError):
            raise BreachError("the report is not valid") from None
        return cls(checked, found)


def http_fetch(client: httpx.Client | None = None) -> Fetch:
    """Return a function that asks the service about a hash prefix."""
    http = client or httpx.Client(
        timeout=TIMEOUT,
        headers={"Add-Padding": "true", "User-Agent": "MySecurePasswords"},
    )

    def fetch(prefix: str) -> str:
        try:
            response = http.get(RANGE_URL + prefix)
            response.raise_for_status()
        except httpx.HTTPError:
            raise BreachError(
                "the leak service could not be reached"
            ) from None
        return response.text

    return fetch


def _sha1(password: str) -> str:
    """Return the upper case SHA-1 of a password, as the service names it."""
    return (
        hashlib.sha1(  # noqa: S324 - the service names passwords this way
            password.encode("utf-8"), usedforsecurity=False
        )
        .hexdigest()
        .upper()
    )


def _counts(body: str) -> dict[str, int]:
    """Read an answer: lines of ``SUFFIX:COUNT``; padding has a count of 0."""
    result: dict[str, int] = {}
    for line in body.splitlines():
        suffix, _, count = line.strip().partition(":")
        if suffix and count.strip().isdigit() and int(count) > 0:
            result[suffix.upper()] = int(count)
    return result


def check(
    credentials: Iterable[Credential],
    fetch: Fetch,
    progress: Progress | None = None,
    cancelled: Callable[[], bool] | None = None,
) -> BreachReport:
    """Look for the passwords of some credentials in the known leaks.

    Credentials in the trash or without a password are left out, as in the
    security audit. Credentials that share a hash prefix share one request.

    Raises:
        BreachCancelled: ``cancelled`` returned true.
        BreachError: The service could not be reached or answered badly.
    """
    groups: dict[str, list[tuple[Credential, str]]] = {}
    checked = 0
    for credential in credentials:
        if not audits(credential):
            continue
        checked += 1
        digest = _sha1(credential.password)
        groups.setdefault(digest[:PREFIX_LENGTH], []).append(
            (credential, digest[PREFIX_LENGTH:])
        )
    found: list[Finding] = []
    total = len(groups)
    for done, (prefix, members) in enumerate(groups.items(), start=1):
        if cancelled is not None and cancelled():
            raise BreachCancelled("the check was stopped")
        counts = _counts(fetch(prefix))
        for credential, suffix in members:
            count = counts.get(suffix, 0)
            if count:
                found.append(
                    Finding(
                        credential.id,
                        credential.name,
                        credential.username,
                        credential.kind,
                        count,
                    )
                )
        if progress is not None:
            progress(done, total)
    found.sort(key=lambda item: (-item.count, item.name.casefold()))
    return BreachReport(checked, found)
