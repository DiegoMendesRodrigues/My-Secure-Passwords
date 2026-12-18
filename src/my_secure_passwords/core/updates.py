"""Check whether a newer version of the application is published.

The check asks the web site for the number of the latest version and
compares it with the installed one. Only an HTTPS request for a public page
is made: nothing about the user, the vault or the computer is sent, and the
User-Agent is generic. The answer is a small JSON document, read as plain
data and never evaluated.
"""

import json
import re
from collections.abc import Callable

import httpx

from my_secure_passwords.config import APP_VERSION

VERSION_URL = "https://mysecurepasswords.aplicativoia.online/version.php"
TIMEOUT = 10.0
# The real answer is under 1 KiB; anything much larger is not ours.
MAX_BYTES = 16 * 1024
_VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+_-]{0,31}")

# Fetch the number of the latest version.
LatestVersion = Callable[[], str]


class UpdateError(Exception):
    """The latest version could not be found out."""


def http_latest_version(client: httpx.Client | None = None) -> LatestVersion:
    """Return a function that asks the web site for the latest version."""
    http = client or httpx.Client(
        timeout=TIMEOUT,
        headers={"User-Agent": "MySecurePasswords"},
        follow_redirects=False,
    )

    def latest() -> str:
        try:
            response = http.get(VERSION_URL)
            response.raise_for_status()
        except httpx.HTTPError:
            raise UpdateError("the web site could not be reached") from None
        return parse_version(response.content)

    return latest


def parse_version(body: bytes) -> str:
    """Return the ``version`` field of an answer of the web site.

    Raises:
        UpdateError: The answer is too large, is not a JSON object, or has
            no usable ``version``.
    """
    if len(body) > MAX_BYTES:
        raise UpdateError("the answer is too large")
    try:
        data = json.loads(body)
    except ValueError:
        raise UpdateError("the answer is not valid") from None
    version = data.get("version") if isinstance(data, dict) else None
    if not isinstance(version, str) or not _VERSION.fullmatch(version.strip()):
        raise UpdateError("the answer has no valid version")
    return version.strip()


def is_current(latest: str, installed: str = APP_VERSION) -> bool:
    """Tell whether the installed version is the published one.

    Any other number, higher or lower, means that the published version
    differs from the installed one and the user is pointed to the site.
    """
    return latest.strip() == installed.strip()
