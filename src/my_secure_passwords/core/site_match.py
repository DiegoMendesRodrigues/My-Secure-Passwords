"""Decide which credentials may be offered to a web page.

The browser extension reports the address of the page. A credential is
offered only when that address is trusted (``https``, or ``http`` on the
local machine) and its host belongs to a site of the credential: the host
of the stored URL or one of the extra ``sites`` of the credential.

Hosts are compared in their ASCII (Punycode) form, so a look-alike name
written with letters of another alphabet never equals the real one. By
default two hosts belong to the same site when they share the registrable
domain (``login.example.co.uk`` and ``www.example.co.uk``), taken from the
Public Suffix List with its private part, so ``a.github.io`` and
``b.github.io`` are different sites. A credential can ask for the exact
host only. Addresses that are IP addresses or have no registrable domain
(``localhost``) always need the exact host.
"""

import ipaddress
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import urlsplit

from publicsuffixlist import PublicSuffixList

from my_secure_passwords.models.entities import Credential

MATCH_DOMAIN = ""
MATCH_HOST = "host"
MAX_SITES = 20
MAX_HOST_LENGTH = 253
_LOCAL_HOSTS = {"localhost"}


@dataclass(frozen=True)
class Origin:
    """The trusted part of a page address."""

    scheme: str
    host: str
    port: int | None


@lru_cache(maxsize=1)
def _suffixes() -> PublicSuffixList:
    """Load the Public Suffix List once."""
    return PublicSuffixList()


def normalize_host(text: str) -> str | None:
    """Return a host name as lower case ASCII, or ``None`` if invalid.

    Accepts a bare host name or an address; a trailing dot is dropped.
    """
    text = text.strip()
    if not text or any(c.isspace() or c in "\\@" for c in text):
        return None
    if "://" in text:
        try:
            host = urlsplit(text).hostname or ""
        except ValueError:
            return None
    else:
        host = text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if host.startswith("["):
            host = host.strip("[]")
        elif host.count(":") == 1:
            host = host.split(":", 1)[0]
    host = host.rstrip(".").lower()
    if not host or len(host) > MAX_HOST_LENGTH:
        return None
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return host
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    labels = ascii_host.split(".")
    if any(not 0 < len(label) <= 63 for label in labels):
        return None
    allowed = set("abcdefghijklmnopqrstuvwxyz0123456789-_")
    if any(not set(label) <= allowed for label in labels):
        return None
    return ascii_host


def is_local(host: str) -> bool:
    """Tell whether a host is this computer."""
    if host in _LOCAL_HOSTS or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def parse_origin(url: str) -> Origin | None:
    """Return the origin of a page address, or ``None`` if it is unsafe.

    Only ``https`` is trusted, plus ``http`` for this computer. Addresses
    with a user name or password, other schemes and invalid hosts are
    refused.
    """
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in ("https", "http") or parts.username or parts.password:
        return None
    host = normalize_host(parts.hostname or "")
    if host is None:
        return None
    if scheme == "http" and not is_local(host):
        return None
    return Origin(scheme, host, port)


def registrable_domain(host: str) -> str | None:
    """Return the registrable domain of a host, or ``None``.

    IP addresses, ``localhost`` and public suffixes themselves have none.
    """
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return None
    return _suffixes().privatesuffix(host)


def split_sites(text: str) -> list[str]:
    """Return the valid hosts of the ``sites`` text, without repeats."""
    seen: list[str] = []
    for line in text.splitlines():
        host = normalize_host(line)
        if host is not None and host not in seen:
            seen.append(host)
        if len(seen) >= MAX_SITES:
            break
    return seen


def join_sites(hosts: list[str]) -> str:
    """Return the ``sites`` text for a list of hosts, validated."""
    cleaned: list[str] = []
    for item in hosts:
        host = normalize_host(item)
        if host is not None and host not in cleaned:
            cleaned.append(host)
    return "\n".join(cleaned[:MAX_SITES])


def credential_hosts(credential: Credential) -> list[str]:
    """Return the hosts that a credential belongs to."""
    hosts: list[str] = []
    url = credential.url.strip()
    if url and url != "https://":
        host = normalize_host(url if "://" in url else f"https://{url}")
        if host is not None:
            hosts.append(host)
    for host in split_sites(credential.sites):
        if host not in hosts:
            hosts.append(host)
    return hosts


def host_matches(page: str, site: str, exact: bool = False) -> bool:
    """Tell whether a page host belongs to a site host."""
    if page == site:
        return True
    if exact:
        return False
    domain = registrable_domain(site)
    return domain is not None and domain == registrable_domain(page)


def matches(origin: Origin, credential: Credential) -> bool:
    """Tell whether the credential may be offered on the page."""
    if credential.deleted:
        return False
    exact = credential.site_match == MATCH_HOST
    return any(
        host_matches(origin.host, site, exact)
        for site in credential_hosts(credential)
    )


def find(origin: Origin, credentials: list[Credential]) -> list[Credential]:
    """Return the credentials that match, keeping their order."""
    return [item for item in credentials if matches(origin, item)]
