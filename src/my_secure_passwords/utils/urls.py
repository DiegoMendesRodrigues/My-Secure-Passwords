"""Validation of the web addresses stored in credentials."""

import re
from urllib.parse import urlsplit

_HOST_AND_PORT = re.compile(r"[^:@]+:\d{1,5}")


def web_url(text: str) -> str | None:
    """Return an address safe to open in the browser, or ``None``.

    Only ``http`` and ``https`` are accepted: stored data, which may come
    from an imported file, must not start programs or open local files.
    An address without a scheme gets ``https``, provided that it cannot be
    read as another scheme or as a file path.
    """
    text = text.strip()
    if not text or "\\" in text or any(c.isspace() for c in text):
        return None
    if "://" not in text:
        authority = re.split(r"[/?#]", text, maxsplit=1)[0]
        if not authority or (
            ":" in authority and not _HOST_AND_PORT.fullmatch(authority)
        ):
            return None
        text = f"https://{text}"
    try:
        parts = urlsplit(text)
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return None
    return text
