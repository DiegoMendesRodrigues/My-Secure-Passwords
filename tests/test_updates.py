"""Tests of the update check: what is asked, and how the answer is read.

No test touches the network: the web site is replaced by an
``httpx.MockTransport``.
"""

import json

import httpx
import pytest

from my_secure_passwords.config import APP_VERSION
from my_secure_passwords.core import updates


def client_for(handler) -> httpx.Client:
    """Return a client whose answers come from ``handler``."""
    return httpx.Client(
        transport=httpx.MockTransport(handler),
        headers={"User-Agent": "MySecurePasswords"},
    )


def answer(version: str = "0.1.0", **extra) -> httpx.Response:
    """Return the answer the web site gives."""
    body = {"version": version, "websiteLink": "https://example.test"}
    body.update(extra)
    return httpx.Response(200, json=body)


# What is asked


def test_the_version_address_is_the_https_page_of_the_site():
    assert updates.VERSION_URL == (
        "https://mysecurepasswords.aplicativoia.online/version.php"
    )


def test_only_one_plain_get_request_is_made_with_a_generic_agent():
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return answer()

    assert updates.http_latest_version(client_for(handler))() == "0.1.0"
    assert len(seen) == 1
    request = seen[0]
    assert request.method == "GET"
    assert str(request.url) == updates.VERSION_URL
    assert request.headers["User-Agent"] == "MySecurePasswords"
    assert not request.content
    assert "authorization" not in request.headers
    assert "cookie" not in request.headers


def test_the_default_client_does_not_follow_redirects(monkeypatch):
    captured = {}
    real_client = httpx.Client

    def make(**kwargs):
        captured.update(kwargs)
        return real_client(
            transport=httpx.MockTransport(lambda request: answer())
        )

    monkeypatch.setattr(updates.httpx, "Client", make)
    updates.http_latest_version()()
    assert captured["follow_redirects"] is False
    assert captured["timeout"] == updates.TIMEOUT


# How the answer is read


def test_the_version_field_is_returned():
    latest = updates.http_latest_version(client_for(lambda r: answer("1.2.3")))
    assert latest() == "1.2.3"


def test_extra_fields_are_ignored():
    def handler(request: httpx.Request) -> httpx.Response:
        return answer("0.2.0", languages="x", other=[1])

    assert updates.http_latest_version(client_for(handler))() == "0.2.0"


@pytest.mark.parametrize("status", [301, 400, 404, 405, 500, 503])
def test_an_error_status_is_an_update_error(status):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, json={"version": "9.9.9"})

    with pytest.raises(updates.UpdateError):
        updates.http_latest_version(client_for(handler))()


def test_an_unreachable_site_is_an_update_error():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no network")

    with pytest.raises(updates.UpdateError):
        updates.http_latest_version(client_for(handler))()


def test_a_timeout_is_an_update_error():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow")

    with pytest.raises(updates.UpdateError):
        updates.http_latest_version(client_for(handler))()


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"not json",
        b"[]",
        b'"0.1.0"',
        b"{}",
        b'{"version": null}',
        b'{"version": 1}',
        b'{"version": ""}',
        b'{"version": "   "}',
        b'{"version": ["0.1.0"]}',
        b'{"version": "<script>alert(1)</script>"}',
        b'{"version": "0.1.0 and more"}',
        b'{"version": "' + b"9" * 64 + b'"}',
    ],
)
def test_an_unusable_answer_is_an_update_error(body):
    with pytest.raises(updates.UpdateError):
        updates.parse_version(body)


def test_a_huge_answer_is_refused():
    body = json.dumps(
        {"version": "0.1.0", "padding": "x" * updates.MAX_BYTES}
    ).encode()
    with pytest.raises(updates.UpdateError):
        updates.parse_version(body)


@pytest.mark.parametrize(
    "text", ["0.1.0", "1.0", "2.10.3", "1.0.0-beta.1", "1.0.0+build5"]
)
def test_usual_version_numbers_are_accepted(text):
    assert (
        updates.parse_version(json.dumps({"version": text}).encode()) == text
    )


def test_spaces_around_the_version_are_dropped():
    assert updates.parse_version(b'{"version": " 0.1.0 "}') == "0.1.0"


# The comparison


def test_the_installed_version_is_the_one_of_the_application():
    assert APP_VERSION == "0.1.0"
    assert updates.is_current("0.1.0")


@pytest.mark.parametrize("latest", ["0.1.1", "0.2.0", "1.0.0", "0.0.9", "0.1"])
def test_any_other_number_is_not_the_current_version(latest):
    assert not updates.is_current(latest)


def test_the_comparison_ignores_spaces_only():
    assert updates.is_current(" 0.1.0 ")
    assert updates.is_current("0.1.0", installed="0.1.0")
    assert not updates.is_current("0.1.0", installed="0.1.1")
