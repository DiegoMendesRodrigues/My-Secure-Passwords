"""Tests of the rules that decide which credentials a page may get."""

import uuid

import pytest

from my_secure_passwords.core import site_match
from my_secure_passwords.models.entities import Credential


def _credential(url: str = "", sites: str = "", site_match_: str = "", **kw):
    return Credential(
        id=uuid.uuid4(),
        category_id=uuid.uuid4(),
        name="Site",
        icon="key-round",
        url=url,
        username="ana",
        password="x",
        sites=sites,
        site_match=site_match_,
        **kw,
    )


def _origin(url: str) -> site_match.Origin:
    origin = site_match.parse_origin(url)
    assert origin is not None
    return origin


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com/login",
        "ftp://example.com",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "https://user:pw@example.com/",
        "https://",
        "",
        "https://exa mple.com",
        "https://example.com:99999/",
    ],
)
def test_untrusted_pages_are_refused(url: str) -> None:
    assert site_match.parse_origin(url) is None


def test_http_is_trusted_only_on_this_computer() -> None:
    assert _origin("http://localhost:3000").host == "localhost"
    assert _origin("http://127.0.0.1/").host == "127.0.0.1"
    assert _origin("http://app.localhost/").host == "app.localhost"
    assert site_match.parse_origin("http://192.168.0.5/") is None


def test_same_registrable_domain_matches() -> None:
    credential = _credential("https://www.example.co.uk/login")
    assert site_match.matches(
        _origin("https://accounts.example.co.uk"), credential
    )
    assert not site_match.matches(_origin("https://other.co.uk"), credential)
    assert not site_match.matches(_origin("https://example.com"), credential)


def test_private_suffixes_are_different_sites() -> None:
    credential = _credential("https://alice.github.io")
    assert not site_match.matches(_origin("https://bob.github.io"), credential)
    assert site_match.matches(_origin("https://alice.github.io"), credential)


def test_look_alike_hosts_do_not_match() -> None:
    credential = _credential("https://apple.com")
    # Cyrillic "a" in place of the Latin one.
    assert not site_match.matches(_origin("https://аpple.com"), credential)
    assert not site_match.matches(
        _origin("https://apple.com.evil.io"), credential
    )
    assert not site_match.matches(_origin("https://evilapple.com"), credential)
    assert (
        not site_match.matches(
            _origin("https://apple.com@evil.io"), credential
        )
        if site_match.parse_origin("https://apple.com@evil.io")
        else True
    )


def test_host_only_credentials_need_the_same_host() -> None:
    credential = _credential("https://www.example.com", site_match_="host")
    assert site_match.matches(_origin("https://www.example.com"), credential)
    assert not site_match.matches(
        _origin("https://mail.example.com"), credential
    )


def test_ip_addresses_and_localhost_need_the_same_host() -> None:
    credential = _credential("http://localhost:8080")
    assert site_match.matches(_origin("http://localhost:3000"), credential)
    assert not site_match.matches(
        _origin("https://other.localhost"), credential
    )
    ip = _credential("https://10.0.0.1")
    assert not site_match.matches(_origin("https://10.0.0.2"), ip)


def test_extra_sites_are_matched_too() -> None:
    credential = _credential(
        "https://example.com", sites="login.partner.org\nBAD HOST\n"
    )
    assert site_match.matches(_origin("https://www.partner.org"), credential)
    assert not site_match.matches(_origin("https://partner.net"), credential)


def test_a_credential_without_an_address_matches_nothing() -> None:
    assert not site_match.matches(
        _origin("https://example.com"), _credential()
    )
    assert not site_match.matches(
        _origin("https://example.com"), _credential("https://")
    )


def test_trashed_credentials_never_match() -> None:
    credential = _credential(
        "https://example.com", deleted_at="2026-01-01T00:00:00+00:00"
    )
    assert not site_match.matches(_origin("https://example.com"), credential)


def test_sites_text_is_cleaned_and_limited() -> None:
    assert (
        site_match.join_sites(
            ["A.com", "a.com", "bad host", "https://b.org/x"]
        )
        == "a.com\nb.org"
    )
    many = [f"s{i}.example.org" for i in range(50)]
    assert len(site_match.split_sites("\n".join(many))) == site_match.MAX_SITES
