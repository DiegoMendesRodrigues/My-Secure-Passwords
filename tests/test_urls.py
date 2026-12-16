"""Tests of the validation of the web addresses opened from credentials."""

import pytest

from my_secure_passwords.utils.urls import web_url


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("https://example.com", "https://example.com"),
        ("http://example.com/login", "http://example.com/login"),
        ("example.com", "https://example.com"),
        ("  example.com/a  ", "https://example.com/a"),
        ("HTTPS://EXAMPLE.COM", "HTTPS://EXAMPLE.COM"),
    ],
)
def test_web_addresses_are_accepted(text, expected):
    assert web_url(text) == expected


@pytest.mark.parametrize("text", ["", "   ", "\t\n"])
def test_empty_text_is_refused(text):
    assert web_url(text) is None


@pytest.mark.parametrize(
    "text",
    [
        "https://exa mple.com",
        "example.com/with space",
    ],
)
def test_text_with_spaces_is_refused(text):
    assert web_url(text) is None


@pytest.mark.parametrize(
    "text",
    [
        "file:///C:/Windows/System32/calc.exe",
        "file:///etc/passwd",
        "ftp://example.com/file",
        "mailto://user@example.com",
        "ssh://example.com",
    ],
)
def test_non_web_schemes_are_refused(text):
    assert web_url(text) is None


@pytest.mark.parametrize(
    "text",
    [
        "javascript:alert(1)",
        "JavaScript:alert(1)",
        "javascript://%0aalert(1)",
    ],
)
def test_javascript_is_refused(text):
    # Without a "//" the address would be prefixed with "https://", which
    # must not turn a script address into a web address.
    assert web_url(text) is None


@pytest.mark.parametrize(
    "text",
    [
        "file:C:/Windows/System32/calc.exe",
        "file:/etc/passwd",
    ],
)
def test_file_addresses_without_slashes_are_refused(text):
    assert web_url(text) is None


@pytest.mark.parametrize(
    "text",
    [
        "C:\\Windows\\System32\\calc.exe",
        "C:/Windows/System32/calc.exe",
        "\\\\server\\share\\file.txt",
        "\\\\?\\C:\\Windows",
    ],
)
def test_windows_paths_are_refused(text):
    assert web_url(text) is None


def test_unparseable_address_is_refused():
    assert web_url("http://[::1") is None


def test_address_without_host_is_refused():
    assert web_url("https://") is None
