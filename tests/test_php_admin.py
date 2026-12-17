"""Tests of the administrator tools of the PHP web service.

The password is set with ``bin/admin-password.php`` (read from stdin) and
the invite codes are issued by ``public/new.php``. The built-in PHP server
serves ``new.php`` directly (no router), and both tools share the SQLite
database and configuration of the service started by ``php_service.py``.
"""

import hashlib
import os
import re
import sqlite3
import subprocess
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from my_secure_passwords.core.errors import AuthError
from my_secure_passwords.models.remote_repository import (
    RemoteRepository,
    new_token,
)
from php_service import SERVER_ROOT, PhpService, php_command

CLI = SERVER_ROOT / "bin" / "admin-password.php"
VALID = "Aa1!" * 8
OTHER = "Bb2@" * 8
ACCENTED = "Áa1!" * 8
TOO_SHORT = "Aa1!" * 7 + "Aa1"
TOO_LONG = "Aa1!" * 8 + "A"
ACCENTED_TOO_SHORT = "Áa1!" * 7 + "Áa1"
NO_UPPER = "a1!b" * 8
NO_LOWER = "A1!B" * 8
NO_DIGIT = "Aa!b" * 8
NO_SPECIAL = "Aa1b" * 8
WRONG = "The password is not correct."
EXPIRED_FORM = "The form expired. Try again."
CSRF_FIELD = re.compile(r'name="csrf" value="([0-9a-f]{32})"')
CODE = re.compile(r"<code>([0-9a-f]{32})</code>")
EXPIRES = re.compile(r"until (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) UTC")


@pytest.fixture(scope="module")
def command() -> list[str]:
    """Return the PHP command with SQLite, or skip the module."""
    found = php_command()
    if found is None:
        pytest.skip("PHP with pdo_sqlite is not available")
    return found


@pytest.fixture
def start(command: list[str], tmp_path: Path) -> Iterator[Callable]:
    """Start services without the router, each in its own folder."""
    services: list[PhpService] = []

    def make(name: str = "service", **kwargs) -> PhpService:
        folder = tmp_path / name
        folder.mkdir()
        service = PhpService(command, folder, router=False, **kwargs)
        services.append(service)
        return service

    yield make
    for service in services:
        service.stop()


@pytest.fixture
def client() -> Iterator[httpx.Client]:
    """A client that keeps cookies, as a browser would."""
    with httpx.Client(timeout=10) as session:
        yield session


def run_cli(
    command: list[str],
    service: PhpService,
    data: bytes,
    *args: str,
) -> subprocess.CompletedProcess:
    """Run bin/admin-password.php with the service's configuration."""
    return subprocess.run(
        [*command, str(CLI), *args],
        input=data,
        capture_output=True,
        env={**os.environ, "MSP_CONFIG": str(service.config_path)},
        timeout=30,
        check=False,
    )


def set_password(
    command: list[str], service: PhpService, password: str
) -> subprocess.CompletedProcess:
    """Type a password on the CLI, as the administrator would."""
    return run_cli(command, service, (password + "\n").encode("utf-8"))


def query(service: PhpService, sql: str) -> list[tuple]:
    """Run a read-only query on the service database."""
    connection = sqlite3.connect(service.db_path)
    try:
        return connection.execute(sql).fetchall()
    finally:
        connection.close()


def stored_hash(service: PhpService) -> str | None:
    """Return the stored administrator hash, or ``None``."""
    rows = query(service, "SELECT password_hash FROM admin WHERE id = 1")
    return rows[0][0] if rows else None


def php_verifies(command: list[str], stored: str, password: str) -> bool:
    """Check a password against a hash with PHP (password_verify).

    The password goes through stdin and the hash through the environment,
    so neither appears in the command line.
    """
    result = subprocess.run(
        [
            *command,
            "-r",
            "exit(password_verify(stream_get_contents(STDIN),"
            " getenv('MSP_HASH')) ? 0 : 1);",
        ],
        input=password.encode("utf-8"),
        env={**os.environ, "MSP_HASH": stored},
        capture_output=True,
        timeout=30,
        check=False,
    )
    return result.returncode == 0


def invite_rows(service: PhpService) -> list[tuple]:
    """Return every invite as (code_hash, created_at, expires_at, used_at)."""
    return query(
        service,
        "SELECT code_hash, created_at, expires_at, used_at FROM invites",
    )


def get_form(client: httpx.Client, base: str) -> httpx.Response:
    """Open the page, which also sets the CSRF cookie."""
    return client.get(f"{base}/new.php")


def csrf_of(response: httpx.Response) -> str:
    """Read the CSRF value that the form carries."""
    match = CSRF_FIELD.search(response.text)
    assert match is not None, response.text
    return match.group(1)


def submit(
    client: httpx.Client,
    base: str,
    password: str,
    csrf: str | None = None,
) -> httpx.Response:
    """Send the form; the CSRF value comes from a fresh GET by default."""
    if csrf is None:
        csrf = csrf_of(get_form(client, base))
    return client.post(
        f"{base}/new.php",
        data={"csrf": csrf, "password": password},
    )


def issue(client: httpx.Client, base: str) -> tuple[str, str]:
    """Issue a code with the right password; return it and its expiry."""
    response = submit(client, base, VALID)
    assert response.status_code == 200, response.text
    code = CODE.search(response.text)
    expires = EXPIRES.search(response.text)
    assert code is not None and expires is not None, response.text
    return code.group(1), expires.group(1)


def assert_about_48_hours(expires_text: str) -> None:
    """Check that a UTC timestamp is 48 hours from now (a little less)."""
    expires = datetime.strptime(expires_text, "%Y-%m-%d %H:%M:%S")
    delta = expires.replace(tzinfo=UTC) - datetime.now(UTC)
    assert timedelta(hours=47, minutes=59) < delta <= timedelta(hours=48)


# Password rule of the command line


@pytest.mark.parametrize(
    "password",
    [
        pytest.param(TOO_SHORT, id="31-characters"),
        pytest.param(TOO_LONG, id="33-characters"),
        pytest.param(NO_UPPER, id="no-upper-case"),
        pytest.param(NO_LOWER, id="no-lower-case"),
        pytest.param(NO_DIGIT, id="no-digit"),
        pytest.param(NO_SPECIAL, id="no-special-character"),
        pytest.param(ACCENTED_TOO_SHORT, id="31-accented-characters"),
    ],
)
def test_cli_refuses_a_password_outside_the_rule(
    command: list[str], start: Callable, password: str
):
    service = start()

    result = set_password(command, service, password)

    assert result.returncode == 2
    assert b"32 characters" in result.stderr
    assert password.encode("utf-8") not in result.stdout + result.stderr
    assert stored_hash(service) is None


def test_cli_counts_accented_letters_as_one_character(
    command: list[str], start: Callable
):
    service = start()
    assert len(ACCENTED) == 32
    assert len(ACCENTED.encode("utf-8")) > 32

    result = set_password(command, service, ACCENTED)

    assert result.returncode == 0, result.stderr
    assert stored_hash(service) is not None


def test_cli_reads_the_password_from_stdin_not_from_arguments(
    command: list[str], start: Callable
):
    service = start()

    result = run_cli(command, service, b"", VALID)

    assert result.returncode == 2
    assert stored_hash(service) is None


def test_cli_stores_only_a_hash_of_the_password(
    command: list[str], start: Callable
):
    service = start()

    result = set_password(command, service, VALID)

    assert result.returncode == 0, result.stderr
    stored = stored_hash(service)
    assert stored is not None
    assert stored.startswith("$")
    assert VALID not in stored
    assert VALID.encode("utf-8") not in service.db_path.read_bytes()
    assert php_verifies(command, stored, VALID)
    assert not php_verifies(command, stored, OTHER)


def test_changing_the_password_replaces_the_old_hash(
    command: list[str], start: Callable
):
    service = start()
    set_password(command, service, VALID)
    old = stored_hash(service)

    result = set_password(command, service, OTHER)

    assert result.returncode == 0, result.stderr
    assert len(query(service, "SELECT id FROM admin")) == 1
    new = stored_hash(service)
    assert new is not None and new != old
    assert php_verifies(command, new, OTHER)
    assert not php_verifies(command, new, VALID)


# The page: issuing codes


def test_get_shows_the_form_without_a_code(
    command: list[str], start: Callable, client: httpx.Client
):
    service = start()
    set_password(command, service, VALID)

    response = get_form(client, service.url)

    assert response.status_code == 200
    assert 'name="password"' in response.text
    assert CODE.search(response.text) is None
    cookie = response.headers["set-cookie"].lower()
    assert "msp_csrf=" in cookie
    assert "httponly" in cookie
    assert "samesite=strict" in cookie


def test_right_password_shows_a_code_valid_for_48_hours(
    command: list[str], start: Callable, client: httpx.Client
):
    service = start()
    set_password(command, service, VALID)

    response = submit(client, service.url, VALID)

    assert response.status_code == 200
    code = CODE.search(response.text)
    assert code is not None
    assert len(code.group(1)) == 32
    assert "48 hours" in response.text
    expires = EXPIRES.search(response.text)
    assert expires is not None
    assert_about_48_hours(expires.group(1))


def test_only_the_sha256_of_the_code_is_stored(
    command: list[str], start: Callable, client: httpx.Client
):
    service = start()
    set_password(command, service, VALID)
    code, expires = issue(client, service.url)

    rows = invite_rows(service)

    assert len(rows) == 1
    code_hash, created_at, expires_at, used_at = rows[0]
    assert code_hash == hashlib.sha256(code.encode("ascii")).hexdigest()
    assert used_at is None
    assert expires_at == expires
    assert_about_48_hours(expires_at)
    created = datetime.strptime(created_at, "%Y-%m-%d %H:%M:%S")
    assert abs(datetime.now(UTC).replace(tzinfo=None) - created) < (
        timedelta(minutes=2)
    )
    assert code.encode("ascii") not in service.db_path.read_bytes()


def test_the_code_is_not_shown_again(
    command: list[str], start: Callable, client: httpx.Client
):
    service = start()
    set_password(command, service, VALID)
    code, _ = issue(client, service.url)

    response = get_form(client, service.url)

    assert code not in response.text
    assert CODE.search(response.text) is None


def test_each_submission_issues_a_different_code(
    command: list[str], start: Callable, client: httpx.Client
):
    service = start()
    set_password(command, service, VALID)

    first, _ = issue(client, service.url)
    second, _ = issue(client, service.url)

    assert first != second
    assert len(invite_rows(service)) == 2


def test_issued_code_creates_a_vault_on_the_api(
    command: list[str], start: Callable, client: httpx.Client
):
    service = start()
    set_password(command, service, VALID)
    code, _ = issue(client, service.url)

    # The page runs without a router; the API needs its front controller,
    # on the same database (the built-in server of some PHP versions does
    # not fall back to index.php for paths with a dot).
    api = PhpService(command, service.folder, router=True)
    try:
        repository = RemoteRepository.create(api.url, code, new_token())
        repository.close()

        with pytest.raises(AuthError):
            RemoteRepository.create(api.url, code, new_token())
    finally:
        api.stop()


def test_changing_the_password_invalidates_the_old_one(
    command: list[str], start: Callable, client: httpx.Client
):
    service = start()
    set_password(command, service, VALID)
    set_password(command, service, OTHER)

    old = submit(client, service.url, VALID)
    new = submit(client, service.url, OTHER)

    assert old.status_code == 401
    assert WRONG in old.text
    assert new.status_code == 200
    assert CODE.search(new.text) is not None


# The page: refusals


def test_wrong_password_is_refused_without_a_code(
    command: list[str], start: Callable, client: httpx.Client
):
    service = start()
    set_password(command, service, VALID)

    response = submit(client, service.url, "Zz9?" * 8)

    assert response.status_code == 401
    assert WRONG in response.text
    assert CODE.search(response.text) is None
    assert invite_rows(service) == []


def test_empty_password_is_refused(
    command: list[str], start: Callable, client: httpx.Client
):
    service = start()
    set_password(command, service, VALID)

    response = submit(client, service.url, "")

    assert response.status_code == 401
    assert WRONG in response.text
    assert invite_rows(service) == []


def test_missing_csrf_field_is_refused(
    command: list[str], start: Callable, client: httpx.Client
):
    service = start()
    set_password(command, service, VALID)
    get_form(client, service.url)

    response = client.post(f"{service.url}/new.php", data={"password": VALID})

    assert response.status_code == 400
    assert EXPIRED_FORM in response.text
    assert invite_rows(service) == []


def test_wrong_csrf_value_is_refused(
    command: list[str], start: Callable, client: httpx.Client
):
    service = start()
    set_password(command, service, VALID)

    response = submit(client, service.url, VALID, csrf="0" * 32)

    assert response.status_code == 400
    assert EXPIRED_FORM in response.text
    assert invite_rows(service) == []


def test_without_an_administrator_password_every_attempt_is_refused(
    command: list[str], start: Callable, client: httpx.Client
):
    service = start()

    response = submit(client, service.url, VALID)

    assert response.status_code == 401
    assert CODE.search(response.text) is None
    assert invite_rows(service) == []


def test_failed_attempts_are_limited_per_address(
    command: list[str], start: Callable, client: httpx.Client
):
    service = start(
        limits="'limits' => ['auth_failures' => [3, 60]]",
    )
    set_password(command, service, VALID)
    for _ in range(3):
        response = submit(client, service.url, OTHER)
        assert response.status_code == 401

    refused = submit(client, service.url, VALID)

    assert refused.status_code == 429
    assert "Too many attempts" in refused.text
    assert 1 <= int(refused.headers["retry-after"]) <= 60
    assert CODE.search(refused.text) is None
    assert invite_rows(service) == []


def test_https_is_required_when_configured(
    command: list[str], start: Callable, client: httpx.Client
):
    service = start("https", extra_config="'require_https' => true")
    set_password(command, service, VALID)

    page = get_form(client, service.url)
    response = client.post(
        f"{service.url}/new.php",
        data={"csrf": "0" * 32, "password": VALID},
    )

    assert page.status_code == 403
    assert "HTTPS required" in page.text
    assert response.status_code == 403
    assert invite_rows(service) == []


# The page: output and headers


def test_submitted_text_is_never_echoed_unescaped(
    command: list[str], start: Callable, client: httpx.Client
):
    service = start()
    set_password(command, service, VALID)

    response = submit(client, service.url, "<script>alert(1)</script>")

    assert response.status_code == 401
    assert "<script>" not in response.text
    assert "alert(1)" not in response.text


def test_responses_carry_the_security_headers(
    command: list[str], start: Callable, client: httpx.Client
):
    service = start()
    set_password(command, service, VALID)

    response = get_form(client, service.url)

    assert response.headers["content-type"] == ("text/html; charset=utf-8")
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["x-frame-options"] == "DENY"
    policy = response.headers["content-security-policy"]
    assert "default-src 'none'" in policy
    assert "frame-ancestors 'none'" in policy


def test_the_code_page_is_not_cached(
    command: list[str], start: Callable, client: httpx.Client
):
    service = start()
    set_password(command, service, VALID)

    response = submit(client, service.url, VALID)

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-frame-options"] == "DENY"
