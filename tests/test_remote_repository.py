"""Tests of the web service client, ``RemoteRepository``.

Most answers are faked with ``httpx.MockTransport``, so every error path
can be reached; the rotation and revocation tests run against the real
service from ``tests/php_service.py``.
"""

import base64
import hashlib
import re
import uuid

import httpx
import pytest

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
    VaultError,
)
from my_secure_passwords.models import remote_repository as remote_module
from my_secure_passwords.models.entities import EncryptedRecord
from my_secure_passwords.models.remote_repository import (
    RemoteRepository,
    new_token,
    normalize_url,
    token_hash,
)

URL = "https://vault.example"
HEADER_BYTES = b"MSPV" + bytes(104)


def b64(data: bytes) -> str:
    """Return base64 text, as the service sends binary fields."""
    return base64.b64encode(data).decode("ascii")


def reply(
    status: int,
    body: object = None,
    headers: dict[str, str] | None = None,
    text: str | None = None,
):
    """Return a handler that always answers the same way."""

    def handler(request: httpx.Request) -> httpx.Response:
        if text is not None:
            return httpx.Response(status, text=text, headers=headers)
        return httpx.Response(status, json=body, headers=headers)

    return handler


def client_for(handler) -> httpx.Client:
    """Return an HTTP client whose transport is the handler."""
    return httpx.Client(transport=httpx.MockTransport(handler))


def repository_for(handler, token: str | None = None) -> RemoteRepository:
    """Return a repository that talks to the handler."""
    return RemoteRepository(
        URL, token or new_token(), client=client_for(handler)
    )


def valid_record() -> dict:
    """Return the JSON form of a record that the client accepts."""
    return {
        "id": str(uuid.uuid4()),
        "type": 1,
        "parent_id": None,
        "depth": 0,
        "blob": b64(b"ciphertext"),
        "version": 1,
        "updated_at": "2026-12-17T10:00:00.000000Z",
    }


# Addresses


@pytest.mark.parametrize(
    ("given", "expected"),
    [
        ("https://vault.example", "https://vault.example"),
        ("https://vault.example/", "https://vault.example"),
        ("  https://vault.example/  ", "https://vault.example"),
        ("https://vault.example:8443/", "https://vault.example:8443"),
        ("https://vault.example/msp/api/", "https://vault.example/msp/api"),
        ("http://localhost:8080/", "http://localhost:8080"),
        ("http://127.0.0.1:9/", "http://127.0.0.1:9"),
        ("http://[::1]:8000/", "http://[::1]:8000"),
    ],
)
def test_normalize_url_accepts_https_and_loopback(given: str, expected: str):
    assert normalize_url(given) == expected


@pytest.mark.parametrize(
    "given",
    [
        "http://vault.example",
        "http://localhost.evil.example",
        "https://user:secret@vault.example",
        "https://user@vault.example",
        "https://vault.example/?token=1",
        "https://vault.example/#fragment",
        "file:///etc/passwd",
        "ftp://vault.example",
        "javascript:alert(1)",
        "vault.example",
        "https://",
        "",
        "   ",
    ],
)
def test_normalize_url_refuses_unsafe_addresses(given: str):
    with pytest.raises(ValidationError):
        normalize_url(given)


def test_repository_refuses_a_plain_http_address_at_creation():
    with pytest.raises(ValidationError):
        RemoteRepository("http://vault.example", new_token())


# Tokens


def test_new_token_is_43_url_safe_characters_and_random():
    tokens = {new_token() for _ in range(20)}
    assert len(tokens) == 20
    for token in tokens:
        assert re.fullmatch(r"[A-Za-z0-9_-]{43}", token)


def test_token_hash_is_the_sha256_hex_of_the_token():
    assert token_hash("abc") == hashlib.sha256(b"abc").hexdigest()
    assert len(token_hash(new_token())) == 64


# Error answers


@pytest.mark.parametrize(
    ("status", "body", "error"),
    [
        (401, {"error": "unauthorized"}, AuthError),
        (401, {"error": "invalid_invite"}, AuthError),
        (404, {"error": "not_found"}, NotFoundError),
        (
            409,
            {"error": "conflict", "current_version": 2},
            ConflictError,
        ),
        (409, {"error": "category_not_empty"}, CategoryNotEmptyError),
        (409, {"error": "token_in_use"}, AlreadyExistsError),
        (
            400,
            {"error": "hierarchy", "message": "wrong depth"},
            HierarchyError,
        ),
        (
            400,
            {"error": "bad_request", "message": "blob is empty"},
            ValidationError,
        ),
        (413, {"error": "payload_too_large"}, ValidationError),
        (500, {"error": "server_error"}, RemoteError),
        (403, {"error": "https_required"}, RemoteError),
        (405, {"error": "method_not_allowed"}, RemoteError),
    ],
)
def test_error_answers_become_the_matching_vault_error(
    status: int, body: dict, error: type[VaultError]
):
    repository = repository_for(reply(status, body))
    with pytest.raises(VaultError) as info:
        repository.get_header()
    assert type(info.value) is error


def test_hierarchy_error_keeps_the_service_message():
    repository = repository_for(
        reply(400, {"error": "hierarchy", "message": "wrong depth"})
    )
    with pytest.raises(HierarchyError, match="wrong depth"):
        repository.get_header()


def test_unknown_conflict_is_a_remote_error():
    repository = repository_for(reply(409, {"error": "something_new"}))
    with pytest.raises(RemoteError):
        repository.get_header()


def test_rate_limit_takes_the_wait_from_the_body():
    repository = repository_for(
        reply(
            429,
            {"error": "rate_limited", "retry_after": 30},
            {"Retry-After": "60"},
        )
    )
    with pytest.raises(RateLimitedError) as info:
        repository.get_header()
    assert info.value.retry_after == 30


def test_rate_limit_takes_the_wait_from_the_header_without_a_body_value():
    repository = repository_for(
        reply(429, {"error": "rate_limited"}, {"Retry-After": "42"})
    )
    with pytest.raises(RateLimitedError) as info:
        repository.get_header()
    assert info.value.retry_after == 42


def test_rate_limit_without_any_wait_is_zero():
    repository = repository_for(reply(429, {"error": "rate_limited"}))
    with pytest.raises(RateLimitedError) as info:
        repository.get_header()
    assert info.value.retry_after == 0


@pytest.mark.parametrize(
    ("status", "text"),
    [
        (500, "<html>server failure</html>"),
        (200, "not json at all"),
        (502, "bad gateway"),
    ],
)
def test_answers_that_are_not_json_are_remote_errors(status: int, text: str):
    repository = repository_for(reply(status, text=text))
    with pytest.raises(RemoteError):
        repository.get_header()


def test_json_that_is_not_an_object_is_a_remote_error():
    repository = repository_for(reply(200, [1, 2]))
    with pytest.raises(RemoteError):
        repository.get_header()


@pytest.mark.parametrize("failure", [httpx.ConnectError, httpx.ReadTimeout])
def test_unreachable_service_is_a_remote_error_without_the_token(
    failure: type[httpx.HTTPError],
):
    token = new_token()

    def handler(request: httpx.Request) -> httpx.Response:
        raise failure(f"could not reach {request.url}")

    repository = RemoteRepository(URL, token, client=client_for(handler))
    with pytest.raises(RemoteError) as info:
        repository.get_header()
    assert token not in str(info.value)
    assert token not in repr(info.value)


# Malformed answers


@pytest.mark.parametrize(
    "change",
    [
        {"id": None},
        {"type": 9},
        {"parent_id": "not-a-uuid"},
        {"depth": "deep"},
        {"blob": "@@@"},
        {"blob": 5},
        {"version": "one"},
        {"updated_at": "yesterday"},
        {"updated_at": 5},
    ],
)
def test_malformed_record_fields_are_remote_errors(change: dict):
    record = valid_record()
    record.update(change)
    repository = repository_for(reply(200, {"record": record}))
    with pytest.raises(RemoteError):
        repository.get(uuid.uuid4())


@pytest.mark.parametrize(
    "missing",
    ["id", "type", "parent_id", "depth", "blob", "version", "updated_at"],
)
def test_record_with_a_missing_field_is_a_remote_error(missing: str):
    record = valid_record()
    del record[missing]
    repository = repository_for(reply(200, {"record": record}))
    with pytest.raises(RemoteError):
        repository.get(uuid.uuid4())


def test_record_that_is_not_an_object_is_a_remote_error():
    repository = repository_for(reply(200, {"record": "text"}))
    with pytest.raises(RemoteError):
        repository.get(uuid.uuid4())


def test_put_answer_without_a_record_is_a_remote_error():
    repository = repository_for(reply(200, {"ok": True}))
    item = EncryptedRecord(
        id=uuid.uuid4(),
        type=1,
        parent_id=None,
        depth=0,
        blob=b"ciphertext",
    )
    with pytest.raises(RemoteError):
        repository.upsert(item, 0)


def test_header_with_invalid_base64_is_a_remote_error():
    repository = repository_for(reply(200, {"header": "@@@", "version": 1}))
    with pytest.raises(RemoteError):
        repository.get_header()


def test_version_that_is_not_an_integer_is_a_remote_error(header):
    repository = repository_for(reply(200, {"version": "1"}))
    with pytest.raises(RemoteError):
        repository.put_header(header, 0)


def test_items_that_are_not_a_list_are_a_remote_error():
    repository = repository_for(
        reply(200, {"items": "many", "next_cursor": None})
    )
    with pytest.raises(RemoteError):
        list(repository.list_records())


def test_next_cursor_that_is_not_a_string_is_a_remote_error():
    repository = repository_for(reply(200, {"items": [], "next_cursor": 5}))
    with pytest.raises(RemoteError):
        list(repository.list_records())


def test_endless_pages_are_stopped(monkeypatch):
    monkeypatch.setattr(remote_module, "MAX_PAGES", 3)
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(
            200,
            json={"items": [], "next_cursor": str(uuid.uuid4())},
        )

    repository = repository_for(handler)
    with pytest.raises(RemoteError, match="too many pages"):
        list(repository.list_records())
    assert len(requests) == 3


# Where the token goes


def test_token_travels_only_in_the_header():
    token = new_token()
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.path.endswith("records.delete"):
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(200, json={"items": [], "next_cursor": None})

    repository = RemoteRepository(URL, token, client=client_for(handler))
    list(repository.list_records())
    repository.delete(uuid.uuid4(), 1)

    assert len(requests) == 2
    for request in requests:
        assert request.headers["X-MSP-Token"] == token
        assert token not in str(request.url)
        assert token.encode("utf-8") not in request.content


def test_create_sends_the_hash_of_the_token_and_no_token():
    token = new_token()
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json={"vault_id": "a" * 32})

    repository = RemoteRepository.create(
        URL, "i" * 32, token, client=client_for(handler)
    )
    repository.close()

    [request] = requests
    assert "X-MSP-Token" not in request.headers
    assert token.encode("utf-8") not in request.content
    assert token_hash(token).encode("utf-8") in request.content


@pytest.mark.parametrize("status", [301, 302, 307, 308])
def test_redirects_are_not_followed_so_the_token_stays_home(
    monkeypatch, status: int
):
    token = new_token()
    requests: list[str] = []
    options_seen: list[dict] = []
    real_client = httpx.Client

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(str(request.url))
        return httpx.Response(
            status, headers={"Location": "https://attacker.example/steal"}
        )

    def make_client(**options) -> httpx.Client:
        options_seen.append(options)
        return real_client(transport=httpx.MockTransport(handler), **options)

    monkeypatch.setattr(remote_module.httpx, "Client", make_client)
    repository = RemoteRepository(URL, token)

    with pytest.raises(RemoteError):
        repository.get_header()
    assert options_seen[0]["follow_redirects"] is False
    assert requests == [f"{URL}/api/v1/vault.header.get"]


# Against the real service


def test_rotated_token_replaces_the_old_one(php_service):
    old = new_token()
    repository = RemoteRepository.create(
        php_service.url, php_service.invite(), old
    )
    fresh = new_token()
    repository.rotate_token(fresh)
    assert list(repository.list_records()) == []

    stale = RemoteRepository(php_service.url, old)
    try:
        with pytest.raises(AuthError):
            list(stale.list_records())
    finally:
        stale.close()
    repository.close()


def test_revoked_vault_refuses_every_call(php_service):
    repository = RemoteRepository.create(
        php_service.url, php_service.invite(), new_token()
    )
    repository.revoke()
    with pytest.raises(AuthError):
        list(repository.list_records())
    with pytest.raises(AuthError):
        repository.get_header()
    repository.close()


def test_create_with_a_bad_invite_is_refused_and_closes_the_client():
    client = client_for(reply(401, {"error": "invalid_invite"}))
    with pytest.raises(AuthError):
        RemoteRepository.create(URL, "x" * 32, new_token(), client=client)
    assert client.is_closed


def test_repr_and_str_do_not_show_the_token():
    token = new_token()
    repository = repository_for(reply(200, {}), token=token)
    assert token not in repr(repository)
    assert token not in str(repository)
