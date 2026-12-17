"""HTTP tests of the PHP web service, with no Python client in the middle.

The requests are plain ``httpx`` calls to the service started by
``tests/php_service.py``; each test checks one rule of the protocol.
"""

import base64
import hashlib
import json
import os
import sqlite3
import subprocess
import uuid
from collections.abc import Iterator

import httpx
import pytest

from my_secure_passwords.models.remote_repository import new_token, token_hash
from php_service import SERVER_ROOT, PhpService, php_command

CATEGORY = 1
CREDENTIAL = 2
HEADER_BYTES = b"MSPV" + bytes(104)
BLOB = b"opaque ciphertext"
FORWARDED_IP = "HTTP_X_FORWARDED_FOR"


def b64(data: bytes) -> str:
    """Return the base64 text the protocol uses for binary fields."""
    return base64.b64encode(data).decode("ascii")


def send(
    service: PhpService,
    action: str,
    body: dict | None = None,
    *,
    token: str | None = None,
    raw: str | None = None,
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    """POST one action; ``raw`` replaces the JSON body when given."""
    request_headers = {"Content-Type": "application/json"}
    if token is not None:
        request_headers["X-MSP-Token"] = token
    request_headers.update(headers or {})
    if raw is None:
        raw = json.dumps({} if body is None else body)
    return httpx.post(
        f"{service.url}/api/v1/{action}",
        content=raw,
        headers=request_headers,
        timeout=10,
    )


def assert_error(response: httpx.Response, status: int, code: str) -> None:
    """Check the status and the error code of a refusal."""
    assert response.status_code == status, response.text
    assert response.json()["error"] == code


def new_vault(
    service: PhpService, headers: dict[str, str] | None = None
) -> str:
    """Create a vault with a fresh invite and return its token."""
    token = new_token()
    response = send(
        service,
        "vault.create",
        {"invite": service.invite(), "token_hash": token_hash(token)},
        headers=headers,
    )
    assert response.status_code == 200, response.text
    return token


def record(
    kind: int,
    record_id: uuid.UUID | None = None,
    parent: uuid.UUID | str | None = None,
    depth: int = 0,
    blob: bytes = BLOB,
) -> dict:
    """Return the JSON form of a record as the client sends it."""
    return {
        "id": str(record_id or uuid.uuid4()),
        "type": kind,
        "parent_id": None if parent is None else str(parent),
        "depth": depth,
        "blob": b64(blob),
    }


def put(
    service: PhpService,
    token: str,
    item: dict,
    expected: object = 0,
) -> httpx.Response:
    """Send ``records.put`` with the given expected version."""
    return send(
        service,
        "records.put",
        {"record": item, "expected_version": expected},
        token=token,
    )


def add_root(service: PhpService, token: str) -> uuid.UUID:
    """Store a root category and return its id."""
    item = record(CATEGORY)
    response = put(service, token, item)
    assert response.status_code == 200, response.text
    return uuid.UUID(item["id"])


def list_pages(
    service: PhpService, token: str, limit: int | None = None
) -> list[list[str]]:
    """Return the ids of every page of ``records.list``."""
    pages = []
    cursor = None
    while True:
        body: dict = {"cursor": cursor}
        if limit is not None:
            body["limit"] = limit
        response = send(service, "records.list", body, token=token)
        assert response.status_code == 200, response.text
        data = response.json()
        pages.append([item["id"] for item in data["items"]])
        cursor = data["next_cursor"]
        if cursor is None:
            return pages


def limits(
    auth: tuple[int, int] = (100000, 60),
    ip: tuple[int, int] = (100000, 60),
    token: tuple[int, int] = (100000, 60),
) -> str:
    """Return the ``limits`` entry of a test configuration."""
    return (
        "'limits' => ["
        f"'auth_failures' => [{auth[0]}, {auth[1]}], "
        f"'ip_requests' => [{ip[0]}, {ip[1]}], "
        f"'token_requests' => [{token[0]}, {token[1]}]]"
    )


@pytest.fixture(scope="module")
def command() -> list[str]:
    """Return the PHP command with SQLite, or skip the module."""
    found = php_command()
    if found is None:
        pytest.skip("PHP with pdo_sqlite is not available")
    return found


@pytest.fixture(scope="module")
def make_service(command: list[str], tmp_path_factory) -> Iterator:
    """Start services with their own limits and configuration."""
    services: list[PhpService] = []

    def make(limits_entry: str = "", extra_config: str = "") -> PhpService:
        service = PhpService(
            command,
            tmp_path_factory.mktemp("service"),
            limits_entry,
            extra_config,
        )
        services.append(service)
        return service

    yield make
    for service in services:
        service.stop()


# Responses and routing


def test_vault_create_answers_the_vault_id(php_service: PhpService):
    response = send(
        php_service,
        "vault.create",
        {
            "invite": php_service.invite(),
            "token_hash": token_hash(new_token()),
        },
    )
    assert response.status_code == 200
    assert len(response.json()["vault_id"]) == 32


def test_responses_are_json_with_security_headers(php_service: PhpService):
    token = new_vault(php_service)
    for response in [
        send(php_service, "records.list", token=token),
        send(php_service, "records.list"),
    ]:
        assert response.headers["content-type"].startswith("application/json")
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["cache-control"] == "no-store"


def test_get_is_refused_with_an_allow_header(php_service: PhpService):
    response = httpx.get(f"{php_service.url}/api/v1/records.list")
    assert_error(response, 405, "method_not_allowed")
    assert response.headers["Allow"] == "POST"


def test_unknown_action_is_not_found(php_service: PhpService):
    token = new_vault(php_service)
    assert_error(
        send(php_service, "vault.delete", token=token), 404, "not_found"
    )
    response = httpx.get(f"{php_service.url}/api/v1/vault.delete")
    assert_error(response, 404, "not_found")


def test_path_outside_the_api_is_not_found(php_service: PhpService):
    response = httpx.post(f"{php_service.url}/elsewhere", content="{}")
    assert_error(response, 404, "not_found")


def test_every_action_answers_its_documented_shape(php_service: PhpService):
    token = new_vault(php_service)
    missing = send(php_service, "vault.header.get", token=token)
    assert_error(missing, 404, "not_found")

    put_header = send(
        php_service,
        "vault.header.put",
        {"header": b64(HEADER_BYTES), "expected_version": 0},
        token=token,
    )
    assert put_header.json() == {"version": 1}
    header = send(php_service, "vault.header.get", token=token)
    assert header.json() == {"header": b64(HEADER_BYTES), "version": 1}

    item = record(CATEGORY)
    stored = put(php_service, token, item)
    assert stored.status_code == 200
    assert stored.json()["record"]["version"] == 1
    assert stored.json()["record"]["blob"] == item["blob"]

    fetched = send(php_service, "records.get", {"id": item["id"]}, token=token)
    assert fetched.json()["record"]["id"] == item["id"]

    listed = send(php_service, "records.list", token=token)
    assert [row["id"] for row in listed.json()["items"]] == [item["id"]]
    assert listed.json()["next_cursor"] is None

    deleted = send(
        php_service,
        "records.delete",
        {"id": item["id"], "expected_version": 1},
        token=token,
    )
    assert deleted.json() == {"ok": True}

    rotated = send(
        php_service,
        "token.rotate",
        {"token_hash": token_hash(new_token())},
        token=token,
    )
    assert rotated.json() == {"ok": True}


def test_empty_body_is_an_empty_object(php_service: PhpService):
    token = new_vault(php_service)
    response = send(php_service, "records.list", raw="", token=token)
    assert response.status_code == 200
    assert response.json()["items"] == []


@pytest.mark.parametrize(
    "raw",
    ["{not json", "[1, 2]", "3", '"text"', "true"],
)
def test_body_that_is_not_a_json_object_is_bad_request(
    php_service: PhpService, raw: str
):
    token = new_vault(php_service)
    response = send(php_service, "records.list", raw=raw, token=token)
    assert_error(response, 400, "bad_request")


def test_body_above_max_body_bytes_is_too_large(php_service: PhpService):
    # The limit now grows to fit the largest attachment (about 5.79 MB),
    # so the body must be larger than that.
    raw = '{"pad": "' + "a" * 5_800_000 + '"}'
    response = send(php_service, "records.list", raw=raw, token=new_token())
    assert_error(response, 413, "payload_too_large")


# Authentication


@pytest.mark.parametrize(
    "token",
    [
        None,
        "",
        "short",
        "x" * 129,
        "a" * 31 + "!",
        "bad token with spaces " + "1" * 20,
    ],
)
def test_missing_or_malformed_token_is_unauthorized(
    php_service: PhpService, token: str | None
):
    response = send(php_service, "records.list", token=token)
    assert_error(response, 401, "unauthorized")


def test_token_of_no_vault_is_unauthorized(php_service: PhpService):
    response = send(php_service, "records.list", token=new_token())
    assert_error(response, 401, "unauthorized")


def test_revoked_vault_is_unauthorized(php_service: PhpService):
    token = new_vault(php_service)
    revoked = send(php_service, "vault.revoke", token=token)
    assert revoked.json() == {"ok": True}
    assert_error(
        send(php_service, "records.list", token=token), 401, "unauthorized"
    )
    assert_error(
        send(php_service, "vault.header.get", token=token),
        401,
        "unauthorized",
    )


def test_rotated_token_replaces_the_old_one(php_service: PhpService):
    old = new_vault(php_service)
    fresh = new_token()
    response = send(
        php_service,
        "token.rotate",
        {"token_hash": token_hash(fresh)},
        token=old,
    )
    assert response.status_code == 200
    assert_error(
        send(php_service, "records.list", token=old), 401, "unauthorized"
    )
    assert send(php_service, "records.list", token=fresh).status_code == 200


def test_rotating_to_a_token_in_use_conflicts(php_service: PhpService):
    first = new_vault(php_service)
    second = new_vault(php_service)
    response = send(
        php_service,
        "token.rotate",
        {"token_hash": token_hash(first)},
        token=second,
    )
    assert_error(response, 409, "token_in_use")
    assert send(php_service, "records.list", token=second).status_code == 200


@pytest.mark.parametrize("value", ["abc", "A" * 64, "f" * 63 + "g"])
def test_rotate_rejects_a_malformed_hash(php_service: PhpService, value: str):
    token = new_vault(php_service)
    response = send(
        php_service,
        "token.rotate",
        {"token_hash": value},
        token=token,
    )
    assert_error(response, 400, "bad_request")
    assert send(php_service, "records.list", token=token).status_code == 200


# Creating a vault


def test_unknown_invite_is_refused(php_service: PhpService):
    response = send(
        php_service,
        "vault.create",
        {"invite": "z" * 32, "token_hash": token_hash(new_token())},
    )
    assert_error(response, 401, "invalid_invite")


def test_expired_invite_is_refused(php_service: PhpService):
    response = send(
        php_service,
        "vault.create",
        {
            "invite": php_service.invite(days=-1),
            "token_hash": token_hash(new_token()),
        },
    )
    assert_error(response, 401, "invalid_invite")


def test_invite_is_single_use(php_service: PhpService):
    code = php_service.invite()
    body = {"invite": code, "token_hash": token_hash(new_token())}
    assert send(php_service, "vault.create", body).status_code == 200
    again = {"invite": code, "token_hash": token_hash(new_token())}
    assert_error(
        send(php_service, "vault.create", again), 401, "invalid_invite"
    )


def test_short_invite_is_bad_request(php_service: PhpService):
    response = send(
        php_service,
        "vault.create",
        {"invite": "short", "token_hash": token_hash(new_token())},
    )
    assert_error(response, 400, "bad_request")


@pytest.mark.parametrize("value", [None, "abc", "F" * 64, "0" * 63])
def test_create_rejects_a_malformed_token_hash(
    php_service: PhpService, value: str | None
):
    response = send(
        php_service,
        "vault.create",
        {"invite": php_service.invite(), "token_hash": value},
    )
    assert_error(response, 400, "bad_request")


def test_token_already_in_use_conflicts_and_keeps_the_invite(
    php_service: PhpService,
):
    token = new_vault(php_service)
    code = php_service.invite()
    response = send(
        php_service,
        "vault.create",
        {"invite": code, "token_hash": token_hash(token)},
    )
    assert_error(response, 409, "token_in_use")
    retry = send(
        php_service,
        "vault.create",
        {"invite": code, "token_hash": token_hash(new_token())},
    )
    assert retry.status_code == 200


# Field validation


@pytest.mark.parametrize(
    "change",
    [
        {"type": 5},
        {"type": "1"},
        {"type": None},
        {"depth": 2},
        {"depth": "0"},
        {"depth": None},
        {"parent_id": "not-a-uuid"},
        {"parent_id": 5},
        {"id": "xyz"},
        {"blob": "@@@"},
        {"blob": ""},
        {"blob": 5},
    ],
)
def test_invalid_record_fields_are_bad_request(
    php_service: PhpService, change: dict
):
    token = new_vault(php_service)
    item = record(CATEGORY)
    item.update(change)
    assert_error(put(php_service, token, item), 400, "bad_request")


@pytest.mark.parametrize("missing", ["id", "type", "depth", "blob"])
def test_record_without_a_required_field_is_bad_request(
    php_service: PhpService, missing: str
):
    token = new_vault(php_service)
    item = record(CATEGORY)
    del item[missing]
    assert_error(put(php_service, token, item), 400, "bad_request")


def test_put_without_a_record_is_bad_request(php_service: PhpService):
    token = new_vault(php_service)
    response = send(
        php_service,
        "records.put",
        {"expected_version": 0},
        token=token,
    )
    assert_error(response, 400, "bad_request")


@pytest.mark.parametrize("version", [-1, "0", None, 1.0, 4294967295])
def test_invalid_expected_version_is_bad_request(
    php_service: PhpService, version: object
):
    token = new_vault(php_service)
    response = put(php_service, token, record(CATEGORY), expected=version)
    assert_error(response, 400, "bad_request")


@pytest.mark.parametrize("value", ["xyz", "", 5])
def test_get_and_delete_need_a_valid_id(
    php_service: PhpService, value: object
):
    token = new_vault(php_service)
    assert_error(
        send(php_service, "records.get", {"id": value}, token=token),
        400,
        "bad_request",
    )
    assert_error(
        send(
            php_service,
            "records.delete",
            {"id": value, "expected_version": 0},
            token=token,
        ),
        400,
        "bad_request",
    )


@pytest.mark.parametrize(
    "header",
    ["@@@", b64(b"MSPV" + bytes(103)), b64(b"NOPE" + bytes(104)), None],
)
def test_header_put_rejects_what_is_not_a_header(
    php_service: PhpService, header: str | None
):
    token = new_vault(php_service)
    response = send(
        php_service,
        "vault.header.put",
        {"header": header, "expected_version": 0},
        token=token,
    )
    assert_error(response, 400, "bad_request")


@pytest.mark.parametrize("cursor", ["abc", 5])
def test_list_rejects_an_invalid_cursor(
    php_service: PhpService, cursor: object
):
    token = new_vault(php_service)
    response = send(
        php_service, "records.list", {"cursor": cursor}, token=token
    )
    assert_error(response, 400, "bad_request")


@pytest.mark.parametrize("limit", [0, 501, "2", 1.5, -3])
def test_list_rejects_an_invalid_limit(php_service: PhpService, limit: object):
    token = new_vault(php_service)
    response = send(php_service, "records.list", {"limit": limit}, token=token)
    assert_error(response, 400, "bad_request")


# Header storage


def test_header_version_conflicts_when_stale(php_service: PhpService):
    token = new_vault(php_service)
    body = {"header": b64(HEADER_BYTES), "expected_version": 0}
    assert (
        send(php_service, "vault.header.put", body, token=token).status_code
        == 200
    )
    stale = send(php_service, "vault.header.put", body, token=token)
    assert stale.status_code == 409
    assert stale.json() == {"error": "conflict", "current_version": 1}


# Records


def test_stale_record_version_conflicts(php_service: PhpService):
    token = new_vault(php_service)
    item = record(CATEGORY)
    assert put(php_service, token, item).status_code == 200
    stale = put(php_service, token, item, expected=0)
    assert stale.status_code == 409
    assert stale.json() == {"error": "conflict", "current_version": 1}


def test_updating_a_record_increments_its_version(php_service: PhpService):
    token = new_vault(php_service)
    item = record(CATEGORY)
    put(php_service, token, item)
    changed = dict(item, blob=b64(b"new ciphertext"))
    response = put(php_service, token, changed, expected=1)
    assert response.json()["record"]["version"] == 2
    assert response.json()["record"]["blob"] == changed["blob"]


def test_delete_with_stale_version_conflicts(php_service: PhpService):
    token = new_vault(php_service)
    root = add_root(php_service, token)
    response = send(
        php_service,
        "records.delete",
        {"id": str(root), "expected_version": 0},
        token=token,
    )
    assert response.status_code == 409
    assert response.json() == {"error": "conflict", "current_version": 1}


def test_unknown_record_is_not_found(php_service: PhpService):
    token = new_vault(php_service)
    unknown = str(uuid.uuid4())
    assert_error(
        send(php_service, "records.get", {"id": unknown}, token=token),
        404,
        "not_found",
    )
    assert_error(
        send(
            php_service,
            "records.delete",
            {"id": unknown, "expected_version": 0},
            token=token,
        ),
        404,
        "not_found",
    )


def test_blob_of_64_kib_is_accepted_and_one_byte_more_is_refused(
    php_service: PhpService,
):
    token = new_vault(php_service)
    category = add_root(php_service, token)
    accepted = record(CREDENTIAL, parent=category, blob=bytes(65536))
    assert put(php_service, token, accepted).status_code == 200
    too_big = record(CREDENTIAL, parent=category, blob=bytes(65537))
    assert_error(put(php_service, token, too_big), 413, "payload_too_large")


def test_records_are_listed_in_id_order_one_page_at_a_time(
    php_service: PhpService,
):
    token = new_vault(php_service)
    assert list_pages(php_service, token) == [[]]
    ids = [str(add_root(php_service, token)) for _ in range(3)]
    expected = sorted(ids)
    assert list_pages(php_service, token, limit=1) == [
        [expected[0]],
        [expected[1]],
        [expected[2]],
    ]
    assert list_pages(php_service, token, limit=2) == [
        expected[:2],
        expected[2:],
    ]
    assert list_pages(php_service, token) == [expected]


# Hierarchy


def test_credential_without_a_category_is_refused(php_service: PhpService):
    token = new_vault(php_service)
    response = put(php_service, token, record(CREDENTIAL))
    assert_error(response, 400, "hierarchy")


def test_credential_in_a_missing_category_is_refused(php_service: PhpService):
    token = new_vault(php_service)
    response = put(php_service, token, record(CREDENTIAL, parent=uuid.uuid4()))
    assert_error(response, 400, "hierarchy")


def test_credential_inside_a_credential_is_refused(php_service: PhpService):
    token = new_vault(php_service)
    root = add_root(php_service, token)
    inner = record(CREDENTIAL, parent=root)
    assert put(php_service, token, inner).status_code == 200
    response = put(php_service, token, record(CREDENTIAL, parent=inner["id"]))
    assert_error(response, 400, "hierarchy")


def test_category_inside_a_subcategory_is_refused(php_service: PhpService):
    token = new_vault(php_service)
    root = add_root(php_service, token)
    sub = record(CATEGORY, parent=root, depth=1)
    assert put(php_service, token, sub).status_code == 200
    deeper = record(CATEGORY, parent=sub["id"], depth=1)
    assert_error(put(php_service, token, deeper), 400, "hierarchy")


def test_category_cannot_contain_itself(php_service: PhpService):
    token = new_vault(php_service)
    item_id = uuid.uuid4()
    item = record(CATEGORY, record_id=item_id, parent=item_id, depth=1)
    assert_error(put(php_service, token, item), 400, "hierarchy")


@pytest.mark.parametrize(
    ("kind", "depth", "parent"),
    [
        (CATEGORY, 1, None),
        (CATEGORY, 0, "parent"),
        (CREDENTIAL, 1, "parent"),
    ],
)
def test_wrong_depth_is_refused(
    php_service: PhpService, kind: int, depth: int, parent: str | None
):
    token = new_vault(php_service)
    root = add_root(php_service, token)
    where = root if parent else None
    item = record(kind, parent=where, depth=depth)
    assert_error(put(php_service, token, item), 400, "hierarchy")


def test_record_cannot_change_type(php_service: PhpService):
    token = new_vault(php_service)
    root = add_root(php_service, token)
    credential = record(CREDENTIAL, parent=root)
    assert put(php_service, token, credential).status_code == 200
    as_category = record(CATEGORY, record_id=uuid.UUID(credential["id"]))
    response = put(php_service, token, as_category, expected=1)
    assert_error(response, 400, "hierarchy")


def test_category_with_subcategory_cannot_become_one(php_service: PhpService):
    token = new_vault(php_service)
    bank = add_root(php_service, token)
    shop = add_root(php_service, token)
    sub = record(CATEGORY, parent=bank, depth=1)
    assert put(php_service, token, sub).status_code == 200
    moved = record(CATEGORY, record_id=bank, parent=shop, depth=1)
    assert_error(put(php_service, token, moved, expected=1), 400, "hierarchy")


def test_category_with_credentials_cannot_be_deleted(php_service: PhpService):
    token = new_vault(php_service)
    root = add_root(php_service, token)
    credential = record(CREDENTIAL, parent=root)
    assert put(php_service, token, credential).status_code == 200
    delete_root = {"id": str(root), "expected_version": 1}
    response = send(php_service, "records.delete", delete_root, token=token)
    assert_error(response, 409, "category_not_empty")

    emptied = send(
        php_service,
        "records.delete",
        {"id": credential["id"], "expected_version": 1},
        token=token,
    )
    assert emptied.json() == {"ok": True}
    assert send(
        php_service, "records.delete", delete_root, token=token
    ).json() == {"ok": True}


def test_category_with_subcategory_cannot_be_deleted(php_service: PhpService):
    token = new_vault(php_service)
    root = add_root(php_service, token)
    sub = record(CATEGORY, parent=root, depth=1)
    assert put(php_service, token, sub).status_code == 200
    response = send(
        php_service,
        "records.delete",
        {"id": str(root), "expected_version": 1},
        token=token,
    )
    assert_error(response, 409, "category_not_empty")


# Isolation between vaults


def test_a_vault_never_sees_the_records_of_another(php_service: PhpService):
    first = new_vault(php_service)
    second = new_vault(php_service)
    first_root = add_root(php_service, first)
    second_root = add_root(php_service, second)

    listed = list_pages(php_service, first)
    assert listed == [[str(first_root)]]
    assert_error(
        send(
            php_service,
            "records.get",
            {"id": str(second_root)},
            token=first,
        ),
        404,
        "not_found",
    )
    assert_error(
        send(
            php_service,
            "records.delete",
            {"id": str(second_root), "expected_version": 1},
            token=first,
        ),
        404,
        "not_found",
    )
    assert list_pages(php_service, second) == [[str(second_root)]]


def test_same_record_id_in_two_vaults_is_stored_separately(
    php_service: PhpService,
):
    first = new_vault(php_service)
    second = new_vault(php_service)
    shared = uuid.uuid4()
    mine = record(CATEGORY, record_id=shared, blob=b"first vault")
    theirs = record(CATEGORY, record_id=shared, blob=b"second vault")
    assert put(php_service, first, mine).status_code == 200
    assert put(php_service, second, theirs).status_code == 200

    fetched = send(
        php_service, "records.get", {"id": str(shared)}, token=first
    )
    assert fetched.json()["record"]["blob"] == b64(b"first vault")


def test_header_is_per_vault(php_service: PhpService):
    first = new_vault(php_service)
    second = new_vault(php_service)
    send(
        php_service,
        "vault.header.put",
        {"header": b64(HEADER_BYTES), "expected_version": 0},
        token=first,
    )
    assert_error(
        send(php_service, "vault.header.get", token=second),
        404,
        "not_found",
    )


# Rate limits


def test_failed_tokens_are_limited_per_address(make_service):
    service = make_service(
        limits_entry=limits(auth=(3, 60)),
        extra_config=f"'client_ip_header' => '{FORWARDED_IP}'",
    )
    bad = {"X-Forwarded-For": "203.0.113.7"}
    good = {"X-Forwarded-For": "198.51.100.9"}
    token = new_vault(service, headers=good)
    for _ in range(3):
        assert_error(
            send(service, "records.list", token=new_token(), headers=bad),
            401,
            "unauthorized",
        )

    blocked = send(service, "records.list", token=new_token(), headers=bad)
    assert_error(blocked, 429, "rate_limited")
    wait = blocked.json()["retry_after"]
    assert 0 < wait <= 60
    assert blocked.headers["Retry-After"] == str(wait)

    # The blocked address is refused even with a valid token ...
    refused = send(service, "records.list", token=token, headers=bad)
    assert_error(refused, 429, "rate_limited")
    # ... while another address still reaches the vault.
    allowed = send(service, "records.list", token=token, headers=good)
    assert allowed.status_code == 200


def test_requests_per_vault_are_limited(make_service):
    service = make_service(limits_entry=limits(token=(2, 60)))
    first = new_vault(service)
    other = new_vault(service)
    assert send(service, "records.list", token=first).status_code == 200
    assert send(service, "records.list", token=first).status_code == 200
    blocked = send(service, "records.list", token=first)
    assert_error(blocked, 429, "rate_limited")
    assert int(blocked.headers["Retry-After"]) > 0
    assert send(service, "records.list", token=other).status_code == 200


# HTTPS requirement


def test_plain_http_is_refused_when_https_is_required(make_service):
    service = make_service(extra_config="'require_https' => true")
    response = send(service, "records.list", token=new_token())
    assert_error(response, 403, "https_required")
    spoofed = send(
        service,
        "records.list",
        token=new_token(),
        headers={"X-Forwarded-Proto": "https"},
    )
    assert_error(spoofed, 403, "https_required")


def test_forwarded_proto_is_believed_only_when_trusted(make_service):
    service = make_service(
        extra_config="'require_https' => true, 'trust_forwarded_proto' => true"
    )
    secure = {"X-Forwarded-Proto": "https"}
    token = new_vault(service, headers=secure)
    accepted = send(service, "records.list", token=token, headers=secure)
    assert accepted.status_code == 200
    assert "strict-transport-security" in accepted.headers

    plain = send(service, "records.list", token=token)
    assert_error(plain, 403, "https_required")
    downgraded = send(
        service,
        "records.list",
        token=token,
        headers={"X-Forwarded-Proto": "http"},
    )
    assert_error(downgraded, 403, "https_required")


# Invite command


def run_invite(
    service: PhpService, command: list[str], *args: str
) -> subprocess.CompletedProcess:
    """Run ``bin/invite.php`` against the configuration of the service."""
    env = {**os.environ, "MSP_CONFIG": str(service.config_path)}
    return subprocess.run(
        [*command, str(SERVER_ROOT / "bin" / "invite.php"), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )


def test_invite_command_creates_a_code_that_vault_create_accepts(
    make_service, command: list[str]
):
    service = make_service()
    result = run_invite(service, command, "--days=2")
    assert result.returncode == 0, result.stderr
    code = result.stdout.strip()
    assert len(code) == 32

    token = new_token()
    body = {"invite": code, "token_hash": token_hash(token)}
    assert send(service, "vault.create", body).status_code == 200
    assert_error(send(service, "vault.create", body), 401, "invalid_invite")


def test_invite_code_is_stored_only_as_a_hash(
    make_service, command: list[str]
):
    service = make_service()
    result = run_invite(service, command)
    assert result.returncode == 0, result.stderr
    code = result.stdout.strip()

    assert code.encode("utf-8") not in service.db_path.read_bytes()
    connection = sqlite3.connect(service.db_path)
    try:
        hashes = {
            row[0]
            for row in connection.execute("SELECT code_hash FROM invites")
        }
    finally:
        connection.close()
    assert hashlib.sha256(code.encode("utf-8")).hexdigest() in hashes


@pytest.mark.parametrize(
    "argument",
    ["--days=0", "--days=-1", "--days=abc", "--days=1000", "--weeks=2"],
)
def test_invite_command_rejects_invalid_days(
    make_service, command: list[str], argument: str
):
    service = make_service()
    result = run_invite(service, command, argument)
    assert result.returncode == 2
    assert result.stdout == ""
    assert "Usage" in result.stderr
