"""HTTP tests of the web service for saved reports (record type 4).

Reports are records without a parent, like categories at the root, but the
service accepts them with the size of an attachment. The service started by
``tests/php_service.py`` is used; the tests are skipped without PHP.
"""

import base64
import json
import uuid

import httpx

from my_secure_passwords.models.remote_repository import new_token, token_hash
from php_service import PhpService

CATEGORY = 1
CREDENTIAL = 2
REPORT = 4
BLOB = b"opaque report"
ATTACHMENT_LIMIT = 4292608


def _post(
    service: PhpService,
    action: str,
    body: dict | None = None,
    token: str | None = None,
) -> httpx.Response:
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["X-MSP-Token"] = token
    return httpx.post(
        f"{service.url}/api/v1/{action}",
        content=json.dumps({} if body is None else body),
        headers=headers,
        timeout=30,
    )


def _new_vault(service: PhpService) -> str:
    token = new_token()
    response = _post(
        service,
        "vault.create",
        {"invite": service.invite(), "token_hash": token_hash(token)},
    )
    assert response.status_code == 200, response.text
    return token


def _record(
    kind: int,
    parent: uuid.UUID | None = None,
    blob: bytes = BLOB,
    depth: int = 0,
    record_id: uuid.UUID | None = None,
) -> dict:
    return {
        "id": str(record_id or uuid.uuid4()),
        "type": kind,
        "parent_id": None if parent is None else str(parent),
        "depth": depth,
        "blob": base64.b64encode(blob).decode("ascii"),
    }


def _put(
    service: PhpService, token: str, record: dict, expected: int = 0
) -> httpx.Response:
    return _post(
        service,
        "records.put",
        {"record": record, "expected_version": expected},
        token,
    )


def _listed(service: PhpService, token: str, body: dict) -> list[dict]:
    response = _post(service, "records.list", body, token)
    assert response.status_code == 200, response.text
    return response.json()["items"]


def _vault_with_credential(service: PhpService) -> tuple[str, uuid.UUID]:
    """Return a token and the id of a credential in a new vault."""
    token = _new_vault(service)
    category = _record(CATEGORY)
    assert _put(service, token, category).status_code == 200
    credential = _record(CREDENTIAL, uuid.UUID(category["id"]))
    assert _put(service, token, credential).status_code == 200
    return token, uuid.UUID(credential["id"])


def test_report_without_parent_is_accepted(php_service: PhpService):
    token = _new_vault(php_service)
    report = _record(REPORT)

    response = _put(php_service, token, report)

    assert response.status_code == 200, response.text


def test_report_with_a_parent_is_refused(php_service: PhpService):
    token, credential = _vault_with_credential(php_service)

    response = _put(php_service, token, _record(REPORT, credential))

    assert response.status_code == 400, response.text
    assert response.json()["error"] == "hierarchy"


def test_report_with_depth_one_is_refused(php_service: PhpService):
    token = _new_vault(php_service)

    response = _put(php_service, token, _record(REPORT, depth=1))

    assert response.status_code == 400, response.text
    assert response.json()["error"] == "hierarchy"


def test_report_of_the_attachment_size_is_accepted(php_service: PhpService):
    token = _new_vault(php_service)
    accepted = _record(REPORT, blob=bytes(ATTACHMENT_LIMIT))

    assert _put(php_service, token, accepted).status_code == 200


def test_report_one_byte_over_the_attachment_size_is_refused(
    php_service: PhpService,
):
    token = _new_vault(php_service)
    too_big = _record(REPORT, blob=bytes(ATTACHMENT_LIMIT + 1))

    response = _put(php_service, token, too_big)

    assert response.status_code == 413, response.text
    assert response.json()["error"] == "payload_too_large"


def test_list_filters_by_report_type(php_service: PhpService):
    token, _credential = _vault_with_credential(php_service)
    report = _record(REPORT)
    assert _put(php_service, token, report).status_code == 200

    reports = _listed(php_service, token, {"types": [4]})
    assert [item["id"] for item in reports] == [report["id"]]
    assert all(item["type"] == REPORT for item in reports)


def test_list_without_report_type_leaves_reports_out(php_service: PhpService):
    token, _credential = _vault_with_credential(php_service)
    report = _record(REPORT)
    assert _put(php_service, token, report).status_code == 200

    listed = _listed(php_service, token, {"types": [1, 2, 3]})
    assert report["id"] not in {item["id"] for item in listed}
    everything = _listed(php_service, token, {"types": [1, 2, 3, 4]})
    assert report["id"] in {item["id"] for item in everything}


def test_unknown_type_in_a_list_is_refused(php_service: PhpService):
    token = _new_vault(php_service)

    response = _post(php_service, "records.list", {"types": [5]}, token)

    assert response.status_code == 400, response.text
    assert response.json()["error"] == "bad_request"
