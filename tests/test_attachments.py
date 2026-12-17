"""Tests of the files attached to credentials, in the core and in storage.

Most tests run on every storage from the ``repository`` fixture: the local
file and the web service. The protocol tests at the end send plain HTTP
requests to the real PHP service, with no Python client in the middle.
Tampering goes through the repository interface, as a malicious storage
would, so no test edits the database by hand.
"""

import base64
import dataclasses
import json
import uuid
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest

from my_secure_passwords.core.errors import (
    CategoryNotEmptyError,
    HierarchyError,
    IntegrityError,
    ValidationError,
)
from my_secure_passwords.core.migration import copy_vault
from my_secure_passwords.core.repository import VaultRepository
from my_secure_passwords.core.vault_format import (
    MAX_ATTACHMENT_BYTES,
    MAX_ATTACHMENTS,
    KdfParams,
    RecordType,
)
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models.entities import EncryptedRecord
from my_secure_passwords.models.remote_repository import (
    new_token,
    token_hash,
)
from my_secure_passwords.models.sqlite_repository import SqliteRepository
from php_service import PhpService, php_command

PASSWORD = "correct horse battery staple"
CATEGORY = RecordType.CATEGORY
CREDENTIAL = RecordType.CREDENTIAL
ATTACHMENT = RecordType.ATTACHMENT
TEXT = b"hello attachment"


@pytest.fixture
def vault(repository: VaultRepository, kdf: KdfParams) -> VaultService:
    """Return a new unlocked vault on every storage."""
    return VaultService.create(repository, PASSWORD, kdf)


@pytest.fixture
def bank(vault: VaultService):
    """Return a category that holds the test credentials."""
    return vault.add_category("Bank", "bank")


@pytest.fixture
def mail(vault: VaultService, bank):
    """Return a credential that can carry attachments."""
    return vault.add_credential(bank.id, "Mail", "key-round", password="pw")


@pytest.fixture
def other(vault: VaultService, bank):
    """Return a second credential, to move attachments between."""
    return vault.add_credential(bank.id, "Shop", "key-round")


def _names(items) -> list[str]:
    return [item.name for item in items]


# Core: adding, reading and limits


def test_added_file_is_listed_with_its_content(vault, mail):
    attachment = vault.add_attachment(mail.id, "contract.pdf", TEXT)
    assert attachment.name == "contract.pdf"
    assert attachment.credential_id == mail.id
    assert attachment.size == len(TEXT)
    listed = vault.attachments(mail.id)
    assert [(item.name, item.data) for item in listed] == [
        ("contract.pdf", TEXT)
    ]


def test_attachments_are_listed_by_name_ignoring_case_and_accents(vault, mail):
    for name in ("banana.txt", "apple.txt", "Ébano.txt"):
        vault.add_attachment(mail.id, name, TEXT)
    assert _names(vault.attachments(mail.id)) == [
        "apple.txt",
        "banana.txt",
        "Ébano.txt",
    ]


def test_name_is_stored_without_surrounding_spaces(vault, mail):
    attachment = vault.add_attachment(mail.id, "  notes.txt  ", TEXT)
    assert attachment.name == "notes.txt"
    assert _names(vault.attachments(mail.id)) == ["notes.txt"]


def test_accented_name_is_kept(vault, mail):
    vault.add_attachment(mail.id, "relatório final.pdf", TEXT)
    assert _names(vault.attachments(mail.id)) == ["relatório final.pdf"]


@pytest.mark.parametrize(
    "name", ["", "   ", "dir/file.txt", "dir\\file.txt", "file\0.txt"]
)
def test_invalid_name_is_refused(vault, mail, name):
    with pytest.raises(ValidationError):
        vault.add_attachment(mail.id, name, TEXT)
    assert vault.attachments(mail.id) == []


def test_empty_file_is_refused(vault, mail):
    with pytest.raises(ValidationError):
        vault.add_attachment(mail.id, "empty.txt", b"")
    assert vault.attachments(mail.id) == []


def test_file_of_exactly_three_mib_is_accepted(vault, mail):
    data = bytes(MAX_ATTACHMENT_BYTES)
    attachment = vault.add_attachment(mail.id, "big.bin", data)
    assert attachment.size == MAX_ATTACHMENT_BYTES
    assert vault.attachments(mail.id)[0].data == data


def test_file_one_byte_over_three_mib_is_refused(vault, mail):
    with pytest.raises(ValidationError):
        vault.add_attachment(
            mail.id, "too-big.bin", bytes(MAX_ATTACHMENT_BYTES + 1)
        )
    assert vault.attachments(mail.id) == []


def test_three_attachments_of_three_mib_are_accepted(vault, mail):
    data = bytes(MAX_ATTACHMENT_BYTES)
    for index in range(MAX_ATTACHMENTS):
        vault.add_attachment(mail.id, f"part-{index}.bin", data)
    assert len(vault.attachments(mail.id)) == MAX_ATTACHMENTS


def test_fourth_attachment_is_refused(vault, mail):
    for index in range(MAX_ATTACHMENTS):
        vault.add_attachment(mail.id, f"file-{index}.txt", TEXT)
    with pytest.raises(ValidationError):
        vault.add_attachment(mail.id, "one-too-many.txt", TEXT)
    assert len(vault.attachments(mail.id)) == MAX_ATTACHMENTS


def test_deleting_an_attachment_frees_a_slot(vault, mail):
    added = [
        vault.add_attachment(mail.id, f"file-{index}.txt", TEXT)
        for index in range(MAX_ATTACHMENTS)
    ]
    vault.delete_attachment(added[0])
    vault.add_attachment(mail.id, "replacement.txt", TEXT)
    assert len(vault.attachments(mail.id)) == MAX_ATTACHMENTS


def test_attachment_repr_leaves_out_the_content(vault, mail):
    attachment = vault.add_attachment(mail.id, "secret.txt", b"very-secret")
    text = repr(attachment)
    assert "very-secret" not in text
    assert base64.b64encode(b"very-secret").decode() not in text
    assert "secret.txt" in text


# Core: the credential's life cycle


def test_deleting_a_credential_deletes_its_attachments(
    vault, mail, repository
):
    vault.add_attachment(mail.id, "a.txt", TEXT)
    vault.add_attachment(mail.id, "b.txt", TEXT)
    vault.delete_credential(mail)
    assert vault.attachments(mail.id) == []
    assert list(repository.list_records(types=(ATTACHMENT,))) == []


def test_trashed_credential_keeps_its_attachments_until_restored(vault, mail):
    vault.add_attachment(mail.id, "a.txt", TEXT)
    trashed = vault.trash_credential(mail)
    assert _names(vault.attachments(mail.id)) == ["a.txt"]
    restored = vault.restore_credential(trashed)
    assert restored.deleted_at == ""
    assert [(item.name, item.data) for item in vault.attachments(mail.id)] == [
        ("a.txt", TEXT)
    ]


def test_duplicate_credential_copies_its_attachments(vault, mail):
    vault.add_attachment(mail.id, "a.txt", TEXT)
    vault.add_attachment(mail.id, "b.txt", b"second")
    copy = vault.duplicate_credential(mail)
    assert copy.id != mail.id
    copied = [(item.name, item.data) for item in vault.attachments(copy.id)]
    assert copied == [("a.txt", TEXT), ("b.txt", b"second")]
    assert _names(vault.attachments(mail.id)) == ["a.txt", "b.txt"]


def test_moving_a_credential_keeps_its_attachments_readable(vault, mail, bank):
    vault.add_attachment(mail.id, "a.txt", TEXT)
    moved_to = vault.add_category("Email", "mail")
    vault.save_credential(dataclasses.replace(mail, category_id=moved_to.id))
    attachments = vault.attachments(mail.id)
    assert [(item.name, item.data) for item in attachments] == [
        ("a.txt", TEXT)
    ]


def test_empty_trash_deletes_trashed_credentials_with_attachments(
    vault, mail, repository
):
    vault.add_attachment(mail.id, "a.txt", TEXT)
    vault.trash_credential(mail)
    assert vault.empty_trash() == 1
    assert list(repository.list_records(types=(ATTACHMENT,))) == []


def test_purging_a_category_deletes_attachments_inside(
    vault, bank, mail, repository
):
    vault.add_attachment(mail.id, "a.txt", TEXT)
    vault.trash_credential(mail)
    trashed = vault.trash_category(bank)
    vault.purge_category(trashed)
    assert list(repository.list_records(types=(ATTACHMENT,))) == []


def test_check_integrity_counts_attachments(vault, mail):
    vault.add_attachment(mail.id, "a.txt", TEXT)
    vault.add_attachment(mail.id, "b.txt", TEXT)
    # One category, one credential and two attachments.
    assert vault.check_integrity() == 4


def test_backup_restores_attachments(vault, mail, tmp_path: Path):
    vault.add_attachment(mail.id, "a.txt", TEXT)
    data = vault.backup()
    target = SqliteRepository.create(tmp_path / "restored.db")
    try:
        restored = VaultService.restore_backup(target, data, PASSWORD)
        assert [
            (item.name, item.data) for item in restored.attachments(mail.id)
        ] == [("a.txt", TEXT)]
    finally:
        target.close()


def test_copy_of_a_vault_carries_its_attachments(
    vault, mail, repository, tmp_path: Path
):
    vault.add_attachment(mail.id, "a.txt", TEXT)
    vault.add_attachment(mail.id, "b.txt", b"second")
    target = SqliteRepository.create(tmp_path / "copy.db")
    try:
        # Two categories and credentials, then the attachments.
        assert copy_vault(repository, target) == 4
        copied = VaultService.unlock(target, PASSWORD)
        assert [
            (item.name, item.data) for item in copied.attachments(mail.id)
        ] == [("a.txt", TEXT), ("b.txt", b"second")]
    finally:
        target.close()


# Core: integrity


def test_modified_attachment_is_reported(vault, mail, repository):
    attachment = vault.add_attachment(mail.id, "a.txt", TEXT)
    stored = repository.get(attachment.id)
    repository.upsert(
        EncryptedRecord(
            attachment.id,
            ATTACHMENT,
            mail.id,
            0,
            bytes(len(stored.blob)),
        ),
        stored.version,
    )
    with pytest.raises(IntegrityError):
        vault.attachments(mail.id)
    with pytest.raises(IntegrityError):
        vault.check_integrity()


def test_attachment_moved_to_another_credential_is_reported(
    vault, mail, other, repository
):
    attachment = vault.add_attachment(mail.id, "a.txt", TEXT)
    stored = repository.get(attachment.id)
    repository.upsert(
        EncryptedRecord(attachment.id, ATTACHMENT, other.id, 0, stored.blob),
        stored.version,
    )
    assert vault.attachments(mail.id) == []
    with pytest.raises(IntegrityError):
        vault.attachments(other.id)


def test_attachment_cannot_change_into_a_credential(vault, mail, repository):
    attachment = vault.add_attachment(mail.id, "a.txt", TEXT)
    stored = repository.get(attachment.id)
    with pytest.raises(HierarchyError):
        repository.upsert(
            EncryptedRecord(
                attachment.id, CREDENTIAL, mail.id, 0, stored.blob
            ),
            stored.version,
        )


# Core: the lists that the interface shows do not read attachments


def test_listing_categories_and_credentials_never_reads_attachments(
    vault, bank, mail, repository, monkeypatch
):
    vault.add_attachment(mail.id, "a.txt", TEXT)
    requested = []
    original = repository.list_records

    def spy(types=None, parent_id=None):
        requested.append(None if types is None else set(types))
        return original(types=types, parent_id=parent_id)

    monkeypatch.setattr(repository, "list_records", spy)
    vault.categories()
    vault.credentials(bank.id)
    vault.has_children(bank.id)
    assert requested
    for kinds in requested:
        assert kinds is not None
        assert ATTACHMENT not in kinds


# Storage contract: filters, hierarchy and limits


def test_list_records_filters_by_type_and_parent(
    vault, bank, mail, other, repository
):
    vault.add_attachment(mail.id, "a.txt", TEXT)
    vault.add_attachment(mail.id, "b.txt", TEXT)
    vault.add_attachment(other.id, "c.txt", TEXT)

    def ids(**kwargs) -> set[uuid.UUID]:
        return {record.id for record in repository.list_records(**kwargs)}

    attachments = ids(types=(ATTACHMENT,))
    assert len(attachments) == 3
    under_mail = ids(types=(ATTACHMENT,), parent_id=mail.id)
    assert len(under_mail) == 2
    assert under_mail < attachments
    assert ids(types=(CATEGORY,), parent_id=mail.id) == set()
    credentials = ids(types=(CREDENTIAL,), parent_id=bank.id)
    assert credentials == {mail.id, other.id}


@pytest.mark.parametrize("parent", ["category", "missing", "none"])
def test_attachment_needs_an_existing_credential(repository, bank, parent):
    parent_id = {
        "category": bank.id,
        "missing": uuid.uuid4(),
        "none": None,
    }[parent]
    record = EncryptedRecord(uuid.uuid4(), ATTACHMENT, parent_id, 0, TEXT)
    with pytest.raises(HierarchyError):
        repository.upsert(record, 0)


def test_attachment_depth_must_be_zero(repository, mail):
    record = EncryptedRecord(uuid.uuid4(), ATTACHMENT, mail.id, 1, TEXT)
    with pytest.raises(HierarchyError):
        repository.upsert(record, 0)


def test_storage_refuses_a_fourth_attachment(vault, mail, repository):
    for index in range(MAX_ATTACHMENTS):
        vault.add_attachment(mail.id, f"file-{index}.txt", TEXT)
    record = EncryptedRecord(uuid.uuid4(), ATTACHMENT, mail.id, 0, TEXT)
    with pytest.raises(HierarchyError):
        repository.upsert(record, 0)


def test_credential_with_attachments_cannot_be_deleted(
    vault, mail, repository
):
    vault.add_attachment(mail.id, "a.txt", TEXT)
    with pytest.raises(CategoryNotEmptyError):
        repository.delete(mail.id, repository.get(mail.id).version)


# Web service: the real PHP service, over plain HTTP


@pytest.fixture(scope="module")
def command() -> list[str]:
    """Return the PHP command with SQLite, or skip the module."""
    found = php_command()
    if found is None:
        pytest.skip("PHP with pdo_sqlite is not available")
    return found


@pytest.fixture(scope="module")
def old_limit_service(command, tmp_path_factory) -> Iterator[PhpService]:
    """A service still configured with the old, smaller body limit."""
    service = PhpService(
        command,
        tmp_path_factory.mktemp("old_limit"),
        extra_config="'max_body_bytes' => 196608",
    )
    yield service
    service.stop()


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
    blob: bytes = TEXT,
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


def test_attachment_of_the_server_limit_is_accepted(php_service: PhpService):
    token, credential = _vault_with_credential(php_service)
    limit = 4292608
    accepted = _record(ATTACHMENT, credential, blob=bytes(limit))
    assert _put(php_service, token, accepted).status_code == 200
    too_big = _record(ATTACHMENT, credential, blob=bytes(limit + 1))
    response = _put(php_service, token, too_big)
    assert response.status_code == 413, response.text
    assert response.json()["error"] == "payload_too_large"


@pytest.mark.parametrize("kind", [CATEGORY, CREDENTIAL])
def test_other_records_keep_the_small_limit(php_service, kind):
    token, credential = _vault_with_credential(php_service)
    parent = None if kind == CATEGORY else credential
    too_big = _record(kind, parent, blob=bytes(65537))
    response = _put(php_service, token, too_big)
    assert response.status_code == 413, response.text
    assert response.json()["error"] == "payload_too_large"


def test_three_mib_attachment_passes_the_old_body_limit(
    old_limit_service: PhpService,
):
    token, credential = _vault_with_credential(old_limit_service)
    attachment = _record(
        ATTACHMENT, credential, blob=bytes(MAX_ATTACHMENT_BYTES)
    )
    response = _put(old_limit_service, token, attachment)
    assert response.status_code == 200, response.text


def test_fourth_attachment_over_the_protocol_is_refused(php_service):
    token, credential = _vault_with_credential(php_service)
    for _ in range(MAX_ATTACHMENTS):
        response = _put(php_service, token, _record(ATTACHMENT, credential))
        assert response.status_code == 200, response.text
    response = _put(php_service, token, _record(ATTACHMENT, credential))
    assert response.status_code == 400, response.text
    assert response.json()["error"] == "hierarchy"


def test_list_filters_by_types(php_service: PhpService):
    token, credential = _vault_with_credential(php_service)
    attachment = _record(ATTACHMENT, credential)
    assert _put(php_service, token, attachment).status_code == 200
    everything = {
        item["id"]
        for item in _listed(php_service, token, {"types": [1, 2, 3]})
    }
    assert len(everything) == 3
    attachments = _listed(php_service, token, {"types": [3]})
    assert [item["id"] for item in attachments] == [attachment["id"]]
    assert all(item["type"] == ATTACHMENT for item in attachments)
    kinds = _listed(php_service, token, {"types": [1, 2]})
    assert {item["type"] for item in kinds} == {CATEGORY, CREDENTIAL}


def test_list_filters_by_parent(php_service: PhpService):
    token, credential = _vault_with_credential(php_service)
    attachment = _record(ATTACHMENT, credential)
    assert _put(php_service, token, attachment).status_code == 200
    children = _listed(
        php_service,
        token,
        {"types": [3], "parent_id": str(credential)},
    )
    assert [item["id"] for item in children] == [attachment["id"]]
    none = _listed(
        php_service,
        token,
        {"types": [3], "parent_id": str(uuid.uuid4())},
    )
    assert none == []


@pytest.mark.parametrize(
    "types",
    [[], [5], [0], ["3"], "3", [1, 2, 3, 4, 1]],
)
def test_list_refuses_invalid_types(php_service: PhpService, types):
    token = _new_vault(php_service)
    response = _post(php_service, "records.list", {"types": types}, token)
    assert response.status_code == 400, response.text
    assert response.json()["error"] == "bad_request"


@pytest.mark.parametrize("parent", ["not-a-uuid", 5])
def test_list_refuses_invalid_parent(php_service: PhpService, parent):
    token = _new_vault(php_service)
    response = _post(php_service, "records.list", {"parent_id": parent}, token)
    assert response.status_code == 400, response.text
    assert response.json()["error"] == "bad_request"
