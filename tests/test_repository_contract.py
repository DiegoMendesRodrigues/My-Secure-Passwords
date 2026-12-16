"""Contract tests for ``VaultRepository`` implementations.

The suite uses only the protocol and the ``repository`` fixture from
``conftest.py``, so the same tests can run against any storage.
"""

import uuid
from datetime import datetime

import pytest

from my_secure_passwords.core.errors import (
    CategoryNotEmptyError,
    ConflictError,
    HierarchyError,
    NotFoundError,
)
from my_secure_passwords.core.repository import VaultRepository
from my_secure_passwords.core.vault_format import RecordType, VaultHeader
from my_secure_passwords.models.entities import EncryptedRecord

BLOB = b"opaque ciphertext"


def category(
    parent_id: uuid.UUID | None = None,
    *,
    record_id: uuid.UUID | None = None,
    depth: int | None = None,
) -> EncryptedRecord:
    """Return a category record; the depth defaults to its real level."""
    if depth is None:
        depth = 0 if parent_id is None else 1
    return EncryptedRecord(
        id=uuid.uuid4() if record_id is None else record_id,
        type=RecordType.CATEGORY,
        parent_id=parent_id,
        depth=depth,
        blob=BLOB,
    )


def credential(
    parent_id: uuid.UUID | None,
    *,
    record_id: uuid.UUID | None = None,
    depth: int = 0,
) -> EncryptedRecord:
    """Return a credential record inside the given parent."""
    return EncryptedRecord(
        id=uuid.uuid4() if record_id is None else record_id,
        type=RecordType.CREDENTIAL,
        parent_id=parent_id,
        depth=depth,
        blob=BLOB,
    )


def snapshot(repository: VaultRepository) -> list[tuple]:
    """Return every stored field, to compare before and after a refusal."""
    return sorted(
        (
            record.id,
            record.type,
            record.parent_id,
            record.depth,
            record.version,
            record.blob,
        )
        for record in repository.list_records()
    )


@pytest.fixture
def root_category(repository: VaultRepository) -> EncryptedRecord:
    """Store a root category and return it as stored."""
    return repository.upsert(category(), 0)


# Header


def test_missing_header_raises_not_found(repository: VaultRepository):
    with pytest.raises(NotFoundError):
        repository.get_header()


def test_put_header_stores_it_at_version_one(
    repository: VaultRepository, header: VaultHeader
):
    assert repository.put_header(header, 0) == 1
    assert repository.get_header() == (header, 1)


def test_put_header_increments_the_version(
    repository: VaultRepository,
    header: VaultHeader,
    other_header: VaultHeader,
):
    repository.put_header(header, 0)
    assert repository.put_header(other_header, 1) == 2
    assert repository.get_header() == (other_header, 2)


def test_put_header_with_stale_version_conflicts(
    repository: VaultRepository,
    header: VaultHeader,
    other_header: VaultHeader,
):
    repository.put_header(header, 0)
    with pytest.raises(ConflictError):
        repository.put_header(other_header, 0)
    assert repository.get_header() == (header, 1)


def test_first_header_must_expect_version_zero(
    repository: VaultRepository, header: VaultHeader
):
    with pytest.raises(ConflictError):
        repository.put_header(header, 1)
    with pytest.raises(NotFoundError):
        repository.get_header()


# Records: versions and lookup


def test_get_missing_record_raises_not_found(repository: VaultRepository):
    with pytest.raises(NotFoundError):
        repository.get(uuid.uuid4())


def test_upsert_new_record_starts_at_version_one(
    repository: VaultRepository,
):
    stored = repository.upsert(category(), 0)
    assert stored.version == 1
    assert isinstance(stored.updated_at, datetime)
    assert repository.get(stored.id) == stored


def test_upsert_existing_record_increments_the_version(
    repository: VaultRepository, root_category: EncryptedRecord
):
    changed = EncryptedRecord(
        id=root_category.id,
        type=RecordType.CATEGORY,
        parent_id=None,
        depth=0,
        blob=b"changed",
    )
    updated = repository.upsert(changed, root_category.version)
    assert updated.version == 2
    assert repository.get(root_category.id).blob == b"changed"


def test_upsert_with_stale_version_conflicts(
    repository: VaultRepository, root_category: EncryptedRecord
):
    repository.upsert(root_category, root_category.version)
    with pytest.raises(ConflictError):
        repository.upsert(root_category, root_category.version)


def test_upsert_of_new_record_requires_expected_version_zero(
    repository: VaultRepository,
):
    with pytest.raises(ConflictError):
        repository.upsert(category(), 1)


def test_list_records_yields_every_record(
    repository: VaultRepository, root_category: EncryptedRecord
):
    sub = repository.upsert(category(root_category.id), 0)
    cred = repository.upsert(credential(root_category.id), 0)
    listed = {record.id for record in repository.list_records()}
    assert listed == {root_category.id, sub.id, cred.id}


def test_delete_missing_record_raises_not_found(repository: VaultRepository):
    with pytest.raises(NotFoundError):
        repository.delete(uuid.uuid4(), 1)


def test_delete_with_stale_version_conflicts(
    repository: VaultRepository, root_category: EncryptedRecord
):
    with pytest.raises(ConflictError):
        repository.delete(root_category.id, root_category.version + 1)
    assert repository.get(root_category.id) == root_category


def test_delete_removes_the_record(
    repository: VaultRepository, root_category: EncryptedRecord
):
    repository.delete(root_category.id, root_category.version)
    with pytest.raises(NotFoundError):
        repository.get(root_category.id)


# Hierarchy


def test_root_category_is_accepted(repository: VaultRepository):
    stored = repository.upsert(category(), 0)
    assert stored.depth == 0


def test_subcategory_is_accepted_at_depth_one(
    repository: VaultRepository, root_category: EncryptedRecord
):
    stored = repository.upsert(category(root_category.id), 0)
    assert stored.depth == 1


def test_category_depth_must_match_its_level(
    repository: VaultRepository, root_category: EncryptedRecord
):
    with pytest.raises(HierarchyError):
        repository.upsert(category(depth=1), 0)
    with pytest.raises(HierarchyError):
        repository.upsert(category(root_category.id, depth=0), 0)


def test_credential_needs_a_category(repository: VaultRepository):
    with pytest.raises(HierarchyError):
        repository.upsert(credential(None), 0)


def test_credential_depth_is_always_zero(
    repository: VaultRepository, root_category: EncryptedRecord
):
    with pytest.raises(HierarchyError):
        repository.upsert(credential(root_category.id, depth=1), 0)


def test_parent_must_exist(repository: VaultRepository):
    with pytest.raises(HierarchyError):
        repository.upsert(credential(uuid.uuid4()), 0)
    with pytest.raises(HierarchyError):
        repository.upsert(category(uuid.uuid4()), 0)


def test_parent_must_be_a_category(
    repository: VaultRepository, root_category: EncryptedRecord
):
    cred = repository.upsert(credential(root_category.id), 0)
    with pytest.raises(HierarchyError):
        repository.upsert(credential(cred.id), 0)
    with pytest.raises(HierarchyError):
        repository.upsert(category(cred.id), 0)


def test_categories_have_at_most_two_levels(
    repository: VaultRepository, root_category: EncryptedRecord
):
    sub = repository.upsert(category(root_category.id), 0)
    with pytest.raises(HierarchyError):
        repository.upsert(category(sub.id), 0)


def test_category_cannot_contain_itself(repository: VaultRepository):
    record_id = uuid.uuid4()
    with pytest.raises(HierarchyError):
        repository.upsert(category(record_id, record_id=record_id), 0)


def test_category_with_subcategory_cannot_become_one(
    repository: VaultRepository, root_category: EncryptedRecord
):
    other = repository.upsert(category(), 0)
    repository.upsert(category(root_category.id), 0)
    with pytest.raises(HierarchyError):
        repository.upsert(
            category(other.id, record_id=root_category.id),
            root_category.version,
        )


def test_record_type_cannot_change(
    repository: VaultRepository, root_category: EncryptedRecord
):
    cred = repository.upsert(credential(root_category.id), 0)
    with pytest.raises(HierarchyError):
        repository.upsert(category(record_id=cred.id), cred.version)
    with pytest.raises(HierarchyError):
        repository.upsert(
            credential(root_category.id, record_id=root_category.id),
            root_category.version,
        )


def test_category_with_subcategory_cannot_be_deleted(
    repository: VaultRepository, root_category: EncryptedRecord
):
    repository.upsert(category(root_category.id), 0)
    with pytest.raises(CategoryNotEmptyError):
        repository.delete(root_category.id, root_category.version)
    assert repository.get(root_category.id) == root_category


def test_category_with_credential_cannot_be_deleted(
    repository: VaultRepository, root_category: EncryptedRecord
):
    repository.upsert(credential(root_category.id), 0)
    with pytest.raises(CategoryNotEmptyError):
        repository.delete(root_category.id, root_category.version)
    assert repository.get(root_category.id) == root_category


def test_category_can_be_deleted_once_empty(
    repository: VaultRepository, root_category: EncryptedRecord
):
    child = repository.upsert(credential(root_category.id), 0)
    repository.delete(child.id, child.version)
    repository.delete(root_category.id, root_category.version)
    with pytest.raises(NotFoundError):
        repository.get(root_category.id)


# Refused writes


def test_refused_writes_change_nothing(
    repository: VaultRepository, root_category: EncryptedRecord
):
    child = repository.upsert(credential(root_category.id), 0)
    before = snapshot(repository)

    with pytest.raises(HierarchyError):
        repository.upsert(credential(None), 0)
    with pytest.raises(ConflictError):
        repository.upsert(category(record_id=root_category.id), 0)
    with pytest.raises(HierarchyError):
        repository.upsert(
            EncryptedRecord(
                id=root_category.id,
                type=RecordType.CREDENTIAL,
                parent_id=None,
                depth=0,
                blob=BLOB,
            ),
            root_category.version,
        )
    with pytest.raises(HierarchyError):
        repository.upsert(credential(root_category.id, depth=1), 0)
    with pytest.raises(CategoryNotEmptyError):
        repository.delete(root_category.id, root_category.version)
    with pytest.raises(ConflictError):
        repository.delete(child.id, child.version + 5)

    assert snapshot(repository) == before
