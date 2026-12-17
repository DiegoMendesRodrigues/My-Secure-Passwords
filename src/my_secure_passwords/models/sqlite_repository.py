"""Vault stored in a local SQLite file."""

import uuid
from collections.abc import Collection, Iterator
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import (
    Column,
    ForeignKey,
    Integer,
    LargeBinary,
    MetaData,
    String,
    Table,
    create_engine,
    delete,
    event,
    func,
    insert,
    select,
    update,
)
from sqlalchemy.engine import Connection, Row
from sqlalchemy.exc import DatabaseError

from my_secure_passwords.core.errors import (
    AlreadyExistsError,
    CategoryNotEmptyError,
    ConflictError,
    HierarchyError,
    NotFoundError,
    VaultFormatError,
)
from my_secure_passwords.core.vault_format import (
    MAX_ATTACHMENTS,
    RecordType,
    VaultHeader,
)
from my_secure_passwords.models.entities import EncryptedRecord

# Stored in PRAGMA application_id and user_version to recognize vault files.
APPLICATION_ID = 0x4D535056
SCHEMA_VERSION = 1

_metadata = MetaData()

_header = Table(
    "vault_meta",
    _metadata,
    Column("id", Integer, primary_key=True),
    Column("header", LargeBinary, nullable=False),
    Column("version", Integer, nullable=False),
)

_records = Table(
    "records",
    _metadata,
    Column("id", LargeBinary(16), primary_key=True),
    Column("type", Integer, nullable=False),
    Column("parent_id", LargeBinary(16), ForeignKey("records.id"), index=True),
    Column("depth", Integer, nullable=False),
    Column("version", Integer, nullable=False),
    Column("updated_at", String, nullable=False),
    Column("blob", LargeBinary, nullable=False),
)


def _to_record(row: Row) -> EncryptedRecord:
    """Convert a database row."""
    try:
        return EncryptedRecord(
            id=uuid.UUID(bytes=row.id),
            type=RecordType(row.type),
            parent_id=(
                None
                if row.parent_id is None
                else uuid.UUID(bytes=row.parent_id)
            ),
            depth=row.depth,
            version=row.version,
            updated_at=datetime.fromisoformat(row.updated_at),
            blob=row.blob,
        )
    except (TypeError, ValueError):
        raise VaultFormatError("the vault file has a damaged record") from None


class SqliteRepository:
    """``VaultRepository`` backed by one SQLite file.

    Use :meth:`create` or :meth:`open` instead of the constructor.
    """

    def __init__(self, path: Path) -> None:
        """Prepare the engine without touching the file."""
        self.path = Path(path)
        self._engine = create_engine(f"sqlite:///{self.path.as_posix()}")

        @event.listens_for(self._engine, "connect")
        def _configure(dbapi_connection, _record):
            # Let SQLAlchemy control transactions (see the "begin" hook).
            dbapi_connection.isolation_level = None
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys = ON")
            # Overwrite deleted content instead of leaving it in the file.
            cursor.execute("PRAGMA secure_delete = ON")
            cursor.close()

        @event.listens_for(self._engine, "begin")
        def _begin(connection):
            # Take the write lock first, so that the checks made before a
            # write stay true when another instance uses the same file.
            connection.exec_driver_sql("BEGIN IMMEDIATE")

    @classmethod
    def create(cls, path: Path) -> "SqliteRepository":
        """Create an empty vault file.

        Raises:
            AlreadyExistsError: The file already exists.
        """
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            path.touch(mode=0o600, exist_ok=False)
        except FileExistsError:
            raise AlreadyExistsError(f"{path} already exists") from None
        repository = cls(path)
        with repository._engine.begin() as connection:
            _metadata.create_all(connection)
            connection.exec_driver_sql(
                f"PRAGMA application_id = {APPLICATION_ID}"
            )
            connection.exec_driver_sql(
                f"PRAGMA user_version = {SCHEMA_VERSION}"
            )
        return repository

    @classmethod
    def open(cls, path: Path) -> "SqliteRepository":
        """Open an existing vault file.

        Raises:
            NotFoundError: The file does not exist.
            VaultFormatError: The file is not a supported vault.
        """
        path = Path(path)
        if not path.is_file():
            raise NotFoundError(f"{path} does not exist")
        repository = cls(path)
        try:
            with repository._engine.connect() as connection:
                application_id = connection.exec_driver_sql(
                    "PRAGMA application_id"
                ).scalar()
                version = connection.exec_driver_sql(
                    "PRAGMA user_version"
                ).scalar()
        except DatabaseError:
            repository.close()
            raise VaultFormatError(f"{path} is not a vault file") from None
        if application_id != APPLICATION_ID or version != SCHEMA_VERSION:
            repository.close()
            raise VaultFormatError(f"{path} is not a supported vault file")
        return repository

    def get_header(self) -> tuple[VaultHeader, int]:
        """Return the header and its version."""
        with self._engine.connect() as connection:
            row = connection.execute(select(_header)).first()
        if row is None:
            raise NotFoundError("the file holds no vault")
        return VaultHeader.from_bytes(row.header), row.version

    def put_header(self, header: VaultHeader, expected_version: int) -> int:
        """Store the header and return its new version."""
        with self._engine.begin() as connection:
            current = connection.execute(select(_header.c.version)).scalar()
            if (current or 0) != expected_version:
                raise ConflictError("the vault header changed")
            values = {
                "header": header.to_bytes(),
                "version": expected_version + 1,
            }
            if current is None:
                connection.execute(insert(_header).values(id=1, **values))
            else:
                connection.execute(update(_header).values(**values))
        return expected_version + 1

    def list_records(
        self,
        types: Collection[RecordType] | None = None,
        parent_id: uuid.UUID | None = None,
    ) -> Iterator[EncryptedRecord]:
        """Yield the records, all or only some kinds or children."""
        query = select(_records)
        if types is not None:
            query = query.where(
                _records.c.type.in_([int(kind) for kind in types])
            )
        if parent_id is not None:
            query = query.where(_records.c.parent_id == parent_id.bytes)
        with self._engine.connect() as connection:
            rows = connection.execute(query).all()
        for row in rows:
            yield _to_record(row)

    def get(self, record_id: uuid.UUID) -> EncryptedRecord:
        """Return one record."""
        with self._engine.connect() as connection:
            row = self._find(connection, record_id)
        if row is None:
            raise NotFoundError(f"record {record_id} does not exist")
        return _to_record(row)

    def upsert(
        self, record: EncryptedRecord, expected_version: int
    ) -> EncryptedRecord:
        """Create or replace a record."""
        with self._engine.begin() as connection:
            row = self._find(connection, record.id)
            if (row.version if row else 0) != expected_version:
                raise ConflictError(f"record {record.id} changed")
            if row is not None and row.type != record.type:
                raise HierarchyError("a record cannot change type")
            self._check_place(connection, record)
            values = {
                "type": int(record.type),
                "parent_id": (
                    None
                    if record.parent_id is None
                    else record.parent_id.bytes
                ),
                "depth": record.depth,
                "version": expected_version + 1,
                "updated_at": datetime.now(UTC).isoformat(),
                "blob": record.blob,
            }
            if row is None:
                connection.execute(
                    insert(_records).values(id=record.id.bytes, **values)
                )
            else:
                connection.execute(
                    update(_records)
                    .where(_records.c.id == record.id.bytes)
                    .values(**values)
                )
            return _to_record(self._find(connection, record.id))

    def delete(self, record_id: uuid.UUID, expected_version: int) -> None:
        """Delete a record."""
        with self._engine.begin() as connection:
            row = self._find(connection, record_id)
            if row is None:
                raise NotFoundError(f"record {record_id} does not exist")
            if row.version != expected_version:
                raise ConflictError(f"record {record_id} changed")
            if self._has_child(connection, record_id):
                raise CategoryNotEmptyError("the category is not empty")
            connection.execute(
                delete(_records).where(_records.c.id == record_id.bytes)
            )

    def close(self) -> None:
        """Close every connection to the file."""
        self._engine.dispose()

    @staticmethod
    def _find(connection: Connection, record_id: uuid.UUID) -> Row | None:
        """Return the row of a record, if any."""
        return connection.execute(
            select(_records).where(_records.c.id == record_id.bytes)
        ).first()

    @staticmethod
    def _has_child(
        connection: Connection,
        record_id: uuid.UUID,
        record_type: RecordType | None = None,
    ) -> bool:
        """Tell whether any record, or one of a type, has this parent."""
        query = select(_records.c.id).where(
            _records.c.parent_id == record_id.bytes
        )
        if record_type is not None:
            query = query.where(_records.c.type == int(record_type))
        return connection.execute(query.limit(1)).first() is not None

    def _check_attachment(
        self, connection: Connection, record: EncryptedRecord
    ) -> None:
        """An attachment belongs to a credential, up to a limit."""
        parent = (
            None
            if record.parent_id is None
            else self._find(connection, record.parent_id)
        )
        if parent is None or parent.type != RecordType.CREDENTIAL:
            raise HierarchyError("the credential does not exist")
        if self._find(connection, record.id) is None:
            count = connection.execute(
                select(func.count())
                .select_from(_records)
                .where(_records.c.parent_id == parent.id)
            ).scalar_one()
            if count >= MAX_ATTACHMENTS:
                raise HierarchyError("too many attachments")

    def _check_place(
        self, connection: Connection, record: EncryptedRecord
    ) -> None:
        """Check the clear fields against the category tree."""
        is_category = record.type == RecordType.CATEGORY
        expected_depth = int(is_category and record.parent_id is not None)
        if record.depth != expected_depth:
            raise HierarchyError("wrong depth")
        if record.type == RecordType.REPORT:
            if record.parent_id is not None:
                raise HierarchyError("a report has no parent")
            return
        if record.type == RecordType.ATTACHMENT:
            self._check_attachment(connection, record)
            return
        if record.parent_id is None:
            if not is_category:
                raise HierarchyError("a credential needs a category")
            return
        if record.parent_id == record.id:
            raise HierarchyError("a category cannot contain itself")
        parent = self._find(connection, record.parent_id)
        if parent is None or parent.type != RecordType.CATEGORY:
            raise HierarchyError("the parent category does not exist")
        if is_category:
            if parent.parent_id is not None:
                raise HierarchyError("categories have at most two levels")
            if self._has_child(connection, record.id, RecordType.CATEGORY):
                raise HierarchyError("categories have at most two levels")
