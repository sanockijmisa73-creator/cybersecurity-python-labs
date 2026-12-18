import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager

from labs.lab03.database import get_connection
from labs.lab03.schemas import RecordCreate, RecordReplace


class NotFoundError(Exception):
    """Requested resource does not exist."""


RECORD_SELECT = """
    SELECT r.id, r.code, r.title, r.category_id,
           r.value, r.status, c.name AS category_name
    FROM records AS r
    JOIN categories AS c ON r.category_id = c.id
"""


@contextmanager
def session(write: bool = False) -> Iterator[sqlite3.Connection]:
    """Manage a database connection and transaction."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        with connection:
            if write:
                connection.execute("BEGIN IMMEDIATE")
            yield connection


def list_categories() -> list[dict]:
    """Return all categories."""
    with session() as connection:
        rows = connection.execute(
            "SELECT id, name FROM categories ORDER BY id"
        ).fetchall()
        return [dict(row) for row in rows]


def create_category(name: str) -> dict:
    """Create a category."""
    with session(write=True) as connection:
        cursor = connection.execute(
            "INSERT INTO categories (name) VALUES (?)",
            (name,),
        )
        return {"id": cursor.lastrowid, "name": name}


def delete_category(category_id: int) -> None:
    """Delete an empty category."""
    with session(write=True) as connection:
        cursor = connection.execute(
            "DELETE FROM categories WHERE id = ?",
            (category_id,),
        )
        if cursor.rowcount == 0:
            raise NotFoundError("Category not found")


def check_category(
    connection: sqlite3.Connection,
    category_id: int,
) -> None:
    """Check whether a category exists."""
    row = connection.execute(
        "SELECT id FROM categories WHERE id = ?",
        (category_id,),
    ).fetchone()

    if row is None:
        raise NotFoundError("Category not found")


def read_record(
    connection: sqlite3.Connection,
    record_id: int,
) -> dict:
    """Read a record and its category name."""
    row = connection.execute(
        RECORD_SELECT + " WHERE r.id = ?",
        (record_id,),
    ).fetchone()

    if row is None:
        raise NotFoundError("Record not found")

    return dict(row)


def get_record(record_id: int) -> dict:
    """Return one record."""
    with session() as connection:
        return read_record(connection, record_id)


def insert_record(
    connection: sqlite3.Connection,
    data: RecordCreate,
) -> dict:
    """Insert a record within the current transaction."""
    check_category(connection, data.category_id)

    cursor = connection.execute(
        """
        INSERT INTO records
        (code, title, category_id, value, status)
        VALUES (?, ?, ?, ?, ?)
        """,
        (
            data.code,
            data.title,
            data.category_id,
            data.value,
            data.status,
        ),
    )
    return read_record(connection, cursor.lastrowid)


def create_record(data: RecordCreate) -> dict:
    """Create one record."""
    with session(write=True) as connection:
        return insert_record(connection, data)


def list_records(
    category_id: int | None = None,
    status: str | None = None,
    min_value: float | None = None,
    q: str | None = None,
    limit: int = 20,
    offset: int = 0,
) -> list[dict]:
    """Filter records with stable pagination."""
    with session() as connection:
        rows = connection.execute(
            RECORD_SELECT
            + """
            WHERE (? IS NULL OR r.category_id = ?)
              AND (? IS NULL OR r.status = ?)
              AND (? IS NULL OR r.value >= ?)
              AND (? IS NULL OR instr(r.title, ?) > 0)
            ORDER BY r.id
            LIMIT ? OFFSET ?
            """,
            (
                category_id,
                category_id,
                status,
                status,
                min_value,
                min_value,
                q,
                q,
                limit,
                offset,
            ),
        ).fetchall()

        return [dict(row) for row in rows]


def replace_record(
    record_id: int,
    data: RecordReplace,
) -> dict:
    """Replace all editable record fields."""
    with session(write=True) as connection:
        read_record(connection, record_id)
        check_category(connection, data.category_id)

        connection.execute(
            """
            UPDATE records
            SET code = ?, title = ?, category_id = ?,
                value = ?, status = ?
            WHERE id = ?
            """,
            (
                data.code,
                data.title,
                data.category_id,
                data.value,
                data.status,
                record_id,
            ),
        )
        return read_record(connection, record_id)


def delete_record(record_id: int) -> None:
    """Delete a record."""
    with session(write=True) as connection:
        cursor = connection.execute(
            "DELETE FROM records WHERE id = ?",
            (record_id,),
        )
        if cursor.rowcount == 0:
            raise NotFoundError("Record not found")


def bulk_create_records(
    items: list[RecordCreate],
) -> list[dict]:
    """Insert all records in one atomic transaction."""
    with session(write=True) as connection:
        return [insert_record(connection, item) for item in items]
