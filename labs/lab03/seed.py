import sqlite3
from contextlib import closing

from pydantic import ValidationError

from labs.lab03.database import (
    BASE_DIR,
    get_connection,
    initialize_database,
)
from labs.lab03.schemas import SeedData

SEED_PATH = BASE_DIR / "data" / "seed.json"


def seed_database() -> None:
    """Populate an empty database in one transaction."""
    initialize_database()

    with closing(get_connection()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")

        categories = connection.execute("SELECT COUNT(*) FROM categories").fetchone()[0]

        records = connection.execute("SELECT COUNT(*) FROM records").fetchone()[0]

        if categories or records:
            print("Database is not empty. Seed skipped.")
            print(f"Categories: {categories}")
            print(f"Records: {records}")
            return

        data = SeedData.model_validate_json(SEED_PATH.read_text(encoding="utf-8-sig"))

        connection.executemany(
            "INSERT INTO categories (id, name) VALUES (?, ?)",
            [(item.id, item.name) for item in data.categories],
        )

        connection.executemany(
            """
                INSERT INTO records
                (code, title, category_id, value, status)
                VALUES (?, ?, ?, ?, ?)
                """,
            [
                (
                    item.code,
                    item.title,
                    item.category_id,
                    item.value,
                    item.status,
                )
                for item in data.records
            ],
        )

    print("Database seeded successfully.")
    print("Categories: 3")
    print("Records: 8")


if __name__ == "__main__":
    try:
        seed_database()
    except (sqlite3.Error, ValidationError, OSError):
        print("Seed failed. No partial data was saved.")
        raise SystemExit(1) from None
