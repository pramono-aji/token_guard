import os
from pathlib import Path

import psycopg


DATABASE_URL = os.environ.get("DATABASE_URL")
if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL must be configured")
MIGRATIONS_DIR = Path(__file__).with_name("migrations")


def apply_migrations() -> None:
    migrations = sorted(MIGRATIONS_DIR.glob("*.sql"))
    if not migrations:
        raise RuntimeError(f"No SQL migrations found in {MIGRATIONS_DIR}")

    with psycopg.connect(DATABASE_URL, connect_timeout=10) as connection:
        connection.execute("SELECT pg_advisory_xact_lock(%s, %s)", (1414482757, 1))
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version TEXT PRIMARY KEY,
                applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
            )
            """
        )

        for migration in migrations:
            version = migration.stem
            already_applied = connection.execute(
                "SELECT 1 FROM schema_migrations WHERE version = %s", (version,)
            ).fetchone()
            if already_applied:
                continue

            connection.execute(migration.read_text(encoding="utf-8"))
            connection.execute(
                "INSERT INTO schema_migrations (version) VALUES (%s)", (version,)
            )
            print(f"Applied database migration {version}")
