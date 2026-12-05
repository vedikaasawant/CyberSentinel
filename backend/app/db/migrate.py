from __future__ import annotations

import re
from pathlib import Path

from backend.app.core.time import utc_now_iso
from backend.app.db.seed import seed_defaults
from backend.app.db.session import create_db_engine, create_session_factory, open_raw_sqlite
from backend.app.settings import Settings, get_settings

SCHEMA_DIR = Path(__file__).resolve().parent / "schema"
_MIGRATION_PATTERN = re.compile(r"^(\d+)_.*\.sql$")


def list_migrations(schema_dir: Path = SCHEMA_DIR) -> list[tuple[int, Path]]:
    """Return sorted (version, path) migration pairs from the schema directory."""
    found: list[tuple[int, Path]] = []
    if not schema_dir.is_dir():
        return found
    for path in sorted(schema_dir.iterdir()):
        match = _MIGRATION_PATTERN.match(path.name)
        if match and path.is_file():
            found.append((int(match.group(1)), path))
    found.sort(key=lambda item: item[0])
    return found


def apply_migrations(db_path: Path, schema_dir: Path = SCHEMA_DIR) -> list[int]:
    """Apply pending numbered .sql migrations idempotently and return newly applied versions."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = open_raw_sqlite(db_path, read_only=False)
    newly_applied: list[int] = []
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_version "
            "(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)"
        )
        conn.commit()
        applied = {
            int(row[0]) for row in conn.execute("SELECT version FROM schema_version").fetchall()
        }

        for version, sql_path in list_migrations(schema_dir):
            if version in applied:
                continue
            sql_body = sql_path.read_text(encoding="utf-8")
            applied_at = utc_now_iso()
            script = (
                "PRAGMA foreign_keys = ON;\n"
                "BEGIN IMMEDIATE;\n"
                f"{sql_body}\n"
                f"INSERT INTO schema_version (version, applied_at) "
                f"VALUES ({version}, '{applied_at}');\n"
                "COMMIT;\n"
            )
            try:
                conn.executescript(script)
            except Exception:
                conn.execute("ROLLBACK")
                raise
            newly_applied.append(version)
        return newly_applied
    finally:
        conn.close()


def initialize_database(settings: Settings) -> list[int]:
    """Run SQLite migrations and idempotent seed initialization."""
    applied = apply_migrations(settings.db_path)
    engine = create_db_engine(settings.db_path)
    try:
        session_factory = create_session_factory(engine)
        seed_defaults(session_factory, settings)
    finally:
        engine.dispose()
    return applied


if __name__ == "__main__":
    cfg = get_settings()
    versions = initialize_database(cfg)
    print(f"Database initialized at {cfg.db_path} | newly_applied={versions}")
