from __future__ import annotations

import sqlite3
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path

from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.orm import Session, sessionmaker


def _configure_sqlite_connection(dbapi_connection: sqlite3.Connection, _record: object) -> None:
    """Enforce foreign keys, WAL journal mode, and busy timeout on every SQLite connection."""
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA foreign_keys = ON")
        cursor.execute("PRAGMA journal_mode = WAL")
        cursor.execute("PRAGMA busy_timeout = 5000")
    finally:
        cursor.close()


def _reset_query_only_on_checkout(
    dbapi_connection: sqlite3.Connection, _rec: object, _proxy: object
) -> None:
    """Ensure every pooled connection starts read-write unless wrapped in readonly_session."""
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA query_only = OFF")
    finally:
        cursor.close()


def create_db_engine(db_path: Path) -> Engine:
    """Create a SQLAlchemy Engine bound to the given SQLite database path."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    engine = create_engine(
        f"sqlite:///{db_path.as_posix()}",
        connect_args={"check_same_thread": False},
        future=True,
    )
    event.listen(engine, "connect", _configure_sqlite_connection)
    event.listen(engine, "checkout", _reset_query_only_on_checkout)
    return engine


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Create a configured SQLAlchemy sessionmaker."""
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


@contextmanager
def db_transaction(session_factory: sessionmaker[Session]) -> Generator[Session, None, None]:
    """Yield a transactional SQLAlchemy Session that commits or rolls back cleanly."""
    with session_factory() as session:
        with session.begin():
            yield session


@contextmanager
def readonly_session(session_factory: sessionmaker[Session]) -> Generator[Session, None, None]:
    """Yield a read-only SQLite Session enforcing PRAGMA query_only = ON (Section 8.9)."""
    with session_factory() as session:
        session.execute(text("PRAGMA query_only = ON"))
        try:
            yield session
        finally:
            try:
                session.rollback()
            except Exception:
                pass
            try:
                raw_conn = session.connection().connection
                cur = raw_conn.cursor()
                try:
                    cur.execute("PRAGMA query_only = OFF")
                finally:
                    cur.close()
            except Exception:
                pass


def open_raw_sqlite(db_path: Path, *, read_only: bool = False) -> sqlite3.Connection:
    """Open a raw sqlite3 connection with WAL, foreign keys, and optional query_only."""
    conn = sqlite3.connect(str(db_path), timeout=5.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    if read_only:
        conn.execute("PRAGMA query_only = ON")
    else:
        conn.execute("PRAGMA journal_mode = WAL")
    return conn
