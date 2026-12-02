"""Engine / session management."""
from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from sqlalchemy import Boolean, Engine, Integer, create_engine, event, inspect, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import get_settings
from app.db.models import Base

_engine: Engine | None = None
_SessionLocal: sessionmaker[Session] | None = None


def build_engine(database_url: str) -> Engine:
    url = make_url(database_url)
    kwargs: dict = {}
    if url.get_backend_name() == "sqlite":
        kwargs["connect_args"] = {"check_same_thread": False}  # background scan threads
        if url.database in (None, "", ":memory:"):
            kwargs["poolclass"] = StaticPool  # one shared in-memory connection
        else:
            Path(url.database).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
    engine = create_engine(database_url, **kwargs)

    if url.get_backend_name() == "sqlite":
        @event.listens_for(engine, "connect")
        def _pragmas(dbapi_conn, _):  # noqa: ANN001
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA busy_timeout=5000")  # set before WAL so lock contention waits instead of failing
            cur.execute("PRAGMA foreign_keys=ON")   # enforce ON DELETE CASCADE
            cur.execute("PRAGMA journal_mode=WAL")  # readers don't block the scan writer
            cur.close()
    return engine


def _format_default(col, dialect_name: str) -> str:
    raw = str(col.server_default.arg)  # type: ignore[union-attr]
    if isinstance(col.type, Boolean):
        if dialect_name == "postgresql":
            return "TRUE" if raw.lower() in {"1", "true", "t"} else "FALSE"
        return "1" if raw.lower() in {"1", "true", "t"} else "0"
    if isinstance(col.type, Integer) and raw.lstrip("-").isdigit():
        return raw
    return f"'{raw}'"


def ensure_columns(engine: Engine) -> list[str]:
    """Add columns and indexes that exist in the models but not in an older database file.

    ``create_all`` never alters existing tables, so a database created by an earlier version
    would fail on the first query that selects a new column. Only additive, nullable-or-default
    columns are supported (which is all this project needs); anything else needs real migrations.
    """
    added: list[str] = []
    insp = inspect(engine)
    with engine.begin() as conn:
        for table in Base.metadata.sorted_tables:
            if not insp.has_table(table.name):
                continue
            existing = {c["name"] for c in insp.get_columns(table.name)}
            for col in table.columns:
                if col.name in existing:
                    continue
                ddl = f'ALTER TABLE "{table.name}" ADD COLUMN "{col.name}" {col.type.compile(dialect=engine.dialect)}'
                if col.server_default is not None:
                    if not col.nullable:
                        ddl += " NOT NULL"
                    ddl += f" DEFAULT {_format_default(col, engine.dialect.name)}"
                elif not col.nullable:
                    raise RuntimeError(f"Cannot auto-migrate NOT NULL column {table.name}.{col.name} without a default")
                conn.execute(text(ddl))
                added.append(f"{table.name}.{col.name}")
            existing_indexes = {idx["name"] for idx in insp.get_indexes(table.name)}
            for idx in table.indexes:
                if idx.name not in existing_indexes:
                    idx.create(bind=conn, checkfirst=True)
    return added


def init_engine(database_url: str | None = None, *, create_tables: bool = True) -> Engine:
    """(Re)initialise the global engine. Tests pass an in-memory URL."""
    global _engine, _SessionLocal
    if _engine is not None:
        _engine.dispose()
    _engine = build_engine(database_url or get_settings().database_url)
    _SessionLocal = sessionmaker(bind=_engine, expire_on_commit=False, autoflush=False)
    if create_tables:
        Base.metadata.create_all(_engine)
        ensure_columns(_engine)
    return _engine


def get_engine() -> Engine:
    if _engine is None:
        init_engine()
    assert _engine is not None
    return _engine


def get_sessionmaker() -> sessionmaker[Session]:
    if _SessionLocal is None:
        init_engine()
    assert _SessionLocal is not None
    return _SessionLocal


@contextmanager
def session_scope() -> Iterator[Session]:
    """Transactional scope for background work (commit on success, rollback on error)."""
    session = get_sessionmaker()()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def get_db() -> Iterator[Session]:
    """FastAPI dependency."""
    session = get_sessionmaker()()
    try:
        yield session
    finally:
        session.close()
