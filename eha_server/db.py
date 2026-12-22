"""Engine and session factory."""

from __future__ import annotations

from collections.abc import Iterator

from sqlalchemy import Engine, create_engine, event, insert, select, text
from sqlalchemy.orm import Session, sessionmaker

from .models import Base, Report, SchemaRevision

SCHEMA_VERSION = 2


def make_engine(url: str) -> Engine:
    if url.startswith("sqlite"):
        engine = create_engine(url, hide_parameters=True, connect_args={"check_same_thread": False})

        @event.listens_for(engine, "connect")
        def _sqlite_pragmas(dbapi_connection, _record) -> None:  # noqa: ANN001
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.close()

        return engine
    return create_engine(url, pool_pre_ping=True, hide_parameters=True)


def init_db(engine: Engine) -> None:
    """Upgrade either an empty database or the original unversioned schema."""
    with engine.begin() as conn:
        if engine.dialect.name == "sqlite":
            conn.exec_driver_sql("BEGIN IMMEDIATE")
        elif engine.dialect.name == "postgresql":
            conn.execute(text("SELECT pg_advisory_xact_lock(867014011)"))
        SchemaRevision.__table__.create(conn, checkfirst=True)
        versions = list(conn.scalars(select(SchemaRevision.version)))
        if versions == [SCHEMA_VERSION]:
            return
        if versions:
            raise RuntimeError("Unsupported schema revision. Check the application version before proceeding.")
        Base.metadata.create_all(conn)
        # create_all does not add indexes to an existing table.
        for index in Report.__table__.indexes:
            index.create(conn, checkfirst=True)
        conn.execute(insert(SchemaRevision).values(version=SCHEMA_VERSION))


class Database:
    def __init__(self, url: str) -> None:
        self.engine = make_engine(url)
        self.sessions = sessionmaker(self.engine, expire_on_commit=False)

    def session(self) -> Iterator[Session]:
        with self.sessions() as session:
            yield session
