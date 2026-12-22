"""Database tables (SQLAlchemy 2.0). Works on PostgreSQL and SQLite."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, DateTime, Float, ForeignKey, Index, Integer, String, TypeDecorator
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class UTCDateTime(TypeDecorator[datetime]):
    """Stores UTC as a naive timestamp and always hands back an aware UTC datetime.

    SQLite has no timezone support, so this keeps both databases consistent.
    """

    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Any) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("naive datetime passed to UTCDateTime")
        return value.astimezone(UTC).replace(tzinfo=None)

    def process_result_value(self, value: datetime | None, dialect: Any) -> datetime | None:
        if value is None:
            return None
        return value.replace(tzinfo=UTC)


JSONType = JSON().with_variant(JSONB(), "postgresql")


class Base(DeclarativeBase):
    pass


class Device(Base):
    __tablename__ = "devices"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    hostname: Mapped[str] = mapped_column(String(253), index=True)
    os_family: Mapped[str] = mapped_column(String(16))
    os_name: Mapped[str | None] = mapped_column(String(200))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    enrolled_at: Mapped[datetime] = mapped_column(UTCDateTime())
    last_seen_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    last_collected_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    latest_report_id: Mapped[int | None] = mapped_column(Integer)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime())

    reports: Mapped[list[Report]] = relationship(back_populates="device", cascade="all, delete-orphan")


class EnrollmentCode(Base):
    __tablename__ = "enrollment_codes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    code_hash: Mapped[str] = mapped_column(String(64), unique=True)
    label: Mapped[str | None] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime())
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime())
    used_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    device_id: Mapped[str | None] = mapped_column(String(36))


class Report(Base):
    __tablename__ = "reports"
    __table_args__ = (
        Index("ix_reports_device_collected", "device_id", "collected_at"),
        Index("ix_reports_cleanup", "collected_at", "id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"))
    report_uuid: Mapped[str] = mapped_column(String(36), unique=True)
    collected_at: Mapped[datetime] = mapped_column(UTCDateTime())
    received_at: Mapped[datetime] = mapped_column(UTCDateTime())
    payload: Mapped[dict[str, Any]] = mapped_column(JSONType)
    # Denormalised for the history charts so they do not need to parse JSON.
    cpu_percent: Mapped[float | None] = mapped_column(Float)
    memory_percent: Mapped[float | None] = mapped_column(Float)
    min_disk_free_percent: Mapped[float | None] = mapped_column(Float)
    av_signature_age_days: Mapped[float | None] = mapped_column(Float)

    device: Mapped[Device] = relationship(back_populates="reports")


class SchemaRevision(Base):
    __tablename__ = "schema_revision"
    version: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)


class RetiredReport(Base):
    """Keep the uniqueness invariant after discarding historical payloads."""

    __tablename__ = "retired_reports"
    report_uuid: Mapped[str] = mapped_column(String(36), primary_key=True)
