"""Database engine, session factory, and metadata-only ORM models.

PRIVACY GUARANTEE:
Only scan metadata (timestamp, source type, risk levels/scores, link count,
registrable domain summary, and user feedback metadata) are stored.
Raw email content, full URLs, decoded QR payloads, and uploaded files are NEVER stored.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Generator, Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    create_engine,
    event,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship, sessionmaker

from app.config import get_database_url


class Base(DeclarativeBase):
    pass


class ScanRecord(Base):
    __tablename__ = "scan_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_hash: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        index=True,
        nullable=False,
    )
    source_type: Mapped[str] = mapped_column(String(16), index=True, nullable=False)  # url | email | qr

    # Link risk outcome (for url, email with links, qr with links -> highest link risk)
    link_risk_level: Mapped[Optional[str]] = mapped_column(String(32), index=True, nullable=True)
    link_risk_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)

    # Separate email-text risk outcome (only populated for source_type == 'email')
    email_risk_level: Mapped[Optional[str]] = mapped_column(String(32), index=True, nullable=True)
    email_risk_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)

    link_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    # Only registrable domain / hostname (never full URL, path, query, or payload)
    domain_summary: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    has_domain_mismatch: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    has_reply_to_mismatch: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_demo_model: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    feedback_items: Mapped[list["FeedbackRecord"]] = relationship(
        back_populates="scan",
        cascade="all, delete-orphan",
        lazy="selectin",
    )


class FeedbackRecord(Base):
    __tablename__ = "feedback_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("scan_records.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    session_hash: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    target_component: Mapped[str] = mapped_column(String(16), nullable=False)  # url | email
    report_type: Mapped[str] = mapped_column(String(32), nullable=False)  # false_positive | missed_phishing
    reported_risk_level: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    domain_hint: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)

    scan: Mapped[ScanRecord] = relationship(back_populates="feedback_items")


def build_engine(database_url: Optional[str] = None):
    url = database_url or get_database_url()
    if url.startswith("sqlite"):
        eng = create_engine(
            url,
            connect_args={"check_same_thread": False},
            future=True,
        )

        @event.listens_for(eng, "connect")
        def _set_sqlite_pragma(dbapi_connection, _connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

        return eng
    return create_engine(
        url,
        pool_pre_ping=True,
        pool_recycle=300,
        pool_size=5,
        max_overflow=10,
        future=True,
    )


engine = build_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def init_db(target_engine=None) -> None:
    Base.metadata.create_all(bind=target_engine or engine)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
