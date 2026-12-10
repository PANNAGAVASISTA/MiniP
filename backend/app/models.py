"""SQLAlchemy ORM models — the CyberGuard AI SQLite schema."""
from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base

ROLES = ("admin", "analyst", "investigator", "manager")


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    email: Mapped[str] = mapped_column(String(120), unique=True)
    password_hash: Mapped[str] = mapped_column(String(200))
    role: Mapped[str] = mapped_column(String(20))  # admin | analyst | investigator | manager


class LogFile(Base):
    __tablename__ = "log_files"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    filename: Mapped[str] = mapped_column(String(255))
    source_type: Mapped[str] = mapped_column(String(20))  # System | Network | User
    uploaded_by: Mapped[str] = mapped_column(String(64))
    uploaded_at: Mapped[datetime] = mapped_column(DateTime)
    record_count: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(20), default="PARSED")
    sha256: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)  # integrity of the ingested file
    events: Mapped[list["SecurityEvent"]] = relationship(back_populates="log_file", cascade="all, delete-orphan")


class SecurityEvent(Base):
    __tablename__ = "security_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    log_file_id: Mapped[int] = mapped_column(ForeignKey("log_files.id"), index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime, index=True)
    source_ip: Mapped[str] = mapped_column(String(45), index=True)
    destination_ip: Mapped[str | None] = mapped_column(String(45), nullable=True, index=True)
    username: Mapped[str] = mapped_column(String(64), index=True)
    event_type: Mapped[str] = mapped_column(String(40))
    status: Mapped[str] = mapped_column(String(10))  # SUCCESS | FAILED
    is_anomalous: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    anomaly_score: Mapped[float] = mapped_column(Float, default=0.0)
    detection_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_line: Mapped[int | None] = mapped_column(Integer, nullable=True)  # line number in the raw log (provenance)
    log_file: Mapped[LogFile] = relationship(back_populates="events")


class Evidence(Base):
    __tablename__ = "evidence_vault"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    evidence_code: Mapped[str] = mapped_column(String(32), unique=True)
    filename: Mapped[str] = mapped_column(String(255))
    file_size: Mapped[int] = mapped_column(Integer)
    sha256_hash: Mapped[str] = mapped_column(String(64))
    collected_by: Mapped[str] = mapped_column(String(64))
    collected_at: Mapped[datetime] = mapped_column(DateTime)
    integrity_status: Mapped[str] = mapped_column(String(10), default="VERIFIED")  # VERIFIED | TAMPERED
    last_verified_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class Investigation(Base):
    __tablename__ = "investigations"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    title: Mapped[str] = mapped_column(String(255))
    severity: Mapped[str] = mapped_column(String(10))  # Critical | High | Medium | Low
    status: Mapped[str] = mapped_column(String(20))  # Open | In Progress | Under Review | Closed
    summary: Mapped[str] = mapped_column(Text)
    recommendations: Mapped[str] = mapped_column(Text)  # newline-separated
    entity: Mapped[str | None] = mapped_column(String(64), nullable=True)  # pivot IP/user for correlation
    created_at: Mapped[datetime] = mapped_column(DateTime)
