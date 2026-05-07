"""ORM models for pentk core entities (Plan 1 subset)."""
from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from pentk_core.db import Base, utcnow


class Engagement(Base):
    __tablename__ = "engagement"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    notes: Mapped[Optional[str]] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    hosts: Mapped[list["Host"]] = relationship(back_populates="engagement", cascade="all, delete-orphan")
    scans: Mapped[list["Scan"]] = relationship(back_populates="engagement", cascade="all, delete-orphan")


class Host(Base):
    __tablename__ = "host"
    __table_args__ = (UniqueConstraint("engagement_id", "address", name="uq_host_eng_addr"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagement.id", ondelete="CASCADE"), nullable=False)
    address: Mapped[str] = mapped_column(String(255), nullable=False)
    hostname: Mapped[Optional[str]] = mapped_column(String(255))
    os_guess: Mapped[Optional[str]] = mapped_column(String(255))
    notes: Mapped[Optional[str]] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    engagement: Mapped["Engagement"] = relationship(back_populates="hosts")
    services: Mapped[list["Service"]] = relationship(back_populates="host", cascade="all, delete-orphan")


class Service(Base):
    __tablename__ = "service"
    __table_args__ = (
        UniqueConstraint("host_id", "port", "protocol", name="uq_service_host_port_proto"),
        CheckConstraint("port BETWEEN 1 AND 65535", name="ck_service_port_range"),
        CheckConstraint("protocol IN ('tcp','udp')", name="ck_service_protocol"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("host.id", ondelete="CASCADE"), nullable=False)
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    protocol: Mapped[str] = mapped_column(String(8), nullable=False)
    state: Mapped[str] = mapped_column(String(32), nullable=False)
    service_name: Mapped[Optional[str]] = mapped_column(String(64))
    product: Mapped[Optional[str]] = mapped_column(String(255))
    version: Mapped[Optional[str]] = mapped_column(String(255))
    banner: Mapped[Optional[str]] = mapped_column(Text)

    host: Mapped["Host"] = relationship(back_populates="services")


class Scan(Base):
    __tablename__ = "scan"
    __table_args__ = (
        CheckConstraint("egress IN ('direct','privado')", name="ck_scan_egress"),
        CheckConstraint(
            "status IN ('queued','running','done','error','cancelled')",
            name="ck_scan_status",
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagement.id", ondelete="CASCADE"), nullable=False)
    host_id: Mapped[Optional[int]] = mapped_column(ForeignKey("host.id"), nullable=True)
    tool: Mapped[str] = mapped_column(String(64), nullable=False)
    args_json: Mapped[str] = mapped_column(Text, nullable=False)
    command: Mapped[str] = mapped_column(Text, nullable=False)
    egress: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    exit_code: Mapped[Optional[int]] = mapped_column(Integer)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))

    engagement: Mapped["Engagement"] = relationship(back_populates="scans")
    output: Mapped[list["ScanOutput"]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    findings: Mapped[list["Finding"]] = relationship(back_populates="scan", cascade="all, delete-orphan")


class ScanOutput(Base):
    __tablename__ = "scan_output"
    __table_args__ = (CheckConstraint("stream IN ('stdout','stderr')", name="ck_scan_output_stream"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scan.id", ondelete="CASCADE"), nullable=False, index=True)
    stream: Mapped[str] = mapped_column(String(8), nullable=False)
    chunk: Mapped[str] = mapped_column(Text, nullable=False)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    scan: Mapped["Scan"] = relationship(back_populates="output")


class Finding(Base):
    __tablename__ = "finding"

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scan.id", ondelete="CASCADE"), nullable=False)
    host_id: Mapped[Optional[int]] = mapped_column(ForeignKey("host.id"))
    kind: Mapped[str] = mapped_column(String(64), nullable=False)
    data_json: Mapped[str] = mapped_column(Text, nullable=False)

    scan: Mapped["Scan"] = relationship(back_populates="findings")


class Loot(Base):
    __tablename__ = "loot"
    __table_args__ = (
        CheckConstraint("kind IN ('cred','hash','token','file','note')", name="ck_loot_kind"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagement.id", ondelete="CASCADE"), nullable=False)
    host_id: Mapped[Optional[int]] = mapped_column(ForeignKey("host.id"), nullable=True)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    label: Mapped[Optional[str]] = mapped_column(String(255))
    data_json: Mapped[Optional[str]] = mapped_column(Text)
    file_path: Mapped[Optional[str]] = mapped_column(String(1024))   # relative to ~/.pentk/loot/
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class Screenshot(Base):
    __tablename__ = "screenshot"

    id: Mapped[int] = mapped_column(primary_key=True)
    engagement_id: Mapped[int] = mapped_column(ForeignKey("engagement.id", ondelete="CASCADE"), nullable=False)
    host_id: Mapped[Optional[int]] = mapped_column(ForeignKey("host.id"), nullable=True)
    file_path: Mapped[str] = mapped_column(String(1024), nullable=False)   # relative to ~/.pentk/screenshots/
    caption: Mapped[Optional[str]] = mapped_column(String(1024))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
