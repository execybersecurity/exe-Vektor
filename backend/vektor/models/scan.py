"""Scan job model."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy import Enum as SAEnum
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from vektor.database import Base
from vektor.models.enums import ScanMode, ScanStatus

if TYPE_CHECKING:
    from vektor.models.finding import Finding


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), index=True
    )
    target: Mapped[str] = mapped_column(String(512), nullable=False)
    mode: Mapped[ScanMode] = mapped_column(SAEnum(ScanMode, name="scan_mode"), nullable=False)
    status: Mapped[ScanStatus] = mapped_column(
        SAEnum(ScanStatus, name="scan_status"), default=ScanStatus.queued, nullable=False
    )

    # Options snapshot (osint, ai_triage, slack, auto_report, …)
    options: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)

    # Authorization attestation captured at launch.
    authorized: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    authorized_by: Mapped[str] = mapped_column(String(255), default="", nullable=False)

    progress: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    current_stage: Mapped[str] = mapped_column(String(160), default="", nullable=False)
    celery_task_id: Mapped[str] = mapped_column(String(80), default="", nullable=False)
    error: Mapped[str] = mapped_column(Text, default="", nullable=False)

    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    findings: Mapped[list[Finding]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )

    def __repr__(self) -> str:  # pragma: no cover
        return f"<Scan {self.target} [{self.mode}/{self.status}]>"
