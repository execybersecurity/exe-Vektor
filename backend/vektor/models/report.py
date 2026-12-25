"""Generated report model."""

from __future__ import annotations

import uuid

from sqlalchemy import Enum as SAEnum
from sqlalchemy import ForeignKey, String, Text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from vektor.database import Base
from vektor.models.enums import ReportStatus, ReportType


class Report(Base):
    __tablename__ = "reports"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), index=True
    )
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    report_type: Mapped[ReportType] = mapped_column(
        SAEnum(ReportType, name="report_type"), nullable=False
    )
    framework: Mapped[str] = mapped_column(String(40), default="NIST CSF 2.0", nullable=False)
    status: Mapped[ReportStatus] = mapped_column(
        SAEnum(ReportStatus, name="report_status"), default=ReportStatus.generating, nullable=False
    )
    content_md: Mapped[str] = mapped_column(Text, default="", nullable=False)
    model_backend: Mapped[str] = mapped_column(String(80), default="", nullable=False)
    confidence: Mapped[str] = mapped_column(String(16), default="", nullable=False)

    def __repr__(self) -> str:  # pragma: no cover
        return f"<Report {self.title} [{self.report_type}/{self.status}]>"
