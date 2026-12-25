"""Report schemas."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict

from vektor.models.enums import ReportStatus, ReportType


class ReportCreate(BaseModel):
    report_type: ReportType = ReportType.executive
    framework: str = "NIST CSF 2.0"
    context: str = ""


class ReportOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    workspace_id: uuid.UUID
    title: str
    report_type: ReportType
    framework: str
    status: ReportStatus
    content_md: str
    model_backend: str
    confidence: str
    created_at: datetime
