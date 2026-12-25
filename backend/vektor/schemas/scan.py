"""Scan schemas."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from vektor.models.enums import ScanMode, ScanStatus


class ScanOptions(BaseModel):
    osint: bool = True
    ai_triage: bool = True
    slack: bool = False
    auto_report: bool = True


class ScanCreate(BaseModel):
    target: str = Field(min_length=1, max_length=512)
    mode: ScanMode = ScanMode.normal
    options: ScanOptions = Field(default_factory=ScanOptions)
    # Operator must attest authorization to scan this target.
    authorized: bool = False
    authorized_by: str = ""

    @field_validator("authorized")
    @classmethod
    def _must_authorize(cls, v: bool) -> bool:
        if not v:
            raise ValueError(
                "You must attest authorization (authorized=true) to launch a scan. "
                "Only scan assets you own or have written permission to test."
            )
        return v


class ScanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    workspace_id: uuid.UUID
    target: str
    mode: ScanMode
    status: ScanStatus
    options: dict
    progress: int
    current_stage: str
    error: str
    started_at: datetime | None
    finished_at: datetime | None
    created_at: datetime
