"""Workspace schemas."""

from __future__ import annotations

import uuid

from pydantic import BaseModel, ConfigDict, Field

from vektor.models.enums import AssetKind, WorkspaceStatus


class WorkspaceCreate(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    slug: str = Field(min_length=1, max_length=80, pattern=r"^[a-z0-9][a-z0-9-]*$")
    engagement_type: str = ""
    scope_in: list[str] = Field(default_factory=list)
    scope_out: list[str] = Field(default_factory=list)
    authorization_ref: str = ""


class AssetOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    kind: AssetKind
    value: str
    discovered_by: str


class WorkspaceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    slug: str
    name: str
    engagement_type: str
    status: WorkspaceStatus
    scope_in: list[str]
    scope_out: list[str]
    authorization_ref: str


class WorkspaceStats(BaseModel):
    assets: int
    findings: int
    scans: int
    critical: int
    high: int
