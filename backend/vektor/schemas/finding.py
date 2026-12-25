"""Finding + triage schemas."""

from __future__ import annotations

import uuid

from pydantic import BaseModel, ConfigDict

from vektor.models.enums import FindingStatus, Severity


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    title: str
    description: str
    asset: str
    cve: str
    cvss: float
    cvss_vector: str
    severity: Severity
    status: FindingStatus
    source_tool: str
    poc_available: bool
    patch_available: str
    ai_score: float
    exploit_probability: float
    ai_explanation: dict
    chain_id: uuid.UUID | None


class AttackChainOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    narrative: str
    stages: list[str]
    combined_score: float


class TriageSummary(BaseModel):
    total: int
    critical: int
    high: int
    auto_resolved: int
    attack_chains: int
    model_version: str
    accuracy: float
