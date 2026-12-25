"""Finding and attack-chain models."""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING

from sqlalchemy import JSON, Float, ForeignKey, String, Text
from sqlalchemy import Enum as SAEnum
from sqlalchemy.dialects.postgresql import ARRAY, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from vektor.database import Base
from vektor.models.enums import FindingStatus, Severity

if TYPE_CHECKING:
    from vektor.models.scan import Scan


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), index=True
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scans.id", ondelete="CASCADE"), index=True
    )

    title: Mapped[str] = mapped_column(String(300), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    asset: Mapped[str] = mapped_column(String(512), default="", nullable=False)

    # Classification
    cve: Mapped[str] = mapped_column(String(32), default="", index=True, nullable=False)
    cvss: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    cvss_vector: Mapped[str] = mapped_column(String(80), default="", nullable=False)
    severity: Mapped[Severity] = mapped_column(
        SAEnum(Severity, name="severity"), default=Severity.info, nullable=False
    )
    status: Mapped[FindingStatus] = mapped_column(
        SAEnum(FindingStatus, name="finding_status"), default=FindingStatus.open, nullable=False
    )

    # Provenance + evidence
    source_tool: Mapped[str] = mapped_column(String(80), default="", nullable=False)
    evidence: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    fingerprint: Mapped[str] = mapped_column(String(64), index=True, nullable=False)

    poc_available: Mapped[bool] = mapped_column(default=False, nullable=False)
    patch_available: Mapped[str] = mapped_column(String(160), default="", nullable=False)

    # AI triage output
    ai_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    exploit_probability: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    ai_explanation: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    chain_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("attack_chains.id", ondelete="SET NULL"), nullable=True
    )

    scan: Mapped[Scan] = relationship(back_populates="findings")  # noqa: F821
    chain: Mapped[AttackChain | None] = relationship(back_populates="findings")

    def __repr__(self) -> str:  # pragma: no cover
        return f"<Finding {self.title[:40]} [{self.severity}/{self.ai_score}]>"


class AttackChain(Base):
    """A correlated multi-step path linking several findings into one exploitation story."""

    __tablename__ = "attack_chains"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), index=True
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    narrative: Mapped[str] = mapped_column(Text, default="", nullable=False)
    stages: Mapped[list[str]] = mapped_column(ARRAY(String), default=list, nullable=False)
    combined_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)

    findings: Mapped[list[Finding]] = relationship(back_populates="chain")

    def __repr__(self) -> str:  # pragma: no cover
        return f"<AttackChain {self.name} ({len(self.stages)} stages)>"
