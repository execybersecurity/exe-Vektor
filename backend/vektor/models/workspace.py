"""Workspace (engagement environment) and its scope + assets."""

from __future__ import annotations

import uuid

from sqlalchemy import Enum as SAEnum
from sqlalchemy import ForeignKey, String, Text
from sqlalchemy.dialects.postgresql import ARRAY, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from vektor.database import Base
from vektor.models.enums import AssetKind, WorkspaceStatus


class Workspace(Base):
    """An isolated engagement environment with its own scope, assets, and findings."""

    __tablename__ = "workspaces"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    slug: Mapped[str] = mapped_column(String(80), unique=True, index=True, nullable=False)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    engagement_type: Mapped[str] = mapped_column(String(120), default="", nullable=False)
    status: Mapped[WorkspaceStatus] = mapped_column(
        SAEnum(WorkspaceStatus, name="workspace_status"),
        default=WorkspaceStatus.active,
        nullable=False,
    )

    # Scope allow-list — the heart of authorization. Hosts/CIDRs/domains that may be scanned.
    scope_in: Mapped[list[str]] = mapped_column(ARRAY(String), default=list, nullable=False)
    scope_out: Mapped[list[str]] = mapped_column(ARRAY(String), default=list, nullable=False)

    # Signed authorization reference (ticket id, SOW ref) for audit.
    authorization_ref: Mapped[str] = mapped_column(Text, default="", nullable=False)

    owner_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id"), nullable=True
    )

    assets: Mapped[list[Asset]] = relationship(
        back_populates="workspace", cascade="all, delete-orphan"
    )

    def __repr__(self) -> str:  # pragma: no cover
        return f"<Workspace {self.slug} [{self.status}]>"


class Asset(Base):
    """A discovered or seeded asset belonging to a workspace."""

    __tablename__ = "assets"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), index=True
    )
    kind: Mapped[AssetKind] = mapped_column(SAEnum(AssetKind, name="asset_kind"), nullable=False)
    value: Mapped[str] = mapped_column(String(512), nullable=False)
    discovered_by: Mapped[str] = mapped_column(String(80), default="seed", nullable=False)

    workspace: Mapped[Workspace] = relationship(back_populates="assets")

    def __repr__(self) -> str:  # pragma: no cover
        return f"<Asset {self.kind}:{self.value}>"
