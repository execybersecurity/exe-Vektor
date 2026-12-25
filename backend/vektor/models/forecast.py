"""Stored forecast snapshots produced by the LSTM model."""

from __future__ import annotations

import uuid

from sqlalchemy import JSON, Float, ForeignKey, Integer, String
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from vektor.database import Base


class ForecastSnapshot(Base):
    __tablename__ = "forecast_snapshots"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), index=True
    )
    horizon_days: Mapped[int] = mapped_column(Integer, default=30, nullable=False)
    model_version: Mapped[str] = mapped_column(String(40), default="", nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)

    # Series + derived predictions
    historical: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    predicted: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    trending_cves: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    asset_exposure: Mapped[list] = mapped_column(JSON, default=list, nullable=False)

    def __repr__(self) -> str:  # pragma: no cover
        return f"<ForecastSnapshot ws={self.workspace_id} {self.horizon_days}d>"
