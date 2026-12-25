"""initial schema

Revision ID: 0001
Revises:
Create Date: 2026-12-25

Creates the full Vektor AI schema. For portability this migration builds the
schema from the application's SQLAlchemy metadata, keeping models as the single
source of truth. Subsequent migrations should be hand-written, incremental diffs.
"""

from __future__ import annotations

from alembic import op
from vektor import models  # noqa: F401 - register metadata
from vektor.database import Base

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)


def downgrade() -> None:
    bind = op.get_bind()
    Base.metadata.drop_all(bind=bind)
