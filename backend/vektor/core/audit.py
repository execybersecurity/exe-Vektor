"""Helper for writing append-only audit events."""

from __future__ import annotations

from sqlalchemy.ext.asyncio import AsyncSession

from vektor.core.redaction import redact_mapping
from vektor.models.audit import AuditEvent


async def record(
    session: AsyncSession,
    *,
    actor: str,
    action: str,
    target: str = "",
    workspace_slug: str = "",
    detail: dict | None = None,
) -> AuditEvent:
    """Append an audit event. Detail is redacted before storage."""
    event = AuditEvent(
        actor=actor,
        action=action,
        target=target,
        workspace_slug=workspace_slug,
        detail=redact_mapping(detail or {}),
    )
    session.add(event)
    await session.flush()
    return event
