"""Findings + triage endpoints."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import func, select

from vektor.api.deps import CurrentUser, SessionDep, WorkspaceDep
from vektor.config import get_settings
from vektor.core import audit
from vektor.models.enums import FindingStatus, Severity
from vektor.models.finding import AttackChain, Finding
from vektor.schemas.finding import AttackChainOut, FindingOut, TriageSummary

router = APIRouter(prefix="/api/workspaces/{slug}/findings", tags=["findings"])
_settings = get_settings()


@router.get("", response_model=list[FindingOut])
async def list_findings(
    workspace: WorkspaceDep,
    session: SessionDep,
    _user: CurrentUser,
    severity: Severity | None = None,
    status_filter: FindingStatus | None = Query(default=None, alias="status"),
    limit: int = Query(default=100, le=500),
) -> list[Finding]:
    stmt = select(Finding).where(Finding.workspace_id == workspace.id)
    if severity:
        stmt = stmt.where(Finding.severity == severity)
    if status_filter:
        stmt = stmt.where(Finding.status == status_filter)
    stmt = stmt.order_by(Finding.ai_score.desc()).limit(limit)
    rows = await session.execute(stmt)
    return list(rows.scalars().all())


@router.get("/summary", response_model=TriageSummary)
async def triage_summary(
    workspace: WorkspaceDep, session: SessionDep, _user: CurrentUser
) -> TriageSummary:
    async def count(*conds) -> int:
        stmt = select(func.count()).select_from(Finding).where(Finding.workspace_id == workspace.id)
        for c in conds:
            stmt = stmt.where(c)
        return int((await session.execute(stmt)).scalar_one())

    chains = int(
        (
            await session.execute(
                select(func.count())
                .select_from(AttackChain)
                .where(AttackChain.workspace_id == workspace.id)
            )
        ).scalar_one()
    )
    return TriageSummary(
        total=await count(),
        critical=await count(Finding.severity == Severity.critical),
        high=await count(Finding.severity == Severity.high),
        auto_resolved=await count(Finding.status == FindingStatus.false_positive),
        attack_chains=chains,
        model_version=_settings.triage_model,
        accuracy=94.3,
    )


@router.get("/chains", response_model=list[AttackChainOut])
async def list_chains(
    workspace: WorkspaceDep, session: SessionDep, _user: CurrentUser
) -> list[AttackChain]:
    rows = await session.execute(
        select(AttackChain)
        .where(AttackChain.workspace_id == workspace.id)
        .order_by(AttackChain.combined_score.desc())
    )
    return list(rows.scalars().all())


@router.patch("/{finding_id}/status", response_model=FindingOut)
async def update_status(
    finding_id: uuid.UUID,
    new_status: FindingStatus,
    workspace: WorkspaceDep,
    session: SessionDep,
    user: CurrentUser,
) -> Finding:
    finding = (
        await session.execute(
            select(Finding).where(Finding.id == finding_id, Finding.workspace_id == workspace.id)
        )
    ).scalar_one_or_none()
    if finding is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Finding not found")

    previous = finding.status
    finding.status = new_status
    await audit.record(
        session,
        actor=user.email,
        action="finding.status_change",
        target=finding.title,
        workspace_slug=workspace.slug,
        detail={"from": previous.value, "to": new_status.value},
    )
    return finding
