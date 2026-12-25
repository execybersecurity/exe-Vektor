"""Workspace CRUD and stats."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import func, select

from vektor.api.deps import CurrentUser, SessionDep, WorkspaceDep
from vektor.core import audit
from vektor.models.enums import Severity
from vektor.models.finding import Finding
from vektor.models.scan import Scan
from vektor.models.workspace import Asset, Workspace
from vektor.schemas.workspace import (
    AssetOut,
    WorkspaceCreate,
    WorkspaceOut,
    WorkspaceStats,
)

router = APIRouter(prefix="/api/workspaces", tags=["workspaces"])


@router.get("", response_model=list[WorkspaceOut])
async def list_workspaces(session: SessionDep, _user: CurrentUser) -> list[Workspace]:
    rows = await session.execute(select(Workspace).order_by(Workspace.created_at.desc()))
    return list(rows.scalars().all())


@router.post("", response_model=WorkspaceOut, status_code=status.HTTP_201_CREATED)
async def create_workspace(
    payload: WorkspaceCreate, session: SessionDep, user: CurrentUser
) -> Workspace:
    exists = (
        await session.execute(select(Workspace).where(Workspace.slug == payload.slug))
    ).scalar_one_or_none()
    if exists:
        raise HTTPException(status.HTTP_409_CONFLICT, "Workspace slug already exists")

    ws = Workspace(
        slug=payload.slug,
        name=payload.name,
        engagement_type=payload.engagement_type,
        scope_in=payload.scope_in,
        scope_out=payload.scope_out,
        authorization_ref=payload.authorization_ref,
        owner_id=user.id,
    )
    session.add(ws)
    await session.flush()
    await audit.record(
        session,
        actor=user.email,
        action="workspace.create",
        target=ws.slug,
        workspace_slug=ws.slug,
        detail={"scope_in": payload.scope_in, "auth_ref": payload.authorization_ref},
    )
    return ws


@router.get("/{slug}", response_model=WorkspaceOut)
async def get_workspace_detail(workspace: WorkspaceDep, _user: CurrentUser) -> Workspace:
    return workspace


@router.get("/{slug}/stats", response_model=WorkspaceStats)
async def workspace_stats(
    workspace: WorkspaceDep, session: SessionDep, _user: CurrentUser
) -> WorkspaceStats:
    async def count(stmt) -> int:
        return int((await session.execute(stmt)).scalar_one())

    assets = await count(
        select(func.count()).select_from(Asset).where(Asset.workspace_id == workspace.id)
    )
    findings = await count(
        select(func.count()).select_from(Finding).where(Finding.workspace_id == workspace.id)
    )
    scans = await count(
        select(func.count()).select_from(Scan).where(Scan.workspace_id == workspace.id)
    )
    critical = await count(
        select(func.count())
        .select_from(Finding)
        .where(Finding.workspace_id == workspace.id, Finding.severity == Severity.critical)
    )
    high = await count(
        select(func.count())
        .select_from(Finding)
        .where(Finding.workspace_id == workspace.id, Finding.severity == Severity.high)
    )
    return WorkspaceStats(
        assets=assets, findings=findings, scans=scans, critical=critical, high=high
    )


@router.get("/{slug}/assets", response_model=list[AssetOut])
async def workspace_assets(
    workspace: WorkspaceDep, session: SessionDep, _user: CurrentUser
) -> list[Asset]:
    rows = await session.execute(select(Asset).where(Asset.workspace_id == workspace.id))
    return list(rows.scalars().all())
