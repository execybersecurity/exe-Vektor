"""Scan launch, listing, and cancellation. Enforces scope + authorization."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select

from vektor.api.deps import CurrentUser, SessionDep, WorkspaceDep
from vektor.core import audit
from vektor.core.scope import ScopeError, ScopeGuard
from vektor.models.enums import ScanStatus
from vektor.models.scan import Scan
from vektor.schemas.scan import ScanCreate, ScanOut

router = APIRouter(prefix="/api/workspaces/{slug}/scans", tags=["scans"])


@router.get("", response_model=list[ScanOut])
async def list_scans(
    workspace: WorkspaceDep, session: SessionDep, _user: CurrentUser
) -> list[Scan]:
    rows = await session.execute(
        select(Scan).where(Scan.workspace_id == workspace.id).order_by(Scan.created_at.desc())
    )
    return list(rows.scalars().all())


@router.post("", response_model=ScanOut, status_code=status.HTTP_201_CREATED)
async def launch_scan(
    payload: ScanCreate,
    workspace: WorkspaceDep,
    session: SessionDep,
    user: CurrentUser,
) -> Scan:
    # 1) Authorization gate — scope allow-list check.
    guard = ScopeGuard(workspace.scope_in, workspace.scope_out)
    try:
        guard.authorize(payload.target)
    except ScopeError as exc:
        await audit.record(
            session,
            actor=user.email,
            action="scan.rejected",
            target=payload.target,
            workspace_slug=workspace.slug,
            detail={"reason": str(exc)},
        )
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc

    # 2) Persist the scan in queued state with the authorization attestation.
    scan = Scan(
        workspace_id=workspace.id,
        target=payload.target,
        mode=payload.mode,
        status=ScanStatus.queued,
        options=payload.options.model_dump(),
        authorized=payload.authorized,
        authorized_by=payload.authorized_by or user.email,
    )
    session.add(scan)
    await session.flush()

    await audit.record(
        session,
        actor=user.email,
        action="scan.launch",
        target=payload.target,
        workspace_slug=workspace.slug,
        detail={"mode": payload.mode.value, "scan_id": str(scan.id)},
    )

    # 3) Dispatch to the worker pool. Import here to avoid a hard Celery dep at import time.
    from vektor.workers.tasks import run_scan

    async_result = run_scan.delay(str(scan.id))
    scan.celery_task_id = async_result.id
    await session.flush()
    return scan


@router.get("/{scan_id}", response_model=ScanOut)
async def get_scan(
    scan_id: uuid.UUID, workspace: WorkspaceDep, session: SessionDep, _user: CurrentUser
) -> Scan:
    scan = (
        await session.execute(
            select(Scan).where(Scan.id == scan_id, Scan.workspace_id == workspace.id)
        )
    ).scalar_one_or_none()
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan not found")
    return scan


@router.post("/{scan_id}/cancel", response_model=ScanOut)
async def cancel_scan(
    scan_id: uuid.UUID,
    workspace: WorkspaceDep,
    session: SessionDep,
    user: CurrentUser,
) -> Scan:
    scan = (
        await session.execute(
            select(Scan).where(Scan.id == scan_id, Scan.workspace_id == workspace.id)
        )
    ).scalar_one_or_none()
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan not found")
    if scan.status in (ScanStatus.completed, ScanStatus.failed, ScanStatus.cancelled):
        raise HTTPException(status.HTTP_409_CONFLICT, f"Scan already {scan.status}")

    if scan.celery_task_id:
        from vektor.workers.celery_app import celery_app

        celery_app.control.revoke(scan.celery_task_id, terminate=True)

    scan.status = ScanStatus.cancelled
    await audit.record(
        session,
        actor=user.email,
        action="scan.cancel",
        target=scan.target,
        workspace_slug=workspace.slug,
        detail={"scan_id": str(scan.id)},
    )
    return scan
