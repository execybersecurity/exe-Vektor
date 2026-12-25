"""Report generation endpoints (RAG narrator)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select

from vektor.ai.narrator import ReportNarrator
from vektor.api.deps import CurrentUser, SessionDep, WorkspaceDep
from vektor.core import audit
from vektor.models.enums import ReportStatus
from vektor.models.finding import Finding
from vektor.models.report import Report
from vektor.schemas.report import ReportCreate, ReportOut

router = APIRouter(prefix="/api/workspaces/{slug}/reports", tags=["reports"])


@router.get("", response_model=list[ReportOut])
async def list_reports(
    workspace: WorkspaceDep, session: SessionDep, _user: CurrentUser
) -> list[Report]:
    rows = await session.execute(
        select(Report).where(Report.workspace_id == workspace.id).order_by(Report.created_at.desc())
    )
    return list(rows.scalars().all())


@router.post("", response_model=ReportOut, status_code=status.HTTP_201_CREATED)
async def generate_report(
    payload: ReportCreate,
    workspace: WorkspaceDep,
    session: SessionDep,
    user: CurrentUser,
) -> Report:
    findings = list(
        (
            await session.execute(
                select(Finding)
                .where(Finding.workspace_id == workspace.id)
                .order_by(Finding.ai_score.desc())
            )
        )
        .scalars()
        .all()
    )

    narrator = ReportNarrator()
    result = await narrator.generate(
        workspace=workspace,
        findings=findings,
        report_type=payload.report_type,
        framework=payload.framework,
        extra_context=payload.context,
    )

    report = Report(
        workspace_id=workspace.id,
        title=result.title,
        report_type=payload.report_type,
        framework=payload.framework,
        status=ReportStatus.ready,
        content_md=result.content_md,
        model_backend=result.backend,
        confidence=result.confidence,
    )
    session.add(report)
    await session.flush()
    await audit.record(
        session,
        actor=user.email,
        action="report.generate",
        target=report.title,
        workspace_slug=workspace.slug,
        detail={"type": payload.report_type.value, "backend": result.backend},
    )
    return report


@router.get("/{report_id}", response_model=ReportOut)
async def get_report(
    report_id: uuid.UUID, workspace: WorkspaceDep, session: SessionDep, _user: CurrentUser
) -> Report:
    report = (
        await session.execute(
            select(Report).where(Report.id == report_id, Report.workspace_id == workspace.id)
        )
    ).scalar_one_or_none()
    if report is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Report not found")
    return report
