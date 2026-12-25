"""Attack-surface forecast endpoint."""

from __future__ import annotations

from fastapi import APIRouter
from sqlalchemy import select

from vektor.ai.forecast import AttackForecaster
from vektor.api.deps import CurrentUser, SessionDep, WorkspaceDep
from vektor.models.finding import Finding
from vektor.schemas.forecast import ForecastOut

router = APIRouter(prefix="/api/workspaces/{slug}/forecast", tags=["forecast"])


@router.get("", response_model=ForecastOut)
async def get_forecast(
    workspace: WorkspaceDep,
    session: SessionDep,
    _user: CurrentUser,
    horizon: int = 30,
) -> ForecastOut:
    findings = list(
        (await session.execute(select(Finding).where(Finding.workspace_id == workspace.id)))
        .scalars()
        .all()
    )
    forecaster = AttackForecaster()
    return forecaster.forecast(workspace=workspace, findings=findings, horizon_days=horizon)
