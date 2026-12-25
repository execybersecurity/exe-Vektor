"""Forecaster output shape and bounds."""

from __future__ import annotations

import uuid
from types import SimpleNamespace

from vektor.ai.forecast import AttackForecaster
from vektor.models.enums import Severity
from vektor.models.finding import Finding


def _ws():
    return SimpleNamespace(id=uuid.uuid4(), name="ws", slug="ws", scope_in=["acme.com"])


def _finding(score: float, asset: str) -> Finding:
    return Finding(
        id=uuid.uuid4(),
        workspace_id=uuid.uuid4(),
        scan_id=uuid.uuid4(),
        title="f",
        asset=asset,
        severity=Severity.high,
        ai_score=score,
        cvss=score,
        fingerprint=str(uuid.uuid4()),
    )


def test_forecast_shapes() -> None:
    fc = AttackForecaster().forecast(
        workspace=_ws(),
        findings=[_finding(9.0, "api.acme.com"), _finding(5.0, "mail.acme.com")],
        horizon_days=30,
    )
    assert fc.horizon_days == 30
    assert len(fc.historical) == 30
    non_null = [p for p in fc.predicted if p is not None]
    assert len(non_null) == 30
    assert all(0 <= v <= 100 for v in fc.historical)
    assert 0.0 <= fc.confidence <= 1.0
    assert len(fc.trending_cves) >= 1


def test_asset_exposure_ranked_desc() -> None:
    fc = AttackForecaster().forecast(
        workspace=_ws(),
        findings=[_finding(2.0, "a.acme.com"), _finding(9.0, "b.acme.com")],
        horizon_days=30,
    )
    probs = [e.probability for e in fc.asset_exposure]
    assert probs == sorted(probs, reverse=True)
