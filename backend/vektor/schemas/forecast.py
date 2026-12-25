"""Forecast schemas."""

from __future__ import annotations

from pydantic import BaseModel


class TrendingCVE(BaseModel):
    cve: str
    name: str
    eta_days: int
    note: str


class AssetExposure(BaseModel):
    asset: str
    probability: int


class ForecastOut(BaseModel):
    horizon_days: int
    model_version: str
    confidence: float
    historical: list[float]
    predicted: list[float | None]
    trending_cves: list[TrendingCVE]
    asset_exposure: list[AssetExposure]
    predicted_new_exposures: int
