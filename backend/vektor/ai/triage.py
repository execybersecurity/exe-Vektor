"""AI triage engine.

Scores each finding's exploit probability and priority. If a trained model
artifact is present (joblib) it is used; otherwise a transparent, weighted
heuristic stands in so the platform runs end-to-end with no ML training step.
Both paths emit per-feature contributions (a SHAP-style explanation).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from vektor.ai.features import FEATURE_NAMES, extract
from vektor.config import get_settings
from vektor.models.enums import FindingStatus
from vektor.scanners.base import RawFinding

_settings = get_settings()
_ARTIFACT = Path(__file__).parent / "artifacts" / "triage.joblib"

# Interpretable linear weights (used by the heuristic and as the model prior).
# Tuned so scores spread across the 0-10 range rather than saturating.
_WEIGHTS = {
    "cvss": 2.2,
    "severity_rank": 1.0,
    "poc_available": 1.1,
    "has_cve": 0.4,
    "internet_facing": 0.5,
    "high_value_keyword": 0.8,
    "patch_available": -0.2,  # a patch existing slightly lowers urgency of exposure window
}
_BIAS = -2.2


@dataclass(slots=True)
class ScoredFinding:
    ai_score: float  # 0..10 priority
    exploit_probability: float  # 0..1
    status: FindingStatus
    explanation: dict


def _sigmoid(x: float) -> float:
    import math

    return 1.0 / (1.0 + math.exp(-x))


class TriageEngine:
    """Loads a model if available; falls back to the weighted heuristic."""

    def __init__(self) -> None:
        self._model = self._load_model()

    def _load_model(self):  # noqa: ANN202
        if not _ARTIFACT.exists():
            return None
        try:
            import joblib

            return joblib.load(_ARTIFACT)
        except Exception:  # pragma: no cover - optional dependency / corrupt artifact
            return None

    def score(self, finding: RawFinding) -> ScoredFinding:
        features = extract(finding)
        values = features.as_dict()

        if self._model is not None:
            prob = float(self._model.predict_proba([features.as_list()])[0][1])
        else:
            logit = _BIAS + sum(_WEIGHTS[name] * values[name] for name in FEATURE_NAMES)
            prob = _sigmoid(logit)

        # Per-feature linear contributions for the explanation panel.
        contributions = {name: round(_WEIGHTS[name] * values[name], 3) for name in FEATURE_NAMES}
        top = sorted(contributions.items(), key=lambda kv: abs(kv[1]), reverse=True)[:3]

        ai_score = round(prob * 10.0, 1)
        status = FindingStatus.triaged
        # Very low-probability, no-CVE, non-keyword info findings are auto-resolved.
        if prob < 0.12 and not finding.cve and finding.severity.rank <= 1:
            status = FindingStatus.false_positive

        return ScoredFinding(
            ai_score=ai_score,
            exploit_probability=round(prob, 2),
            status=status,
            explanation={
                "model": _settings.triage_model,
                "method": "model" if self._model else "heuristic",
                "features": values,
                "contributions": contributions,
                "top_drivers": [name for name, _ in top],
            },
        )
