"""Feature extraction for the triage classifier.

Features are intentionally interpretable so SHAP-style explanations map back to
concepts a security analyst recognizes.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass

from vektor.models.enums import Severity
from vektor.scanners.base import RawFinding

# Service keywords that materially raise exploit likelihood when exposed.
_HIGH_VALUE_KEYWORDS = (
    "rce",
    "command injection",
    "sql injection",
    "ssl-vpn",
    "deserial",
    "auth bypass",
    "default cred",
    "unauth",
    "redis",
    "mongodb",
)

FEATURE_NAMES = (
    "cvss",
    "severity_rank",
    "poc_available",
    "has_cve",
    "internet_facing",
    "high_value_keyword",
    "patch_available",
)


@dataclass(slots=True)
class FeatureVector:
    cvss: float
    severity_rank: float
    poc_available: float
    has_cve: float
    internet_facing: float
    high_value_keyword: float
    patch_available: float

    def as_list(self) -> list[float]:
        return [getattr(self, name) for name in FEATURE_NAMES]

    def as_dict(self) -> dict[str, float]:
        return asdict(self)


def extract(finding: RawFinding) -> FeatureVector:
    text = f"{finding.title} {finding.description}".lower()
    keyword_hit = any(k in text for k in _HIGH_VALUE_KEYWORDS)
    # A public asset (domain/url) is treated as internet-facing; raw IPs may be internal.
    internet_facing = any(c.isalpha() for c in finding.asset.split(":")[0])
    return FeatureVector(
        cvss=finding.cvss / 10.0,
        severity_rank=finding.severity.rank / Severity.critical.rank,
        poc_available=1.0 if finding.poc_available else 0.0,
        has_cve=1.0 if finding.cve else 0.0,
        internet_facing=1.0 if internet_facing else 0.0,
        high_value_keyword=1.0 if keyword_hit else 0.0,
        patch_available=1.0 if finding.patch_available else 0.0,
    )
