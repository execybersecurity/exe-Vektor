"""Triage engine scoring and explanation."""

from __future__ import annotations

from vektor.ai.triage import TriageEngine
from vektor.models.enums import FindingStatus, Severity
from vektor.scanners.base import RawFinding


def _critical() -> RawFinding:
    return RawFinding(
        title="Fortinet SSL-VPN RCE",
        asset="api.acme.com",
        severity=Severity.critical,
        cve="CVE-2024-21762",
        cvss=9.8,
        source_tool="nuclei",
        poc_available=True,
        patch_available="FortiOS 7.6.1+",
    )


def _noise() -> RawFinding:
    return RawFinding(
        title="Server banner disclosed",
        asset="10.0.1.5",
        severity=Severity.info,
        source_tool="nmap",
    )


def test_critical_scores_high() -> None:
    scored = TriageEngine().score(_critical())
    assert scored.ai_score >= 9.0
    assert scored.exploit_probability >= 0.9
    assert scored.status is FindingStatus.triaged


def test_noise_is_auto_resolved() -> None:
    scored = TriageEngine().score(_noise())
    assert scored.status is FindingStatus.false_positive
    assert scored.ai_score < 3.0


def test_explanation_has_contributions_and_drivers() -> None:
    scored = TriageEngine().score(_critical())
    assert "contributions" in scored.explanation
    assert len(scored.explanation["top_drivers"]) == 3
    assert scored.explanation["method"] in ("heuristic", "model")


def test_scores_are_bounded() -> None:
    for f in (_critical(), _noise()):
        scored = TriageEngine().score(f)
        assert 0.0 <= scored.ai_score <= 10.0
        assert 0.0 <= scored.exploit_probability <= 1.0
