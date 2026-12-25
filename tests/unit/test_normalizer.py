"""Normalizer: fingerprinting, dedup, severity backfill."""

from __future__ import annotations

from vektor.models.enums import Severity
from vektor.scanners.base import RawFinding
from vektor.scanners.normalizer import fingerprint, normalize, severity_from_cvss


def test_severity_from_cvss_bands() -> None:
    assert severity_from_cvss(9.8) is Severity.critical
    assert severity_from_cvss(7.5) is Severity.high
    assert severity_from_cvss(5.0) is Severity.medium
    assert severity_from_cvss(2.0) is Severity.low
    assert severity_from_cvss(0.0) is Severity.info


def test_fingerprint_is_stable_and_distinct() -> None:
    a = RawFinding(title="X", asset="a.com", source_tool="nuclei", cve="CVE-1")
    b = RawFinding(title="X", asset="a.com", source_tool="nuclei", cve="CVE-1")
    c = RawFinding(title="X", asset="b.com", source_tool="nuclei", cve="CVE-1")
    assert fingerprint(a) == fingerprint(b)
    assert fingerprint(a) != fingerprint(c)


def test_normalize_dedupes_keeping_highest_severity() -> None:
    low = RawFinding(title="X", asset="a.com", source_tool="t", cve="CVE-1", severity=Severity.low)
    high = RawFinding(
        title="X", asset="a.com", source_tool="t", cve="CVE-1", severity=Severity.high
    )
    out = normalize([low, high])
    assert len(out) == 1
    assert out[0].severity is Severity.high


def test_normalize_backfills_severity_from_cvss() -> None:
    f = RawFinding(title="Y", asset="a.com", source_tool="t", cvss=9.4)
    out = normalize([f])
    assert out[0].severity is Severity.critical
