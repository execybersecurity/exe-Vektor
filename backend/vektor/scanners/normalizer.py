"""Normalize raw findings: fingerprint, de-duplicate, and infer severity from CVSS."""

from __future__ import annotations

import hashlib

from vektor.models.enums import Severity
from vektor.scanners.base import RawFinding


def fingerprint(finding: RawFinding) -> str:
    """Stable identity for de-duplication across scans."""
    key = f"{finding.source_tool}|{finding.title}|{finding.asset}|{finding.cve}".lower()
    return hashlib.sha256(key.encode()).hexdigest()[:40]


def severity_from_cvss(cvss: float) -> Severity:
    if cvss >= 9.0:
        return Severity.critical
    if cvss >= 7.0:
        return Severity.high
    if cvss >= 4.0:
        return Severity.medium
    if cvss > 0.0:
        return Severity.low
    return Severity.info


def normalize(findings: list[RawFinding]) -> list[RawFinding]:
    """De-duplicate by fingerprint and backfill severity from CVSS when missing."""
    seen: dict[str, RawFinding] = {}
    for finding in findings:
        if finding.cvss and finding.severity is Severity.info:
            finding.severity = severity_from_cvss(finding.cvss)
        fp = fingerprint(finding)
        # Keep the highest-severity instance of a duplicate.
        existing = seen.get(fp)
        if existing is None or finding.severity.rank > existing.severity.rank:
            seen[fp] = finding
    return list(seen.values())
