"""Report narrator grounding."""

from __future__ import annotations

import uuid

import pytest

from vektor.ai.narrator import ReportNarrator
from vektor.models.enums import ReportType, Severity
from vektor.models.finding import Finding


class _WS:
    id = uuid.uuid4()
    name = "acme-corp-q2"
    slug = "acme-corp-q2"
    scope_in = ["*.acme.com"]


def _finding() -> Finding:
    return Finding(
        id=uuid.uuid4(),
        workspace_id=_WS.id,
        scan_id=uuid.uuid4(),
        title="Fortinet SSL-VPN RCE",
        description="Unauth RCE.",
        asset="api.acme.com",
        cve="CVE-2024-21762",
        cvss=9.8,
        severity=Severity.critical,
        ai_score=9.7,
        exploit_probability=0.97,
        source_tool="nuclei",
        fingerprint=str(uuid.uuid4()),
        patch_available="FortiOS 7.6.1+",
    )


@pytest.mark.asyncio
async def test_self_hosted_report_is_grounded() -> None:
    r = await ReportNarrator().generate(
        workspace=_WS(),
        findings=[_finding()],
        report_type=ReportType.executive,
        framework="NIST CSF 2.0",
    )
    assert r.backend == "self_hosted"
    # Grounded figures appear verbatim.
    assert "1 critical" in r.content_md
    assert "CVE-2024-21762" in r.content_md
    assert "acme-corp-q2" in r.title


@pytest.mark.asyncio
async def test_technical_report_lists_findings() -> None:
    r = await ReportNarrator().generate(
        workspace=_WS(),
        findings=[_finding()],
        report_type=ReportType.technical,
        framework="MITRE ATT&CK",
    )
    assert "Technical findings" in r.content_md
    assert "FortiOS 7.6.1+" in r.content_md
