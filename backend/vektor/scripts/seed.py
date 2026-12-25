"""Seed a demo workspace, operator user, and representative findings.

Idempotent: safe to run repeatedly. Invoked by ``make seed``.
"""

from __future__ import annotations

import asyncio

from sqlalchemy import select

from vektor.ai.correlation import correlate_chains
from vektor.ai.triage import TriageEngine
from vektor.core.security import hash_password
from vektor.database import SessionLocal, init_models
from vektor.models.enums import AssetKind, ScanMode, ScanStatus, UserRole, WorkspaceStatus
from vektor.models.finding import Finding
from vektor.models.scan import Scan
from vektor.models.user import User
from vektor.models.workspace import Asset, Workspace
from vektor.scanners.adapters.nmap import NmapAdapter
from vektor.scanners.adapters.vuln import NucleiAdapter, ZapAdapter
from vektor.scanners.normalizer import fingerprint, normalize

DEMO_EMAIL = "operator@vektor.local"
DEMO_PASSWORD = "vektor-demo"  # noqa: S105 - demo only; change on first login
DEMO_SLUG = "acme-corp-q2"


async def seed() -> None:
    await init_models()
    async with SessionLocal() as session:
        # Operator
        user = (
            await session.execute(select(User).where(User.email == DEMO_EMAIL))
        ).scalar_one_or_none()
        if user is None:
            user = User(
                email=DEMO_EMAIL,
                full_name="Demo Operator",
                hashed_password=hash_password(DEMO_PASSWORD),
                role=UserRole.operator,
            )
            session.add(user)
            await session.flush()

        # Workspace
        ws = (
            await session.execute(select(Workspace).where(Workspace.slug == DEMO_SLUG))
        ).scalar_one_or_none()
        if ws is not None:
            print(f"Workspace '{DEMO_SLUG}' already seeded.")
            return

        ws = Workspace(
            slug=DEMO_SLUG,
            name="acme-corp-q2",
            engagement_type="Bug Bounty · External Perimeter",
            status=WorkspaceStatus.active,
            scope_in=["acme.com", "*.acme.com", "10.0.1.0/24"],
            scope_out=["billing.acme.com"],
            authorization_ref="SOW-2026-ACME-Q2",
            owner_id=user.id,
        )
        session.add(ws)
        await session.flush()

        for value, kind in [
            ("acme.com", AssetKind.domain),
            ("api.acme.com", AssetKind.subdomain),
            ("admin.acme.com", AssetKind.subdomain),
            ("cache-01.acme.com", AssetKind.subdomain),
            ("10.0.1.45", AssetKind.ip),
        ]:
            session.add(Asset(workspace_id=ws.id, kind=kind, value=value, discovered_by="seed"))

        scan = Scan(
            workspace_id=ws.id,
            target="api.acme.com",
            mode=ScanMode.normal,
            status=ScanStatus.completed,
            options={"ai_triage": True, "osint": True, "auto_report": True},
            authorized=True,
            authorized_by=DEMO_EMAIL,
            progress=100,
            current_stage="complete",
        )
        session.add(scan)
        await session.flush()

        # Build realistic findings via the adapters' simulation output.
        raws = []
        raws += NucleiAdapter().simulate("api.acme.com", {}).findings
        raws += ZapAdapter().simulate("api.acme.com", {}).findings
        raws += NmapAdapter().simulate("cache-01.acme.com", {}).findings
        raws = normalize(raws)

        triage = TriageEngine()
        persisted: list[Finding] = []
        for raw in raws:
            scored = triage.score(raw)
            finding = Finding(
                workspace_id=ws.id,
                scan_id=scan.id,
                title=raw.title,
                description=raw.description,
                asset=raw.asset,
                cve=raw.cve,
                cvss=raw.cvss,
                cvss_vector=raw.cvss_vector,
                severity=raw.severity,
                source_tool=raw.source_tool,
                evidence=raw.evidence,
                fingerprint=fingerprint(raw),
                poc_available=raw.poc_available,
                patch_available=raw.patch_available,
                ai_score=scored.ai_score,
                exploit_probability=scored.exploit_probability,
                ai_explanation=scored.explanation,
                status=scored.status,
            )
            session.add(finding)
            persisted.append(finding)
        await session.flush()

        for chain in correlate_chains(ws.id, persisted):
            session.add(chain)

        await session.commit()
        print(f"Seeded workspace '{DEMO_SLUG}' with {len(persisted)} findings.")
        print(f"Login: {DEMO_EMAIL} / {DEMO_PASSWORD}  (change this immediately)")


def main() -> None:
    asyncio.run(seed())


if __name__ == "__main__":  # pragma: no cover
    main()
