"""Celery scan task: orchestrate tools, persist findings, triage, correlate, report."""

from __future__ import annotations

import asyncio
import contextlib
import json
import uuid
from datetime import UTC, datetime

import redis
from sqlalchemy import select

from vektor.ai.correlation import correlate_chains
from vektor.ai.triage import TriageEngine
from vektor.config import get_settings
from vektor.core.redaction import redact
from vektor.core.scope import ScopeGuard
from vektor.database import SessionLocal
from vektor.models.enums import AssetKind, ReportStatus, ScanStatus
from vektor.models.finding import Finding
from vektor.models.report import Report
from vektor.models.scan import Scan
from vektor.models.workspace import Asset, Workspace
from vektor.scanners.engine import ScanEngine
from vektor.scanners.normalizer import fingerprint
from vektor.workers.celery_app import celery_app

_settings = get_settings()
_redis = redis.from_url(_settings.redis_url)


def _publish(scan_id: str, level: str, text: str) -> None:
    """Synchronous console publish (worker runs outside the API event loop)."""
    payload = {
        "ts": datetime.now(UTC).strftime("%H:%M:%S"),
        "level": level,
        "text": redact(text),
    }
    with contextlib.suppress(redis.RedisError):
        _redis.publish(f"vektor:scan:{scan_id}", json.dumps(payload))


@celery_app.task(name="vektor.run_scan", bind=True)
def run_scan(self, scan_id: str) -> dict:  # noqa: ANN001
    """Entry point invoked by the API. Bridges to the async implementation."""
    return asyncio.run(_run_scan_async(scan_id))


async def _run_scan_async(scan_id: str) -> dict:
    async with SessionLocal() as session:
        scan = (
            await session.execute(select(Scan).where(Scan.id == uuid.UUID(scan_id)))
        ).scalar_one_or_none()
        if scan is None:
            return {"error": "scan not found"}

        workspace = (
            await session.execute(select(Workspace).where(Workspace.id == scan.workspace_id))
        ).scalar_one()

        scan.status = ScanStatus.running
        scan.started_at = datetime.now(UTC)
        await session.commit()

        guard = ScopeGuard(workspace.scope_in, workspace.scope_out)

        progress_state: dict[str, object] = {"pct": 0, "stage": ""}

        def on_log(level: str, text: str) -> None:
            _publish(scan_id, level, text)

        def on_progress(pct: int, stage: str) -> None:
            progress_state["pct"] = pct
            progress_state["stage"] = stage
            _publish(scan_id, "info", f"[{pct}%] {stage}")

        engine = ScanEngine(guard, log=on_log, progress=on_progress)

        try:
            outcome = engine.run_mode(scan.target, scan.mode, scan.options)
        except Exception as exc:  # noqa: BLE001
            scan.status = ScanStatus.failed
            scan.error = redact(str(exc))[:500]
            scan.finished_at = datetime.now(UTC)
            await session.commit()
            _publish(scan_id, "error", f"Scan failed: {scan.error}")
            return {"error": scan.error}

        # Persist discovered assets (deduped against existing).
        existing_assets = {
            a.value
            for a in (
                await session.execute(select(Asset).where(Asset.workspace_id == workspace.id))
            )
            .scalars()
            .all()
        }
        for asset in outcome.assets:
            if asset.value not in existing_assets:
                session.add(
                    Asset(
                        workspace_id=workspace.id,
                        kind=AssetKind(asset.kind),
                        value=asset.value,
                        discovered_by=scan.mode.value,
                    )
                )
                existing_assets.add(asset.value)

        # Persist findings with AI triage.
        triage = TriageEngine()
        persisted: list[Finding] = []
        ai_enabled = bool(scan.options.get("ai_triage", True))
        for raw in outcome.findings:
            fp = fingerprint(raw)
            dup = (
                await session.execute(
                    select(Finding).where(
                        Finding.workspace_id == workspace.id, Finding.fingerprint == fp
                    )
                )
            ).scalar_one_or_none()
            if dup is not None:
                continue

            finding = Finding(
                workspace_id=workspace.id,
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
                fingerprint=fp,
                poc_available=raw.poc_available,
                patch_available=raw.patch_available,
            )
            if ai_enabled:
                scored = triage.score(raw)
                finding.ai_score = scored.ai_score
                finding.exploit_probability = scored.exploit_probability
                finding.ai_explanation = scored.explanation
                finding.status = scored.status
                if scored.ai_score >= 9.0:
                    _publish(
                        scan_id,
                        "success",
                        f"[AI] {raw.cve or raw.title[:30]} score {scored.ai_score} "
                        f"exploit {int(scored.exploit_probability * 100)}%",
                    )
            session.add(finding)
            persisted.append(finding)

        await session.flush()

        # Correlate attack chains across the workspace's findings.
        if ai_enabled and persisted:
            chains = correlate_chains(workspace.id, persisted)
            for chain in chains:
                session.add(chain)
                _publish(scan_id, "success", f"[AI] Attack chain detected: {chain.name}")

        # Optional auto-report.
        if scan.options.get("auto_report"):
            session.add(
                Report(
                    workspace_id=workspace.id,
                    title=f"Auto report — {scan.target} ({scan.mode.value})",
                    report_type="executive",
                    status=ReportStatus.draft,
                    content_md="",
                    model_backend="pending",
                )
            )

        scan.status = ScanStatus.completed
        scan.progress = 100
        scan.current_stage = "complete"
        scan.finished_at = datetime.now(UTC)
        await session.commit()

        _publish(scan_id, "success", f"[\u2713] {len(persisted)} new findings persisted.")
        return {
            "scan_id": scan_id,
            "findings": len(persisted),
            "assets": len(outcome.assets),
            "status": "completed",
        }
