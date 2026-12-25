"""Shared enumerations used across models, schemas, and the engine."""

from __future__ import annotations

from enum import StrEnum


class Severity(StrEnum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"

    @property
    def rank(self) -> int:
        return {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}[self.value]


class ScanMode(StrEnum):
    normal = "normal"
    recon = "recon"
    stealth = "stealth"
    web = "web"
    osint = "osint"
    fullportonly = "fullportonly"
    vuln = "vuln"
    bruteforce = "bruteforce"
    airstrike = "airstrike"


class ScanStatus(StrEnum):
    queued = "queued"
    running = "running"
    completed = "completed"
    failed = "failed"
    cancelled = "cancelled"


class WorkspaceStatus(StrEnum):
    active = "active"
    paused = "paused"
    complete = "complete"
    archived = "archived"


class FindingStatus(StrEnum):
    open = "open"
    triaged = "triaged"
    confirmed = "confirmed"
    suppressed = "suppressed"
    resolved = "resolved"
    false_positive = "false_positive"


class AssetKind(StrEnum):
    domain = "domain"
    subdomain = "subdomain"
    ip = "ip"
    url = "url"
    service = "service"


class ReportType(StrEnum):
    executive = "executive"
    technical = "technical"
    remediation = "remediation"
    compliance = "compliance"
    full = "full"


class ReportStatus(StrEnum):
    generating = "generating"
    draft = "draft"
    ready = "ready"
    failed = "failed"


class UserRole(StrEnum):
    admin = "admin"
    operator = "operator"
    analyst = "analyst"
    viewer = "viewer"
