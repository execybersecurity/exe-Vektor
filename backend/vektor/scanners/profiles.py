"""Scan-mode profiles — declarative tool pipelines per mode.

A profile is an ordered list of stages. Each stage names a tool adapter, a human
phase label, and per-stage options. The engine runs stages in order, feeding
discovered assets forward. ``max_noise`` caps which tools may run in quiet modes.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from vektor.models.enums import ScanMode


@dataclass(frozen=True, slots=True)
class Stage:
    tool: str
    phase: str
    options: dict = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Profile:
    mode: ScanMode
    description: str
    stages: tuple[Stage, ...]
    max_noise: int = 3


_PROFILES: dict[ScanMode, Profile] = {
    ScanMode.recon: Profile(
        ScanMode.recon,
        "Discovery only — subdomains and live hosts, no vuln testing.",
        (
            Stage("subfinder", "OSINT & Subdomain Enumeration"),
            Stage("amass", "Passive DNS enumeration"),
            Stage("httpx", "HTTP probing"),
        ),
        max_noise=1,
    ),
    ScanMode.stealth: Profile(
        ScanMode.stealth,
        "Low-noise passive reconnaissance only.",
        (
            Stage("subfinder", "Passive subdomain enumeration"),
            Stage("theHarvester", "Passive OSINT enrichment"),
        ),
        max_noise=0,
    ),
    ScanMode.osint: Profile(
        ScanMode.osint,
        "Passive OSINT: subdomains, emails, exposed endpoints.",
        (
            Stage("subfinder", "Subdomain enumeration"),
            Stage("theHarvester", "OSINT enrichment"),
        ),
        max_noise=0,
    ),
    ScanMode.web: Profile(
        ScanMode.web,
        "Web-application focus: probing + active web testing.",
        (
            Stage("httpx", "HTTP probing"),
            Stage("nuclei", "Template vulnerability scan"),
            Stage("zap", "Active web-application scan"),
        ),
    ),
    ScanMode.fullportonly: Profile(
        ScanMode.fullportonly,
        "All 65535 TCP ports; no vuln testing.",
        (Stage("nmap", "Full TCP port scan", {"full_ports": True}),),
        max_noise=2,
    ),
    ScanMode.vuln: Profile(
        ScanMode.vuln,
        "Vulnerability assessment against known services.",
        (
            Stage("nmap", "Service discovery"),
            Stage("nuclei", "Template vulnerability scan"),
        ),
    ),
    ScanMode.normal: Profile(
        ScanMode.normal,
        "Full recon + vulnerability assessment (default).",
        (
            Stage("subfinder", "OSINT & Subdomain Enumeration"),
            Stage("amass", "Passive DNS enumeration"),
            Stage("httpx", "HTTP probing"),
            Stage("nmap", "Port scanning"),
            Stage("nuclei", "Vulnerability assessment"),
            Stage("zap", "Web-application scan"),
            Stage("theHarvester", "OSINT enrichment"),
        ),
    ),
    ScanMode.bruteforce: Profile(
        ScanMode.bruteforce,
        "Authentication testing (requires explicit per-scan opt-in).",
        (
            Stage("nmap", "Service discovery"),
            Stage("nuclei", "Default-credential templates", {"tags": "default-login"}),
        ),
    ),
    ScanMode.airstrike: Profile(
        ScanMode.airstrike,
        "Mass-target sweep — runs the recon profile across many hosts.",
        (
            Stage("subfinder", "Subdomain enumeration"),
            Stage("httpx", "HTTP probing"),
            Stage("nuclei", "Template vulnerability scan"),
        ),
    ),
}


def get_profile(mode: ScanMode) -> Profile:
    return _PROFILES[mode]


def all_profiles() -> dict[ScanMode, Profile]:
    return dict(_PROFILES)
