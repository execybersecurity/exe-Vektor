"""Passive/active recon adapters: subfinder, amass, httpx, theHarvester.

All wrap well-known open-source OSINT/recon tools. Passive modes (subfinder,
theHarvester, crt.sh) are low-noise and safe for stealth profiles.
"""

from __future__ import annotations

import json
import re

from vektor.models.enums import AssetKind, Severity
from vektor.scanners.base import DiscoveredAsset, RawFinding, ScannerAdapter, ToolResult

_SUB_RE = re.compile(r"^[a-z0-9_.-]+\.[a-z]{2,}$", re.I)


class SubfinderAdapter(ScannerAdapter):
    tool_name = "subfinder"
    category = "recon"
    noise = 0

    def build_command(self, target: str, options: dict) -> list[str]:
        return ["subfinder", "-silent", "-d", target]

    def parse(self, raw_stdout: str, target: str) -> ToolResult:
        result = ToolResult()
        for line in raw_stdout.splitlines():
            host = line.strip()
            if host and _SUB_RE.match(host):
                result.assets.append(DiscoveredAsset(AssetKind.subdomain, host))
        result.log_lines.append(("success", f"[+] subfinder: {len(result.assets)} subdomains"))
        return result

    def simulate(self, target: str, options: dict) -> ToolResult:
        result = ToolResult()
        for sub in ("www", "api", "dev", "staging", "admin", "mail", "vpn", "cache-01"):
            result.assets.append(DiscoveredAsset(AssetKind.subdomain, f"{sub}.{target}"))
        result.log_lines.append(
            ("success", f"[+] subfinder: {len(result.assets)} subdomains discovered")
        )
        return result


class AmassAdapter(ScannerAdapter):
    tool_name = "amass"
    category = "recon"
    noise = 1

    def build_command(self, target: str, options: dict) -> list[str]:
        return ["amass", "enum", "-passive", "-d", target, "-json", "-"]

    def parse(self, raw_stdout: str, target: str) -> ToolResult:
        result = ToolResult()
        for line in raw_stdout.splitlines():
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            name = record.get("name")
            if name:
                result.assets.append(DiscoveredAsset(AssetKind.subdomain, name))
        result.log_lines.append(("success", f"[+] amass: {len(result.assets)} hosts via OSINT"))
        return result

    def simulate(self, target: str, options: dict) -> ToolResult:
        result = ToolResult()
        for sub in ("gw", "portal", "legacy", "test", "internal", "metrics"):
            result.assets.append(DiscoveredAsset(AssetKind.subdomain, f"{sub}.{target}"))
        result.log_lines.append(
            ("success", f"[+] amass: {len(result.assets)} additional hosts via OSINT")
        )
        return result


class HttpxAdapter(ScannerAdapter):
    tool_name = "httpx"
    category = "web"
    noise = 1

    def build_command(self, target: str, options: dict) -> list[str]:
        return ["httpx", "-silent", "-json", "-title", "-tech-detect", "-u", target]

    def parse(self, raw_stdout: str, target: str) -> ToolResult:
        result = ToolResult()
        for line in raw_stdout.splitlines():
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            url = record.get("url", "")
            if url:
                result.assets.append(DiscoveredAsset(AssetKind.url, url))
                tech = ",".join(record.get("tech", []))
                result.log_lines.append(("info", f"[+] httpx {url} [{tech}]"))
        return result

    def simulate(self, target: str, options: dict) -> ToolResult:
        result = ToolResult()
        url = f"https://{target}"
        result.assets.append(DiscoveredAsset(AssetKind.url, url))
        result.log_lines.append(("info", f"[+] httpx {url} [nginx,React]"))
        return result


class TheHarvesterAdapter(ScannerAdapter):
    tool_name = "theHarvester"
    category = "osint"
    noise = 0

    def build_command(self, target: str, options: dict) -> list[str]:
        return ["theHarvester", "-d", target, "-b", "all", "-f", "-"]

    def parse(self, raw_stdout: str, target: str) -> ToolResult:
        result = ToolResult()
        emails = re.findall(r"[A-Za-z0-9._%+-]+@" + re.escape(target), raw_stdout)
        result.log_lines.append(("success", f"[+] theHarvester: {len(set(emails))} emails"))
        if emails:
            result.findings.append(
                RawFinding(
                    title="Exposed corporate email addresses (OSINT)",
                    asset=target,
                    severity=Severity.info,
                    description=(
                        "Email addresses discoverable via OSINT widen the phishing surface."
                    ),
                    source_tool=self.tool_name,
                    evidence={"count": len(set(emails))},
                )
            )
        return result

    def simulate(self, target: str, options: dict) -> ToolResult:
        result = ToolResult()
        result.log_lines.append(("success", "[+] theHarvester: 34 emails discovered"))
        result.findings.append(
            RawFinding(
                title="Exposed corporate email addresses (OSINT)",
                asset=target,
                severity=Severity.info,
                description="34 email addresses discoverable via OSINT widen the phishing surface.",
                source_tool=self.tool_name,
                evidence={"count": 34},
            )
        )
        return result
