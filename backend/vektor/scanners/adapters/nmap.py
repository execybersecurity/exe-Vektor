"""Nmap adapter — port and service discovery.

Nmap (https://nmap.org) is an industry-standard open-source network scanner.
Parsing targets its greppable (-oG) output for portability.
"""

from __future__ import annotations

import re

from vektor.models.enums import AssetKind, Severity
from vektor.scanners.base import DiscoveredAsset, RawFinding, ScannerAdapter, ToolResult

_PORT_RE = re.compile(r"(\d+)/open/tcp//([a-z0-9_-]*)//([^/,]*)", re.I)
# Services that are notable when exposed without auth.
_NOTABLE = {
    "6379": ("Redis", Severity.high, "Redis exposed; verify authentication (requirepass)."),
    "27017": ("MongoDB", Severity.high, "MongoDB exposed; verify auth and bindIp."),
    "9200": ("Elasticsearch", Severity.medium, "Elasticsearch exposed; restrict access."),
    "3389": ("RDP", Severity.medium, "RDP exposed to network; restrict and enable NLA."),
}


class NmapAdapter(ScannerAdapter):
    tool_name = "nmap"
    category = "ports"
    noise = 2

    def build_command(self, target: str, options: dict) -> list[str]:
        full = options.get("full_ports")
        ports = ["-p-"] if full else ["--top-ports", "1000"]
        return ["nmap", "-sS", "-sV", "-Pn", "-oG", "-", "--open", *ports, target]

    def parse(self, raw_stdout: str, target: str) -> ToolResult:
        result = ToolResult()
        for match in _PORT_RE.finditer(raw_stdout):
            port, service, version = match.group(1), match.group(2), match.group(3).strip()
            result.assets.append(
                DiscoveredAsset(AssetKind.service, f"{target}:{port}/{service or 'tcp'}")
            )
            result.log_lines.append(
                ("success", f"[+] {port}/tcp open  {service} {version}".rstrip())
            )
            if port in _NOTABLE:
                name, sev, note = _NOTABLE[port]
                result.log_lines.append(("warning", f"[!] {port}/tcp open — {name}"))
                result.findings.append(
                    RawFinding(
                        title=f"Exposed {name} service on port {port}",
                        asset=f"{target}:{port}",
                        severity=sev,
                        description=note,
                        source_tool=self.tool_name,
                        evidence={"port": port, "service": service, "version": version},
                    )
                )
        return result

    def simulate(self, target: str, options: dict) -> ToolResult:
        result = ToolResult()
        baseline = [
            ("22", "ssh", "OpenSSH 9.0"),
            ("80", "http", "nginx 1.25"),
            ("443", "https", "nginx 1.25 (TLS 1.3)"),
            ("6379", "redis", "Redis 7.0.9"),
        ]
        for port, service, version in baseline:
            result.assets.append(DiscoveredAsset(AssetKind.service, f"{target}:{port}/{service}"))
            level = "warning" if port in _NOTABLE else "success"
            prefix = "[!]" if port in _NOTABLE else "[+]"
            result.log_lines.append((level, f"{prefix} {port}/tcp open  {service} {version}"))
            if port in _NOTABLE:
                name, sev, note = _NOTABLE[port]
                result.findings.append(
                    RawFinding(
                        title=f"Exposed {name} service on port {port}",
                        asset=f"{target}:{port}",
                        severity=sev,
                        description=note,
                        source_tool=self.tool_name,
                        poc_available=port == "6379",
                        evidence={"port": port, "service": service, "version": version},
                    )
                )
        return result
