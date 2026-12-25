"""Vulnerability adapters: nuclei (template scanner) and OWASP ZAP (web app).

Both are mainstream open-source scanners. Nuclei (ProjectDiscovery) runs community
templates; ZAP (OWASP) performs active web-app testing. Simulation emits a realistic
mix grounded in well-known public CVEs so the triage/forecast pipeline has data.
"""

from __future__ import annotations

import json

from vektor.models.enums import Severity
from vektor.scanners.base import RawFinding, ScannerAdapter, ToolResult

_NUCLEI_SEVERITY = {
    "critical": Severity.critical,
    "high": Severity.high,
    "medium": Severity.medium,
    "low": Severity.low,
    "info": Severity.info,
}


class NucleiAdapter(ScannerAdapter):
    tool_name = "nuclei"
    category = "vuln"
    noise = 2

    def build_command(self, target: str, options: dict) -> list[str]:
        return ["nuclei", "-silent", "-jsonl", "-u", target]

    def parse(self, raw_stdout: str, target: str) -> ToolResult:
        result = ToolResult()
        for line in raw_stdout.splitlines():
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            info = record.get("info", {})
            sev = _NUCLEI_SEVERITY.get(info.get("severity", "info"), Severity.info)
            cve = next(
                (c.upper() for c in info.get("classification", {}).get("cve-id", []) or []),
                "",
            )
            result.findings.append(
                RawFinding(
                    title=info.get("name", record.get("template-id", "nuclei finding")),
                    asset=record.get("matched-at", target),
                    severity=sev,
                    description=info.get("description", ""),
                    cve=cve,
                    cvss=float(info.get("classification", {}).get("cvss-score", 0.0) or 0.0),
                    source_tool=self.tool_name,
                    evidence={"template": record.get("template-id", "")},
                )
            )
        result.log_lines.append(("info", f"[nuclei] {len(result.findings)} matches on {target}"))
        return result

    def simulate(self, target: str, options: dict) -> ToolResult:
        result = ToolResult()
        catalog = [
            RawFinding(
                title="Fortinet SSL-VPN Heap Buffer Overflow RCE",
                asset=target,
                severity=Severity.critical,
                description=(
                    "Out-of-bounds write in FortiOS SSL-VPN allows a remote unauthenticated "
                    "attacker to execute arbitrary code via crafted HTTP requests."
                ),
                cve="CVE-2024-21762",
                cvss=9.8,
                cvss_vector="AV:N/AC:L/PR:N/UI:N",
                source_tool=self.tool_name,
                poc_available=True,
                patch_available="FortiOS 7.6.1+",
                evidence={"template": "CVE-2024-21762"},
            ),
            RawFinding(
                title="PAN-OS Command Injection",
                asset=target,
                severity=Severity.critical,
                description="Command injection in the GlobalProtect feature of PAN-OS.",
                cve="CVE-2024-3400",
                cvss=9.4,
                cvss_vector="AV:N/AC:L/PR:N/UI:N",
                source_tool=self.tool_name,
                poc_available=True,
                patch_available="PAN-OS 11.1.2-h3+",
                evidence={"template": "CVE-2024-3400"},
            ),
            RawFinding(
                title="Exposed admin panel with default credentials",
                asset=f"admin.{target}",
                severity=Severity.high,
                description="Administrative interface reachable without authentication.",
                source_tool=self.tool_name,
                evidence={"template": "exposed-panels/admin-panel"},
            ),
        ]
        result.findings.extend(catalog)
        result.log_lines.append(("error", "[!!] CRITICAL: CVE-2024-21762 — SSL-VPN RCE"))
        result.log_lines.append(("info", f"[nuclei] {len(catalog)} matches on {target}"))
        return result


class ZapAdapter(ScannerAdapter):
    tool_name = "zap"
    category = "web"
    noise = 3

    def command_name(self) -> str:
        return "zap.sh"

    def build_command(self, target: str, options: dict) -> list[str]:
        return ["zap.sh", "-cmd", "-quickurl", target, "-quickout", "/dev/stdout"]

    def parse(self, raw_stdout: str, target: str) -> ToolResult:
        result = ToolResult()
        try:
            doc = json.loads(raw_stdout)
        except json.JSONDecodeError:
            return result
        for alert in doc.get("site", [{}])[0].get("alerts", []):
            sev = {"3": Severity.high, "2": Severity.medium, "1": Severity.low}.get(
                alert.get("riskcode", "0"), Severity.info
            )
            result.findings.append(
                RawFinding(
                    title=alert.get("name", "ZAP alert"),
                    asset=target,
                    severity=sev,
                    description=alert.get("desc", ""),
                    source_tool=self.tool_name,
                    evidence={"cweid": alert.get("cweid", "")},
                )
            )
        return result

    def simulate(self, target: str, options: dict) -> ToolResult:
        result = ToolResult()
        result.findings.append(
            RawFinding(
                title="SQL Injection — /api/auth login endpoint",
                asset=f"{target}/api/auth",
                severity=Severity.high,
                description=(
                    "UNION-based SQL injection in the username parameter; extraction of the "
                    "users table (including password hashes) confirmed. Potential PII breach."
                ),
                cvss=8.1,
                source_tool=self.tool_name,
                poc_available=True,
                evidence={"parameter": "username", "technique": "UNION"},
            )
        )
        result.log_lines.append(("warning", "[!] SQL Injection found: /api/auth?user="))
        return result
