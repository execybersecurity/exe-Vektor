"""Scanner adapter base class and the normalized raw-finding contract.

Adapters wrap legitimate open-source security tools. Each adapter must:
  * build an argv command for a single authorized target,
  * parse the tool's output into ``RawFinding`` objects,
  * provide a ``simulate`` fallback producing realistic synthetic output so the
    full pipeline runs on machines without the tool installed.

All execution is funneled through ``ScanRunner`` which re-checks ScopeGuard.
"""

from __future__ import annotations

import shutil
from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from vektor.models.enums import AssetKind, Severity


@dataclass(slots=True)
class RawFinding:
    """Tool-agnostic finding before persistence and AI triage."""

    title: str
    asset: str
    severity: Severity = Severity.info
    description: str = ""
    cve: str = ""
    cvss: float = 0.0
    cvss_vector: str = ""
    source_tool: str = ""
    poc_available: bool = False
    patch_available: str = ""
    evidence: dict = field(default_factory=dict)


@dataclass(slots=True)
class DiscoveredAsset:
    kind: AssetKind
    value: str


@dataclass(slots=True)
class ToolResult:
    findings: list[RawFinding] = field(default_factory=list)
    assets: list[DiscoveredAsset] = field(default_factory=list)
    log_lines: list[tuple[str, str]] = field(default_factory=list)  # (level, text)


class ScannerAdapter(ABC):
    """Base class for all tool adapters."""

    tool_name: str = "adapter"
    category: str = "misc"
    #: Approximate noise level 0 (passive) .. 3 (loud/aggressive). Used by stealth gating.
    noise: int = 1

    @abstractmethod
    def build_command(self, target: str, options: dict) -> list[str]:
        """Return argv for running the tool against a single target."""

    @abstractmethod
    def parse(self, raw_stdout: str, target: str) -> ToolResult:
        """Parse real tool output into a ToolResult."""

    @abstractmethod
    def simulate(self, target: str, options: dict) -> ToolResult:
        """Produce realistic synthetic output when the tool isn't available."""

    def is_available(self) -> bool:
        """Whether the underlying binary is on PATH."""
        return shutil.which(self.command_name()) is not None

    def command_name(self) -> str:
        return self.tool_name
