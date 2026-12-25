"""Central registry mapping tool names to adapter instances."""

from __future__ import annotations

from vektor.scanners.adapters.nmap import NmapAdapter
from vektor.scanners.adapters.recon import (
    AmassAdapter,
    HttpxAdapter,
    SubfinderAdapter,
    TheHarvesterAdapter,
)
from vektor.scanners.adapters.vuln import NucleiAdapter, ZapAdapter
from vektor.scanners.base import ScannerAdapter

_ADAPTERS: dict[str, ScannerAdapter] = {
    a.tool_name: a
    for a in (
        SubfinderAdapter(),
        AmassAdapter(),
        HttpxAdapter(),
        TheHarvesterAdapter(),
        NmapAdapter(),
        NucleiAdapter(),
        ZapAdapter(),
    )
}


def get_adapter(tool_name: str) -> ScannerAdapter:
    try:
        return _ADAPTERS[tool_name]
    except KeyError as exc:
        raise KeyError(f"No adapter registered for tool '{tool_name}'") from exc


def available_tools() -> list[str]:
    return sorted(_ADAPTERS)
