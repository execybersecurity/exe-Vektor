"""Adapter simulation + command construction."""

from __future__ import annotations

import pytest

from vektor.scanners.adapters.nmap import NmapAdapter
from vektor.scanners.adapters.recon import SubfinderAdapter
from vektor.scanners.adapters.vuln import NucleiAdapter, ZapAdapter
from vektor.scanners.registry import available_tools, get_adapter


@pytest.mark.parametrize(
    "adapter", [NmapAdapter(), SubfinderAdapter(), NucleiAdapter(), ZapAdapter()]
)
def test_simulate_returns_result(adapter) -> None:
    result = adapter.simulate("api.acme.com", {})
    # Every adapter yields either findings or discovered assets or log lines.
    assert result.findings or result.assets or result.log_lines


def test_nmap_builds_full_port_command() -> None:
    cmd = NmapAdapter().build_command("api.acme.com", {"full_ports": True})
    assert "-p-" in cmd
    assert cmd[0] == "nmap"
    assert cmd[-1] == "api.acme.com"


def test_nuclei_simulation_includes_known_cve() -> None:
    findings = NucleiAdapter().simulate("api.acme.com", {}).findings
    cves = {f.cve for f in findings}
    assert "CVE-2024-21762" in cves


def test_registry_lookup() -> None:
    assert "nmap" in available_tools()
    assert get_adapter("nmap").tool_name == "nmap"
    with pytest.raises(KeyError):
        get_adapter("does-not-exist")
