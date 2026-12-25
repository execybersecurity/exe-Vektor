"""Attack-chain correlation."""

from __future__ import annotations

import uuid

from vektor.ai.correlation import correlate_chains
from vektor.models.enums import Severity
from vektor.models.finding import Finding


def _f(title: str, asset: str, score: float = 8.0) -> Finding:
    return Finding(
        id=uuid.uuid4(),
        workspace_id=uuid.uuid4(),
        scan_id=uuid.uuid4(),
        title=title,
        asset=asset,
        severity=Severity.high,
        ai_score=score,
        cvss=score,
        fingerprint=str(uuid.uuid4()),
    )


def test_vpn_redis_chain_detected() -> None:
    wid = uuid.uuid4()
    findings = [
        _f("Fortinet SSL-VPN RCE", "fw.acme.com", 9.8),
        _f("Exposed Redis service on port 6379", "cache.acme.com", 7.0),
    ]
    chains = correlate_chains(wid, findings)
    assert len(chains) == 1
    assert chains[0].workspace_id == wid
    assert len(chains[0].stages) == 3
    # Both findings are tagged with the chain id.
    assert all(f.chain_id == chains[0].id for f in findings)


def test_no_chain_without_pivot() -> None:
    findings = [_f("Fortinet SSL-VPN RCE", "fw.acme.com", 9.8)]
    assert correlate_chains(uuid.uuid4(), findings) == []


def test_chains_scoped_to_same_root_domain() -> None:
    findings = [
        _f("SSL-VPN RCE", "fw.acme.com", 9.8),
        _f("Exposed Redis service", "cache.other.com", 7.0),
    ]
    # Different root domains -> no chain drawn across them.
    assert correlate_chains(uuid.uuid4(), findings) == []
