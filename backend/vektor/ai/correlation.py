"""Attack-chain correlation.

Links individual findings into multi-step exploitation paths using a small set of
known pivot rules plus host adjacency. The canonical example: an unauthenticated
perimeter RCE (e.g. SSL-VPN) that provides initial access, followed by an exposed
in-memory datastore (e.g. Redis) reachable post-access, yielding lateral RCE.
"""

from __future__ import annotations

import uuid

from vektor.models.enums import Severity
from vektor.models.finding import AttackChain, Finding


def _base_host(asset: str) -> str:
    return asset.split(":")[0].split("/")[0]


def _root_domain(host: str) -> str:
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


# (entry predicate, pivot predicate, chain name, stage labels)
_PIVOT_RULES = [
    (
        lambda f: "ssl-vpn" in f.title.lower() or "vpn" in f.title.lower(),
        lambda f: "redis" in f.title.lower() or "mongodb" in f.title.lower(),
        "Perimeter RCE → exposed datastore → lateral RCE",
        ["Initial access (VPN RCE)", "Pivot (exposed datastore)", "Lateral RCE"],
    ),
    (
        lambda f: "sql injection" in f.title.lower(),
        lambda f: "admin" in f.title.lower() or "default cred" in f.title.lower(),
        "SQLi credential theft → admin takeover",
        ["Credential extraction (SQLi)", "Admin panel takeover"],
    ),
]


def correlate_chains(workspace_id: uuid.UUID, findings: list[Finding]) -> list[AttackChain]:
    """Return newly-detected attack chains and tag their member findings."""
    chains: list[AttackChain] = []

    # Group by root domain so pivots are only drawn between related assets.
    by_domain: dict[str, list[Finding]] = {}
    for f in findings:
        by_domain.setdefault(_root_domain(_base_host(f.asset)), []).append(f)

    for members in by_domain.values():
        for entry_pred, pivot_pred, name, stages in _PIVOT_RULES:
            entries = [f for f in members if entry_pred(f)]
            pivots = [f for f in members if pivot_pred(f)]
            if not entries or not pivots:
                continue

            linked = _dedupe(entries + pivots)
            combined = round(
                min(10.0, sum(f.ai_score or f.cvss for f in linked) / max(len(linked), 1) + 1.5),
                1,
            )
            chain = AttackChain(
                id=uuid.uuid4(),
                workspace_id=workspace_id,
                name=name,
                narrative=_narrative(linked, stages),
                stages=stages,
                combined_score=combined,
            )
            for f in linked:
                f.chain_id = chain.id
                if f.severity.rank < Severity.high.rank:
                    f.severity = Severity.high  # chain membership raises floor
            chains.append(chain)

    return chains


def _dedupe(items: list[Finding]) -> list[Finding]:
    seen: set[uuid.UUID] = set()
    out: list[Finding] = []
    for f in items:
        if f.id not in seen:
            out.append(f)
            seen.add(f.id)
    return out


def _narrative(findings: list[Finding], stages: list[str]) -> str:
    assets = ", ".join(sorted({_base_host(f.asset) for f in findings}))
    return (
        f"Correlated chain across {assets}. "
        f"Stages: {' → '.join(stages)}. "
        f"Chaining {len(findings)} findings converts isolated issues into a single "
        f"high-impact path; remediating the entry point breaks the chain."
    )
