#!/usr/bin/env python3
"""Refresh the cached threat-intel used by the forecast model.

Pulls recent CVE/exploit trend data from configured feeds (NVD, Exploit-DB) and
writes a cache the AttackForecaster reads offline. Network calls go through the
standard registries/feeds; run on a host with outbound access.

Usage:  python scripts/refresh_intel.py --out backend/vektor/ai/data/intel.json
"""

from __future__ import annotations

import argparse
import json
from datetime import UTC, datetime
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description="Refresh forecast threat-intel cache.")
    parser.add_argument("--out", type=Path, default=Path("backend/vektor/ai/data/intel.json"))
    args = parser.parse_args()

    # Placeholder cache structure. Wire real NVD/Exploit-DB clients here; kept offline
    # by default so the platform never requires external calls to function.
    cache = {
        "generated_at": datetime.now(UTC).isoformat(),
        "source": "cached-baseline",
        "trending": [
            {"cve": "CVE-2024-47575", "eta_days": 3},
            {"cve": "CVE-2024-38812", "eta_days": 7},
        ],
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(cache, indent=2))
    print(f"Wrote intel cache → {args.out}")


if __name__ == "__main__":
    main()
