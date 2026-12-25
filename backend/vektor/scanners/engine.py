"""Scan orchestration engine.

Runs a scan-mode profile stage by stage against an authorized target. Each stage
either shells out to the real tool (with a timeout and output cap) or synthesizes
output in simulation mode. Every discovered asset is re-checked against ScopeGuard
before it is used as a subsequent target. Emits console lines through a callback.
"""

from __future__ import annotations

import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field

from vektor.config import SimulationMode, get_settings
from vektor.core.redaction import redact
from vektor.core.scope import ScopeGuard
from vektor.scanners.base import DiscoveredAsset, RawFinding
from vektor.scanners.normalizer import normalize
from vektor.scanners.profiles import Profile, get_profile
from vektor.scanners.registry import get_adapter

LogSink = Callable[[str, str], None]  # (level, text)
ProgressSink = Callable[[int, str], None]  # (percent, stage label)

_settings = get_settings()
_STAGE_TIMEOUT_S = 900
_MAX_OUTPUT_BYTES = 8 * 1024 * 1024


@dataclass(slots=True)
class ScanOutcome:
    findings: list[RawFinding] = field(default_factory=list)
    assets: list[DiscoveredAsset] = field(default_factory=list)


class ScanEngine:
    def __init__(
        self,
        guard: ScopeGuard,
        *,
        log: LogSink | None = None,
        progress: ProgressSink | None = None,
    ) -> None:
        self.guard = guard
        self._log = log or (lambda _l, _t: None)
        self._progress = progress or (lambda _p, _s: None)

    def run(self, target: str, profile: Profile | None, options: dict) -> ScanOutcome:
        if profile is None:  # pragma: no cover - defensive
            raise ValueError("profile is required")

        # Scope must pass before anything executes.
        self.guard.authorize(target)
        self._log("cmd", f"$ vektor scan -t {target} -m {profile.mode.value}")
        self._log("info", f"Profile: {profile.description}")

        outcome = ScanOutcome()
        total = len(profile.stages)
        for index, stage in enumerate(profile.stages, start=1):
            adapter = get_adapter(stage.tool)
            if adapter.noise > profile.max_noise:
                self._log("info", f"Skipping {stage.tool} (too noisy for {profile.mode.value})")
                continue

            self._progress(int((index - 1) / total * 100), f"Phase {index}: {stage.phase}")
            self._log("info", f"Phase {index}: {stage.phase} ({stage.tool})")

            merged_options = {**options, **stage.options}
            result = self._run_stage(adapter, target, merged_options)

            for level, text in result.log_lines:
                self._log(level, text)
            outcome.findings.extend(result.findings)
            for asset in result.assets:
                if self._asset_in_scope(asset):
                    outcome.assets.append(asset)

        outcome.findings = normalize(outcome.findings)
        self._progress(100, "Scan complete")
        self._log(
            "success",
            f"[\u2713] Scan complete. {len(outcome.findings)} findings, "
            f"{len(outcome.assets)} assets.",
        )
        return outcome

    def run_mode(self, target: str, mode, options: dict) -> ScanOutcome:
        return self.run(target, get_profile(mode), options)

    # ── internals ──────────────────────────────────────────────────────────
    def _asset_in_scope(self, asset: DiscoveredAsset) -> bool:
        host = asset.value.split(":")[0].split("/")[0]
        decision = self.guard.evaluate(host)
        if not decision.allowed:
            self._log("info", f"[scope] discovered {host} is out of scope; not followed")
        return decision.allowed

    def _should_simulate(self, adapter) -> bool:
        mode = _settings.scan_simulation
        if mode is SimulationMode.always:
            return True
        if mode is SimulationMode.never:
            return False
        return not adapter.is_available()  # auto

    def _run_stage(self, adapter, target: str, options: dict):
        if self._should_simulate(adapter):
            self._log("info", f"[sim] {adapter.tool_name} not installed — simulating output")
            return adapter.simulate(target, options)

        argv = adapter.build_command(target, options)
        try:
            proc = subprocess.run(  # noqa: S603 - argv list, guarded by ScopeGuard
                argv,
                capture_output=True,
                text=True,
                timeout=_STAGE_TIMEOUT_S,
                check=False,
            )
        except FileNotFoundError:
            self._log("warning", f"{adapter.tool_name} missing at runtime — simulating")
            return adapter.simulate(target, options)
        except subprocess.TimeoutExpired:
            self._log("error", f"{adapter.tool_name} timed out after {_STAGE_TIMEOUT_S}s")
            return adapter.parse("", target)

        stdout = proc.stdout[:_MAX_OUTPUT_BYTES]
        if proc.returncode != 0 and proc.stderr:
            self._log("warning", redact(proc.stderr.strip().splitlines()[-1][:200]))
        return adapter.parse(stdout, target)
