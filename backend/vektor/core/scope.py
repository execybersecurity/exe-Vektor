"""ScopeGuard — the authorization boundary for every scan target.

This is the single most important safety control in Vektor AI. No scanner adapter
may execute against a target that ScopeGuard has not explicitly approved against the
owning workspace's scope allow-list. It is deliberately conservative: anything it
cannot positively match to an in-scope rule is rejected.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass


class ScopeError(Exception):
    """Raised when a target is out of scope or unauthorized."""


@dataclass(frozen=True)
class ScopeDecision:
    target: str
    allowed: bool
    reason: str
    matched_rule: str | None = None


_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$", re.I
)


def _normalize(target: str) -> str:
    target = target.strip().lower()
    # Strip scheme and path if a URL was passed.
    target = re.sub(r"^[a-z]+://", "", target)
    target = target.split("/")[0]
    target = target.split(":")[0]  # drop :port
    return target


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _ip_in_rule(ip: str, rule: str) -> bool:
    try:
        if "/" in rule:
            return ipaddress.ip_address(ip) in ipaddress.ip_network(rule, strict=False)
        return ipaddress.ip_address(ip) == ipaddress.ip_address(rule)
    except ValueError:
        return False


def _domain_matches(host: str, rule: str) -> bool:
    rule = rule.lstrip("*.").lower()
    return host == rule or host.endswith("." + rule)


class ScopeGuard:
    """Decides whether a given target may be scanned under a workspace's scope."""

    def __init__(self, scope_in: list[str], scope_out: list[str]) -> None:
        self.scope_in = [r.strip().lower() for r in scope_in if r.strip()]
        self.scope_out = [r.strip().lower() for r in scope_out if r.strip()]

    def evaluate(self, target: str) -> ScopeDecision:
        host = _normalize(target)
        if not host:
            return ScopeDecision(target, False, "empty target")

        # Explicit exclusions win.
        for rule in self.scope_out:
            if self._matches(host, rule):
                return ScopeDecision(target, False, f"explicitly excluded by '{rule}'", rule)

        if not self.scope_in:
            return ScopeDecision(target, False, "workspace has no in-scope rules defined")

        for rule in self.scope_in:
            if self._matches(host, rule):
                return ScopeDecision(target, True, "in scope", rule)

        return ScopeDecision(target, False, "no in-scope rule matched target")

    def _matches(self, host: str, rule: str) -> bool:
        if _is_ip(host):
            return _ip_in_rule(host, rule)
        if _is_ip(rule) or "/" in rule:
            return False  # host is a name, rule is an IP/CIDR
        return _domain_matches(host, rule)

    def authorize(self, target: str) -> None:
        """Raise ``ScopeError`` unless ``target`` is in scope."""
        decision = self.evaluate(target)
        if not decision.allowed:
            raise ScopeError(f"Target '{target}' rejected: {decision.reason}")

    def filter(self, targets: list[str]) -> tuple[list[str], list[ScopeDecision]]:
        """Split a target list into (allowed, rejected-decisions)."""
        allowed: list[str] = []
        rejected: list[ScopeDecision] = []
        for t in targets:
            decision = self.evaluate(t)
            if decision.allowed:
                allowed.append(t)
            else:
                rejected.append(decision)
        return allowed, rejected
