"""ScopeGuard is the authorization boundary — these tests are safety-critical."""

from __future__ import annotations

import pytest

from vektor.core.scope import ScopeError, ScopeGuard


def test_in_scope_domain(guard: ScopeGuard) -> None:
    assert guard.evaluate("api.acme.com").allowed is True


def test_apex_domain_in_scope(guard: ScopeGuard) -> None:
    assert guard.evaluate("acme.com").allowed is True


def test_out_of_scope_domain_rejected(guard: ScopeGuard) -> None:
    assert guard.evaluate("evil.com").allowed is False


def test_explicit_exclusion_wins(guard: ScopeGuard) -> None:
    decision = guard.evaluate("billing.acme.com")
    assert decision.allowed is False
    assert "excluded" in decision.reason


def test_ip_in_cidr(guard: ScopeGuard) -> None:
    assert guard.evaluate("10.0.1.45").allowed is True


def test_ip_outside_cidr(guard: ScopeGuard) -> None:
    assert guard.evaluate("10.0.2.5").allowed is False


def test_url_is_normalized(guard: ScopeGuard) -> None:
    assert guard.evaluate("https://api.acme.com/login?x=1").allowed is True


def test_port_is_stripped(guard: ScopeGuard) -> None:
    assert guard.evaluate("api.acme.com:8443").allowed is True


def test_lookalike_domain_rejected(guard: ScopeGuard) -> None:
    # A classic scope-evasion attempt: suffix the real domain onto an attacker domain.
    assert guard.evaluate("acme.com.attacker.net").allowed is False


def test_empty_scope_rejects_everything() -> None:
    g = ScopeGuard(scope_in=[], scope_out=[])
    assert g.evaluate("anything.com").allowed is False


def test_authorize_raises_when_out_of_scope(guard: ScopeGuard) -> None:
    with pytest.raises(ScopeError):
        guard.authorize("evil.com")


def test_authorize_passes_when_in_scope(guard: ScopeGuard) -> None:
    guard.authorize("api.acme.com")  # should not raise


def test_filter_splits_targets(guard: ScopeGuard) -> None:
    allowed, rejected = guard.filter(["api.acme.com", "evil.com", "10.0.1.9", "10.9.9.9"])
    assert set(allowed) == {"api.acme.com", "10.0.1.9"}
    assert len(rejected) == 2
