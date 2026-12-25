"""Shared pytest fixtures."""

from __future__ import annotations

import pytest

from vektor.core.scope import ScopeGuard


@pytest.fixture
def guard() -> ScopeGuard:
    return ScopeGuard(
        scope_in=["acme.com", "*.acme.com", "10.0.1.0/24"],
        scope_out=["billing.acme.com"],
    )
