"""Secret redaction for logs and loot."""

from __future__ import annotations

from vektor.core.redaction import redact, redact_mapping


def test_redacts_api_key() -> None:
    assert "***" in redact("api_key=AKIAVERYSECRETVALUE")


def test_redacts_bearer_token() -> None:
    assert "***" in redact("Authorization: Bearer abcdef123456")


def test_redacts_jwt() -> None:
    jwt = "eyJhbGciOiJIUzI1NiIsImtpZCI6.eyJzdWIiOiIxMjM0NTY3ODkw.dozjgNryP4J3jVmNHl0w5N"
    assert "***JWT***" in redact(jwt)


def test_redact_mapping_recurses() -> None:
    data = {"password": "hunter2", "nested": {"token": "abc123secret"}, "ok": 1}
    out = redact_mapping(data)
    assert "***" in out["password"]
    assert "***" in out["nested"]["token"]
    assert out["ok"] == 1
