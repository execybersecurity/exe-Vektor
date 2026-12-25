"""Password hashing and JWT round-trip."""

from __future__ import annotations

import pytest

from vektor.core.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)


def test_password_hash_roundtrip() -> None:
    h = hash_password("s3cret-demo")
    assert verify_password("s3cret-demo", h)
    assert not verify_password("wrong", h)


def test_jwt_roundtrip() -> None:
    token = create_access_token("operator@vektor.local", "operator")
    payload = decode_access_token(token)
    assert payload["sub"] == "operator@vektor.local"
    assert payload["role"] == "operator"
    assert payload["iss"] == "vektor-ai"


def test_invalid_token_raises() -> None:
    with pytest.raises(ValueError):
        decode_access_token("not-a-jwt")
