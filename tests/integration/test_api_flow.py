"""End-to-end API flow. Requires Postgres (docker compose up -d db).

Run with:  pytest -m integration
"""

from __future__ import annotations

import os

import pytest

pytestmark = pytest.mark.integration

pytest.importorskip("httpx")


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.mark.skipif(
    "VEKTOR_DATABASE_URL" not in os.environ,
    reason="Integration DB not configured",
)
@pytest.mark.asyncio
async def test_login_workspace_scan_flow() -> None:
    from httpx import ASGITransport, AsyncClient

    from vektor.database import init_models
    from vektor.main import create_app
    from vektor.scripts.seed import seed

    await init_models()
    await seed()
    app = create_app()

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Login
        resp = await client.post(
            "/api/auth/login",
            json={"email": "operator@vektor.local", "password": "vektor-demo"},
        )
        assert resp.status_code == 200
        token = resp.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # Workspace exists from seed
        resp = await client.get("/api/workspaces", headers=headers)
        assert resp.status_code == 200
        assert any(w["slug"] == "acme-corp-q2" for w in resp.json())

        # Out-of-scope scan is rejected (422)
        resp = await client.post(
            "/api/workspaces/acme-corp-q2/scans",
            headers=headers,
            json={"target": "evil.com", "mode": "recon", "authorized": True},
        )
        assert resp.status_code == 422

        # In-scope findings are present
        resp = await client.get("/api/workspaces/acme-corp-q2/findings", headers=headers)
        assert resp.status_code == 200
        assert len(resp.json()) >= 1
