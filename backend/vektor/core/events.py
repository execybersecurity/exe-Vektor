"""Redis pub/sub for live scan-console streaming to the UI over WebSocket."""

from __future__ import annotations

import json
from collections.abc import AsyncGenerator
from datetime import UTC, datetime
from typing import Any

import redis.asyncio as aioredis

from vektor.config import get_settings
from vektor.core.redaction import redact

_settings = get_settings()


def _channel(scan_id: str) -> str:
    return f"vektor:scan:{scan_id}"


async def publish_line(scan_id: str, level: str, text: str) -> None:
    """Publish one console line for a scan (called from workers)."""
    client = aioredis.from_url(_settings.redis_url)
    payload = {
        "ts": datetime.now(UTC).strftime("%H:%M:%S"),
        "level": level,
        "text": redact(text),
    }
    try:
        await client.publish(_channel(scan_id), json.dumps(payload))
    finally:
        await client.aclose()


async def subscribe(scan_id: str) -> AsyncGenerator[dict[str, Any], None]:
    """Yield console lines for a scan until the connection closes."""
    client = aioredis.from_url(_settings.redis_url)
    pubsub = client.pubsub()
    await pubsub.subscribe(_channel(scan_id))
    try:
        async for message in pubsub.listen():
            if message["type"] == "message":
                yield json.loads(message["data"])
    finally:
        await pubsub.unsubscribe(_channel(scan_id))
        await pubsub.aclose()
        await client.aclose()
