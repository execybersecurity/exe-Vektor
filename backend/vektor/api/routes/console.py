"""WebSocket live scan-console stream."""

from __future__ import annotations

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from vektor.core.events import subscribe
from vektor.core.logging import get_logger

router = APIRouter(tags=["console"])
log = get_logger("console")


@router.websocket("/ws/scans/{scan_id}/console")
async def scan_console(websocket: WebSocket, scan_id: str) -> None:
    """Stream live console lines for a scan to the UI."""
    await websocket.accept()
    try:
        async for line in subscribe(scan_id):
            await websocket.send_json(line)
    except WebSocketDisconnect:
        log.info("console_disconnect", scan_id=scan_id)
    except Exception as exc:  # pragma: no cover - transport errors
        log.warning("console_error", scan_id=scan_id, error=str(exc))
        await websocket.close(code=1011)
