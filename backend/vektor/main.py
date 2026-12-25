"""Vektor AI FastAPI application factory and entrypoint."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from vektor import __version__
from vektor.api.routes import (
    auth,
    console,
    findings,
    forecast,
    health,
    reports,
    scans,
    workspaces,
)
from vektor.config import get_settings
from vektor.core.logging import configure_logging, get_logger
from vektor.core.scope import ScopeError

settings = get_settings()
log = get_logger("app")


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    configure_logging("INFO")
    settings.guard_production()
    log.info("vektor_start", version=__version__, env=settings.env.value)
    if settings.env.value == "development":
        # Convenience for local dev; production uses Alembic migrations.
        from vektor.database import init_models

        await init_models()
    yield
    log.info("vektor_stop")


def create_app() -> FastAPI:
    app = FastAPI(
        title="Vektor AI",
        description="Intelligence-first offensive security platform API.",
        version=__version__,
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url="/redoc",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.exception_handler(ScopeError)
    async def _scope_handler(_request, exc: ScopeError) -> JSONResponse:
        return JSONResponse(status_code=422, content={"detail": str(exc)})

    for module in (
        health,
        auth,
        workspaces,
        scans,
        findings,
        reports,
        forecast,
        console,
    ):
        app.include_router(module.router)

    # Serve the SPA assets if present (optional; the UI can also be served separately).
    try:
        app.mount("/app", StaticFiles(directory="frontend", html=True), name="ui")
    except RuntimeError:  # pragma: no cover - frontend dir absent in some deploys
        log.info("ui_not_mounted")

    return app


app = create_app()


def run() -> None:
    """Console-script entrypoint: ``vektor-api``."""
    import uvicorn

    uvicorn.run(
        "vektor.main:app",
        host=settings.api_host,
        port=settings.api_port,
        reload=settings.env.value == "development",
    )


if __name__ == "__main__":  # pragma: no cover
    run()
