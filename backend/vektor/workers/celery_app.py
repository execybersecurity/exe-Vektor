"""Celery application for the scan worker pool."""

from __future__ import annotations

from celery import Celery

from vektor.config import get_settings

_settings = get_settings()

celery_app = Celery(
    "vektor",
    broker=_settings.redis_url,
    backend=_settings.redis_url,
    include=["vektor.workers.tasks"],
)

celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    task_track_started=True,
    worker_concurrency=_settings.scan_worker_concurrency,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    result_expires=86400,
)


def run_worker() -> None:
    """Console-script entrypoint: ``vektor-worker``."""
    celery_app.worker_main(
        ["worker", "--loglevel=info", f"--concurrency={_settings.scan_worker_concurrency}"]
    )
