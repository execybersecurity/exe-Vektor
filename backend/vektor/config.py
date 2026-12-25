"""Application configuration, loaded from the environment and validated by pydantic."""

from __future__ import annotations

from enum import StrEnum
from functools import lru_cache

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Environment(StrEnum):
    development = "development"
    staging = "staging"
    production = "production"


class SimulationMode(StrEnum):
    auto = "auto"  # simulate any tool missing from PATH
    always = "always"  # never shell out; always synthesize
    never = "never"  # require real tools, fail if missing


class NarratorBackend(StrEnum):
    self_hosted = "self_hosted"
    anthropic = "anthropic"
    openai = "openai"


class Settings(BaseSettings):
    """Typed, validated settings. Every field maps to a ``VEKTOR_``-prefixed env var."""

    model_config = SettingsConfigDict(
        env_prefix="VEKTOR_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Core
    env: Environment = Environment.development
    secret_key: str = Field(default="dev-insecure-secret-change-me", min_length=8)
    api_host: str = "0.0.0.0"
    api_port: int = 8000
    cors_origins: str = "http://localhost:8080"

    # Database / cache
    database_url: str = "postgresql+asyncpg://vektor:vektor@localhost:5432/vektor"
    redis_url: str = "redis://localhost:6379/0"

    # Auth
    jwt_algorithm: str = "HS256"
    access_token_ttl_minutes: int = 60

    # Scanning
    scan_simulation: SimulationMode = SimulationMode.auto
    scan_worker_concurrency: int = 4
    scan_max_targets_per_scan: int = 1024
    scan_rate_limit_pps: int = 200

    # AI
    allow_external_llm: bool = False
    triage_model: str = "vektor-triage-v2"
    forecast_model: str = "vektor-lstm-v2"
    narrator_backend: NarratorBackend = NarratorBackend.self_hosted
    anthropic_api_key: str = ""
    openai_api_key: str = ""

    # Threat intel
    nvd_api_key: str = ""
    exploitdb_feed: str = ""

    # Integrations
    slack_webhook_url: str = ""
    jira_base_url: str = ""
    jira_token: str = ""

    @field_validator("cors_origins")
    @classmethod
    def _non_empty_origins(cls, v: str) -> str:
        return v or "http://localhost:8080"

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def is_production(self) -> bool:
        return self.env is Environment.production

    def guard_production(self) -> None:
        """Fail fast if insecure defaults leak into production."""
        if self.is_production and self.secret_key == "dev-insecure-secret-change-me":
            raise RuntimeError("VEKTOR_SECRET_KEY must be set in production.")
        if (
            self.is_production
            and self.narrator_backend is not NarratorBackend.self_hosted
            and not self.allow_external_llm
        ):
            raise RuntimeError(
                "External LLM narrator selected but VEKTOR_ALLOW_EXTERNAL_LLM is false."
            )


@lru_cache
def get_settings() -> Settings:
    """Return the process-wide settings singleton."""
    return Settings()
