"""Application configuration loaded from environment variables."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(REPO_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # GCP
    gcp_project_id: str = "gcp-cspm-scanner-508611"
    google_application_credentials: str = ""

    # Database (PostgreSQL + pgvector in Docker/prod, SQLite fallback for instant local dev/tests)
    database_url: str = f"sqlite:///{REPO_ROOT / 'cspm_local.db'}"

    # AI Provider
    ai_provider: str = "offline_fallback"  # "gemini" | "offline_fallback"
    gemini_api_key: str = ""
    gemini_model: str = "gemini-helium"
    gemini_embedding_model: str = "gemini-embedding-2"
    embedding_dim: int = 768
    ai_max_batch_size: int = 10
    ai_request_timeout_sec: int = 30

    # Auth
    auth_mode: str = "jwt"  # "jwt" | "demo_readonly" | "dev_local" (local machine only)
    jwt_secret_key: str = "change-me-to-a-long-random-secret-in-production"
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 480

    # Server
    backend_cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    api_rate_limit_ai_per_min: int = 20
    seed_sample_fixtures: bool = True

    @property
    def cors_origins_list(self) -> list[str]:
        return [o.strip() for o in self.backend_cors_origins.split(",") if o.strip()]

    @property
    def effective_ai_provider(self) -> str:
        if self.ai_provider == "gemini" and self.gemini_api_key:
            return "gemini"
        return "offline_fallback"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
