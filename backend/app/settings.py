from __future__ import annotations

import os
import tomllib
from functools import lru_cache
from pathlib import Path
from typing import Any

from pydantic import Field, SecretStr, ValidationInfo, field_validator
from pydantic_settings import (
    BaseSettings,
    InitSettingsSource,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_TOML_PATH = PROJECT_ROOT / "config" / "default.toml"
ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def load_toml_defaults(path: Path = DEFAULT_TOML_PATH) -> dict[str, Any]:
    """Load non-secret default configuration from config/default.toml."""
    if not path.exists():
        return {}
    with path.open("rb") as fh:
        return tomllib.load(fh)


class Settings(BaseSettings):
    """Application runtime settings loaded from config/default.toml and .env."""

    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "CyberSentinel"
    app_version: str = "0.1.0"
    cs_env: str = Field(default="dev")
    cs_cloud_mode: bool = Field(default=False)
    cs_public_origin: str | None = Field(default=None)
    cs_api_token: SecretStr | None = Field(default=None)

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        return (
            init_settings,
            env_settings,
            dotenv_settings,
            InitSettingsSource(settings_cls, _toml_flat_defaults()),
            file_secret_settings,
        )

    cs_data_dir: Path = Field(default=PROJECT_ROOT / "data")
    cs_sandbox_root: Path = Field(default=Path("C:/CyberSentinelLab/sandbox"))
    cs_bind_host: str = Field(default="127.0.0.1")
    cs_port: int = Field(default=8787, ge=1024, le=65535)

    cs_collector_secret: SecretStr | None = Field(default=None)
    llm_provider: str = Field(default="gemini")
    llm_model: str = Field(default="gemini-3.5-flash-lite")
    gemini_api_key: SecretStr | None = Field(default=None)
    ollama_base_url: str = Field(default="http://127.0.0.1:11434")

    analysis_mode: str = Field(default="auto")
    agent_max_steps: int = Field(default=14, ge=1, le=50)
    agent_max_seconds: int = Field(default=120, ge=10, le=600)
    agent_max_tokens_in: int = Field(default=60000, ge=1000)
    agent_max_tokens_out: int = Field(default=8000, ge=256)
    daily_token_budget: int = Field(default=300000, ge=1000)
    llm_timeout_s: int = Field(default=45, ge=5, le=120)
    circuit_failure_threshold: int = Field(default=3, ge=1, le=10)
    circuit_open_seconds: int = Field(default=300, ge=10, le=3600)

    heartbeat_interval_s: int = Field(default=5, ge=1, le=60)
    backup_interval_s: int = Field(default=600, ge=30, le=86400)
    verify_interval_s: int = Field(default=300, ge=30, le=86400)
    lab_mode: bool = Field(default=False)

    @field_validator("cs_bind_host")
    @classmethod
    def validate_loopback_host(cls, value: str, info: ValidationInfo) -> str:
        """Refuse non-loopback bind hosts locally unless explicit cs_cloud_mode is enabled."""
        normalized = value.strip().lower()
        if normalized in ALLOWED_LOOPBACK_HOSTS:
            return normalized
        if info.data.get("cs_cloud_mode") and normalized in ("0.0.0.0", "::"):
            return normalized
        raise ValueError(
            f"Non-loopback bind host '{value}' is forbidden; use 127.0.0.1 or localhost."
        )

    @property
    def resolved_data_dir(self) -> Path:
        """Return absolute path to the runtime data directory."""
        if self.cs_data_dir.is_absolute():
            return self.cs_data_dir
        return (PROJECT_ROOT / self.cs_data_dir).resolve()

    @property
    def db_path(self) -> Path:
        """Return path to the SQLite database file."""
        return self.resolved_data_dir / "cybersentinel.db"

    @property
    def api_token_path(self) -> Path:
        """Return path to the local operator API token file."""
        return self.resolved_data_dir / ".api_token"

    @property
    def frontend_dist_dir(self) -> Path:
        """Return path to the compiled Vite frontend bundle."""
        return PROJECT_ROOT / "frontend" / "dist"

    @property
    def gemini_configured(self) -> bool:
        """Report whether GEMINI_API_KEY is configured without exposing its value."""
        if self.gemini_api_key is None:
            return False
        val = self.gemini_api_key.get_secret_value().strip()
        return bool(val) and val != "your-gemini-api-key-here"


def _toml_flat_defaults() -> dict[str, Any]:
    """Flatten config/default.toml into Settings field names as low-priority defaults."""
    toml_data = load_toml_defaults()
    app_cfg = toml_data.get("app", {})
    srv_cfg = toml_data.get("server", {})
    col_cfg = toml_data.get("collector", {})
    bkp_cfg = toml_data.get("backup", {})
    agt_cfg = toml_data.get("agent", {})
    return {
        "app_name": app_cfg.get("name", "CyberSentinel"),
        "app_version": app_cfg.get("version", "0.1.0"),
        "cs_env": app_cfg.get("env", "dev"),
        "cs_data_dir": app_cfg.get("data_dir", "./data"),
        "cs_sandbox_root": app_cfg.get("sandbox_root", "C:/CyberSentinelLab/sandbox"),
        "lab_mode": app_cfg.get("lab_mode", False),
        "cs_bind_host": srv_cfg.get("bind_host", "127.0.0.1"),
        "cs_port": srv_cfg.get("port", 8787),
        "heartbeat_interval_s": col_cfg.get("heartbeat_interval_s", 5),
        "backup_interval_s": bkp_cfg.get("backup_interval_s", 600),
        "verify_interval_s": bkp_cfg.get("verify_interval_s", 300),
        "analysis_mode": agt_cfg.get("analysis_mode", "auto"),
        "llm_provider": agt_cfg.get("llm_provider", "gemini"),
        "llm_model": agt_cfg.get("llm_model", "gemini-3.8-flash"),
        "ollama_base_url": agt_cfg.get("ollama_base_url", "http://127.0.0.1:11434"),
        "agent_max_steps": agt_cfg.get("max_steps", 14),
        "agent_max_seconds": agt_cfg.get("max_seconds", 120),
        "agent_max_tokens_in": agt_cfg.get("max_tokens_in", 60000),
        "agent_max_tokens_out": agt_cfg.get("max_tokens_out", 8000),
        "daily_token_budget": agt_cfg.get("daily_token_budget", 300000),
        "llm_timeout_s": agt_cfg.get("llm_timeout_s", 30),
        "circuit_failure_threshold": agt_cfg.get("circuit_failure_threshold", 3),
        "circuit_open_seconds": agt_cfg.get("circuit_open_seconds", 300),
    }


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings (env/.env override config/default.toml cleanly)."""
    overrides: dict[str, Any] = {}
    if os.environ.get("PORT") and not os.environ.get("CS_PORT"):
        overrides["cs_port"] = int(os.environ["PORT"])
    if not os.environ.get("CS_PUBLIC_ORIGIN") and os.environ.get("RAILWAY_PUBLIC_DOMAIN"):
        overrides["cs_public_origin"] = f"https://{os.environ['RAILWAY_PUBLIC_DOMAIN'].strip()}"
    return Settings(**overrides)
