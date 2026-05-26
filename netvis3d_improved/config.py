# config.py — Central configuration loaded from .env
from __future__ import annotations
from pydantic_settings import BaseSettings, SettingsConfigDict
from typing import Optional


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Capture
    capture_interface: Optional[str] = None       # None = auto-detect
    capture_filter: str = (
        "tcp port 80 or tcp port 8080 or tcp port 3000 "
        "or tcp port 5000 or tcp port 8888"
    )
    capture_timeout: int = 0                       # 0 = run forever
    snaplen: int = 65535

    # API
    api_host: str = "127.0.0.1"
    api_port: int = 8000

    # Security — set API_TOKEN in .env to enable authentication.
    # Leave blank (default) to run without auth (localhost dev only).
    api_token: Optional[str] = None

    # Storage
    max_frames_in_memory: int = 10_000            # ring buffer size

    # Logging
    log_level: str = "INFO"


settings = Settings()
