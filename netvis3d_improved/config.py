# config.py — Central configuration loaded from .env
from __future__ import annotations

import ipaddress
from typing import Optional

from pydantic_settings import BaseSettings, SettingsConfigDict


def validate_api_binding(host: str, token: Optional[str]) -> None:
    """Reject externally reachable API binds unless a strong token is configured."""
    normalized_host = (host or "").strip().strip("[]").lower()
    try:
        is_loopback = ipaddress.ip_address(normalized_host).is_loopback
    except ValueError:
        is_loopback = normalized_host == "localhost"

    normalized_token = (token or "").strip()
    if not is_loopback and len(normalized_token) < 32:
        raise ValueError(
            "Refusing to bind NetVis3D to a non-loopback address without "
            "API_TOKEN containing at least 32 characters. Keep API_HOST on "
            "127.0.0.1/::1/localhost for unauthenticated local development."
        )


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Capture
    capture_interface: Optional[str] = None
    capture_filter: str = (
        "tcp port 80 or tcp port 8080 or tcp port 3000 "
        "or tcp port 5000 or tcp port 8888"
    )
    capture_timeout: int = 0
    snaplen: int = 65535

    # API
    api_host: str = "127.0.0.1"
    api_port: int = 8000

    # Security — unauthenticated mode is restricted to loopback.
    api_token: Optional[str] = None

    # Storage
    max_frames_in_memory: int = 10_000

    # Logging
    log_level: str = "INFO"


settings = Settings()
settings.api_token = (settings.api_token or "").strip() or None
validate_api_binding(settings.api_host, settings.api_token)
