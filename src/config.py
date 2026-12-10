"""Application configuration loaded and validated via pydantic-settings."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal, Optional

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Validated runtime settings for the Autonomous Phishing Triage Agent."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Mailbox & SMTP settings
    security_email: str = Field(
        ...,
        description="Dedicated SOC triage mailbox address monitored via IMAP.",
    )
    imap_server: str = Field(..., description="IMAP server hostname (SSL).")
    imap_port: int = Field(default=993, ge=1, le=65535)
    imap_password: SecretStr = Field(..., description="Password or app-specific token for IMAP.")
    imap_folder: str = Field(default="INBOX", description="Mailbox folder to poll.")

    smtp_server: str = Field(..., description="SMTP server hostname (SSL).")
    smtp_port: int = Field(default=465, ge=1, le=65535)
    smtp_username: Optional[str] = Field(
        default=None,
        description="Optional SMTP username; defaults to security_email.",
    )
    smtp_password: Optional[SecretStr] = Field(
        default=None,
        description="Optional SMTP password; defaults to imap_password.",
    )

    # Threat Intelligence API keys
    virustotal_api_key: SecretStr = Field(..., description="VirusTotal API v3 key.")
    abuseipdb_api_key: Optional[SecretStr] = Field(
        default=None,
        description="Optional AbuseIPDB API v2 key.",
    )

    # Gemini AI configuration
    gemini_api_key: SecretStr = Field(..., description="Google Gemini API key.")
    gemini_model: str = Field(
        default="gemini-3.5-flash-lite",
        description="Gemini model identifier used for SOC verdict synthesis.",
    )

    # Worker behavior & rate limits
    poll_interval_seconds: int = Field(default=30, ge=5, le=3600)
    vt_requests_per_minute: int = Field(
        default=4,
        ge=1,
        le=1000,
        description="Rate limit for VirusTotal API calls (free tier is 4 req/min).",
    )
    http_timeout_seconds: int = Field(default=20, ge=5, le=120)
    max_iocs_per_type: int = Field(
        default=10,
        ge=1,
        le=100,
        description="Cap on number of URLs/domains/hashes queried per email.",
    )
    max_body_chars_for_ai: int = Field(default=12000, ge=1000, le=100000)
    reply_enabled: bool = Field(
        default=True,
        description="Whether to send automated SMTP replies to reporting employees.",
    )

    # Logging
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = Field(default="INFO")
    log_format: Literal["json", "text"] = Field(default="json")

    @property
    def resolved_smtp_username(self) -> str:
        """Return SMTP username, falling back to security_email."""
        return self.smtp_username or self.security_email

    @property
    def resolved_smtp_password(self) -> str:
        """Return SMTP password secret, falling back to imap_password."""
        secret = self.smtp_password or self.imap_password
        return secret.get_secret_value()


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Load and cache validated application settings."""
    return Settings()  # type: ignore[call-arg]
