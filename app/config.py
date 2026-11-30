"""Central settings. Everything can be overridden by environment variables."""
import os
from dataclasses import dataclass, field


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, default))
    except ValueError:
        return default


@dataclass(frozen=True)
class Settings:
    db_path: str = field(default_factory=lambda: os.getenv("DDOS_DB_PATH", "data/ddos_observatory.db"))
    session_ttl_minutes: int = field(default_factory=lambda: _int("DDOS_SESSION_TTL_MIN", 30))
    max_body_bytes: int = 1_000_000
    max_events_per_batch: int = 5000
    login_max_failures: int = 5
    lockout_minutes: int = 5
    # requests per minute, per user (or per IP before login)
    rate_login: int = 10
    rate_submit: int = 30
    rate_analysis: int = 30
    rate_export: int = 10
    rate_admin: int = 30
    rate_email: int = field(default_factory=lambda: _int("DDOS_RATE_EMAIL", 5))
    rate_limit_enabled: bool = True
    cors_origins: tuple = ("http://localhost:5173", "http://127.0.0.1:5173")
    admin_username: str = field(default_factory=lambda: os.getenv("DDOS_ADMIN_USER", "admin"))
    admin_password: str = field(default_factory=lambda: os.getenv("DDOS_ADMIN_PASSWORD", ""))
    admin_email: str = field(default_factory=lambda: os.getenv("DDOS_ADMIN_EMAIL", ""))
    smtp_host: str = field(default_factory=lambda: os.getenv("DDOS_SMTP_HOST", ""))
    smtp_port: int = field(default_factory=lambda: _int("DDOS_SMTP_PORT", 587))
    smtp_username: str = field(default_factory=lambda: os.getenv("DDOS_SMTP_USERNAME", ""))
    smtp_password: str = field(default_factory=lambda: os.getenv("DDOS_SMTP_PASSWORD", ""))
    smtp_from: str = field(default_factory=lambda: os.getenv("DDOS_SMTP_FROM", ""))
    smtp_starttls: bool = field(default_factory=lambda: os.getenv("DDOS_SMTP_STARTTLS", "true").lower() == "true")
    smtp_ssl: bool = field(default_factory=lambda: os.getenv("DDOS_SMTP_SSL", "false").lower() == "true")
    auth_web_url: str = field(default_factory=lambda: os.getenv("DDOS_AUTH_WEB_URL", "http://localhost:5173"))

    @property
    def email_auth_enabled(self) -> bool:
        return bool(self.smtp_host)
