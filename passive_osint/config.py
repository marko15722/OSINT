"""Configuration loading: config.yaml + environment variables (.env)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from dotenv import load_dotenv


@dataclass
class RateLimits:
    crtsh_delay_seconds: float = 2.0
    dns_delay_seconds: float = 0.2
    shodan_delay_seconds: float = 1.0
    censys_delay_seconds: float = 1.0
    virustotal_delay_seconds: float = 15.0


@dataclass
class ReportingConfig:
    sender_name: str = "Your Name"
    sender_company: str = "Your IT Company"
    sender_email: str = "you@example.com"
    include_outreach_email: bool = True


@dataclass
class AppConfig:
    name: str = "passive-osint-lead-radar"
    default_mode: str = "demo"
    request_timeout_seconds: int = 20
    max_targets_per_run: int = 50
    cap_score: int = 100
    rate_limits: RateLimits = field(default_factory=RateLimits)
    reporting: ReportingConfig = field(default_factory=ReportingConfig)

    # API keys, loaded from environment / .env — never logged.
    shodan_api_key: str | None = None
    censys_api_id: str | None = None
    censys_api_secret: str | None = None
    virustotal_api_key: str | None = None
    openai_api_key: str | None = None
    azure_openai_endpoint: str | None = None
    azure_openai_api_key: str | None = None
    azure_openai_deployment: str | None = None


def _load_yaml(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    with path.open("r", encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def load_config(config_path: str = "config.yaml", env_path: str = ".env") -> AppConfig:
    """Load configuration from config.yaml and environment variables.

    Missing files or missing API keys never raise — collectors that
    depend on a missing key simply report themselves as unconfigured.
    """
    load_dotenv(dotenv_path=env_path, override=False)

    raw = _load_yaml(Path(config_path))
    app_raw = raw.get("app", {})
    rate_raw = raw.get("rate_limits", {})
    scoring_raw = raw.get("scoring", {})
    reporting_raw = raw.get("reporting", {})

    rate_limits = RateLimits(
        crtsh_delay_seconds=rate_raw.get("crtsh_delay_seconds", 2.0),
        dns_delay_seconds=rate_raw.get("dns_delay_seconds", 0.2),
        shodan_delay_seconds=rate_raw.get("shodan_delay_seconds", 1.0),
        censys_delay_seconds=rate_raw.get("censys_delay_seconds", 1.0),
        virustotal_delay_seconds=rate_raw.get("virustotal_delay_seconds", 15.0),
    )

    reporting = ReportingConfig(
        sender_name=reporting_raw.get("sender_name", "Your Name"),
        sender_company=reporting_raw.get("sender_company", "Your IT Company"),
        sender_email=reporting_raw.get("sender_email", "you@example.com"),
        include_outreach_email=reporting_raw.get("include_outreach_email", True),
    )

    return AppConfig(
        name=app_raw.get("name", "passive-osint-lead-radar"),
        default_mode=app_raw.get("default_mode", "demo"),
        request_timeout_seconds=app_raw.get("request_timeout_seconds", 20),
        max_targets_per_run=app_raw.get("max_targets_per_run", 50),
        cap_score=scoring_raw.get("cap_score", 100),
        rate_limits=rate_limits,
        reporting=reporting,
        shodan_api_key=os.getenv("SHODAN_API_KEY") or None,
        censys_api_id=os.getenv("CENSYS_API_ID") or None,
        censys_api_secret=os.getenv("CENSYS_API_SECRET") or None,
        virustotal_api_key=os.getenv("VIRUSTOTAL_API_KEY") or None,
        openai_api_key=os.getenv("OPENAI_API_KEY") or None,
        azure_openai_endpoint=os.getenv("AZURE_OPENAI_ENDPOINT") or None,
        azure_openai_api_key=os.getenv("AZURE_OPENAI_API_KEY") or None,
        azure_openai_deployment=os.getenv("AZURE_OPENAI_DEPLOYMENT") or None,
    )
