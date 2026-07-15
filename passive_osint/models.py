"""Pydantic data models shared across the pipeline."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


def _now() -> datetime:
    return datetime.now(timezone.utc)


class TargetOrganization(BaseModel):
    """One row of the input CSV — a company we might pitch to."""

    company_name: str
    domain: str
    country: Optional[str] = None
    industry: Optional[str] = None
    notes: Optional[str] = None


class AssetType(str, Enum):
    DOMAIN = "domain"
    SUBDOMAIN = "subdomain"
    IP = "ip"
    SERVICE = "service"
    CERTIFICATE = "certificate"
    DNS_RECORD = "dns_record"
    EMAIL_SECURITY = "email_security"


class Asset(BaseModel):
    """A single publicly observed asset belonging to a target company."""

    company_name: str
    root_domain: str
    asset_type: AssetType
    value: str
    ip_addresses: list[str] = Field(default_factory=list)
    ports: list[int] = Field(default_factory=list)
    protocols: list[str] = Field(default_factory=list)
    products: list[str] = Field(default_factory=list)
    versions: list[str] = Field(default_factory=list)
    sources: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    first_seen: datetime = Field(default_factory=_now)
    last_seen: datetime = Field(default_factory=_now)
    raw: dict[str, Any] = Field(default_factory=dict)


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL_INTEREST = "critical_interest"


class Confidence(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Finding(BaseModel):
    """A scored observation derived from one or more assets."""

    company_name: str
    title: str
    description: str
    asset: str
    evidence: str
    source: str
    severity: Severity
    confidence: Confidence
    recommendation: str
    tags: list[str] = Field(default_factory=list)
    score_impact: int = 0


class Rating(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    PRIORITY_LEAD = "priority_lead"


class CompanyScore(BaseModel):
    """Aggregate score/rating for a company after all findings are tallied."""

    company_name: str
    domain: str
    total_score: int
    rating: Rating
    finding_count: int
    high_interest_count: int
    summary: str
