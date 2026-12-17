from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Severity(str, Enum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class Finding(BaseModel):
    id: str = Field(description="Stable identifier, e.g. headers.csp_missing")
    module: str
    title: str
    severity: Severity
    description: str
    evidence: str | None = None
    fix: str | None = None
    cves: list[str] = Field(default_factory=list)
    epss: float | None = Field(default=None, description="Highest EPSS probability among cves")
    kev: bool = Field(default=False, description="Any cve is in CISA's Known Exploited list")
    cap_days: int | None = Field(default=None, description="Upper bound this finding puts on the days estimate")


class ModuleResult(BaseModel):
    module: str
    ok: bool
    error: str | None = None
    duration_ms: int = 0
    findings: list[Finding] = Field(default_factory=list)
    facts: dict[str, Any] = Field(default_factory=dict)


class Score(BaseModel):
    risk: int = Field(ge=0, le=100)
    grade: str
    days_estimate: int
    days_low: int
    days_high: int
    confidence: str
    capped_by: str | None = None
    tagline: str
    top_contributors: list[str]


class ScanReport(BaseModel):
    target: str
    final_url: str | None
    host: str
    ip_addresses: list[str]
    started_at: datetime
    duration_ms: int
    mode: str
    requests_made: int
    modules: list[ModuleResult]
    score: Score
    disclaimer: str
