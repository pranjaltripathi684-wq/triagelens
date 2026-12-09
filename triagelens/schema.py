"""Pydantic data models and shared domain constants for TriageLens."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

SeverityLevel = Literal["low", "medium", "high", "critical"]
ConfidenceLevel = Literal["low", "medium", "high"]
AnalystDecision = Literal["true_positive", "false_positive", "escalated"]
GroundingStatus = Literal[
    "evidence_verified",
    "evidence_unverified",
    "summary_unavailable",
]

SEVERITY_RANK: dict[SeverityLevel, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

RANK_TO_SEVERITY: dict[int, SeverityLevel] = {
    rank: level for level, rank in SEVERITY_RANK.items()
}

KILL_CHAIN_ORDER: list[str] = [
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "defense-impairment",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
]


def max_severity(first: SeverityLevel, second: SeverityLevel) -> SeverityLevel:
    """Return the higher of two severity levels."""
    return first if SEVERITY_RANK[first] >= SEVERITY_RANK[second] else second


class Event(BaseModel):
    """Normalised security telemetry event stored in SQLite."""

    id: int | None = None
    timestamp: datetime
    host: str
    event_id: int
    channel: str = ""
    user: str | None = None
    process_name: str | None = None
    process_guid: str | None = None
    parent_process_guid: str | None = None
    parent_process_name: str | None = None
    command_line: str | None = None
    image_path: str | None = None
    destination_ip: str | None = None
    destination_port: int | None = None
    file_path: str | None = None
    registry_path: str | None = None
    raw_json: dict[str, Any]
    dataset_id: str


class InjectionFinding(BaseModel):
    """Suspicious instruction-like text detected inside untrusted log fields."""

    event_id: int | None = None
    field_name: str
    matched_pattern: str
    excerpt: str


class Alert(BaseModel):
    """Detection alert produced by matching a Sigma rule against one or more events."""

    alert_id: str
    dataset_id: str
    rule_id: str
    rule_title: str
    severity: SeverityLevel
    matched_event_ids: list[int]
    matched_fields: dict[str, Any]
    technique_ids: list[str]
    tactic_ids: list[str]
    host: str
    timestamp: datetime
    confidence: float = Field(ge=0.0, le=1.0)
    injection_findings: list[InjectionFinding] = Field(default_factory=list)


class ProcessNode(BaseModel):
    """Node in a reconstructed Sysmon process tree."""

    process_guid: str | None = None
    parent_process_guid: str | None = None
    process_name: str
    image_path: str | None = None
    command_line: str | None = None
    user: str | None = None
    timestamp: datetime | None = None
    children: list["ProcessNode"] = Field(default_factory=list)


class Incident(BaseModel):
    """Correlated group of host alerts within a 15-minute window."""

    incident_id: str
    host: str
    start_time: datetime
    end_time: datetime
    alerts: list[Alert]
    techniques: list[dict[str, str]]
    tactics: list[str]
    process_tree: list[ProcessNode]
    severity: SeverityLevel
    status: Literal["open", "triaged"] = "open"
    analyst_decision: AnalystDecision | None = None
    injection_findings: list[InjectionFinding] = Field(default_factory=list)


class OllamaSummaryPayload(BaseModel):
    """Strict structured JSON schema enforced on local Ollama model responses."""

    title: str
    severity: SeverityLevel
    attack_stage: str
    what_happened: str
    evidence: list[str]
    next_steps: list[str]
    confidence: ConfidenceLevel


class IncidentSummary(BaseModel):
    """Verified or fallback incident summary stored alongside an Incident."""

    incident_id: str
    title: str
    severity: SeverityLevel
    attack_stage: str
    what_happened: str
    evidence: list[str]
    next_steps: list[str]
    confidence: ConfidenceLevel
    grounding_status: GroundingStatus
    verification_details: dict[str, Any]
