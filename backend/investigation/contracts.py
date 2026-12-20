"""Shared data shapes between the pipeline's parts, so each person can build their part against them.

Ingestion -> Alert, correlation -> Incident, agent tools -> ToolStep + Evidence, LLM -> Report.
These follow the common event schema and incident fields in the team's architecture proposal. They are a
draft to agree on, not a final decision: field names for AIT-ADS must be checked once the data is opened.
"""

from datetime import datetime
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class Alert(BaseModel):
    """One normalized Wazuh or Suricata alert (the proposal's common event schema)."""
    model_config = ConfigDict(extra="forbid")

    event_id: str
    timestamp: datetime
    source: Literal["wazuh", "suricata", "aminer"]
    host: Optional[str] = None
    src_ip: Optional[str] = None
    dest_ip: Optional[str] = None
    src_port: Optional[int] = None
    dest_port: Optional[int] = None
    protocol: Optional[str] = None
    event_type: Optional[str] = None
    rule_id: str
    rule_description: str
    severity: int = Field(ge=0, le=15, description="Wazuh rule level; Suricata severity is mapped onto it")
    raw_event: dict[str, Any] = Field(default_factory=dict, description="The original record, kept whole")


class Incident(BaseModel):
    """A group of related alerts that the correlation step hands to the investigation."""
    model_config = ConfigDict(extra="forbid")

    incident_id: str
    alert_ids: list[str] = Field(min_length=1)
    first_seen: datetime
    last_seen: datetime
    hosts: list[str]
    ips: list[str]
    max_severity: int
    correlation_reasons: list[str] = Field(description="Why the alerts were grouped, in plain words")
    status: Literal["open", "investigating", "updated", "resolved", "reopened"] = "open"


class ToolStep(BaseModel):
    """One search the agent ran. Empty results are kept: they are a sign of weak evidence."""
    tool: str
    args: dict[str, Any]
    result: Literal["found", "empty", "error"]
    rows: int = Field(ge=0, description="Rows returned to the model")
    total: int = Field(ge=0, description="Rows that matched")
    refs: list[str] = Field(description="Evidence ids (LOG-n) for the returned rows")


class Cited(BaseModel):
    ref: str = Field(description="An alert id or an evidence id that exists in this investigation")
    statement: str


class TimelineItem(BaseModel):
    time: str = Field(pattern=r"^\d{2}:\d{2}$")
    ref: str
    event: str


class Report(BaseModel):
    """The LLM's report. The verdict is a suggestion: the analyst decides (SRS: the LLM explains, never decides)."""
    summary: str
    timeline: list[TimelineItem]
    evidence_for_attack: list[Cited]
    evidence_for_normal_activity: list[Cited]
    gaps: list[str]
    verdict: Literal["malicious", "benign", "uncertain"]
    confidence: Literal["low", "medium", "high"]
    attack_type: str
    recommended_steps: list[str]


class Investigation(BaseModel):
    """What the investigation stores and the dashboard shows."""
    incident_id: str
    mode: Literal["alerts_only", "investigation"]
    report: Optional[Report]
    verification: Literal["verified", "unverified"]
    problems: list[str]
    attempts: int = Field(ge=1)
    steps: list[ToolStep]
    evidence: dict[str, dict[str, Any]]
    model: str
    latency_s: float


def alert_from_prototype(a: dict) -> Alert:
    """Map the prototype's synthetic alerts onto the shared schema."""
    return Alert(event_id=a["alert_id"], timestamp=a["ts"], source=a["source"], host=a["host"],
                 src_ip=a["src_ip"], dest_ip=a["dest_ip"], rule_id=a["rule_id"],
                 rule_description=a["description"], severity=a["level"], raw_event=a)


def incident_from_prototype(i: dict) -> Incident:
    return Incident(incident_id=i["incident_id"], alert_ids=i["alert_ids"], first_seen=i["start"],
                    last_seen=i["end"], hosts=i["hosts"], ips=i["ips"], max_severity=i["max_level"],
                    correlation_reasons=i["correlation_reasons"])
