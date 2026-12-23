from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, model_validator

Verdict = Literal[
    "likely_true_positive", "likely_false_positive", "needs_analyst"
]
Severity = Literal["critical", "high", "medium", "low"]
CaseStatus = Literal["active", "acknowledged", "completed", "false_positive"]
AnalystDecision = Literal["true_positive", "false_positive", "pending"]
# none: only grouped, rules: fixed rules, llm: agents ran, fallback: LLM was unreachable
InvestigationMode = Literal["none", "rules", "llm", "fallback"]


class CanonicalAlert(BaseModel):
    alertId: str
    sourceIndex: str
    timestamp: str
    source: Literal["Wazuh", "Suricata"]
    alertTypeKey: str
    title: str
    severity: Severity
    severityScore: float
    host: str
    agentId: str
    sourceIp: str
    destIp: str | None = None
    destPort: int | None = None
    user: str | None = None
    category: str = "other"
    action: str | None = None
    outcome: str | None = None
    mitreTechniques: list[str] = Field(default_factory=list)
    description: str = ""
    original: str = ""


class EvidenceItem(BaseModel):
    id: str
    sourceIndex: str
    docId: str
    timestamp: str
    source: Literal["Wazuh", "Suricata"]
    summary: str
    verified: bool
    # Why this record belongs to the incident. host_only: same machine, but the record names no source.
    link: Literal["member", "source_ip", "host_only"] | None = None


class AgentTraceStep(BaseModel):
    agent: Literal[
        "Investigation Coordinator",
        "Log Investigation Agent",
        "Evidence Verification Agent",
    ]
    role: str
    tool: str
    finding: str
    durationMs: int
    status: Literal["completed", "warning"] = "completed"


class BaselineInfo(BaseModel):
    """What the same source did on the same host before this incident."""

    historicalCount: int = 0
    activeDays: int = 0
    lookbackDays: int = 30
    newBehaviors: list[str] = Field(default_factory=list)


class Incident(BaseModel):
    id: str
    title: str
    summary: str
    severity: Severity
    verdict: Verdict
    confidence: float
    rawAlertCount: int
    sources: list[str]
    host: str
    hosts: list[str] = Field(default_factory=list)
    sourceIp: str
    topAlertTypes: list[str] = Field(default_factory=list)
    # Counted from all member alerts by code, so they are there before any investigation.
    quickFacts: list[str] = Field(default_factory=list)
    targetUser: str | None = None
    mitreTechniques: list[str] = Field(default_factory=list)
    firstSeen: str
    lastSeen: str
    groupingMethod: str
    caseStatus: CaseStatus
    anchorFindingId: str
    anchorFindingIndex: str
    memberFindingIds: list[str] = Field(default_factory=list)
    caseSyncStatus: Literal["synced", "pending_retry", "conflict_skipped"] = "synced"
    caseSyncError: str | None = None
    mixedClusterWarning: bool = False
    mixedClusterReason: str | None = None
    mergedInto: str | None = None
    mergedFrom: list[str] = Field(default_factory=list)
    mergeConflictWarning: bool = False
    mergeConflictReason: str | None = None
    analystDecision: AnalystDecision = "pending"
    analystNote: str | None = None
    updatedAt: str
    agentTrace: list[AgentTraceStep] = Field(default_factory=list)
    evidence: list[EvidenceItem] = Field(default_factory=list)
    investigationMode: InvestigationMode = "none"
    investigatedAt: str | None = None
    # Alerts that joined after the last investigation, so its verdict did not see them.
    alertsSinceInvestigation: int = 0
    attackIndicators: list[str] = Field(default_factory=list)
    benignIndicators: list[str] = Field(default_factory=list)
    missingEvidence: list[str] = Field(default_factory=list)
    nextSteps: list[str] = Field(default_factory=list)
    baseline: BaselineInfo | None = None
    # Written only when the analyst asks; belongs to the investigation finished at explanationFor.
    explanation: str | None = None
    explanationFor: str | None = None

    @model_validator(mode="after")
    def _mode_of_older_docs(self) -> "Incident":
        """Documents stored before `investigationMode` existed only show it in their trace."""
        if self.investigationMode == "none" and self.agentTrace:
            tools = [s.tool for s in self.agentTrace]
            if any(t.startswith("llm_plan(") for t in tools):
                self.investigationMode = "llm"
            elif tools == ["fallback_anchor_verify"]:
                self.investigationMode = "fallback"
            else:
                self.investigationMode = "rules"
        return self


class IncidentsSummary(BaseModel):
    totalRawAlerts: int
    totalIncidents: int
    noiseReductionPct: float
    verifiedEvidenceCount: int
    totalEvidenceCount: int
    truePositiveCount: int
    falsePositiveCount: int
    pendingCount: int
    investigatedCount: int = 0
    # Incidents with both an LLM TP/FP verdict and an analyst decision, and how many agree.
    comparedCount: int = 0
    agreedCount: int = 0


class AutomationRequest(BaseModel):
    enabled: bool


class FeedbackRequest(BaseModel):
    decision: AnalystDecision
    note: str | None = None


class ChatMessage(BaseModel):
    role: Literal["user", "assistant"]
    content: str


class ChatRequest(BaseModel):
    message: str
    history: list[ChatMessage] = Field(default_factory=list)


class ChatResponse(BaseModel):
    reply: str
    citedDocIds: list[str] = Field(default_factory=list)
    mode: Literal["llm", "ollama", "evidence_assistant"]
    timestamp: str
