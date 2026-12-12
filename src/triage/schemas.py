"""Shared data models. Every module passes these around instead of raw dicts."""

from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

# A normalised log event: flat dict that always has EventID, Channel, Computer, ts, ref.
Event = dict[str, Any]


class DatasetLabel(BaseModel):
    """Ground truth for one Mordor recording, from its metadata YAML."""

    dataset_id: str
    title: str
    techniques: list[str]
    tactics: list[str]


class Alert(BaseModel):
    """A Sigma detection. Deliberately has no ATT&CK tags: the agent must not see them."""

    rule_id: str
    title: str
    level: str
    host: str
    event_refs: list[str]


class TechniqueGuess(BaseModel):
    technique_id: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")
    confidence: float = Field(ge=0.0, le=1.0)


class ProposedAction(BaseModel):
    kind: Literal["isolate_host", "disable_account", "kill_process", "block_ip", "block_hash"]
    target: str
    reason: str


class Verdict(BaseModel):
    tactic_id: str = Field(pattern=r"^TA\d{4}$")
    techniques: list[TechniqueGuess] = Field(min_length=1, max_length=3)
    severity: Literal["critical", "high", "medium", "low"]
    summary: str
    evidence: list[str]
    actions: list[ProposedAction]

    @field_validator("techniques")
    @classmethod
    def _sort_by_confidence(cls, v: list[TechniqueGuess]) -> list[TechniqueGuess]:
        return sorted(v, key=lambda t: t.confidence, reverse=True)


class Decision(BaseModel):
    approved: bool
    reason: str = ""
    channel: Literal["dashboard", "telegram"]


class Incident(BaseModel):
    id: str
    dataset_id: str
    alerts: list[Alert]
    detection_miss: bool
    status: Literal["running", "awaiting_approval", "closing", "closed", "failed"]
    verdict: Verdict | None = None
    error: str | None = None
