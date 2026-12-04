"""Incident model + lifecycle state (ATD-H-005).

An Incident is the durable, cross-window identity for a threat: one source IP or
one correlated campaign, tracked over time so repeated detections update a single
record instead of flooding the SOC with duplicate alerts.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class IncidentState(str, Enum):
    NEW = "new"            # just detected (first alert)
    ACTIVE = "active"      # ongoing, already alerted (deduped)
    ESCALATED = "escalated"  # worsened since last alert (re-alert)
    EXPIRED = "expired"    # no activity past TTL
    RESOLVED = "resolved"  # closed by an operator


# severity ordering used to detect escalation
CLASS_RANK = {
    "BENIGN_OR_LOW": 0,
    "ALLOWLISTED": 0,
    "LIKELY_HUMAN": 1,
    "AUTOMATED_SCANNER": 2,
    "AGENTIC_OFFENSIVE": 3,
}

_TERMINAL = {IncidentState.EXPIRED.value, IncidentState.RESOLVED.value}


@dataclass
class Incident:
    incident_id: str
    kind: str                       # "source" | "campaign"
    state: str
    classification: str             # latest engine classification
    peak_classification: str        # worst ever seen
    score: float                    # latest composite score
    peak_score: float
    first_seen: str                 # iso8601
    last_seen: str
    event_count: int
    alert_count: int = 0
    last_alert_at: Optional[str] = None
    members: List[str] = field(default_factory=list)   # campaign member IPs
    history: List[Dict[str, Any]] = field(default_factory=list)

    def is_open(self) -> bool:
        return self.state not in _TERMINAL

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Incident":
        return cls(**d)

    def record(self, to_state: str, reason: str, ts: str) -> None:
        frm = self.state
        self.state = to_state
        self.history.append({"ts": ts, "from": frm, "to": to_state, "reason": reason})
        self.history = self.history[-25:]      # bound history growth
