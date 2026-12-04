"""Stateful detection manager (ATD-H-005).

Wraps the stateless engine + correlator with a persistent incident store so the
system can run continuously. Responsibilities:

  * DEDUP — a source/campaign that keeps triggering updates one incident; a new
    alert fires only on first detection, escalation, or reactivation, not every
    window (the SOC-flood fix).
  * CROSS-WINDOW MEMORY — because incidents persist, a campaign spanning many
    process() calls is one accumulating incident, not N disconnected detections.
  * LIFECYCLE — new -> active -> escalated -> expired -> (reactivated). Expiry
    is driven by a TTL since last activity.

Campaigns take precedence over their member source IPs, so a correlated campaign
is one incident rather than the campaign plus each member.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import List, Optional

from ..config import DetectionConfig
from ..correlation.correlator import CrossSourceCorrelator
from ..detection.engine import DetectionEngine
from ..models import Event
from .incident import CLASS_RANK, Incident, IncidentState
from .store import AlertStore, InMemoryStore


@dataclass
class ProcessResult:
    new_alerts: List[str] = field(default_factory=list)
    escalations: List[str] = field(default_factory=list)
    deduped: List[str] = field(default_factory=list)
    expired: List[str] = field(default_factory=list)

    def alerted(self) -> List[str]:
        return self.new_alerts + self.escalations

    def to_dict(self):
        return {"new_alerts": self.new_alerts, "escalations": self.escalations,
                "deduped": self.deduped, "expired": self.expired}


class StatefulDetectionManager:
    def __init__(self, store: Optional[AlertStore] = None,
                 config: Optional[DetectionConfig] = None,
                 engine: Optional[DetectionEngine] = None,
                 correlator: Optional[CrossSourceCorrelator] = None,
                 track_min_rank: int = 2,            # track scanner + agentic
                 escalate_score_delta: float = 0.15,
                 expiry_s: float = 3600.0):
        self.store = store or InMemoryStore()
        self.cfg = config or DetectionConfig()
        self.engine = engine or DetectionEngine(self.cfg)
        self.correlator = correlator or CrossSourceCorrelator(self.cfg, self.engine)
        self.track_min_rank = track_min_rank
        self.escalate_score_delta = escalate_score_delta
        self.expiry_s = expiry_s

    def process(self, events: List[Event], now: Optional[datetime] = None) -> ProcessResult:
        if now is None:
            now = max((e.ts for e in events), default=datetime.now(timezone.utc))
        now_iso = now.isoformat()
        res = ProcessResult()

        # campaigns take precedence; members are not also tracked as singles
        detections = []
        covered = set()
        for c in self.correlator.find_campaigns(events):
            covered.update(c.members)
            detections.append((c.campaign_id, "campaign", c.detection.classification,
                               c.detection.score, c.members, c.detection.event_count))
        for det in self.engine.evaluate(events):
            if det.source_ip in covered:
                continue
            detections.append((det.source_ip, "source", det.classification,
                               det.score, [det.source_ip], det.event_count))

        for iid, kind, cls, score, members, ecount in detections:
            if CLASS_RANK.get(cls, 0) < self.track_min_rank:
                continue
            self._upsert(iid, kind, cls, score, members, ecount, now_iso, res)

        self._expire_stale(now, now_iso, res)
        return res

    # -- internals ----------------------------------------------------------

    def _upsert(self, iid, kind, cls, score, members, ecount, now_iso, res: ProcessResult):
        inc = self.store.get(iid)
        rank = CLASS_RANK.get(cls, 0)

        if inc is None:
            inc = Incident(
                incident_id=iid, kind=kind, state=IncidentState.NEW.value,
                classification=cls, peak_classification=cls,
                score=score, peak_score=score,
                first_seen=now_iso, last_seen=now_iso, event_count=ecount,
                members=members,
            )
            inc.record(IncidentState.NEW.value, "first detection", now_iso)
            inc.alert_count += 1
            inc.last_alert_at = now_iso
            self.store.put(inc)
            res.new_alerts.append(iid)
            return

        prev_state = inc.state
        prev_peak_rank = CLASS_RANK.get(inc.peak_classification, 0)
        prev_peak_score = inc.peak_score

        inc.last_seen = now_iso
        inc.classification = cls
        inc.score = score
        inc.event_count = ecount
        inc.members = members

        reasons = []
        if rank > prev_peak_rank:
            reasons.append(f"class {inc.peak_classification} -> {cls}")
        if score >= prev_peak_score + self.escalate_score_delta:
            reasons.append(f"score +{score - prev_peak_score:.2f}")
        if prev_state == IncidentState.EXPIRED.value:
            reasons.append("reactivated after expiry")

        # update peaks
        if rank > prev_peak_rank:
            inc.peak_classification = cls
        if score > inc.peak_score:
            inc.peak_score = score

        if reasons:
            inc.record(IncidentState.ESCALATED.value, "; ".join(reasons), now_iso)
            inc.alert_count += 1
            inc.last_alert_at = now_iso
            self.store.put(inc)
            res.escalations.append(iid)
        else:
            if inc.state != IncidentState.ACTIVE.value:
                inc.record(IncidentState.ACTIVE.value, "ongoing activity", now_iso)
            self.store.put(inc)
            res.deduped.append(iid)

    def _expire_stale(self, now: datetime, now_iso: str, res: ProcessResult):
        for inc in self.store.all():
            if not inc.is_open():
                continue
            last = datetime.fromisoformat(inc.last_seen)
            if (now - last).total_seconds() > self.expiry_s:
                inc.record(IncidentState.EXPIRED.value, "no activity past TTL", now_iso)
                self.store.put(inc)
                res.expired.append(inc.incident_id)

    # -- accessors ----------------------------------------------------------

    def open_incidents(self) -> List[Incident]:
        return [i for i in self.store.all() if i.is_open()]

    def get(self, incident_id: str) -> Optional[Incident]:
        return self.store.get(incident_id)
