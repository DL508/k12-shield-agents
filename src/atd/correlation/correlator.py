"""Cross-source campaign correlation (ATD-H-001).

The per-source engine is blind to a distributed agent: one orchestrator driving
many worker IPs shows up as N individually-weak sources. This layer groups
sources that are plausibly the *same campaign* and evaluates the campaign as a
single actor, so a cross-source recon->exploit handoff becomes an intra-campaign
recon->exploit pair — and velocity/adaptivity light up even though no single IP
did both halves.

Grouping is deliberately conservative and fully explainable. Two sources are
linked only on strong evidence:
  * a cross-source *handoff* (recon by one, exploit by the other, same target,
    within handoff_window) — the strongest orchestration signal, or
  * meaningful *target overlap* (Jaccard), or
  * *distinctive-technique* overlap combined with temporal co-activity
    (ubiquitous tools like nmap are excluded so they don't link everyone).

Merged campaign events are scored by the existing DetectionEngine, which pairs
recon/exploit by target regardless of source — so distributed kill chains are
detected with no change to the signal math.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Set, Tuple

from ..config import DetectionConfig
from ..detection.engine import DetectionEngine
from ..models import Detection, Event, Phase


@dataclass
class SourceProfile:
    source_ip: str
    events: List[Event]
    targets: Set[str] = field(default_factory=set)
    techniques: Set[str] = field(default_factory=set)
    t_start: Optional[datetime] = None
    t_end: Optional[datetime] = None

    @classmethod
    def build(cls, ip: str, events: List[Event]) -> "SourceProfile":
        evs = sorted(events, key=lambda e: e.ts)
        return cls(
            source_ip=ip,
            events=evs,
            targets={e.target for e in evs if e.target},
            techniques={e.technique for e in evs if e.technique},
            t_start=evs[0].ts if evs else None,
            t_end=evs[-1].ts if evs else None,
        )


@dataclass
class Campaign:
    campaign_id: str
    members: List[str]
    links: List[Dict[str, Any]]      # explainable affinity evidence per edge
    detection: Detection             # engine verdict over the merged events

    def to_dict(self) -> Dict[str, Any]:
        return {
            "campaign_id": self.campaign_id,
            "members": self.members,
            "member_count": len(self.members),
            "links": self.links,
            "detection": self.detection.to_dict(),
        }


def _jaccard(a: Set[str], b: Set[str]) -> float:
    if not a and not b:
        return 0.0
    union = a | b
    return len(a & b) / len(union) if union else 0.0


class _UnionFind:
    def __init__(self, items):
        self.parent = {x: x for x in items}

    def find(self, x):
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[rb] = ra

    def groups(self) -> Dict[str, List[str]]:
        out: Dict[str, List[str]] = {}
        for x in self.parent:
            out.setdefault(self.find(x), []).append(x)
        return out


class CrossSourceCorrelator:
    def __init__(self, config: Optional[DetectionConfig] = None, engine: Optional[DetectionEngine] = None):
        self.cfg = config or DetectionConfig()
        self.engine = engine or DetectionEngine(self.cfg)

    # -- public API ---------------------------------------------------------

    def find_campaigns(self, events: List[Event]) -> List[Campaign]:
        """Return multi-source campaigns (>= min_campaign_sources), scored."""
        if not events:
            return []
        # bound to the sliding window anchored at the latest event
        end = max(e.ts for e in events)
        start = end - timedelta(seconds=self.cfg.window_s)
        win = [e for e in events if e.ts >= start]

        by_source: Dict[str, List[Event]] = {}
        for e in win:
            by_source.setdefault(e.source_ip, []).append(e)
        profiles = {ip: SourceProfile.build(ip, evs) for ip, evs in by_source.items()}

        ips = [ip for ip in profiles if ip not in self.cfg.allowlist_ips]
        uf = _UnionFind(ips)
        link_record: Dict[Tuple[str, str], Dict[str, Any]] = {}

        for i in range(len(ips)):
            for j in range(i + 1, len(ips)):
                a, b = ips[i], ips[j]
                score, evidence = self._affinity(profiles[a], profiles[b])
                if score >= self.cfg.edge_threshold:
                    uf.union(a, b)
                    link_record[(a, b)] = {"a": a, "b": b, "affinity": round(score, 3), **evidence}

        campaigns: List[Campaign] = []
        for members in uf.groups().values():
            if len(members) < self.cfg.min_campaign_sources:
                continue
            member_set = set(members)
            links = [v for (a, b), v in link_record.items() if a in member_set and b in member_set]
            merged = [e for ip in members for e in by_source[ip]]
            cid = "campaign:" + "+".join(sorted(members))
            det = self.engine.evaluate_source(cid, merged)
            campaigns.append(Campaign(cid, sorted(members), links, det))

        campaigns.sort(key=lambda c: c.detection.score, reverse=True)
        return campaigns

    # -- affinity -----------------------------------------------------------

    def _affinity(self, A: SourceProfile, B: SourceProfile) -> Tuple[float, Dict[str, Any]]:
        tgt = _jaccard(A.targets, B.targets)
        distinctive_a = A.techniques - set(self.cfg.common_techniques)
        distinctive_b = B.techniques - set(self.cfg.common_techniques)
        tech = _jaccard(distinctive_a, distinctive_b)
        temporal = self._temporal_overlap(A, B)
        handoffs = self._handoffs(A, B)

        score = tgt
        if handoffs:
            score = max(score, self.cfg.handoff_affinity)
        if tech > 0:
            score = max(score, 0.5 * tech + 0.5 * temporal)

        evidence = {
            "target_jaccard": round(tgt, 3),
            "distinctive_tech_jaccard": round(tech, 3),
            "temporal_overlap": round(temporal, 3),
            "handoffs": handoffs[:3],
        }
        return score, evidence

    def _temporal_overlap(self, A: SourceProfile, B: SourceProfile) -> float:
        if not (A.t_start and A.t_end and B.t_start and B.t_end):
            return 0.0
        lo = max(A.t_start, B.t_start)
        hi = min(A.t_end, B.t_end)
        if hi <= lo:
            return 0.0
        overlap = (hi - lo).total_seconds()
        span = (max(A.t_end, B.t_end) - min(A.t_start, B.t_start)).total_seconds()
        return overlap / span if span > 0 else 0.0

    def _handoffs(self, A: SourceProfile, B: SourceProfile) -> List[Dict[str, Any]]:
        """Cross-source recon->exploit on the same target within handoff_window."""
        out: List[Dict[str, Any]] = []
        w = self.cfg.handoff_window_s
        for recon_src, exploit_src in ((A, B), (B, A)):
            recon = [e for e in recon_src.events if e.phase is Phase.RECON]
            exploit = [e for e in exploit_src.events if e.phase is Phase.EXPLOIT]
            for r in recon:
                for x in exploit:
                    if x.target == r.target and 0 <= (x.ts - r.ts).total_seconds() <= w:
                        out.append({
                            "recon_by": recon_src.source_ip,
                            "exploit_by": exploit_src.source_ip,
                            "target": r.target,
                            "gap_s": round((x.ts - r.ts).total_seconds(), 1),
                        })
        return out
