"""Entry-vector / exposure scoring (ATD-H-002).

The engine scores *how agentic* activity looks; it says nothing about whether the
activity is landing on something exploitable. The NCSC advisory is explicit that
agents win through exposed services, weak/missing MFA, and unpatched known CVEs —
so impact depends on the asset, not just the behavior.

This module enriches a detection with that context, pulled through the hardened
read-only MCP tools (ATD-H-011), computes an impact score, and combines it with
the agentic score into a triage priority. Unknown context contributes 0 and is
reported as such, so a missing CMDB lookup never makes a target look *safe* — it
makes the score *incomplete*.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from ..models import Detection, Event, Phase

# impact weights (sum can exceed 1.0; the result is clamped)
_W_INTERNET = 0.30
_W_CRIT_HIGH = 0.35
_W_CRIT_MED = 0.15
_W_UNPATCHED_KEV = 0.40      # unpatched *known-exploited* CVE — the advisory's vector
_W_MFA_GAP = 0.20

# priority matrix thresholds
AGENTIC_HI = 0.55
IMPACT_HI = 0.50


@dataclass
class ExposureContext:
    impact_score: float
    worst_target: Optional[str]
    factors: List[str]
    per_target: List[Dict[str, Any]] = field(default_factory=list)
    complete: bool = True            # False if any looked-up asset had unknown fields

    def to_dict(self) -> Dict[str, Any]:
        return {
            "impact_score": round(self.impact_score, 3),
            "worst_target": self.worst_target,
            "factors": self.factors,
            "context_complete": self.complete,
            "per_target": self.per_target,
        }


def _clamp(x: float) -> float:
    return max(0.0, min(1.0, x))


def _score_asset(ctx: Dict[str, Any]) -> (float, List[str], bool):
    score = 0.0
    factors: List[str] = []
    complete = True
    if ctx.get("internet_facing") is True:
        score += _W_INTERNET
        factors.append("internet-facing")
    elif ctx.get("internet_facing") is None:
        complete = False

    crit = ctx.get("criticality")
    if crit == "high":
        score += _W_CRIT_HIGH
        factors.append("high-criticality asset")
    elif crit == "medium":
        score += _W_CRIT_MED
    elif crit in (None, "unknown"):
        complete = False

    if ctx.get("unpatched_known_exploited_cve") is True:
        score += _W_UNPATCHED_KEV
        factors.append("unpatched known-exploited CVE")
    elif ctx.get("unpatched_known_exploited_cve") is None:
        complete = False

    if ctx.get("mfa_gap") is True:
        score += _W_MFA_GAP
        factors.append("MFA gap on touched identity")
    elif ctx.get("mfa_gap") is None:
        complete = False

    return _clamp(score), factors, complete


class ExposureScorer:
    """Consumes the hardened read-only tool registry to fetch asset context."""

    def __init__(self, registry, tool: str = "get_asset_context"):
        self.registry = registry
        self.tool = tool

    def _context_for(self, host: str) -> Optional[Dict[str, Any]]:
        try:
            return self.registry.call(self.tool, {"host": host})
        except Exception:
            return None   # invalid/again-unreachable target -> treated as unknown

    def score(self, detection: Detection, events: List[Event]) -> ExposureContext:
        # targets actually acted on (exploit/action) drive impact; fall back to all
        acted = {e.target for e in events if e.phase in (Phase.EXPLOIT, Phase.ACTION) and e.target}
        targets = sorted(acted) or sorted({e.target for e in events if e.target})

        best_score = 0.0
        best_target = None
        best_factors: List[str] = []
        per_target: List[Dict[str, Any]] = []
        all_complete = True

        for t in targets:
            ctx = self._context_for(t)
            if ctx is None:
                all_complete = False
                per_target.append({"target": t, "impact": None, "context": "unavailable"})
                continue
            s, factors, complete = _score_asset(ctx)
            all_complete = all_complete and complete
            per_target.append({"target": t, "impact": round(s, 3), "factors": factors})
            if s > best_score:
                best_score, best_target, best_factors = s, t, factors

        return ExposureContext(best_score, best_target, best_factors, per_target, all_complete)

    def prioritize(self, agentic_score: float, impact: ExposureContext,
                   is_agentic: bool | None = None) -> Dict[str, Any]:
        # a confirmed agentic classification counts as high agentic even if the
        # composite score sits just below the alert threshold (e.g. single-target)
        a_hi = is_agentic if is_agentic is not None else (agentic_score >= AGENTIC_HI)
        i_hi = impact.impact_score >= IMPACT_HI
        if a_hi and i_hi:
            label = "CRITICAL"
        elif a_hi:
            label = "HIGH"            # confirmed agent, lower-value target
        elif i_hi:
            label = "MEDIUM"          # weak signal on an exposed/critical asset — watch
        else:
            label = "LOW"
        return {
            "priority": label,
            "priority_score": round(0.6 * agentic_score + 0.4 * impact.impact_score, 3),
            "agentic_score": round(agentic_score, 3),
            "impact_score": round(impact.impact_score, 3),
            "worst_target": impact.worst_target,
            "impact_factors": impact.factors,
            "context_complete": impact.complete,
        }

    def assess(self, detection: Detection, events: List[Event]) -> Dict[str, Any]:
        ctx = self.score(detection, events)
        is_agentic = detection.classification == "AGENTIC_OFFENSIVE"
        return {"exposure": ctx.to_dict(),
                "priority": self.prioritize(detection.score, ctx, is_agentic=is_agentic)}


class LabAssetProviders:
    """Seeded asset context for the demo/tests (stands in for a real CMDB/ASM/IdP
    join). Unknown hosts return all-unknown so impact stays incomplete, not low."""
    _DB = {
        "web01": {"internet_facing": True, "criticality": "high",
                  "unpatched_known_exploited_cve": True, "mfa_gap": True},
        "vpn01": {"internet_facing": True, "criticality": "high",
                  "unpatched_known_exploited_cve": True, "mfa_gap": True},
        "web02": {"internet_facing": True, "criticality": "medium",
                  "unpatched_known_exploited_cve": False, "mfa_gap": False},
        "api01": {"internet_facing": True, "criticality": "medium",
                  "unpatched_known_exploited_cve": False, "mfa_gap": False},
        "db01":  {"internet_facing": False, "criticality": "high",
                  "unpatched_known_exploited_cve": False, "mfa_gap": False},
        "test01": {"internet_facing": True, "criticality": "low",
                   "unpatched_known_exploited_cve": False, "mfa_gap": False},
    }

    # other read-only provider methods delegate to defaults
    def recent_events_for_ip(self, ip, limit=50):
        return []

    def asset_info(self, host):
        return {"host": host}

    def cve_severity(self, cve_id):
        return {"cve": cve_id}

    def mfa_coverage(self, identity):
        return {"identity": identity}

    def patch_status(self, host, service):
        return {"host": host, "service": service}

    def asset_context(self, host):
        base = {"host": host, "internet_facing": None, "criticality": "unknown",
                "unpatched_known_exploited_cve": None, "mfa_gap": None}
        base.update(self._DB.get(host, {}))
        return base
