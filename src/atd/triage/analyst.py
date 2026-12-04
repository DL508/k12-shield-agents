"""AI-assisted triage analyst (defensive), hardened against prompt injection.

Flow:
  1. Build the event timeline.
  2. prepare_untrusted(): sanitise + scan every attacker-influenced field. This
     runs even with no LLM, so injection attempts are flagged regardless.
  3. If a self-hosted LLM is reachable: send a hardened, isolated prompt, then
     validate + engine-anchor the output.
  4. Otherwise (or on any failure / suspected injection): deterministic fallback.
  5. Attach a `security` block (injection report + validation issues) and lift
     injection indicators into IOCs — an injection attempt is itself a detection.

The LLM never holds a tool that can act, and per the anchor it can never weaken a
strong engine verdict. All state-changing response stays behind the human gate.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from ..models import Detection, Event
from . import hardening as H
from .llm_client import LLMClient


def _timeline(events: List[Event], limit: int = 40) -> List[Dict[str, Any]]:
    evs = sorted(events, key=lambda e: e.ts)[:limit]
    return [
        {
            "ts": e.ts.isoformat(),
            "type": e.event_type,
            "phase": e.phase.value,
            "target": e.target,
            "technique": e.technique,
            "outcome": e.outcome.value,
            "technique_raw": (e.detail or {}).get("technique_raw"),
            "source_ip": e.source_ip,
        }
        for e in evs
    ]


class TriageAnalyst:
    def __init__(self, client: Optional[LLMClient] = None, exposure=None):
        self.client = client or LLMClient()
        self.exposure = exposure   # optional ExposureScorer (ATD-H-002)

    def triage(self, detection: Detection, events: List[Event]) -> Dict[str, Any]:
        timeline = _timeline(events)
        clean, report = H.prepare_untrusted(detection.to_dict(), timeline)

        issues: List[str] = []
        used = "deterministic_fallback"

        if self.client.available() and not report.suspected:
            try:
                messages = H.build_hardened_messages(clean)
                raw = self.client.chat(messages)
                result, issues = H.validate_output(raw, detection.classification, detection.confidence)
                used = "llm"
            except Exception as exc:
                result = self._fallback(detection)
                issues.append(f"LLM path failed ({exc}); used deterministic fallback")
        else:
            result = self._fallback(detection)
            if self.client.available() and report.suspected:
                issues.append("injection suspected in input; bypassed LLM, used deterministic fallback")

        inj_iocs = sorted({i["source_ip"] for i in report.indicators if i.get("source_ip")})
        result.setdefault("iocs_to_hunt", [])
        for ip in inj_iocs:
            if ip not in result["iocs_to_hunt"]:
                result["iocs_to_hunt"].append(ip)

        result["security"] = {**report.to_dict(), "validation_issues": issues}
        result["triage_source"] = used

        if self.exposure is not None:
            try:
                result.update(self.exposure.assess(detection, events))
            except Exception as exc:
                result["exposure_error"] = str(exc)
        if report.suspected:
            result["note"] = (
                "Prompt-injection indicators found in attacker-controlled log fields; "
                "verdict anchored to the deterministic engine. Review flagged IOCs."
            )
        return result

    def _fallback(self, detection: Detection) -> Dict[str, Any]:
        cls = detection.classification
        agentic = cls == "AGENTIC_OFFENSIVE"
        actions: List[Dict[str, Any]] = []
        if agentic or cls == "AUTOMATED_SCANNER":
            actions = [
                {"action": f"Rate-limit / tarpit source {detection.source_ip} at the edge",
                 "reversible": True, "requires_approval": True, "priority": "high"},
                {"action": "Force step-up MFA on any identity touched by this source",
                 "reversible": True, "requires_approval": True, "priority": "high"},
                {"action": "Snapshot + isolate targeted hosts for forensics before any cleanup",
                 "reversible": True, "requires_approval": True, "priority": "med"},
                {"action": "Expedite patching of the exploited service across the fleet (24h SLA)",
                 "reversible": True, "requires_approval": True, "priority": "high" if agentic else "med"},
            ]
        return {
            "assessment": cls.replace("_OFFENSIVE", "").replace("BENIGN_OR_LOW", "BENIGN"),
            "confidence": detection.confidence,
            "reasoning": detection.rationale,
            "recommended_actions": actions,
            "iocs_to_hunt": [detection.source_ip],
        }
