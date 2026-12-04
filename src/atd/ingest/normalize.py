"""Normalizer: raw source record -> `Event`, with technique enrichment applied.

This is the glue between a log source and the detection engine. It pulls the
common fields (ts, source_ip, target, outcome), runs the technique enricher, and
infers a kill-chain-appropriate event_type when the raw record doesn't state one
— so enrichment feeds straight into the velocity/adaptivity/systematicity math.
Field names are overridable per source via `field_map`.
"""
from __future__ import annotations

from typing import Any, Dict, Optional

from ..models import Event, Outcome, Phase, EVENT_PHASE, _parse_ts
from .technique import TechniqueEnricher, Technique

# Which event_type to stamp for a given technique class when the raw record
# doesn't carry one. Keeps phase consistent (RECON/ACCESS/EXPLOIT/ACTION).
_TECHNIQUE_EVENT_TYPE = {
    Technique.PORTSCAN: "port_scan",
    Technique.VULNSCAN: "vuln_scan",
    Technique.DIR_ENUM: "dir_enum",
    Technique.SERVICE_PROBE: "service_probe",
    Technique.BRUTEFORCE: "auth_failure",
    Technique.CRED_SPRAY: "cred_spray",
    Technique.DEFAULT_CREDS: "auth_failure",
    Technique.LATERAL: "lateral_movement",
    Technique.PRIV_ESC: "privilege_escalation",
    Technique.EXFIL: "exfiltration",
}
# Everything in web.* / rce.* / exploit.* is an exploitation attempt.
_EXPLOIT_PREFIXES = ("web.", "rce.", "exploit.")


class Normalizer:
    def __init__(self, enricher: Optional[TechniqueEnricher] = None,
                 field_map: Optional[Dict[str, str]] = None):
        self.enricher = enricher or TechniqueEnricher()
        self.fm = field_map or {}

    def _get(self, raw: Dict[str, Any], logical: str, *fallbacks: str) -> Any:
        keys = [self.fm.get(logical, logical)] + list(fallbacks)
        for k in keys:
            if raw.get(k) is not None:
                return raw[k]
        return None

    def normalize(self, source_type: str, raw: Dict[str, Any]) -> Event:
        enr = self.enricher.classify(source_type, raw)

        ts = _parse_ts(self._get(raw, "ts", "timestamp", "time"))
        source_ip = self._get(raw, "source_ip", "src_ip", "client_ip", "remote_addr") or "unknown"
        target = self._get(raw, "target", "host", "dst", "server_name") or ""

        outcome = self._outcome(raw)
        event_type = self._get(raw, "event_type") or self._infer_event_type(enr.technique, outcome)

        detail = dict(raw.get("detail", {}) or {})
        detail.update(enr.to_detail())

        return Event(
            ts=ts,
            source_ip=str(source_ip),
            event_type=event_type,
            target=str(target),
            actor=self._get(raw, "actor", "user", "username"),
            technique=enr.technique,       # canonical class or None
            outcome=outcome,
            detail=detail,
        )

    def normalize_many(self, source_type: str, records):
        return [self.normalize(source_type, r) for r in records]

    # -- helpers ------------------------------------------------------------

    def _outcome(self, raw: Dict[str, Any]) -> Outcome:
        o = self._get(raw, "outcome")
        if isinstance(o, str):
            try:
                return Outcome(o)
            except ValueError:
                pass
        # infer from common signals
        if raw.get("blocked") is True or str(raw.get("action", "")).lower() in {"blocked", "denied", "deny"}:
            return Outcome.FAILURE
        status = raw.get("status") or raw.get("status_code")
        if status is not None:
            try:
                code = int(status)
                if code in (401, 403) or code >= 500:
                    return Outcome.FAILURE
                if 200 <= code < 300:
                    return Outcome.SUCCESS
            except (TypeError, ValueError):
                pass
        if raw.get("success") is True:
            return Outcome.SUCCESS
        if raw.get("success") is False or raw.get("failed_count"):
            return Outcome.FAILURE
        return Outcome.UNKNOWN

    @staticmethod
    def _infer_event_type(technique: Optional[str], outcome: Outcome) -> str:
        if technique is None:
            return "web_request"              # unclassified activity; phase OTHER
        if technique in _TECHNIQUE_EVENT_TYPE:
            return _TECHNIQUE_EVENT_TYPE[technique]
        if technique.startswith(_EXPLOIT_PREFIXES):
            return "web_exploit" if outcome is Outcome.SUCCESS else "exploit_attempt"
        return "web_request"
