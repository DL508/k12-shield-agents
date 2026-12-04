"""Alert dispatcher.

Policy (the agreed defaults):
  * CRITICAL -> sent immediately to the team channels; outside school hours the
    on-call channels are paged as well.
  * HIGH / MEDIUM -> held for a digest sent at set times on school days.
  * Each finding is sent once. It is sent again only if it gets worse
    (e.g. MEDIUM -> CRITICAL).
  * Flood control: at most `max_immediate_per_hour` individual CRITICAL alerts;
    the rest go out as one summary ("N more urgent findings — open the report").
  * If every channel for a CRITICAL fails, the remaining channels are tried; if
    nothing gets through it stays unsent and is retried on the next run.
The report shows the full list; alerts are pointers, not the record.
"""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from .channels import THREAT_LABEL, Channel, DeliveryError

RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
# When urgent alerts must be rationed, the most time-critical threats go first,
# so flood control never folds a ransomware warning into a summary.
THREAT_ORDER = {"ransomware": 0, "student_records_theft": 1, "staff_account_takeover": 2,
                "student_account_compromise": 3}


def fingerprint(f: Dict[str, Any]) -> str:
    key = f"{f['threat']}|{f['title'].split(' — ')[0]}|{f['account']}|{f['first_seen'][:10]}"
    return hashlib.sha256(key.encode()).hexdigest()[:20]


@dataclass
class DispatchResult:
    sent_now: List[str] = field(default_factory=list)       # fingerprints delivered immediately
    paged: bool = False
    queued: List[str] = field(default_factory=list)
    digest_sent: int = 0
    summarized: int = 0
    failures: List[str] = field(default_factory=list)
    planned: List[str] = field(default_factory=list)         # dry-run descriptions


class AlertNotifier:
    def __init__(self, profile, cfg: Dict[str, Any], state_dir: str, channels: Dict[str, Channel], calendar=None):
        self.p, self.cfg, self.channels, self.cal = profile, cfg, channels, calendar
        os.makedirs(state_dir, exist_ok=True)
        self.path = os.path.join(state_dir, "alerts.json")
        self.state = {"sent": {}, "pending": {}, "immediate_log": [], "digest_slots": [], "channel_status": {}}
        if os.path.exists(self.path):
            try:
                with open(self.path, encoding="utf-8") as fh:
                    self.state.update(json.load(fh))
            except (json.JSONDecodeError, OSError):
                pass

    # ---- time helpers ------------------------------------------------------
    def _local(self, now: datetime) -> datetime:
        return now + timedelta(hours=self.p.utc_offset_hours)

    def after_hours(self, now: datetime) -> bool:
        if self.cal is not None and not self.cal.is_school_day(now):
            return True                                         # break / holiday / summer
        lt = self._local(now)
        start, end = self.p.business_hours
        return lt.weekday() >= 5 or not (start <= lt.hour < end)

    def stale(self, f: Dict[str, Any], now: datetime) -> bool:
        """Export-based sources (SSO, SIS) can surface findings hours or days late.
        An old finding is still urgent to review, but not worth waking someone."""
        try:
            last = datetime.fromisoformat(str(f.get("last_seen", "")).replace("Z", "+00:00"))
        except ValueError:
            return False
        return (now - last).total_seconds() > self.cfg.get("stale_hours", 12) * 3600

    # ---- delivery ------------------------------------------------------------
    def _deliver(self, names: List[str], subject: str, alerts: List[Dict[str, Any]], urgent: bool,
                 now: datetime, res: DispatchResult, dry: bool) -> bool:
        any_ok = False
        for n in names:
            ch = self.channels.get(n)
            if ch is None:
                res.failures.append(f"{n}: not configured")
                continue
            if dry:
                res.planned.append(f"{n} <- {subject} ({len(alerts)} item(s){', URGENT' if urgent else ''})")
                any_ok = True
                continue
            try:
                ch.send(subject, alerts, self.cfg.get("report_url", ""), urgent)
                self.state["channel_status"][n] = {"ok": True, "at": now.isoformat(), "detail": subject[:80]}
                any_ok = True
            except DeliveryError as e:
                self.state["channel_status"][n] = {"ok": False, "at": now.isoformat(), "detail": str(e)[:200]}
                res.failures.append(str(e))
        return any_ok

    def process(self, findings: List[Dict[str, Any]], now: Optional[datetime] = None,
                dry_run: bool = False) -> DispatchResult:
        now = now or datetime.now(timezone.utc)
        res = DispatchResult()
        sent, pending = self.state["sent"], self.state["pending"]
        team = self.cfg.get("team_channels", [])
        oncall = self.cfg.get("oncall_channels", [])
        digest_to = self.cfg.get("digest_channels", team)
        after = self.after_hours(now)

        # forget old fingerprints
        cutoff = (now - timedelta(days=self.cfg.get("dedupe_days", 7))).isoformat()
        for fp in [k for k, v in sent.items() if v["at"] < cutoff]:
            del sent[fp]

        criticals = []
        for f in findings:
            fp = fingerprint(f)
            prev = sent.get(fp)
            if prev and RANK[prev["severity"]] >= RANK[f["severity"]]:
                continue                                            # already told, not worse
            if f["severity"] == "CRITICAL":
                criticals.append((fp, f))
            elif fp not in pending or RANK[pending[fp]["severity"]] < RANK[f["severity"]]:
                pending[fp] = f
                res.queued.append(fp)

        # ---- immediate CRITICALs with flood control
        hour_ago = (now - timedelta(hours=1)).isoformat()
        log = [t for t in self.state["immediate_log"] if t >= hour_ago]
        budget = max(self.cfg.get("max_immediate_per_hour", 5) - len(log), 0)
        targets = team + (oncall if after else [])
        criticals.sort(key=lambda pair: THREAT_ORDER.get(pair[1]["threat"], 9))
        individual, overflow = criticals[:budget], criticals[budget:]

        for fp, f in individual:
            subject = f"URGENT: {f['title']} ({THREAT_LABEL.get(f['threat'], f['threat'])})"
            page = after and not self.stale(f, now)
            targets = team + (oncall if page else [])
            ok = self._deliver(targets, subject, [f], True, now, res, dry_run)
            if not ok:                                              # fallback to anything else configured
                rest = [n for n in self.channels if n not in targets]
                ok = self._deliver(rest, subject, [f], True, now, res, dry_run)
            if ok:
                res.sent_now.append(fp)
                res.paged = res.paged or (page and bool(oncall))
                log.append(now.isoformat())
                if not dry_run:
                    sent[fp] = {"severity": f["severity"], "at": now.isoformat()}
                    pending.pop(fp, None)
        if overflow:
            targets = team + (oncall if after and any(not self.stale(f, now) for _, f in overflow) else [])
            summary = [{"severity": "CRITICAL", "threat": f["threat"], "title": f["title"], "summary": f["summary"],
                        "account": f["account"], "actions": f["actions"], "first_seen": f["first_seen"]}
                       for _, f in overflow]
            if self._deliver(targets, f"URGENT: {len(overflow)} more urgent finding{'s' if len(overflow) != 1 else ''} — open the report",
                             summary, True, now, res, dry_run):
                res.summarized = len(overflow)
                if not dry_run:
                    for fp, f in overflow:
                        sent[fp] = {"severity": f["severity"], "at": now.isoformat()}
        self.state["immediate_log"] = log

        # ---- school-hours digest
        lt = self._local(now)
        hours = self.cfg.get("digest_hours", [7, 12])
        done = self.state["digest_slots"]
        if self.cal is None:
            slots = hours if lt.weekday() < 5 else []
        elif self.cal.is_school_day(now):
            slots = hours
        elif self.cal.is_quiet(now) and self.cal.quiet_digest == "weekly":
            slots = hours[:1] if lt.weekday() == 0 else []      # one digest on Mondays during breaks
        elif self.cal.is_quiet(now) and self.cal.quiet_digest == "daily":
            slots = hours[:1] if lt.weekday() < 5 else []
        else:
            slots = []
        due = [h for h in slots if lt.hour >= h and f"{lt.date()}:{h}" not in done]
        if due and pending:
            items = sorted(pending.values(), key=lambda f: -RANK[f["severity"]])
            if self._deliver(digest_to, f"School security digest: {len(items)} item(s) to review",
                             items, False, now, res, dry_run):
                res.digest_sent = len(items)
                if not dry_run:
                    for fp, f in list(pending.items()):
                        sent[fp] = {"severity": f["severity"], "at": now.isoformat()}
                    pending.clear()
                    self.state["digest_slots"] += [f"{lt.date()}:{h}" for h in due]
        elif due and not dry_run:
            self.state["digest_slots"] += [f"{lt.date()}:{h}" for h in due]
        self.state["digest_slots"] = self.state["digest_slots"][-60:]

        if not dry_run:
            self.save()
        return res

    def save(self) -> None:
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self.state, fh)
        os.replace(tmp, self.path)
