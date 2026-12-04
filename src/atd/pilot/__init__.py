"""Pilot ("shadow mode") measurement on a district's own data (K12-G-014).

For 2-4 weeks the system runs with alerts going to IT only (no paging, response
actions in dry run). Every finding is recorded once in a ledger; IT labels each
one in a spreadsheet as real, false_alarm, expected (correct but harmless, e.g. a
planned job), or unsure. The pilot report turns those labels into per-detector
precision, alert and page volume per week, concrete tuning suggestions, and a
GO / NOT YET check before paging and one-click actions are switched on.
"""
from __future__ import annotations

import csv
import json
import os
import re
import secrets
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

LABELS = {"real", "false_alarm", "expected", "unsure", ""}
SEV = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
HINTS = [
    ("Password spray", "raise spray_min_accounts in [profile_overrides], or add a [calendar] testing window "
                       "if it happens on testing days from the school's own address"),
    ("Repeated failed logins", "raise brute_min_failures in [profile_overrides]"),
    ("Sign-in from an unexpected country", "add frequent destinations to home_countries in [profile_overrides], "
                                           "or declare staff trips as [[planned]] entries"),
    ("Impossible travel", "check whether the flagged accounts use a VPN or proxy; its exit addresses look like travel"),
    ("Bulk export of student records", "declare recurring reporting exports as [[planned]] entries; raise "
                                       "sis_bulk_fraction only if routine exports are larger than expected"),
    ("Ransomware warning sign", "declare backup and server maintenance windows as [[planned]] entries"),
    ("Ransomware staging pattern", "investigate before tuning: this combination is rarely harmless"),
    ("Unusual account impersonation", "raise impersonation_bulk in [profile_overrides], or limit who can impersonate"),
    ("Phishing campaign reached", "raise phish_campaign_min_recipients in [profile_overrides]"),
    ("Vendor support", "ask vendors to announce support sessions and declare them as [[planned]] entries"),
]


def detector_of(title: str) -> str:
    return re.sub(r"\d+", "N", title.split(" — ")[0].split(":")[0]).strip()


class Pilot:
    def __init__(self, state_dir: str):
        os.makedirs(state_dir, exist_ok=True)
        self.path = os.path.join(state_dir, "pilot.json")
        self.data: Dict[str, Any] = {"started": None, "findings": {}}
        if os.path.exists(self.path):
            with open(self.path, encoding="utf-8") as fh:
                self.data.update(json.load(fh))

    def save(self) -> None:
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self.data, fh)
        os.replace(tmp, self.path)

    def record(self, findings: List[Dict[str, Any]], fingerprint_fn, now: Optional[datetime] = None) -> int:
        now = now or datetime.now(timezone.utc)
        self.data["started"] = self.data["started"] or now.isoformat()
        led, new = self.data["findings"], 0
        for f in findings:
            fp = fingerprint_fn(f)
            row = led.get(fp)
            if row is None:
                led[fp] = {"id": secrets.token_hex(3), "recorded_at": now.isoformat(), "severity": f["severity"],
                           "threat": f["threat"], "title": f["title"], "detector": detector_of(f["title"]),
                           "account": f["account"], "first_seen": f["first_seen"],
                           "would_page": str(f.get("route", "")).startswith("page"),
                           "planned": (f.get("evidence") or {}).get("planned", ""), "label": "", "note": ""}
                new += 1
            elif SEV[f["severity"]] > SEV[row["severity"]]:
                row["severity"] = f["severity"]
        self.save()
        return new

    COLUMNS = ["id", "recorded_at", "severity", "threat", "title", "account", "first_seen", "would_page", "planned",
               "label", "note"]

    def export_csv(self, path: str) -> int:
        rows = sorted(self.data["findings"].values(), key=lambda r: r["recorded_at"])
        with open(path, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=self.COLUMNS, extrasaction="ignore")
            w.writeheader()
            for r in rows:
                w.writerow({k: _cell(r.get(k, "")) for k in self.COLUMNS})
        return len(rows)

    def import_csv(self, path: str) -> Tuple[int, List[str]]:
        by_id = {r["id"]: r for r in self.data["findings"].values()}
        updated, problems = 0, []
        with open(path, encoding="utf-8-sig", newline="") as fh:
            for n, row in enumerate(csv.DictReader(fh), start=2):
                label = (row.get("label") or "").strip().lower().replace(" ", "_")
                if label not in LABELS:
                    problems.append(f"row {n}: label '{row.get('label')}' must be real, false_alarm, expected or unsure")
                    continue
                r = by_id.get((row.get("id") or "").strip())
                if r is None:
                    problems.append(f"row {n}: unknown id '{row.get('id')}'")
                    continue
                if r["label"] != label or r["note"] != (row.get("note") or ""):
                    r["label"], r["note"] = label, (row.get("note") or "")[:300]
                    updated += 1
        self.save()
        return updated, problems

    def report(self, crit: Dict[str, Any], now: Optional[datetime] = None) -> Dict[str, Any]:
        now = now or datetime.now(timezone.utc)
        rows = list(self.data["findings"].values())
        start = datetime.fromisoformat(self.data["started"]) if self.data["started"] else now
        days = max((now - start).total_seconds() / 86400, 1.0)
        weeks = days / 7
        labeled = [r for r in rows if r["label"]]
        per: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
        for r in rows:
            per[r["detector"]]["count"] += 1
            per[r["detector"]][r["label"] or "unlabeled"] += 1
        detectors = {}
        for d, c in per.items():
            judged = c["real"] + c["false_alarm"]
            detectors[d] = {**c, "precision": round(c["real"] / judged, 2) if judged else None}
        crit_rows = [r for r in labeled if r["severity"] == "CRITICAL" and r["label"] in ("real", "false_alarm")]
        crit_prec = (sum(r["label"] == "real" for r in crit_rows) / len(crit_rows)) if crit_rows else None
        alerts_wk = sum(SEV[r["severity"]] >= 1 for r in rows) / weeks
        pages_wk = sum(r["would_page"] for r in rows) / weeks
        noisy = [d for d, v in detectors.items() if v.get("false_alarm", 0) >= 2 and (v["precision"] or 0) < 0.5]
        suggestions = [(d, next((h for k, h in HINTS if d.startswith(k)), "review these findings with the team"))
                       for d in noisy]
        coverage = len(labeled) / len(rows) if rows else 0.0
        checks = [
            (days >= crit["min_days"], f"{days:.0f} of {crit['min_days']} days of pilot data"),
            (coverage >= crit["label_coverage"], f"{coverage:.0%} of findings labeled (need {crit['label_coverage']:.0%})"),
            (crit_prec is not None and len(crit_rows) >= crit["min_critical_labels"] and crit_prec >= crit["critical_precision"],
             "urgent (CRITICAL) findings precision " + (f"{crit_prec:.0%} over {len(crit_rows)} labeled"
                                                        if crit_prec is not None else "not measured yet")
             + f" (need {crit['critical_precision']:.0%} over at least {crit['min_critical_labels']})"),
            (pages_wk <= crit["max_pages_per_week"], f"{pages_wk:.1f} after-hours pages per week (limit {crit['max_pages_per_week']})"),
            (alerts_wk <= crit["max_alerts_per_week"], f"{alerts_wk:.1f} alerts per week (team capacity {crit['max_alerts_per_week']})"),
            (not noisy, "no detector with repeated false alarms" if not noisy else f"noisy detectors to tune: {', '.join(noisy)}"),
        ]
        return {"days": round(days, 1), "findings": len(rows), "labeled": len(labeled), "detectors": detectors,
                "critical_precision": crit_prec, "alerts_per_week": round(alerts_wk, 1), "pages_per_week": round(pages_wk, 1),
                "suggestions": suggestions, "checks": checks, "go": all(ok for ok, _ in checks)}


def _cell(v: Any) -> str:
    s = str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@") else s       # stop spreadsheet formula injection


def format_report(r: Dict[str, Any]) -> str:
    out = [f"Pilot report — {r['days']} days, {r['findings']} findings, {r['labeled']} labeled", "",
           f"  {'detector':44s}{'count':>6s}{'real':>6s}{'false':>7s}{'expected':>9s}{'precision':>11s}"]
    for d, v in sorted(r["detectors"].items(), key=lambda kv: -kv[1]["count"]):
        prec = f"{v['precision']:.0%}" if v["precision"] is not None else "-"
        out.append(f"  {d[:44]:44s}{v['count']:>6d}{v.get('real', 0):>6d}{v.get('false_alarm', 0):>7d}"
                   f"{v.get('expected', 0):>9d}{prec:>11s}")
    out += ["", f"  alerts per week: {r['alerts_per_week']}   after-hours pages per week: {r['pages_per_week']}"]
    if r["suggestions"]:
        out += ["", "  Tuning suggestions:"] + [f"   - {d}: {h}" for d, h in r["suggestions"]]
    out += ["", "  Go-live checks:"] + [f"   [{'ok' if ok else '  '}] {t}" for ok, t in r["checks"]]
    out += ["", "  RESULT: " + ("GO — add the on-call channel, then run a dry-run week of response actions "
                                "before setting execute = true." if r["go"] else
                                "NOT YET — keep shadow mode, label the remaining findings, and apply the suggestions.")]
    return "\n".join(out)
