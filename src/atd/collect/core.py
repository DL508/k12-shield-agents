"""Collector core: config, storage, checkpoints, HTTP.

Output layout (what `k12_report.py --data` reads):

    data/2026-11-29/entra_signin.jsonl
    data/2026-11-29/m365_audit.jsonl
    data/2026-11-29/google_reports.jsonl ...

Files are append-only JSON lines, one folder per UTC ingestion day, pruned after
`retention_days` (90 by default, matching the privacy design). Secrets are never
read from the config file itself: the config names an environment variable or a
key file, and the doctor checks that key files are not readable by others.
"""
from __future__ import annotations

import json
import os
import shutil
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

DEFAULTS: Dict[str, Any] = {
    "general": {"profile": "mid_district", "data_dir": "data", "state_dir": "state",
                "retention_days": 90, "lookback_hours": 24, "overlap_minutes": 10},
    "microsoft": {"enabled": False, "tenant_id": "", "client_id": "",
                  "client_secret_env": "ATD_MS_CLIENT_SECRET", "signins": True,
                  "audit_content_types": ["Audit.AzureActiveDirectory", "Audit.Exchange", "Audit.SharePoint"]},
    "google": {"enabled": False, "service_account_file": "secrets/google-sa.json",
               "delegated_admin": "", "applications": ["login", "admin", "drive", "token"]},
    "wazuh": {"enabled": False, "archives_path": "/var/ossec/logs/archives/archives.json"},
    "filedrop": {"enabled": False, "inbox": "inbox", "feeds": {}},
    "geoip": {"enabled": False, "database": "GeoLite2-Country.mmdb"},
    "edr": {"enabled": False, "providers": []},
    "phishing_sim": {"enabled": False, "providers": [],
                     "knowbe4_base_url": "https://us.api.knowbe4.com", "knowbe4_token_env": "ATD_KB4_TOKEN"},   # providers: "defender" (API) or use the edr_* file drop
    "email_security": {"enabled": False, "providers": [],
                       "proofpoint_base_url": "https://tap-api-v2.proofpoint.com",
                       "proofpoint_principal_env": "ATD_PP_PRINCIPAL", "proofpoint_secret_env": "ATD_PP_SECRET"},
    "planned": [],
    "identity": {"enabled": False, "aliases_file": "identity_aliases.csv", "aliases": {}},
    "profile_overrides": {},
    "pilot": {"min_days": 14, "label_coverage": 0.8, "critical_precision": 0.8, "min_critical_labels": 5,
              "max_pages_per_week": 2, "max_alerts_per_week": 25},
    "calendar": {"enabled": False, "breaks": [], "holidays": [], "testing": [],
                 "testing_student_multiplier": 2.0, "quiet_multiplier": 0.5, "quiet_digest": "weekly"},
    "respond": {"execute": False, "approval_url": "http://127.0.0.1:8765", "bind": "127.0.0.1", "port": 8765,
                "min_severity": "HIGH", "proposal_ttl_hours": 24, "max_actions_per_hour": 10,
                "notify_channels": [], "protected_accounts": [], "protected_patterns": ["admin", "breakglass"],
                "domains": {}, "microsoft": {"client_secret_env": "ATD_RESPOND_MS_SECRET"},
                "google": {"service_account_file": "", "delegated_admin": ""}},
    "alerts": {"enabled": False, "report_url": "", "team_channels": [], "oncall_channels": [],
               "digest_channels": [], "digest_hours": [7, 12], "max_immediate_per_hour": 5,
               "dedupe_days": 7, "stale_hours": 12, "days": 7, "secret_file": ".atd_secret", "channels": {}},
}


def load_config(path: str) -> Dict[str, Any]:
    cfg = json.loads(json.dumps(DEFAULTS))             # deep copy
    if path and os.path.exists(path):
        with open(path, "rb") as fh:
            user = tomllib.load(fh)
        for section, values in user.items():
            if isinstance(values, dict):
                cfg.setdefault(section, {}).update(values)
            elif isinstance(values, list):
                cfg[section] = values                      # e.g. [[planned]] entries
    return cfg


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---- state: checkpoints, seen ids, run status ------------------------------

class State:
    MAX_SEEN = 50_000

    def __init__(self, state_dir: str):
        self.dir = state_dir
        os.makedirs(state_dir, exist_ok=True)
        self.path = os.path.join(state_dir, "state.json")
        self.data = {"checkpoints": {}, "seen": {}, "status": {}}
        if os.path.exists(self.path):
            try:
                with open(self.path, encoding="utf-8") as fh:
                    self.data.update(json.load(fh))
            except (json.JSONDecodeError, OSError):
                pass                                    # corrupt state: start fresh, never crash

    def save(self) -> None:
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self.data, fh)
        os.replace(tmp, self.path)

    def checkpoint(self, key: str) -> Optional[str]:
        return self.data["checkpoints"].get(key)

    def set_checkpoint(self, key: str, value: Any) -> None:
        self.data["checkpoints"][key] = value

    def seen(self, connector: str) -> set:
        return set(self.data["seen"].get(connector, []))

    def remember(self, connector: str, ids: Iterable[str]) -> None:
        cur = self.data["seen"].get(connector, []) + list(ids)
        self.data["seen"][connector] = cur[-self.MAX_SEEN:]

    def set_status(self, source: str, ok: bool, detail: str, count: int = 0) -> None:
        self.data["status"][source] = {"ok": ok, "detail": detail[:300], "count": count, "at": iso(utcnow())}


# ---- storage ----------------------------------------------------------------

class Store:
    def __init__(self, data_dir: str, state: State):
        self.dir = data_dir
        self.state = state
        os.makedirs(data_dir, exist_ok=True)

    def write(self, connector: str, items: Iterable[Tuple[str, Dict[str, Any]]]) -> int:
        """Append new (id, record) pairs; duplicates by id are dropped."""
        seen = self.state.seen(connector)
        day = os.path.join(self.dir, utcnow().strftime("%Y-%m-%d"))
        os.makedirs(day, exist_ok=True)
        new_ids, n = [], 0
        with open(os.path.join(day, f"{connector}.jsonl"), "a", encoding="utf-8") as fh:
            for rid, rec in items:
                if rid in seen:
                    continue
                seen.add(rid)
                new_ids.append(rid)
                fh.write(json.dumps(rec, default=str) + "\n")
                n += 1
        self.state.remember(connector, new_ids)
        return n

    def prune(self, retention_days: int, now: Optional[datetime] = None) -> List[str]:
        cutoff = ((now or utcnow()) - timedelta(days=retention_days)).strftime("%Y-%m-%d")
        removed = []
        for name in sorted(os.listdir(self.dir)):
            if len(name) == 10 and name[4] == "-" and name < cutoff:
                shutil.rmtree(os.path.join(self.dir, name), ignore_errors=True)
                removed.append(name)
        return removed

    def freshness(self) -> Dict[str, Tuple[str, int]]:
        """connector -> (newest day folder containing it, line count that day)."""
        out: Dict[str, Tuple[str, int]] = {}
        for day in sorted(os.listdir(self.dir)):
            p = os.path.join(self.dir, day)
            if not os.path.isdir(p):
                continue
            for f in os.listdir(p):
                if f.endswith(".jsonl"):
                    with open(os.path.join(p, f), encoding="utf-8") as fh:
                        out[f[:-6]] = (day, sum(1 for _ in fh))
        return out


# ---- HTTP (stdlib; transport injectable for tests) ---------------------------

@dataclass
class Response:
    status: int
    body: Any
    headers: Dict[str, str]


Transport = Callable[[str, str, Optional[bytes], Dict[str, str]], Response]


def urllib_transport(method: str, url: str, data: Optional[bytes], headers: Dict[str, str]) -> Response:
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            raw = r.read().decode("utf-8") or "null"
            return Response(r.status, json.loads(raw), dict(r.headers))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            body = json.loads(raw)
        except json.JSONDecodeError:
            body = raw
        return Response(e.code, body, dict(e.headers or {}))


def form(data: Dict[str, str]) -> bytes:
    return urllib.parse.urlencode(data).encode("utf-8")
