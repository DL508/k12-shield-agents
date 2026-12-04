"""Approval-gated response actions (K12-G-008).

The only part of the system with WRITE access, so it is deliberately narrow:
  * its own Microsoft app / Google service account with only the permissions
    each action needs, and its own secrets file the collector cannot read;
  * nothing happens without a named person approving a specific proposal;
  * protected accounts are never actioned; an hourly cap stops a flood of
    forged findings from locking out the school; proposals expire;
  * account names come from logs (attacker-influenced), so they are validated
    before they reach an API URL or a generated PowerShell script;
  * every decision and result goes to an append-only audit log; temporary
    passwords are shown once to the approver and never stored;
  * on-prem Active Directory gets a reviewed PowerShell script, not stored
    domain-admin credentials.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import string
import urllib.parse
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from ..collect.core import Transport, urllib_transport
from ..collect.sources import SourceError, ms_token

ACTION_LABEL = {
    "revoke_sessions": "Sign the account out everywhere (revoke sessions)",
    "reset_password": "Reset the password (temporary password, must change at next sign-in)",
    "disable_account": "Disable / suspend the account",
    "remove_admin_role": "Remove the new admin role or group membership",
    "review": "Review manually (no automatic step for this finding)",
}
# finding.action_key -> (actions offered, actions pre-selected)
CATALOG = {
    "account_takeover": (["revoke_sessions", "reset_password", "disable_account"], ["revoke_sessions", "reset_password"]),
    "phishing": (["revoke_sessions", "reset_password"], ["revoke_sessions"]),
    "ransomware": (["disable_account"], ["disable_account"]),
    "student_records_theft": (["disable_account"], ["disable_account"]),
    "privilege": (["remove_admin_role"], ["remove_admin_role"]),
    "sso_admin": (["review"], ["review"]),
}
REVERSIBLE = {"disable_account"}
SEV = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
_SAFE_ID = re.compile(r"^[A-Za-z0-9._@+\-]{1,104}$")
_SAFE_GROUP = re.compile(r"^[A-Za-z0-9 ._\-]{1,64}$")          # AD group names may contain spaces


class ResponseError(RuntimeError):
    pass


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def safe_identity(value: str) -> str:
    """Refuse anything that isn't a plain account name. Prevents a crafted name
    in a log from injecting into an API path or a PowerShell command."""
    v = (value or "").strip()
    if not _SAFE_ID.match(v):
        raise ResponseError("account name contains characters that are not allowed; handle this one manually")
    return v


def temp_password(n: int = 16) -> str:
    alphabet = string.ascii_letters + string.digits + "!#%+-=?"
    while True:
        p = "".join(secrets.choice(alphabet) for _ in range(n))
        if (any(c.islower() for c in p) and any(c.isupper() for c in p)
                and any(c.isdigit() for c in p) and any(c in "!#%+-=?" for c in p)):
            return p


def resolve_provider(account: str, domains: Dict[str, str]) -> str:
    a = (account or "").lower()
    if ":" in a and "@" not in a:
        return "manual"                                  # e.g. clever:123 — no vendor API
    if "@" in a:
        dom = a.rsplit("@", 1)[1]
        for d in sorted(domains, key=len, reverse=True):  # longest suffix wins (students.x before x)
            if dom == d.lower() or dom.endswith("." + d.lower()):
                return domains[d]
        return "manual"
    return "ad"                                          # bare sAMAccountName -> on-prem AD


# ---- executors -------------------------------------------------------------------

class MicrosoftExecutor:
    """Responder app permissions (application): User.RevokeSessions.All,
    User.EnableDisableAccount.All + User.Read.All, and for resets
    User-PasswordProfile.ReadWrite.All [verify]. Entra blocks resetting admin
    accounts without a higher directory role — which this app should not have."""
    name = "microsoft"

    def __init__(self, tenant, client_id, secret, http: Transport = urllib_transport):
        self.t, self.c, self.s, self.http = tenant, client_id, secret, http

    def _call(self, method, path, body=None):
        tok = ms_token(self.t, self.c, self.s, "https://graph.microsoft.com/.default", self.http)
        data = json.dumps(body).encode() if body is not None else b""
        r = self.http(method, f"https://graph.microsoft.com/v1.0{path}", data,
                      {"Authorization": f"Bearer {tok}", "Content-Type": "application/json"})
        if not 200 <= r.status < 300:
            raise ResponseError(f"Microsoft Graph returned {r.status} for {path.split('/')[-1] or 'user'}")
        return r

    def run(self, action: str, account: str, evidence: Dict[str, Any]) -> Dict[str, Any]:
        upn = urllib.parse.quote(safe_identity(account))
        if action == "revoke_sessions":
            self._call("POST", f"/users/{upn}/revokeSignInSessions")
            return {"ok": True, "detail": "sessions revoked (can take a few minutes to take effect)"}
        if action == "disable_account":
            self._call("PATCH", f"/users/{upn}", {"accountEnabled": False})
            return {"ok": True, "detail": "account disabled"}
        if action == "enable_account":
            self._call("PATCH", f"/users/{upn}", {"accountEnabled": True})
            return {"ok": True, "detail": "account re-enabled"}
        if action == "reset_password":
            pw = temp_password()
            self._call("PATCH", f"/users/{upn}", {"passwordProfile": {"forceChangePasswordNextSignIn": True, "password": pw}})
            return {"ok": True, "detail": "password reset; must change at next sign-in", "temp_password": pw}
        return {"ok": False, "manual": True, "detail": ManualExecutor.TEXT.get(action, "handle manually")}


class GoogleExecutor:
    """Responder service account scopes: admin.directory.user.security (sign out)
    and admin.directory.user (suspend / reset) [verify]."""
    name = "google"

    def __init__(self, service_factory: Callable[[], Any]):
        self.factory = service_factory

    def run(self, action: str, account: str, evidence: Dict[str, Any]) -> Dict[str, Any]:
        key = safe_identity(account)
        users = self.factory().users()
        try:
            if action == "revoke_sessions":
                users.signOut(userKey=key).execute()
                return {"ok": True, "detail": "signed out of all web and device sessions"}
            if action in ("disable_account", "enable_account"):
                users.update(userKey=key, body={"suspended": action == "disable_account"}).execute()
                return {"ok": True, "detail": "account suspended" if action == "disable_account" else "account restored"}
            if action == "reset_password":
                pw = temp_password()
                users.update(userKey=key, body={"password": pw, "changePasswordAtNextLogin": True}).execute()
                return {"ok": True, "detail": "password reset; must change at next sign-in", "temp_password": pw}
        except ResponseError:
            raise
        except Exception as e:
            raise ResponseError(f"Google Directory API error: {type(e).__name__}")
        return {"ok": False, "manual": True, "detail": ManualExecutor.TEXT.get(action, "handle manually")}


class ADScriptExecutor:
    """Generates a PowerShell script for an admin to review and run. The response
    app never holds domain-admin credentials."""
    name = "ad"

    def run(self, action: str, account: str, evidence: Dict[str, Any]) -> Dict[str, Any]:
        sam = safe_identity(account)
        if action == "disable_account":
            ps = f"Disable-ADAccount -Identity '{sam}'"
        elif action == "enable_account":
            ps = f"Enable-ADAccount -Identity '{sam}'"
        elif action == "reset_password":
            ps = (f"Set-ADAccountPassword -Identity '{sam}' -Reset -NewPassword (Read-Host -AsSecureString 'New password')\n"
                  f"Set-ADUser -Identity '{sam}' -ChangePasswordAtLogon $true")
        elif action == "remove_admin_role":
            group, member = str(evidence.get("role_or_group") or ""), str(evidence.get("grantee") or "")
            if not (group and member):
                return {"ok": False, "manual": True, "detail": "remove the role in the admin console"}
            if not _SAFE_GROUP.match(group):
                raise ResponseError("group name contains characters that are not allowed; handle manually")
            ps = f"Remove-ADGroupMember -Identity '{group}' -Members '{safe_identity(member)}' -Confirm:$false"
        elif action == "revoke_sessions":
            return {"ok": False, "manual": True, "detail": "on-prem AD has no session revoke: reset the password; "
                                                           "for accounts synced to Microsoft 365, revoke there too"}
        else:
            return {"ok": False, "manual": True, "detail": ManualExecutor.TEXT.get(action, "handle manually")}
        return {"ok": True, "manual": True, "detail": "run this PowerShell on a domain-joined admin workstation",
                "script": ps}


class ManualExecutor:
    name = "manual"
    TEXT = {
        "revoke_sessions": "sign the user out in the vendor's admin console",
        "reset_password": "reset the password in the vendor's admin console",
        "disable_account": "suspend the account in the system it belongs to (e.g. the SIS or portal admin console)",
        "remove_admin_role": "remove the role in the admin console where it was granted",
        "review": "review with the admin or vendor involved; see the finding for details",
    }

    def run(self, action: str, account: str, evidence: Dict[str, Any]) -> Dict[str, Any]:
        return {"ok": False, "manual": True, "detail": self.TEXT.get(action, "handle manually")}


# ---- proposals, guards, audit -------------------------------------------------------

class Responder:
    def __init__(self, cfg: Dict[str, Any], state_dir: str, executors: Dict[str, Any]):
        self.cfg, self.ex = cfg, executors
        os.makedirs(state_dir, exist_ok=True)
        self.path = os.path.join(state_dir, "proposals.json")
        self.audit_path = os.path.join(state_dir, "respond-audit.jsonl")
        key_path = os.path.join(state_dir, "respond.key")
        if not os.path.exists(key_path):
            with open(key_path, "wb") as fh:
                fh.write(secrets.token_bytes(32))
            os.chmod(key_path, 0o600)
        with open(key_path, "rb") as fh:
            self.key = fh.read()
        self.data = {"proposals": {}, "executions": []}
        if os.path.exists(self.path):
            with open(self.path, encoding="utf-8") as fh:
                self.data.update(json.load(fh))

    # tokens for one-click links: opening a link only shows the confirm page
    def token(self, pid: str, purpose: str = "view") -> str:
        return hmac.new(self.key, f"{purpose}:{pid}".encode(), hashlib.sha256).hexdigest()[:32]

    def check_token(self, pid: str, tok: str, purpose: str = "view") -> bool:
        return hmac.compare_digest(self.token(pid, purpose), tok or "")

    def save(self) -> None:
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self.data, fh)
        os.replace(tmp, self.path)

    def audit(self, entry: Dict[str, Any]) -> None:
        entry = {"at": now_utc().isoformat(), **entry}
        entry.pop("temp_password", None)                    # never written anywhere
        with open(self.audit_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")

    def protected(self, account: str) -> bool:
        a = (account or "").lower()
        return a in {x.lower() for x in self.cfg.get("protected_accounts", [])} or \
            any(p.lower() in a for p in self.cfg.get("protected_patterns", []))

    # ---- create proposals from findings
    def propose(self, raw_findings, display_dicts, fingerprint_fn, now: Optional[datetime] = None) -> List[Dict[str, Any]]:
        now = now or now_utc()
        props, new = self.data["proposals"], []
        for pid, p in props.items():
            if p["status"] == "proposed" and p["expires"] < now.isoformat():
                p["status"] = "expired"
        min_sev = SEV[self.cfg.get("min_severity", "HIGH")]
        existing = {p["fingerprint"] for p in props.values()}
        open_keys = {(p["account"].lower(), p["kind"]) for p in props.values() if p["status"] in ("proposed", "blocked")}
        for raw, shown in zip(raw_findings, display_dicts):
            if SEV.get(raw.severity, 0) < min_sev or not raw.actor or raw.action_key not in CATALOG:
                continue
            fp = fingerprint_fn(shown)
            key = (raw.actor.lower(), "account_takeover" if raw.action_key == "phishing" else raw.action_key)
            if fp in existing or key in open_keys:
                continue                     # one open request per account and response type
            offered, default = CATALOG[raw.action_key]
            pid = secrets.token_hex(5)
            prov = resolve_provider(raw.actor, self.cfg.get("domains", {}))
            p = {"id": pid, "fingerprint": fp, "kind": key[1], "title": raw.title, "severity": raw.severity, "summary": shown["summary"],
                 "account": raw.actor, "display": shown["account"], "group": raw.actor_group, "provider": prov,
                 "offered": offered, "default": default, "evidence": raw.evidence,
                 "created": now.isoformat(), "expires": (now + timedelta(hours=self.cfg.get("proposal_ttl_hours", 24))).isoformat(),
                 "status": "blocked" if self.protected(raw.actor) else "proposed", "results": []}
            props[pid] = p
            existing.add(fp)
            open_keys.add(key)
            new.append(p)
            self.audit({"event": "proposed", "id": pid, "title": p["title"], "account": p["display"],
                        "provider": prov, "status": p["status"]})
        self.save()
        return new

    # ---- approve and execute
    def approve(self, pid: str, approver: str, actions: Optional[List[str]] = None,
                now: Optional[datetime] = None) -> Dict[str, Any]:
        now = now or now_utc()
        p = self.data["proposals"].get(pid)
        if not p:
            raise ResponseError("no such proposal")
        if not (approver or "").strip():
            raise ResponseError("an approver name is required")
        if p["status"] == "blocked":
            raise ResponseError("this account is on the protected list; act on it manually")
        if p["status"] != "proposed":
            raise ResponseError(f"proposal is {p['status']}")
        if p["expires"] < now.isoformat():
            p["status"] = "expired"
            self.save()
            raise ResponseError("proposal expired; it will be re-proposed if the finding is still present")
        chosen = actions or p["default"]
        bad = [a for a in chosen if a not in p["offered"]]
        if bad:
            raise ResponseError(f"not offered for this finding: {bad}")
        hour_ago = (now - timedelta(hours=1)).isoformat()
        recent = [t for t in self.data["executions"] if t >= hour_ago]
        if len(recent) + len(chosen) > self.cfg.get("max_actions_per_hour", 10):
            raise ResponseError("hourly action limit reached; this protects against mass lockouts — wait or act manually")

        execute = bool(self.cfg.get("execute", False))
        executor = self.ex.get(p["provider"]) or ManualExecutor()
        results = []
        for a in chosen:
            if not execute:
                r = {"ok": False, "dry_run": True, "detail": "dry run: execute = false in [respond]"}
            else:
                try:
                    r = executor.run(a, p["account"], p.get("evidence") or {})
                except (ResponseError, SourceError) as e:
                    r = {"ok": False, "detail": str(e)}
                if r.get("ok") and not r.get("manual"):
                    self.data["executions"].append(now.isoformat())
            results.append({"action": a, **r})
            self.audit({"event": "executed" if execute else "dry_run", "id": pid, "action": a, "approver": approver,
                        "account": p["display"], "provider": p["provider"], **{k: v for k, v in r.items() if k != "script"}})
        p["status"] = "approved"
        p["approver"], p["decided"] = approver, now.isoformat()
        p["results"] = [{k: v for k, v in r.items() if k != "temp_password"} for r in results]
        self.save()
        return {"proposal": p, "results": results}          # temp passwords returned once, here only

    def reject(self, pid: str, approver: str, reason: str = "") -> None:
        p = self.data["proposals"].get(pid)
        if not p or p["status"] != "proposed":
            raise ResponseError("nothing to reject")
        p.update(status="rejected", approver=approver, decided=now_utc().isoformat())
        self.audit({"event": "rejected", "id": pid, "approver": approver, "reason": reason[:200], "account": p["display"]})
        self.save()

    def undo(self, pid: str, approver: str) -> List[Dict[str, Any]]:
        p = self.data["proposals"].get(pid)
        if not p or p["status"] != "approved":
            raise ResponseError("only approved proposals can be undone")
        done = [r["action"] for r in p["results"] if r.get("ok") and r["action"] in REVERSIBLE]
        if not done:
            raise ResponseError("nothing reversible was executed (sign-outs and password resets cannot be undone)")
        executor = self.ex.get(p["provider"]) or ManualExecutor()
        out = []
        for a in done:
            r = executor.run("enable_account", p["account"], {})
            out.append(r)
            self.audit({"event": "undone", "id": pid, "action": a, "approver": approver, "account": p["display"], **r})
        p["status"] = "undone"
        self.save()
        return out
