"""Collection sources. Every source is read-only and yields (record_id, record)
pairs already shaped for the matching K-12 connector.

Lane A (cloud APIs, no SIEM needed):
  GraphSignIns     -> entra_signin     Microsoft Graph /auditLogs/signIns
  M365Audit        -> m365_audit       Office 365 Management Activity API
  GoogleReports    -> google_reports   Admin SDK Reports API
Lane B (on-prem, via Wazuh):
  WazuhBridge      -> windows_security (+ m365_audit if Wazuh's office365 module is used)
Lane C (exports):
  FileDrop         -> sis_audit / backup_audit (CSV or JSON lines, column-mapped)
"""
from __future__ import annotations

import csv
import glob
import hashlib
import ipaddress
import json
import os
import shutil
import urllib.parse
from datetime import datetime, timedelta
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

from .core import Response, Transport, form, iso, urllib_transport

Item = Tuple[str, Dict[str, Any]]


class SourceError(RuntimeError):
    pass


# ---- Microsoft ---------------------------------------------------------------

def ms_token(tenant: str, client_id: str, secret: str, scope: str, http: Transport) -> str:
    r = http("POST", f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
             form({"client_id": client_id, "client_secret": secret, "scope": scope,
                   "grant_type": "client_credentials"}),
             {"Content-Type": "application/x-www-form-urlencoded"})
    if r.status != 200 or not isinstance(r.body, dict) or "access_token" not in r.body:
        detail = r.body.get("error_description", r.body) if isinstance(r.body, dict) else r.body
        raise SourceError(f"Microsoft sign-in for the collector app failed ({r.status}): {str(detail)[:160]}")
    return r.body["access_token"]


class GraphSignIns:
    connector = "entra_signin"
    key = "microsoft.signins"

    def __init__(self, tenant, client_id, secret, http: Transport = urllib_transport):
        self.t, self.c, self.s, self.http = tenant, client_id, secret, http

    def pull(self, since: datetime, until: datetime) -> Iterator[Item]:
        tok = ms_token(self.t, self.c, self.s, "https://graph.microsoft.com/.default", self.http)
        flt = f"createdDateTime ge {iso(since)} and createdDateTime le {iso(until)}"
        url = "https://graph.microsoft.com/v1.0/auditLogs/signIns?$top=500&$filter=" + urllib.parse.quote(flt)
        while url:
            r = self.http("GET", url, None, {"Authorization": f"Bearer {tok}"})
            if r.status == 403:
                raise SourceError("Graph denied sign-in logs (403): grant AuditLog.Read.All with admin consent; "
                                  "API access to sign-in logs also needs an Entra ID P1/P2-level license [verify]")
            if r.status != 200:
                raise SourceError(f"Graph sign-ins returned {r.status}")
            for rec in r.body.get("value", []):
                yield rec.get("id") or _hash(rec), rec
            url = r.body.get("@odata.nextLink")


class M365Audit:
    connector = "m365_audit"
    key = "microsoft.audit"
    BASE = "https://manage.office.com/api/v1.0/{tenant}/activity/feed"

    def __init__(self, tenant, client_id, secret, content_types: List[str], http: Transport = urllib_transport):
        self.t, self.c, self.s, self.types, self.http = tenant, client_id, secret, content_types, http

    def pull(self, since: datetime, until: datetime) -> Iterator[Item]:
        tok = ms_token(self.t, self.c, self.s, "https://manage.office.com/.default", self.http)
        hdr = {"Authorization": f"Bearer {tok}"}
        base = self.BASE.format(tenant=self.t)
        since = max(since, until - timedelta(days=7))           # API keeps 7 days of content
        for ct in self.types:
            # idempotent: an "already enabled" error is fine
            self.http("POST", f"{base}/subscriptions/start?contentType={ct}", b"", hdr)
            start = since
            while start < until:
                end = min(start + timedelta(hours=24), until)     # API windows are <= 24h
                url = (f"{base}/subscriptions/content?contentType={ct}"
                       f"&startTime={start.strftime('%Y-%m-%dT%H:%M:%S')}&endTime={end.strftime('%Y-%m-%dT%H:%M:%S')}")
                while url:
                    r = self.http("GET", url, None, hdr)
                    if r.status != 200:
                        raise SourceError(f"Management Activity API ({ct}) returned {r.status}: "
                                          "grant ActivityFeed.Read with admin consent and turn on unified audit logging")
                    for blob in r.body or []:
                        rb = self.http("GET", blob["contentUri"], None, hdr)
                        for rec in (rb.body if rb.status == 200 and isinstance(rb.body, list) else []):
                            yield rec.get("Id") or _hash(rec), rec
                    url = r.headers.get("NextPageUri") or r.headers.get("nextpageuri")
                start = end


# ---- Google Workspace ----------------------------------------------------------

def google_service_factory(sa_file: str, admin: str):
    """Build the Reports API client. Imported lazily: only schools using Google
    need `pip install google-api-python-client google-auth`."""
    from google.oauth2 import service_account          # noqa: WPS433
    from googleapiclient.discovery import build        # noqa: WPS433
    creds = service_account.Credentials.from_service_account_file(
        sa_file, scopes=["https://www.googleapis.com/auth/admin.reports.audit.readonly"]).with_subject(admin)
    return build("admin", "reports_v1", credentials=creds, cache_discovery=False)


class GoogleReports:
    connector = "google_reports"
    key = "google.reports"

    def __init__(self, applications: List[str], service_factory: Callable[[], Any]):
        self.apps, self.factory = applications, service_factory

    def pull(self, since: datetime, until: datetime) -> Iterator[Item]:
        svc = self.factory()
        for app in self.apps:
            token = None
            while True:
                resp = svc.activities().list(userKey="all", applicationName=app, startTime=iso(since),
                                             endTime=iso(until), maxResults=1000, pageToken=token).execute()
                for rec in resp.get("items", []):
                    rid = rec.get("id") or {}
                    yield f"{app}:{rid.get('uniqueQualifier')}:{rid.get('time')}", rec
                token = resp.get("nextPageToken")
                if not token:
                    break


# ---- Wazuh bridge (Lane B) -----------------------------------------------------

_WIN_FIELDS = {  # Wazuh eventchannel field -> windows_security connector field
    "targetUserName": "TargetUserName", "subjectUserName": "SubjectUserName", "ipAddress": "IpAddress",
    "memberName": "MemberName", "serviceName": "ServiceName", "commandLine": "CommandLine",
}


def wazuh_to_record(doc: Dict[str, Any]) -> Optional[Tuple[str, str, Dict[str, Any]]]:
    data = doc.get("data") or {}
    win = data.get("win")
    if isinstance(win, dict):
        sysf, ev = win.get("system") or {}, win.get("eventdata") or {}
        try:
            eid = int(sysf.get("eventID"))
        except (TypeError, ValueError):
            return None
        rec = {"EventID": eid, "TimeCreated": sysf.get("systemTime") or doc.get("timestamp"),
               "Computer": sysf.get("computer")}
        for src, dst in _WIN_FIELDS.items():
            if ev.get(src) not in (None, "", "-"):
                rec[dst] = ev[src]
        rid = f"{(doc.get('agent') or {}).get('id', '?')}:{sysf.get('eventRecordID') or _hash(rec)}"
        return "windows_security", rid, rec
    if isinstance(data.get("office365"), dict):
        o = data["office365"]
        return "m365_audit", o.get("Id") or _hash(o), o
    return None


class WazuhBridge:
    key = "wazuh.archives"

    def __init__(self, path: str, state):
        self.path, self.state = path, state
        self.unmapped = 0

    def read(self) -> Dict[str, List[Item]]:
        """Tail archives.json from the saved byte offset; handles log rotation."""
        out: Dict[str, List[Item]] = {}
        if not os.path.exists(self.path):
            raise SourceError(f"{self.path} not found: enable <logall_json>yes</logall_json> on the Wazuh manager")
        offset = int(self.state.checkpoint(self.key) or 0)
        if os.path.getsize(self.path) < offset:
            offset = 0                                        # file rotated
        with open(self.path, "rb") as fh:
            fh.seek(offset)
            for raw in fh:
                if not raw.endswith(b"\n"):
                    break                                     # partial line: read next run
                offset += len(raw)
                try:
                    m = wazuh_to_record(json.loads(raw))
                except json.JSONDecodeError:
                    continue
                if m is None:
                    self.unmapped += 1
                    continue
                conn, rid, rec = m
                out.setdefault(conn, []).append((rid, rec))
        self.state.set_checkpoint(self.key, offset)
        return out


# ---- File drop (Lane C) ----------------------------------------------------------

class FileDrop:
    """Imports SIS / backup exports dropped into `inbox/`. Each feed maps the
    export's column names to connector fields; processed files move to
    inbox/processed/ so nothing is imported twice."""

    def __init__(self, inbox: str, feeds: Dict[str, Dict[str, Any]]):
        self.inbox, self.feeds = inbox, feeds
        os.makedirs(os.path.join(inbox, "processed"), exist_ok=True)

    def read(self) -> Dict[str, List[Item]]:
        out: Dict[str, List[Item]] = {}
        for name, feed in self.feeds.items():
            cols = feed.get("columns", {})
            for path in sorted(glob.glob(os.path.join(self.inbox, feed.get("pattern", f"{name}_*")))):
                rows = _read_rows(path)
                for row in rows:
                    rec = {dst: row.get(src) for dst, src in cols.items() if row.get(src) not in (None, "")}
                    for k, v in feed.get("defaults", {}).items():
                        rec.setdefault(k, v)
                    if feed["connector"] == "email_security":          # same minimization as the API pullers
                        for k in ("sender_domain", "url_domain"):
                            if rec.get(k):
                                rec[k] = _domain(rec[k])
                    if feed["connector"] == "content_filter":          # security categories + domains only, at storage time
                        from ..k12.connectors import _web_class, _domain_only
                        if _web_class(rec.get("category") or rec.get("classification")) is None:
                            continue                                   # not a security category -> never stored (privacy)
                        for k in ("url", "domain", "host"):
                            if rec.get(k):
                                rec[k] = _domain_only(rec[k])
                    out.setdefault(feed["connector"], []).append((_hash(rec), rec))
                shutil.move(path, os.path.join(self.inbox, "processed", os.path.basename(path)))
        return out


def _read_rows(path: str) -> List[Dict[str, Any]]:
    with open(path, encoding="utf-8-sig", newline="") as fh:
        if path.endswith((".jsonl", ".json")):
            return [json.loads(l) for l in fh if l.strip()]
        return list(csv.DictReader(fh))


# ---- GeoIP enrichment (optional) ---------------------------------------------------

class GeoIP:
    """Adds a country code where a source lacks one (Google login events).
    Needs `pip install geoip2` and a free MaxMind GeoLite2-Country database."""

    def __init__(self, database: str):
        import geoip2.database                               # noqa: WPS433
        self.reader = geoip2.database.Reader(database)

    def country(self, ip: str) -> Optional[str]:
        try:
            if ipaddress.ip_address(ip).is_private:
                return None
            return self.reader.country(ip).country.iso_code
        except Exception:
            return None

    IP_FIELD = {"google_reports": "ipAddress", "sso_access": "ip"}

    def enrich(self, connector: str, items: List[Item]) -> List[Item]:
        field = self.IP_FIELD.get(connector)
        if not field:
            return items
        for _, rec in items:
            if not rec.get("country") and rec.get(field):
                c = self.country(rec[field])
                if c:
                    rec["country"] = c
        return items


def _hash(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()[:24]


# ---- Email security (phishing) -------------------------------------------------
#
# Privacy: email telemetry carries subjects, full URLs, and sender addresses.
# Every puller below reduces each event to the common minimized shape BEFORE it
# is stored: recipient, event, classification, sender DOMAIN, link DOMAIN,
# campaign key, message id, click IP. Subjects, bodies and full URLs (which can
# hold tokens or personal data) are never written to disk.

def _domain(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    v = str(value).strip().lower()
    if "@" in v and "://" not in v:
        v = v.rsplit("@", 1)[1]
    else:
        v = urllib.parse.urlsplit(v if "://" in v else "http://" + v).hostname or ""
    return v.strip("<> ") or None


def _email_rec(time, user, event, classification, vendor, sender=None, url=None, campaign=None,
               message_id=None, ip=None) -> Dict[str, Any]:
    sd, ud = _domain(sender), _domain(url)
    rec = {"time": time, "user": (user or "").lower() or None, "event": event,
           "classification": (classification or "unknown").lower(), "sender_domain": sd, "url_domain": ud,
           "campaign": campaign or (f"{sd}:{classification}".lower() if sd else ud), "message_id": message_id,
           "ip": ip, "vendor": vendor}
    return {k: v for k, v in rec.items() if v is not None}


def _threat_class(threat_types: str) -> str:
    t = (threat_types or "").lower()
    return "malware" if "malware" in t else "phish" if "phish" in t else "unknown"


class DefenderEmail:
    """Microsoft Defender for Office 365 via Graph advanced hunting
    (POST /security/runHuntingQuery, application permission ThreatHunting.Read.All).
    The email tables need Defender for Office 365 Plan 2 or equivalent [verify]."""
    connector = "email_security"
    key = "email.defender"

    QUERIES = {
        "delivered": ('EmailEvents | where Timestamp between (datetime({s}) .. datetime({e})) '
                      '| where DeliveryAction == "Delivered" and (ThreatTypes has "Phish" or ThreatTypes has "Malware") '
                      '| project Timestamp, NetworkMessageId, RecipientEmailAddress, SenderFromDomain, ThreatTypes'),
        "removed": ('EmailPostDeliveryEvents | where Timestamp between (datetime({s}) .. datetime({e})) '
                    '| where ActionType in ("Phish ZAP", "Malware ZAP") and ActionResult == "Success" '
                    '| project Timestamp, NetworkMessageId, RecipientEmailAddress, ActionType'),
        "clicks": ('UrlClickEvents | where Timestamp between (datetime({s}) .. datetime({e})) '
                   '| where isnotempty(ThreatTypes) or IsClickedThrough == true '
                   '| project Timestamp, NetworkMessageId, AccountUpn, Url, ActionType, ThreatTypes, IPAddress, IsClickedThrough'),
    }

    def __init__(self, tenant, client_id, secret, http: Transport = urllib_transport):
        self.t, self.c, self.s, self.http = tenant, client_id, secret, http

    def pull(self, since: datetime, until: datetime) -> Iterator[Item]:
        tok = ms_token(self.t, self.c, self.s, "https://graph.microsoft.com/.default", self.http)
        hdr = {"Authorization": f"Bearer {tok}", "Content-Type": "application/json; charset=utf-8"}
        for kind, q in self.QUERIES.items():
            body = json.dumps({"Query": q.format(s=iso(since), e=iso(until))}).encode("utf-8")
            r = self.http("POST", "https://graph.microsoft.com/v1.0/security/runHuntingQuery", body, hdr)
            if r.status == 403:
                raise SourceError("Defender hunting denied (403): grant ThreatHunting.Read.All with admin consent")
            if r.status == 400:
                raise SourceError(f"Defender hunting query rejected ({kind}): the email tables may need "
                                  "Defender for Office 365 Plan 2 [verify]")
            if r.status != 200:
                raise SourceError(f"Defender hunting returned {r.status}")
            for row in (r.body or {}).get("results", []):
                mid = row.get("NetworkMessageId")
                if kind == "delivered":
                    rec = _email_rec(row.get("Timestamp"), row.get("RecipientEmailAddress"), "delivered",
                                     _threat_class(row.get("ThreatTypes")), "defender",
                                     sender=row.get("SenderFromDomain"), message_id=mid)
                elif kind == "removed":
                    rec = _email_rec(row.get("Timestamp"), row.get("RecipientEmailAddress"), "removed",
                                     "malware" if "Malware" in (row.get("ActionType") or "") else "phish",
                                     "defender", message_id=mid)
                else:
                    allowed = row.get("ActionType") == "ClickAllowed" or bool(row.get("IsClickedThrough"))
                    rec = _email_rec(row.get("Timestamp"), row.get("AccountUpn"), "clicked" if allowed else "click_blocked",
                                     _threat_class(row.get("ThreatTypes")), "defender", url=row.get("Url"),
                                     message_id=mid, ip=row.get("IPAddress"))
                yield f"{kind}:{mid}:{rec.get('user')}:{rec.get('time')}", rec


class ProofpointTAP:
    """Proofpoint TAP (or Proofpoint Essentials) SIEM API, /v2/siem/all, polled in
    1-hour intervals (rate limit: 1,800 requests per day)."""
    connector = "email_security"
    key = "email.proofpoint"

    def __init__(self, base_url, principal, secret, http: Transport = urllib_transport):
        import base64
        self.base = base_url.rstrip("/")
        self.auth = "Basic " + base64.b64encode(f"{principal}:{secret}".encode()).decode()
        self.http = http

    def pull(self, since: datetime, until: datetime) -> Iterator[Item]:
        start = since
        while start < until:
            end = min(start + timedelta(hours=1), until)
            r = self.http("GET", f"{self.base}/v2/siem/all?format=json&interval={iso(start)}/{iso(end)}",
                          None, {"Authorization": self.auth})
            if r.status in (401, 403):
                raise SourceError(f"Proofpoint SIEM API refused credentials ({r.status}): check the service principal and secret")
            if r.status != 200:
                raise SourceError(f"Proofpoint SIEM API returned {r.status}")
            b = r.body or {}
            for m in b.get("messagesDelivered", []):
                info = (m.get("threatsInfoMap") or [{}])[0]
                recips = m.get("recipient") or []
                for rcpt in (recips if isinstance(recips, list) else [recips]):
                    rec = _email_rec(m.get("messageTime"), rcpt, "delivered", info.get("classification"), "proofpoint",
                                     sender=m.get("sender"), campaign=info.get("campaignId"), message_id=m.get("GUID"))
                    yield f"pd:{m.get('GUID') or m.get('id')}:{rec.get('user')}", rec
            for kind, event in (("clicksPermitted", "clicked"), ("clicksBlocked", "click_blocked")):
                for c in b.get(kind, []):
                    rec = _email_rec(c.get("clickTime"), c.get("recipient"), event, c.get("classification"), "proofpoint",
                                     url=c.get("url"), campaign=c.get("campaignId"), message_id=c.get("GUID"),
                                     ip=c.get("clickIP"))
                    yield f"pc:{c.get('id') or c.get('GUID')}:{rec.get('user')}:{event}", rec
            start = end


def google_alerts_factory(sa_file: str, admin: str):
    from google.oauth2 import service_account          # noqa: WPS433
    from googleapiclient.discovery import build        # noqa: WPS433
    creds = service_account.Credentials.from_service_account_file(
        sa_file, scopes=["https://www.googleapis.com/auth/apps.alerts"]).with_subject(admin)
    return build("alertcenter", "v1beta1", credentials=creds, cache_discovery=False)


class GoogleAlertCenter:
    """Gmail phishing alerts from the Google Workspace Alert Center. Google does
    not report link clicks here, so detection correlates 'received' with later
    sign-in anomalies instead."""
    connector = "email_security"
    key = "email.google_alerts"
    TYPES = {"Phishing reclassification": ("delivered", "phish"), "Malware reclassification": ("delivered", "malware"),
             "User reported phishing": ("reported", "phish"), "Suspicious message reported": ("reported", "phish")}

    def __init__(self, service_factory: Callable[[], Any]):
        self.factory = service_factory

    def pull(self, since: datetime, until: datetime) -> Iterator[Item]:
        svc, token = self.factory(), None
        flt = f'createTime >= "{iso(since)}" AND createTime < "{iso(until)}"'
        while True:
            resp = svc.alerts().list(filter=flt, pageToken=token).execute()
            for a in resp.get("alerts", []):
                mapped = self.TYPES.get(a.get("type"))
                if not mapped or a.get("source") != "Gmail phishing":
                    continue
                event, cls = mapped
                data = a.get("data") or {}
                sender = ((data.get("maliciousEntity") or {}).get("fromHeader"))
                for msg in data.get("messages", []):
                    rec = _email_rec(msg.get("date") or a.get("startTime"), msg.get("recipient"), event, cls,
                                     "google", sender=sender, campaign=f"g:{a.get('alertId')}",
                                     message_id=msg.get("messageId"))
                    yield f"ga:{a.get('alertId')}:{rec.get('user')}:{event}", rec
            token = resp.get("nextPageToken")
            if not token:
                break


# ---- Endpoint detection & response (EDR) ---------------------------------------

class DefenderEndpoint:
    """Microsoft Defender for Endpoint alerts via Microsoft Graph
    (GET /security/alerts_v2). Needs the application permission
    SecurityAlert.Read.All [verify]. Only alert metadata is read — device,
    user, category, severity — never file contents."""
    connector = "edr_alert"
    key = "edr.defender"

    def __init__(self, tenant, client_id, secret, http: Transport = urllib_transport):
        self.t, self.c, self.s, self.http = tenant, client_id, secret, http

    def pull(self, since: datetime, until: datetime) -> Iterator[Item]:
        tok = ms_token(self.t, self.c, self.s, "https://graph.microsoft.com/.default", self.http)
        flt = f"createdDateTime ge {iso(since)} and createdDateTime le {iso(until)}"
        url = ("https://graph.microsoft.com/v1.0/security/alerts_v2?$top=200&$filter="
               + urllib.parse.quote(flt))
        while url:
            r = self.http("GET", url, None, {"Authorization": f"Bearer {tok}"})
            if r.status == 403:
                raise SourceError("Graph denied security alerts (403): grant SecurityAlert.Read.All with admin consent")
            if r.status != 200:
                raise SourceError(f"Graph security alerts returned {r.status}")
            for a in (r.body or {}).get("value", []):
                device = user = None
                for ev in a.get("evidence", []) or []:
                    t = ev.get("@odata.type", "")
                    if "device" in t and not device:
                        device = ev.get("deviceDnsName") or ev.get("hostName")
                    if "user" in t and not user:
                        user = (ev.get("userAccount") or {}).get("userPrincipalName")
                rec = {"time": a.get("createdDateTime"), "device": device, "user": user,
                       "category": a.get("category"), "severity": a.get("severity"),
                       "status": a.get("status"), "title": a.get("title"), "vendor": "defender"}
                yield a.get("id") or _hash(rec), rec
            url = (r.body or {}).get("@odata.nextLink")


# ---- Phishing-simulation results (KnowBe4) -------------------------------------

class KnowBe4Phishing:
    """KnowBe4 Reporting API — reads phishing-simulation RESULTS only (who clicked,
    entered data, or reported). It never sends anything. Base URL is region-
    specific (us/eu/ca/uk/de). Rate limit ~ a few requests/second; this paginates
    gently. Token in ATD_KB4_TOKEN."""
    connector = "phishing_sim"
    key = "phishing_sim.knowbe4"

    def __init__(self, base_url, token, http: Transport = urllib_transport):
        self.base, self.token, self.http = base_url.rstrip("/"), token, http

    def _get(self, path):
        r = self.http("GET", self.base + path, None, {"Authorization": f"Bearer {self.token}"})
        if r.status in (401, 403):
            raise SourceError(f"KnowBe4 refused the token ({r.status}): check ATD_KB4_TOKEN and your API region URL")
        if r.status == 429:
            raise SourceError("KnowBe4 rate limit hit (429); the collector will catch up next run")
        if r.status != 200:
            raise SourceError(f"KnowBe4 returned {r.status} for {path.split('?')[0]}")
        return r.body if isinstance(r.body, list) else []

    def pull(self, since: datetime, until: datetime) -> Iterator[Item]:
        tests, page = [], 1
        while page <= 20:
            batch = self._get(f"/v1/phishing/security_tests?page={page}&per_page=100")
            tests += batch
            if len(batch) < 100:
                break
            page += 1
        for t in tests:
            started = t.get("started_at") or t.get("created_at")
            try:
                if started and _parse_dt(started) < since:
                    continue
            except ValueError:
                pass
            pst = t.get("pst_id") or t.get("id")
            page = 1
            while page <= 50:
                recs = self._get(f"/v1/phishing/security_tests/{pst}/recipients?page={page}&per_page=100")
                for rec in recs:
                    rec["pst_id"] = pst
                    rec["vendor"] = "knowbe4"
                    rid = rec.get("recipient_id") or (rec.get("user") or {}).get("id") or _hash(rec)
                    yield f"kb:{pst}:{rid}", rec
                if len(recs) < 100:
                    break
                page += 1


def _parse_dt(v):
    from ..models import _parse_ts
    return _parse_ts(v)
