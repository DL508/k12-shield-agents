"""Alert delivery channels.

Every secret (SMTP password, webhook URLs, ntfy topic/token) is read from an
environment variable named in the config: a webhook URL lets anyone post into
your channel, so it is treated like a password.

`minimal` channels never receive account names, IPs, or evidence — only the
severity, the threat category, and a pointer to the report. Use it for anything
that leaves the school's own Microsoft/Google tenant (e.g. a public ntfy server).
"""
from __future__ import annotations

import json
import os
import smtplib
from email.message import EmailMessage
from typing import Any, Callable, Dict, List, Optional

from ..collect.core import Transport, urllib_transport

THREAT_LABEL = {
    "ransomware": "Ransomware warning",
    "staff_account_takeover": "Staff account takeover",
    "student_account_compromise": "Student account compromise",
    "student_records_theft": "Student records theft",
}


class DeliveryError(RuntimeError):
    pass


def _env(name: str, what: str) -> str:
    v = os.environ.get(name or "", "")
    if not v:
        raise DeliveryError(f"{what}: environment variable {name or '(unset)'} is empty")
    return v


def render_lines(alerts: List[Dict[str, Any]], minimal: bool, report_url: str) -> List[str]:
    lines = []
    for a in alerts:
        label = THREAT_LABEL.get(a["threat"], a["threat"])
        if minimal:
            lines.append(f"{a['severity']}: {label}")
        else:
            acts = "; ".join(x["action"] for x in a.get("actions", [])[:2])
            lines.append(f"{a['severity']} — {a['title']} ({label})\n{a['summary']}\n"
                         f"Account: {a['account']}\nFirst steps (need approval): {acts}")
    if report_url:
        lines.append(f"Open the report: {report_url}")
    return lines


class Channel:
    kind = "base"

    def __init__(self, name: str, minimal: bool = False):
        self.name, self.minimal = name, minimal

    def send(self, subject: str, alerts: List[Dict[str, Any]], report_url: str, urgent: bool) -> None:
        raise NotImplementedError

    def check(self) -> Optional[str]:
        """Returns a problem description, or None if configuration looks complete."""
        return None


class _HttpChannel(Channel):
    def __init__(self, name, minimal=False, http: Transport = urllib_transport):
        super().__init__(name, minimal)
        self.http = http

    def _post(self, url: str, payload: Any, headers: Optional[Dict[str, str]] = None, raw: bool = False):
        data = payload.encode("utf-8") if raw else json.dumps(payload).encode("utf-8")
        h = {"Content-Type": "text/plain; charset=utf-8" if raw else "application/json"}
        h.update(headers or {})
        r = self.http("POST", url, data, h)
        if not 200 <= r.status < 300:
            raise DeliveryError(f"{self.name}: HTTP {r.status}")


class TeamsWorkflowChannel(_HttpChannel):
    """Microsoft Teams via a Workflows 'webhook request received' flow
    (Office 365 connector webhooks were retired in May 2026)."""
    kind = "teams_workflow"

    def __init__(self, name, url_env, minimal=False, http=urllib_transport):
        super().__init__(name, minimal, http)
        self.url_env = url_env

    def check(self):
        return None if os.environ.get(self.url_env) else f"set {self.url_env} to the Teams Workflows webhook URL"

    def send(self, subject, alerts, report_url, urgent):
        body = [{"type": "TextBlock", "text": subject, "weight": "Bolder", "size": "Medium", "wrap": True,
                 "color": "Attention" if urgent else "Default"}]
        body += [{"type": "TextBlock", "text": t, "wrap": True, "separator": True}
                 for t in render_lines(alerts, self.minimal, report_url)]
        card = {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
                "version": "1.4", "body": body}
        self._post(_env(self.url_env, self.name), {"type": "message", "attachments": [
            {"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None, "content": card}]})


class GoogleChatChannel(_HttpChannel):
    kind = "google_chat"

    def __init__(self, name, url_env, minimal=False, http=urllib_transport):
        super().__init__(name, minimal, http)
        self.url_env = url_env

    def check(self):
        return None if os.environ.get(self.url_env) else f"set {self.url_env} to the Google Chat space webhook URL"

    def send(self, subject, alerts, report_url, urgent):
        text = f"*{subject}*\n\n" + "\n\n".join(render_lines(alerts, self.minimal, report_url))
        self._post(_env(self.url_env, self.name), {"text": text})


class NtfyChannel(_HttpChannel):
    """Push to the on-call phone via ntfy (open source; self-host it, or keep
    `minimal = true` if you use the public ntfy.sh server)."""
    kind = "ntfy"

    def __init__(self, name, server, topic_env, token_env="", minimal=True, http=urllib_transport):
        super().__init__(name, minimal, http)
        self.server, self.topic_env, self.token_env = server.rstrip("/"), topic_env, token_env

    def check(self):
        if not os.environ.get(self.topic_env):
            return f"set {self.topic_env} to a hard-to-guess ntfy topic name"
        if "ntfy.sh" in self.server and not self.minimal:
            return "public ntfy.sh server with minimal = false would send details off-site; set minimal = true"
        return None

    def send(self, subject, alerts, report_url, urgent):
        headers = {"Title": subject, "Priority": "urgent" if urgent else "default",
                   "Tags": "rotating_light" if urgent else "shield"}
        if self.token_env and os.environ.get(self.token_env):
            headers["Authorization"] = f"Bearer {os.environ[self.token_env]}"
        self._post(f"{self.server}/{_env(self.topic_env, self.name)}",
                   "\n".join(render_lines(alerts, self.minimal, report_url)), headers, raw=True)


class WebhookChannel(_HttpChannel):
    kind = "webhook"

    def __init__(self, name, url_env, minimal=False, http=urllib_transport):
        super().__init__(name, minimal, http)
        self.url_env = url_env

    def check(self):
        return None if os.environ.get(self.url_env) else f"set {self.url_env}"

    def send(self, subject, alerts, report_url, urgent):
        items = [{"severity": a["severity"], "threat": a["threat"]} if self.minimal else
                 {k: a[k] for k in ("severity", "threat", "title", "summary", "account", "first_seen")}
                 for a in alerts]
        self._post(_env(self.url_env, self.name),
                   {"subject": subject, "urgent": urgent, "report_url": report_url, "alerts": items})


class EmailChannel(Channel):
    kind = "email"

    def __init__(self, name, host, port, sender, to: List[str], username="", password_env="",
                 starttls=True, minimal=False, smtp_factory: Callable = smtplib.SMTP):
        super().__init__(name, minimal)
        self.host, self.port, self.sender, self.to = host, int(port), sender, list(to)
        self.username, self.password_env, self.starttls, self.smtp_factory = username, password_env, starttls, smtp_factory

    def check(self):
        if not (self.host and self.sender and self.to):
            return "email: host, sender and to must be set"
        if self.username and not os.environ.get(self.password_env):
            return f"email: set {self.password_env} to the SMTP password"
        return None

    def send(self, subject, alerts, report_url, urgent):
        msg = EmailMessage()
        msg["Subject"] = ("[URGENT] " if urgent else "") + subject
        msg["From"], msg["To"] = self.sender, ", ".join(self.to)
        msg.set_content("\n\n".join(render_lines(alerts, self.minimal, report_url))
                        + "\n\nThis message comes from the school security monitor. "
                          "Every response step needs staff approval.")
        try:
            with self.smtp_factory(self.host, self.port, timeout=30) as s:
                if self.starttls:
                    s.starttls()
                if self.username:
                    s.login(self.username, _env(self.password_env, self.name))
                s.send_message(msg)
        except DeliveryError:
            raise
        except Exception as e:
            raise DeliveryError(f"{self.name}: {type(e).__name__}: {e}")


def build_channels(spec: Dict[str, Dict[str, Any]], http: Transport = urllib_transport,
                   smtp_factory: Callable = smtplib.SMTP) -> Dict[str, Channel]:
    out: Dict[str, Channel] = {}
    for name, c in spec.items():
        t, minimal = c.get("type"), bool(c.get("minimal", False))
        if t == "teams_workflow":
            out[name] = TeamsWorkflowChannel(name, c["url_env"], minimal, http)
        elif t == "google_chat":
            out[name] = GoogleChatChannel(name, c["url_env"], minimal, http)
        elif t == "ntfy":
            out[name] = NtfyChannel(name, c.get("server", "https://ntfy.sh"), c["topic_env"],
                                    c.get("token_env", ""), bool(c.get("minimal", True)), http)
        elif t == "webhook":
            out[name] = WebhookChannel(name, c["url_env"], minimal, http)
        elif t == "email":
            out[name] = EmailChannel(name, c.get("host", ""), c.get("port", 587), c.get("sender", ""),
                                     c.get("to", []), c.get("username", ""), c.get("password_env", ""),
                                     c.get("starttls", True), minimal, smtp_factory)
        else:
            raise ValueError(f"alert channel '{name}': unknown type '{t}'")
    return out
