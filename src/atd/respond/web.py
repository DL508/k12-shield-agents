"""Approval pages for one-click links.

GET  /a/<id>?t=...  -> shows exactly what would happen. NEVER acts: email
                       scanners and chat link previews open links automatically.
POST /a/<id>        -> acts, only with a valid link token, a second form token,
                       and a typed approver name.
Bind it to an internal address only (default 127.0.0.1), ideally behind the
school's single sign-on reverse proxy.
"""
from __future__ import annotations

import html
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List, Tuple

from .core import ACTION_LABEL, Responder, ResponseError

CSP = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"
STYLE = ("<style>body{font:15px/1.5 -apple-system,Segoe UI,Roboto,Arial,sans-serif;max-width:680px;margin:30px auto;"
         "padding:0 16px;color:#1a1d24}h1{font-size:20px}.sev{color:#fff;background:#e5484d;border-radius:6px;"
         "padding:2px 8px;font-size:12px}pre{background:#f3f4f6;padding:10px;overflow:auto}.muted{color:#5b5f6b}"
         "button{padding:8px 16px;margin-right:8px}.pw{background:#fff4d6;padding:10px;border-radius:8px}</style>")


def _e(x) -> str:
    return html.escape(str(x), quote=True)


def _page(title: str, body: str) -> str:
    return f"<!doctype html><html><head><meta charset='utf-8'><title>{_e(title)}</title>{STYLE}</head><body>{body}</body></html>"


def page_get(r: Responder, pid: str, tok: str) -> Tuple[int, str]:
    p = r.data["proposals"].get(pid)
    if not p or not r.check_token(pid, tok):
        return 404, _page("Not found", "<h1>Link not valid</h1>")
    if p["status"] != "proposed":
        return 200, _page("Already decided", f"<h1>This proposal is {_e(p['status'])}</h1>")
    boxes = "".join(
        f"<label><input type='checkbox' name='actions' value='{_e(a)}'{' checked' if a in p['default'] else ''}> "
        f"{_e(ACTION_LABEL.get(a, a))}</label><br>" for a in p["offered"])
    mode = "" if r.cfg.get("execute") else "<p class='muted'><b>Dry run:</b> nothing will change (execute = false).</p>"
    body = (f"<h1><span class='sev'>{_e(p['severity'])}</span> {_e(p['title'])}</h1>"
            f"<p>{_e(p['summary'])}</p><p>Account: <b>{_e(p['display'])}</b> · handled via: {_e(p['provider'])}</p>{mode}"
            f"<form method='post' action='/a/{_e(pid)}'>{boxes}"
            f"<p><label>Your name (recorded in the audit log): <input name='approver' required></label></p>"
            f"<input type='hidden' name='t' value='{_e(tok)}'><input type='hidden' name='csrf' value='{_e(r.token(pid, 'approve'))}'>"
            f"<button name='decision' value='approve'>Approve</button><button name='decision' value='reject'>Reject</button>"
            f"</form><p class='muted'>Expires {_e(p['expires'])}. Opening this page did not change anything.</p>")
    return 200, _page("Approve response", body)


def page_post(r: Responder, pid: str, form: Dict[str, List[str]]) -> Tuple[int, str]:
    one = lambda k: (form.get(k) or [""])[0]
    if not (r.check_token(pid, one("t")) and r.check_token(pid, one("csrf"), "approve")):
        return 403, _page("Refused", "<h1>Refused: invalid or missing approval token</h1>")
    try:
        if one("decision") == "reject":
            r.reject(pid, one("approver"))
            return 200, _page("Rejected", "<h1>Rejected and recorded.</h1>")
        out = r.approve(pid, one("approver"), form.get("actions") or None)
    except ResponseError as e:
        return 400, _page("Not done", f"<h1>Not done</h1><p>{_e(e)}</p>")
    items = ""
    for res in out["results"]:
        state = "dry run" if res.get("dry_run") else ("needs a manual step" if res.get("manual") else ("done" if res.get("ok") else "failed"))
        items += f"<li><b>{_e(ACTION_LABEL.get(res['action'], res['action']))}</b>: {_e(state)} — {_e(res.get('detail', ''))}"
        if res.get("script"):
            items += f"<pre>{_e(res['script'])}</pre>"
        if res.get("temp_password"):
            items += (f"<div class='pw'>Temporary password (shown only now, not stored): <code>{_e(res['temp_password'])}</code>"
                      f"<br>Give it to the person through a verified channel, not by email.</div>")
        items += "</li>"
    return 200, _page("Result", f"<h1>Recorded</h1><ul>{items}</ul>")


def serve(r: Responder, host: str = "127.0.0.1", port: int = 8765) -> None:
    class H(BaseHTTPRequestHandler):
        def _send(self, status, body):
            data = body.encode("utf-8")
            self.send_response(status)
            for k, v in (("Content-Type", "text/html; charset=utf-8"), ("Cache-Control", "no-store"),
                         ("Content-Security-Policy", CSP), ("X-Frame-Options", "DENY"),
                         ("Referrer-Policy", "no-referrer")):
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _pid(self):
            parts = urllib.parse.urlsplit(self.path)
            return (parts.path[3:] if parts.path.startswith("/a/") else None), urllib.parse.parse_qs(parts.query)

        def do_GET(self):
            pid, q = self._pid()
            self._send(*(page_get(r, pid, (q.get("t") or [""])[0]) if pid else (404, _page("Not found", ""))))

        def do_POST(self):
            pid, _ = self._pid()
            n = min(int(self.headers.get("Content-Length") or 0), 8192)
            form = urllib.parse.parse_qs(self.rfile.read(n).decode("utf-8", "replace"))
            self._send(*(page_post(r, pid, form) if pid else (404, _page("Not found", ""))))

        def log_message(self, *a):
            pass
    ThreadingHTTPServer((host, port), H).serve_forever()
