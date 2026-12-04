"""Response app (runs as its own OS user with its own secrets file).

    python -m atd.respond sync                     # turn new HIGH/CRITICAL findings into proposals + notify
    python -m atd.respond list
    python -m atd.respond approve ID --by "J. Smith" [--action revoke_sessions ...]
    python -m atd.respond reject ID --by "J. Smith" [--reason "..."]
    python -m atd.respond undo ID --by "J. Smith"  # re-enables accounts this app disabled
    python -m atd.respond serve                    # internal approval pages for one-click links
"""
from __future__ import annotations

import argparse
import os
import sys

from ..alerts.channels import DeliveryError, build_channels
from ..alerts.notifier import fingerprint
from ..collect.core import load_config
from ..k12.pipeline import build_raw, calendar_from_config, identity_from_config, load_dir, load_secret, profile_from_config
from .core import (ACTION_LABEL, ADScriptExecutor, GoogleExecutor, ManualExecutor, MicrosoftExecutor,
                   Responder, ResponseError)
from .web import serve


def build_responder(cfg) -> Responder:
    rc = cfg["respond"]
    ex = {"ad": ADScriptExecutor(), "manual": ManualExecutor()}
    ms = rc["microsoft"]
    if ms.get("tenant_id") and ms.get("client_id") and os.environ.get(ms.get("client_secret_env", "")):
        ex["microsoft"] = MicrosoftExecutor(ms["tenant_id"], ms["client_id"], os.environ[ms["client_secret_env"]])
    g = rc["google"]
    if g.get("service_account_file") and os.path.exists(g["service_account_file"]) and g.get("delegated_admin"):
        def factory():
            from google.oauth2 import service_account
            from googleapiclient.discovery import build
            creds = service_account.Credentials.from_service_account_file(g["service_account_file"], scopes=[
                "https://www.googleapis.com/auth/admin.directory.user.security",
                "https://www.googleapis.com/auth/admin.directory.user"]).with_subject(g["delegated_admin"])
            return build("admin", "directory_v1", credentials=creds, cache_discovery=False)
        ex["google"] = GoogleExecutor(factory)
    return Responder(rc, cfg["general"]["state_dir"], ex)


def notify(cfg, responder: Responder, proposals, problems=None) -> int:
    """Send approval links. A missing or failing channel is reported, never fatal:
    proposals are already saved and can be approved from `list` / the web page."""
    rc, sent = cfg["respond"], 0
    problems = problems if problems is not None else []
    chans = build_channels(cfg["alerts"]["channels"])
    for name in rc["notify_channels"]:
        ch = chans.get(name)
        if ch is None or ch.minimal:            # approval links never go to minimal/off-site channels
            continue
        for p in proposals:
            if p["status"] != "proposed":
                continue
            link = f"{rc['approval_url'].rstrip('/')}/a/{p['id']}?t={responder.token(p['id'])}"
            acts = ", ".join(ACTION_LABEL[a].split(" (")[0] for a in p["default"])
            try:
                ch.send(f"Approval needed: {p['title']}",
                        [{"severity": p["severity"], "threat": "", "title": p["title"], "account": p["display"],
                          "summary": f"Proposed: {acts}. Opening the link shows details; nothing happens until you approve.",
                          "actions": []}], link, p["severity"] == "CRITICAL")
                sent += 1
            except DeliveryError as e:
                problems.append(str(e))
                break                                   # don't retry a broken channel for every proposal
    return sent


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m atd.respond")
    ap.add_argument("--config", default="collect.toml")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("sync")
    sub.add_parser("list")
    for c in ("approve", "reject", "undo"):
        sp = sub.add_parser(c)
        sp.add_argument("id")
        sp.add_argument("--by", required=True)
        if c == "approve":
            sp.add_argument("--action", action="append")
            sp.add_argument("--yes", action="store_true")
        if c == "reject":
            sp.add_argument("--reason", default="")
    sub.add_parser("serve")
    a = ap.parse_args(argv)
    cfg = load_config(a.config)
    r = build_responder(cfg)
    try:
        if a.cmd == "sync":
            gen = cfg["general"]
            analyzer, raw = build_raw(profile_from_config(cfg), load_dir(gen["data_dir"], cfg["alerts"]["days"]),
                                      load_secret(cfg["alerts"]["secret_file"]), calendar_from_config(cfg),
                                      cfg.get("planned"), identity_from_config(cfg))
            new = r.propose(raw, analyzer.to_dicts(raw), fingerprint)
            problems = []
            print(f"{len(new)} new proposal(s); {notify(cfg, r, new, problems)} notification(s) sent")
            for pr in problems:
                print(f"  notification problem: {pr} (proposals are saved; see `list`)")
        elif a.cmd == "list":
            for p in sorted(r.data["proposals"].values(), key=lambda p: p["created"], reverse=True):
                print(f"{p['id']}  {p['status']:9s} {p['severity']:8s} {p['title'][:44]:44s} {p['display'][:28]:28s} via {p['provider']}")
        elif a.cmd == "approve":
            p = r.data["proposals"].get(a.id)
            if p and not a.yes:
                print(f"{p['title']} — account {p['display']} via {p['provider']}")
                print("Actions: " + ", ".join(a.action or p["default"]))
                if input("Type the account shown above to confirm: ").strip() != p["display"]:
                    print("Not confirmed; nothing done.")
                    return 1
            out = r.approve(a.id, a.by, a.action)
            for res in out["results"]:
                print(f"- {res['action']}: {res.get('detail', '')}")
                if res.get("script"):
                    print(res["script"])
                if res.get("temp_password"):
                    print(f"  temporary password (shown once, not stored): {res['temp_password']}")
        elif a.cmd == "reject":
            r.reject(a.id, a.by, a.reason)
            print("rejected")
        elif a.cmd == "undo":
            for res in r.undo(a.id, a.by):
                print(f"- {res.get('detail', '')}")
                if res.get("script"):
                    print(res["script"])
        elif a.cmd == "serve":
            rc = cfg["respond"]
            print(f"Approval pages on http://{rc['bind']}:{rc['port']} (keep this internal)")
            serve(r, rc["bind"], rc["port"])
    except ResponseError as e:
        print(f"Not done: {e}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
