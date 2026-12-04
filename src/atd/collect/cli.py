"""Collector CLI.

    python -m atd.collect init --profile small_private   # create collect.toml + folders
    python -m atd.collect doctor [--live]                 # plain-language health check
    python -m atd.collect run --once                      # one collection pass
    python -m atd.collect run --every 300                 # keep collecting every 5 minutes

A failing source never stops the others; its error is recorded and shown by
`doctor`. Checkpoints only advance after a source succeeds, so nothing is lost
when an API is briefly down.
"""
from __future__ import annotations

import argparse
import importlib.util
import os
import shutil
import stat
import sys
import time
from datetime import datetime, timedelta
from typing import Any, Callable, Dict, List, Optional, Tuple

from .core import State, Store, iso, load_config, urllib_transport, utcnow
from .sources import (DefenderEmail, DefenderEndpoint, FileDrop, GeoIP, GoogleAlertCenter, GoogleReports, KnowBe4Phishing,
                      GraphSignIns, M365Audit, ProofpointTAP, SourceError, WazuhBridge, google_alerts_factory,
                      google_service_factory, ms_token)

KIT_EXAMPLE = os.path.join(os.path.dirname(__file__), "..", "..", "..", "kit", "collect.example.toml")


def _windowed_sources(cfg, http, google_factory, alerts_factory=None) -> List[Tuple[Any, Optional[str]]]:
    """Returns (source, error) pairs; error set when it can't even be built."""
    out = []
    ms = cfg["microsoft"]
    if ms["enabled"]:
        secret = os.environ.get(ms["client_secret_env"], "")
        err = None if secret else f"environment variable {ms['client_secret_env']} is not set"
        if ms.get("signins", True):
            out.append((GraphSignIns(ms["tenant_id"], ms["client_id"], secret, http), err))
        if ms.get("audit_content_types"):
            out.append((M365Audit(ms["tenant_id"], ms["client_id"], secret, ms["audit_content_types"], http), err))
    g = cfg["google"]
    if g["enabled"]:
        factory = google_factory or (lambda: google_service_factory(g["service_account_file"], g["delegated_admin"]))
        out.append((GoogleReports(g["applications"], factory), None))
    ed = cfg["edr"]
    if ed["enabled"] and "defender" in ed["providers"]:
        secret = os.environ.get(ms["client_secret_env"], "")
        err = None if (ms["tenant_id"] and ms["client_id"] and secret) else \
            "Defender EDR uses the [microsoft] app: set tenant_id, client_id and the client secret"
        out.append((DefenderEndpoint(ms["tenant_id"], ms["client_id"], secret, http), err))
    ps = cfg["phishing_sim"]
    if ps["enabled"] and "knowbe4" in ps["providers"]:
        tok = os.environ.get(ps["knowbe4_token_env"], "")
        err = None if tok else f"set {ps['knowbe4_token_env']} to your KnowBe4 API token"
        out.append((KnowBe4Phishing(ps["knowbe4_base_url"], tok, http), err))
    es = cfg["email_security"]
    if es["enabled"]:
        for prov in es["providers"]:
            if prov == "defender":
                secret = os.environ.get(ms["client_secret_env"], "")
                err = None if (ms["tenant_id"] and ms["client_id"] and secret) else \
                    "Defender email uses the [microsoft] app: set tenant_id, client_id and the client secret"
                out.append((DefenderEmail(ms["tenant_id"], ms["client_id"], secret, http), err))
            elif prov == "proofpoint":
                pr, sc = os.environ.get(es["proofpoint_principal_env"], ""), os.environ.get(es["proofpoint_secret_env"], "")
                err = None if (pr and sc) else \
                    f"set {es['proofpoint_principal_env']} and {es['proofpoint_secret_env']}"
                out.append((ProofpointTAP(es["proofpoint_base_url"], pr, sc, http), err))
            elif prov == "google_alerts":
                fac = alerts_factory or (lambda: google_alerts_factory(g["service_account_file"], g["delegated_admin"]))
                out.append((GoogleAlertCenter(fac), None))
    return out


def run_once(cfg: Dict[str, Any], http=urllib_transport, google_factory: Optional[Callable] = None,
             now=None, alerts_factory: Optional[Callable] = None) -> Dict[str, Any]:
    gen = cfg["general"]
    state = State(gen["state_dir"])
    store = Store(gen["data_dir"], state)
    now = now or utcnow()
    summary: Dict[str, Any] = {}

    geo = None
    if cfg["geoip"]["enabled"]:
        try:
            geo = GeoIP(cfg["geoip"]["database"])
        except Exception as e:                                       # missing lib or database
            state.set_status("geoip", False, f"GeoIP unavailable ({e}); countries will be missing for Google sign-ins")

    for src, build_err in _windowed_sources(cfg, http, google_factory, alerts_factory):
        if build_err:
            state.set_status(src.key, False, build_err)
            summary[src.key] = f"skipped: {build_err}"
            continue
        cp = state.checkpoint(src.key)
        since = (datetime.fromisoformat(cp.replace("Z", "+00:00")) - timedelta(minutes=gen["overlap_minutes"])
                 if cp else now - timedelta(hours=gen["lookback_hours"]))
        try:
            items = list(src.pull(since, now))
            if geo:
                items = geo.enrich(src.connector, items)
            n = store.write(src.connector, items)
            state.set_checkpoint(src.key, iso(now))                  # advance only on success
            state.set_status(src.key, True, f"{n} new record(s)", n)
            summary[src.key] = n
        except Exception as e:                                       # one source failing never stops the rest
            msg = str(e) if isinstance(e, SourceError) else f"{type(e).__name__}: {e}"
            state.set_status(src.key, False, msg)
            summary[src.key] = f"error: {msg}"

    if cfg["wazuh"]["enabled"]:
        bridge = WazuhBridge(cfg["wazuh"]["archives_path"], state)
        try:
            total = sum(store.write(conn, items) for conn, items in bridge.read().items())
            state.set_status(bridge.key, True, f"{total} new record(s); {bridge.unmapped} other event(s) skipped", total)
            summary[bridge.key] = total
        except Exception as e:
            state.set_status(bridge.key, False, str(e))
            summary[bridge.key] = f"error: {e}"

    if cfg["filedrop"]["enabled"]:
        fd = FileDrop(cfg["filedrop"]["inbox"], cfg["filedrop"]["feeds"])
        try:
            total = sum(store.write(conn, geo.enrich(conn, items) if geo else items)
                        for conn, items in fd.read().items())
            state.set_status("filedrop", True, f"{total} new record(s)", total)
            summary["filedrop"] = total
        except Exception as e:
            state.set_status("filedrop", False, str(e))
            summary["filedrop"] = f"error: {e}"

    pruned = store.prune(gen["retention_days"], now)
    if pruned:
        summary["pruned_days"] = pruned
    state.save()
    return summary


# ---- doctor -------------------------------------------------------------------

def doctor(cfg: Dict[str, Any], config_path: str, live: bool = False, http=urllib_transport) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    ok = lambda m: out.append(("OK", m))
    warn = lambda m: out.append(("WARN", m))
    fail = lambda m: out.append(("FAIL", m))

    (ok if os.path.exists(config_path) else fail)(f"config file {config_path}"
                                                  + ("" if os.path.exists(config_path) else " missing — run `init`"))
    ms, g, wz, fd = cfg["microsoft"], cfg["google"], cfg["wazuh"], cfg["filedrop"]

    if not (ms["enabled"] or g["enabled"]):
        fail("No Microsoft or Google source enabled: account-takeover detection will be blind")
    if ms["enabled"]:
        if not (ms["tenant_id"] and ms["client_id"]):
            fail("Microsoft: tenant_id and client_id must be set")
        elif not os.environ.get(ms["client_secret_env"]):
            fail(f"Microsoft: set the client secret in environment variable {ms['client_secret_env']}")
        else:
            ok("Microsoft: app credentials present")
            if live:
                try:
                    ms_token(ms["tenant_id"], ms["client_id"], os.environ[ms["client_secret_env"]],
                             "https://graph.microsoft.com/.default", http)
                    ok("Microsoft: live sign-in for the collector app succeeded")
                except SourceError as e:
                    fail(f"Microsoft: {e}")
    if g["enabled"]:
        sa = g["service_account_file"]
        if not os.path.exists(sa):
            fail(f"Google: service account key {sa} not found")
        else:
            mode = stat.S_IMODE(os.stat(sa).st_mode)
            (warn if mode & 0o077 else ok)(f"Google: key file {sa}"
                                           + (" is readable by other users — run chmod 600" if mode & 0o077 else " protected"))
        if not g["delegated_admin"]:
            fail("Google: set delegated_admin to a Workspace admin email")
        if importlib.util.find_spec("googleapiclient") is None:
            fail("Google: run `pip install google-api-python-client google-auth`")
    ps = cfg["phishing_sim"]
    has_sim_feed = any(f.get("connector") == "phishing_sim" for f in fd["feeds"].values())
    if ps["enabled"] or has_sim_feed:
        if "knowbe4" in ps.get("providers", []):
            (ok if os.environ.get(ps["knowbe4_token_env"]) else fail)(
                "Phishing training (KnowBe4): " + ("token present" if os.environ.get(ps["knowbe4_token_env"])
                                                   else f"set {ps['knowbe4_token_env']}"))
        else:
            ok("Phishing training: reading simulation results from the export drop")
    ed = cfg["edr"]
    has_edr_feed = any(f.get("connector") == "edr_alert" for f in fd["feeds"].values())
    if not ed["enabled"] and not has_edr_feed:
        warn("No EDR source: device infections (ransomware behavior, credential theft) would go unseen")
    elif "defender" in ed.get("providers", []):
        (ok if ms["enabled"] else fail)("EDR (Defender): " + ("add SecurityAlert.Read.All to the Microsoft app"
                                                              if ms["enabled"] else "enable and configure [microsoft] first"))
    es = cfg["email_security"]
    if not es["enabled"]:
        warn("Email security off: phishing, the most common way into school accounts, is not visible")
    else:
        unknown = [x for x in es["providers"] if x not in ("defender", "proofpoint", "google_alerts")]
        if unknown or not es["providers"]:
            fail(f"Email security: providers must list defender, proofpoint and/or google_alerts (got {es['providers']})")
        if "defender" in es["providers"]:
            (ok if ms["enabled"] else fail)("Email security (Defender): " + (
                "uses the Microsoft app — add ThreatHunting.Read.All; needs Defender for Office 365 Plan 2 [verify]"
                if ms["enabled"] else "enable and configure [microsoft] first"))
        if "proofpoint" in es["providers"]:
            missing = [v for v in (es["proofpoint_principal_env"], es["proofpoint_secret_env"]) if not os.environ.get(v)]
            (fail if missing else ok)("Email security (Proofpoint): " + (f"set {', '.join(missing)}" if missing else "credentials present"))
        if "google_alerts" in es["providers"]:
            (ok if g["enabled"] else fail)("Email security (Google): " + (
                "add scope https://www.googleapis.com/auth/apps.alerts to the domain-wide delegation; "
                "Google reports no link clicks, so detection relies on later sign-in anomalies"
                if g["enabled"] else "enable and configure [google] first"))
    if wz["enabled"]:
        p = wz["archives_path"]
        if os.path.exists(p) and os.access(p, os.R_OK):
            ok(f"Wazuh: reading {p}")
        else:
            fail(f"Wazuh: cannot read {p} — enable <logall_json>yes</logall_json> and run the collector on the manager")
    elif cfg["general"]["profile"] != "small_private":
        warn("Wazuh not enabled: on-prem Windows/Active Directory and ransomware signs on servers are not collected")
    if fd["enabled"]:
        (ok if fd["feeds"] else warn)(f"File drop: {len(fd['feeds'])} feed(s) configured in {fd['inbox']}/")
        if not any(f.get("connector") == "sso_access" for f in fd["feeds"].values()):
            warn("No Clever/ClassLink feed: one stolen portal login opens every learning app, and it would go unseen")
        if not any(f.get("connector") == "content_filter" for f in fd["feeds"].values()):
            warn("No content-filter (Securly/Lightspeed/etc.) feed: infected devices calling out would go unseen")
    else:
        warn("File drop off: student-records (SIS) and backup activity are not collected")
    if cfg["geoip"]["enabled"] and importlib.util.find_spec("geoip2") is None:
        warn("GeoIP: run `pip install geoip2` and download GeoLite2-Country")

    try:
        from ..k12.pipeline import profile_from_config
        profile_from_config(cfg)
        if cfg.get("profile_overrides"):
            ok(f"Profile overrides applied: {', '.join(sorted(cfg['profile_overrides']))}")
    except (ValueError, KeyError) as e:
        fail(f"Profile: {e}")
    for i, rule in enumerate(cfg.get("planned") or []):
        missing = [k for k in ("titles", "start", "end") if not rule.get(k)]
        if missing or not (rule.get("actor") or rule.get("actors")):
            fail(f"[[planned]] entry {i + 1}: needs actor(s), titles, start and end (missing {missing or ['actor']})")
    idc = cfg.get("identity") or {}
    if not idc.get("enabled"):
        warn("No identity map: a person's Google / O365 / SIS accounts aren't linked, so a takeover on one "
             "platform won't raise risk on their others unless the usernames match")
    else:
        af = idc.get("aliases_file")
        if af and os.path.exists(af):
            import stat as _stat
            if _stat.S_IMODE(os.stat(af).st_mode) & 0o077:
                warn(f"Identity map {af} is readable by other users — it links real people to accounts; run chmod 600")
            try:
                from ..k12.pipeline import identity_from_config
                ok(f"Identity map: {len(identity_from_config(cfg))} alias(es) loaded")
            except Exception as e:
                fail(f"Identity map: could not read {af} ({e})")
        elif not idc.get("aliases"):
            fail("Identity map enabled but no aliases_file found and no inline aliases set")

    cal = cfg["calendar"]
    if not cal["enabled"]:
        warn("No school calendar: breaks, holidays and testing days are judged like regular school days "
             "(try `python -m atd.collect calendar-import district.ics`)")
    else:
        try:
            from ..k12.pipeline import calendar_from_config
            sc = calendar_from_config(cfg)
            kinds = {k: sum(1 for p in sc.periods if p.kind == k) for k in ("break", "holiday", "testing")}
            ok(f"School calendar: {kinds['break']} break(s), {kinds['holiday']} holiday(s), {kinds['testing']} testing window(s)")
            if not (sc.term_start and sc.term_end):
                warn("School calendar: set term_start and term_end so summer is recognized")
            if not kinds["testing"]:
                warn("School calendar: no testing windows — state testing days will raise student sign-in alerts")
        except (ValueError, KeyError, TypeError) as e:
            fail(f"School calendar: could not read [calendar] ({e})")

    al = cfg["alerts"]
    if not al["enabled"]:
        warn("Alerts off: urgent findings are only visible when someone opens the report")
    else:
        try:
            from ..alerts.channels import build_channels
            chans = build_channels(al["channels"])
        except (ValueError, KeyError) as e:
            chans = {}
            fail(f"Alerts: channel configuration problem ({e})")
        for name in set(al["team_channels"] + al["oncall_channels"] + al["digest_channels"]):
            if name not in chans:
                fail(f"Alerts: '{name}' is listed but not defined under [alerts.channels]")
        for name, ch in chans.items():
            problem = ch.check()
            (fail if problem else ok)(f"Alert channel {name} ({ch.kind}): " + (problem or "configured"))
            if ch.kind == "teams_workflow":
                warn(f"Alert channel {name}: give the Teams workflow a co-owner so it survives staff changes")
        if not al["oncall_channels"]:
            warn("Alerts: no on-call channel — after-hours urgent findings reach team channels only")
        apath = os.path.join(cfg["general"]["state_dir"], "alerts.json")
        if os.path.exists(apath):
            import json as _json
            with open(apath, encoding="utf-8") as fh:
                for n, st in sorted(_json.load(fh).get("channel_status", {}).items()):
                    (ok if st["ok"] else fail)(f"Last delivery via {n} at {st['at']}: {st['detail']}")

    state = State(cfg["general"]["state_dir"])
    for src, st in sorted(state.data["status"].items()):
        (ok if st["ok"] else fail)(f"Last run {src} at {st['at']}: {st['detail']}")
    fresh = Store(cfg["general"]["data_dir"], state).freshness()
    today = utcnow().strftime("%Y-%m-%d")
    yesterday = (utcnow() - timedelta(days=1)).strftime("%Y-%m-%d")
    for conn, (day, n) in sorted(fresh.items()):
        (ok if day in (today, yesterday) else warn)(f"Data {conn}: newest {day} ({n} records)")
    if not fresh:
        warn("No data collected yet — run `python -m atd.collect run --once`")
    return out


# ---- CLI ------------------------------------------------------------------------

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m atd.collect", description="School log-collection kit")
    ap.add_argument("--config", default="collect.toml")
    sub = ap.add_subparsers(dest="cmd", required=True)
    pi = sub.add_parser("init")
    pi.add_argument("--profile", default="mid_district", choices=["small_private", "mid_district", "large_district"])
    pd = sub.add_parser("doctor")
    pd.add_argument("--live", action="store_true", help="also test API sign-in (no data is read)")
    pc = sub.add_parser("calendar-import", help="draft a [calendar] section from your district's .ics calendar")
    pc.add_argument("ics")
    pr = sub.add_parser("run")
    pr.add_argument("--once", action="store_true")
    pr.add_argument("--every", type=int, default=300, help="seconds between passes (default 300)")
    a = ap.parse_args(argv)

    if a.cmd == "init":
        if not os.path.exists(a.config):
            shutil.copy(os.path.abspath(KIT_EXAMPLE), a.config)
            with open(a.config, encoding="utf-8") as fh:
                txt = fh.read().replace('profile = "mid_district"', f'profile = "{a.profile}"')
            with open(a.config, "w", encoding="utf-8") as fh:
                fh.write(txt)
        for d in ("data", "state", "inbox", "secrets"):
            os.makedirs(d, exist_ok=True)
        os.chmod("secrets", 0o700)
        print(f"Created {a.config} (profile {a.profile}) and data/, state/, inbox/, secrets/.")
        print("Next: edit collect.toml, then run `python -m atd.collect doctor`.")
        return 0

    if a.cmd == "calendar-import":
        from ..k12.calendar import draft_calendar_toml, parse_ics
        with open(a.ics, encoding="utf-8", errors="replace") as fh:
            print(draft_calendar_toml(parse_ics(fh.read())))
        print("\n# Paste the reviewed section into collect.toml (replacing the existing [calendar] block).")
        return 0

    cfg = load_config(a.config)
    if a.cmd == "doctor":
        results = doctor(cfg, a.config, a.live)
        icon = {"OK": "[ ok ]", "WARN": "[warn]", "FAIL": "[FAIL]"}
        for level, msg in results:
            print(f"{icon[level]} {msg}")
        fails = sum(1 for l, _ in results if l == "FAIL")
        print(f"\n{fails} problem(s) to fix." if fails else "\nNo blocking problems.")
        return 1 if fails else 0

    while True:
        summary = run_once(cfg)
        print(f"{iso(utcnow())} collected: {summary}", flush=True)
        if a.once:
            return 0
        time.sleep(max(a.every, 60))


if __name__ == "__main__":
    sys.exit(main())
