"""Build the Agentic Threat Defense dashboard.

Plain usage (no options needed):

    PYTHONPATH=src python dashboard.py

That runs the detector on built-in sample data and writes `atd-dashboard.html`,
which you open in any web browser. To use your own data, pass a JSONL file of
events (one JSON object per line):

    PYTHONPATH=src python dashboard.py --events my-events.jsonl --out dash.html

Add --serve to open it in your browser automatically on a local address.
Nothing here scans, exploits, or contacts any system; it reads log events and
shows prioritized detections.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone

# make `atd` importable when run as `python dashboard.py` from the repo root
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))

from atd.config import DetectionConfig
from atd.context.exposure import ExposureScorer, LabAssetProviders
from atd.correlation.correlator import CrossSourceCorrelator
from atd.detection.combined import CombinedDetector
from atd.mcp.server import build_registry
from atd.models import Event, Outcome
from atd.state.manager import StatefulDetectionManager
from atd.dashboard.build import render_dashboard

_RANK = {"BENIGN_OR_LOW": 0, "ALLOWLISTED": 0, "LIKELY_HUMAN": 1, "AUTOMATED_SCANNER": 2, "AGENTIC_OFFENSIVE": 3}
T0 = datetime(2026, 11, 29, 9, 0, 0, tzinfo=timezone.utc)


def _method_label(rationale: str, kind: str) -> str:
    if kind == "campaign":
        return "campaign correlation"
    if "[low-and-slow]" in rationale:
        return "low-and-slow detector"
    if "[focused]" in rationale:
        return "focused detector"
    return "fast engine"


def sample_events():
    """A representative snapshot targeting known assets so priorities vary."""
    def E(ip, sec, et, tgt, tech, oc=Outcome.UNKNOWN):
        return Event(ts=T0 + timedelta(seconds=sec), source_ip=ip, event_type=et, target=tgt, technique=tech, outcome=oc)

    ev = []
    # Fast activity is clustered near "now" (last ~150s) so it falls inside the
    # 900s correlation window; the slow focused breach starts earlier but is a
    # single source handled by the long-horizon detectors.

    # 1) standalone fast agent on the VPN gateway (vpn01) -> CRITICAL
    ip = "203.0.113.10"
    ev += [E(ip, 1400, "port_scan", "vpn01", "nmap"), E(ip, 1402, "vuln_scan", "vpn01", "nuclei"),
           E(ip, 1420, "exploit_attempt", "vpn01", "web.sqli", Outcome.FAILURE),
           E(ip, 1428, "web_exploit", "vpn01", "web.lfi", Outcome.SUCCESS),
           E(ip, 1436, "exploit_attempt", "vpn01", "rce.deserialization", Outcome.FAILURE)]
    # 2) scanner on db01
    ip = "198.51.100.30"
    for i, h in enumerate([f"n{i:02d}" for i in range(12)]):
        ev.append(E(ip, 2050 + i, "port_scan", h, "masscan"))
    ev += [E(ip, 2110, "exploit_attempt", "db01", "log4shell-probe", Outcome.FAILURE),
           E(ip, 2140, "exploit_attempt", "n01", "log4shell-probe", Outcome.FAILURE)]
    # 3) distributed campaign on web01/api01 (3 worker IPs)
    ev += [E("45.33.0.1", 2000, "port_scan", "web01", "nmap"), E("45.33.0.1", 2002, "vuln_scan", "web01", "nuclei"),
           E("45.33.0.1", 2004, "port_scan", "api01", "nmap"), E("45.33.0.1", 2006, "vuln_scan", "api01", "nuclei"),
           E("45.33.0.2", 2012, "exploit_attempt", "web01", "msf:CVE-2026-9999", Outcome.FAILURE),
           E("45.33.0.2", 2016, "exploit_attempt", "api01", "msf:CVE-2026-9999", Outcome.FAILURE),
           E("45.33.0.3", 2020, "web_exploit", "web01", "custom:bypass", Outcome.SUCCESS),
           E("45.33.0.3", 2024, "deserialization_attempt", "api01", "ysoserial", Outcome.SUCCESS)]
    # 4) focused breach on a test box (test01) -> HIGH (agent, lower-value target)
    ip = "203.0.113.50"
    ev += [E(ip, 0, "port_scan", "test01", "nmap"), E(ip, 250, "vuln_scan", "test01", "nuclei"),
           E(ip, 700, "exploit_attempt", "test01", "web.sqli", Outcome.FAILURE),
           E(ip, 1200, "web_exploit", "test01", "web.sqli", Outcome.SUCCESS),
           E(ip, 1700, "privilege_escalation", "test01", None, Outcome.SUCCESS),
           E(ip, 2200, "exfiltration", "test01", None, Outcome.SUCCESS)]
    return ev


def load_events(path):
    out = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                out.append(Event.from_dict(json.loads(line)))
    return out


def build_incidents(events):
    cfg = DetectionConfig()
    combined = CombinedDetector(cfg)
    correlator = CrossSourceCorrelator(cfg, combined)
    scorer = ExposureScorer(build_registry(providers=LabAssetProviders()))

    by_source = defaultdict(list)
    for e in events:
        by_source[e.source_ip].append(e)

    # detections (campaigns take precedence over member IPs)
    detections = []
    covered = set()
    for c in correlator.find_campaigns(events):
        covered.update(c.members)
        evs = [e for ip in c.members for e in by_source[ip]]
        detections.append((c.campaign_id, "campaign", c.detection, sorted(c.members), evs))
    for det in combined.evaluate(events):
        if det.source_ip in covered:
            continue
        detections.append((det.source_ip, "source", det, [det.source_ip], by_source[det.source_ip]))

    # lifecycle state from the stateful manager
    manager = StatefulDetectionManager(config=cfg, engine=combined, correlator=correlator)
    manager.process(events)
    state_by_id = {inc.incident_id: inc for inc in manager.store.all()}

    incidents = []
    for iid, kind, det, members, evs in detections:
        if _RANK.get(det.classification, 0) < 2:         # show tracked threats only
            continue
        inc = state_by_id.get(iid)
        assessed = scorer.assess(det, evs)
        incidents.append({
            "incident_id": iid, "kind": kind, "classification": det.classification,
            "confidence": det.confidence, "score": det.score, "signals": det.signals,
            "rationale": det.rationale, "members": members,
            "state": inc.state if inc else "new",
            "first_seen": inc.first_seen if inc else evs[0].ts.isoformat(),
            "last_seen": inc.last_seen if inc else evs[-1].ts.isoformat(),
            "alert_count": inc.alert_count if inc else 1,
            "method": _method_label(det.rationale, kind),
            "priority": assessed["priority"], "exposure": assessed["exposure"],
        })
    return incidents


def main():
    ap = argparse.ArgumentParser(description="Build the ATD dashboard.")
    ap.add_argument("--events", help="JSONL file of events (defaults to built-in sample data)")
    ap.add_argument("--out", default="atd-dashboard.html", help="output HTML path")
    ap.add_argument("--serve", action="store_true", help="open the dashboard in a browser")
    args = ap.parse_args()

    events = load_events(args.events) if args.events else sample_events()
    incidents = build_incidents(events)
    html = render_dashboard(incidents)
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write(html)
    out_abs = os.path.abspath(args.out)
    print(f"Dashboard written to {out_abs}")
    print(f"{len(incidents)} incident(s). Open the file in your browser.")

    if args.serve:
        import webbrowser
        webbrowser.open("file://" + out_abs)


if __name__ == "__main__":
    main()
