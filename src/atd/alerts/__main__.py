"""Alert service.

    python -m atd.alerts test              # send a test message to every configured channel
    python -m atd.alerts run --dry-run     # show what would be sent, send nothing
    python -m atd.alerts run               # build findings from collected data and deliver alerts
"""
from __future__ import annotations

import argparse
import sys

from ..collect.core import load_config
from ..k12.pipeline import build_findings, calendar_from_config, identity_from_config, load_dir, load_secret, profile_from_config
from ..k12.profiles import get_profile
from .channels import DeliveryError, build_channels
from .notifier import AlertNotifier


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m atd.alerts")
    ap.add_argument("--config", default="collect.toml")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--dry-run", action="store_true")
    sub.add_parser("test")
    a = ap.parse_args(argv)

    cfg = load_config(a.config)
    al = cfg["alerts"]
    channels = build_channels(al["channels"])
    if not channels:
        print("No alert channels configured in [alerts.channels] — see COLLECTION_SETUP.md step 8.")
        return 1

    if a.cmd == "test":
        probe = [{"severity": "TEST", "threat": "test", "title": "Test alert", "account": "n/a", "actions": [],
                  "summary": "If you can read this, school security alerts reach this channel."}]
        failed = 0
        for name, ch in channels.items():
            try:
                ch.send("TEST: school security alerts are working", probe, al.get("report_url", ""), False)
                print(f"[ ok ] {name}: delivered")
            except DeliveryError as e:
                failed += 1
                print(f"[FAIL] {name}: {e}")
        return 1 if failed else 0

    if not al["enabled"] and not a.dry_run:
        print("Alerts are disabled ([alerts] enabled = false). Use --dry-run to preview.")
        return 1
    gen = cfg["general"]
    cal = calendar_from_config(cfg)
    prof = profile_from_config(cfg)
    _, findings = build_findings(prof, load_dir(gen["data_dir"], al["days"]), load_secret(al["secret_file"]), cal,
                                 cfg.get("planned"), identity_from_config(cfg))
    notifier = AlertNotifier(prof, al, gen["state_dir"], channels, cal)
    res = notifier.process(findings, dry_run=a.dry_run)
    if a.dry_run:
        print("\n".join(res.planned) or "Nothing would be sent right now.")
    print(f"findings={len(findings)} sent_now={len(res.sent_now)} paged={res.paged} queued={len(res.queued)} "
          f"digest={res.digest_sent} summarized={res.summarized} failures={len(res.failures)}")
    for f in res.failures:
        print(f"  delivery problem: {f}")
    return 1 if res.failures and not res.sent_now and not res.digest_sent else 0


if __name__ == "__main__":
    sys.exit(main())
