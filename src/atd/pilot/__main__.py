"""Pilot / shadow-mode workflow.

    python -m atd.pilot record                  # record new findings (run hourly during the pilot)
    python -m atd.pilot export review.csv       # open in Excel/Sheets, fill in the label column
    python -m atd.pilot import review.csv       # labels: real | false_alarm | expected | unsure
    python -m atd.pilot report                  # precision, volume, tuning suggestions, GO / NOT YET
    python -m atd.pilot evaluate                # run the built-in K-12 evaluation set
"""
from __future__ import annotations

import argparse
import sys

from ..alerts.notifier import fingerprint
from ..collect.core import load_config
from ..k12.pipeline import build_findings, calendar_from_config, identity_from_config, load_dir, load_secret, profile_from_config
from . import Pilot, format_report


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m atd.pilot")
    ap.add_argument("--config", default="collect.toml")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("record")
    sub.add_parser("export").add_argument("csv")
    sub.add_parser("import").add_argument("csv")
    sub.add_parser("report")
    sub.add_parser("evaluate")
    a = ap.parse_args(argv)
    cfg = load_config(a.config)
    if a.cmd == "evaluate":
        from ..k12.evaluation import EVAL_PLANNED, build_cases, eval_calendar, evaluate, format_eval
        cases, cal, name = build_cases(), eval_calendar(), cfg["general"]["profile"]
        print(format_eval(evaluate(cases, name), evaluate(cases, name, cal), evaluate(cases, name, cal, EVAL_PLANNED)))
        return 0
    pilot = Pilot(cfg["general"]["state_dir"])
    if a.cmd == "record":
        gen = cfg["general"]
        analyzer, findings = build_findings(profile_from_config(cfg), load_dir(gen["data_dir"], cfg["alerts"]["days"]),
                                            load_secret(cfg["alerts"]["secret_file"]), calendar_from_config(cfg),
                                            cfg.get("planned"), identity_from_config(cfg))
        print(f"{pilot.record(findings, fingerprint)} new finding(s) recorded; "
              f"{len(pilot.data['findings'])} in the pilot ledger")
    elif a.cmd == "export":
        print(f"{pilot.export_csv(a.csv)} finding(s) written to {a.csv}. Fill in the 'label' column, then import it.")
    elif a.cmd == "import":
        n, problems = pilot.import_csv(a.csv)
        print(f"{n} label(s) updated")
        for p in problems:
            print(f"  {p}")
        return 1 if problems else 0
    elif a.cmd == "report":
        print(format_report(pilot.report(cfg["pilot"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
