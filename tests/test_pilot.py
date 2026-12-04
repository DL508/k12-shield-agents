import csv
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from atd.alerts.notifier import fingerprint  # noqa: E402
from atd.collect.cli import doctor  # noqa: E402
from atd.collect.core import load_config  # noqa: E402
from atd.k12.detectors import K12Analyzer  # noqa: E402
from atd.k12.evaluation import EVAL_PLANNED, SCHOOL, _e, build_cases, eval_calendar, evaluate  # noqa: E402
from atd.k12.pipeline import profile_from_config  # noqa: E402
from atd.k12.profiles import get_profile  # noqa: E402
from atd.pilot import Pilot  # noqa: E402
from atd.pilot.__main__ import main as pilot_main  # noqa: E402
import k12_report  # noqa: E402

P = get_profile("mid_district")
CRIT = load_config(None)["pilot"]


class TestEvaluationSet(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cases = build_cases()
        cls.base = evaluate(cases)
        cls.cal = evaluate(cases, calendar=eval_calendar())
        cls.plan = evaluate(cases, calendar=eval_calendar(), planned=EVAL_PLANNED)

    def test_deterministic(self):
        self.assertEqual(evaluate(build_cases())["attack_detection"], self.base["attack_detection"])

    def test_calendar_catches_break_export_and_quiets_testing_typos(self):
        sc_b, sc_c = self.base["scenarios"], self.cal["scenarios"]
        self.assertEqual(sc_b["staff account exports records over break"]["rate"], 0.0)
        self.assertEqual(sc_c["staff account exports records over break"]["rate"], 1.0)
        self.assertEqual(sc_b["testing-day typos from the school's address"]["rate"], 1.0)
        self.assertEqual(sc_c["testing-day typos from the school's address"]["rate"], 0.0)

    def test_planned_activity_cuts_false_alarms_without_losing_attacks(self):
        self.assertEqual(self.plan["attack_detection"], 1.0)
        self.assertLess(self.plan["benign_false_alarm"], self.cal["benign_false_alarm"])
        noisy = [n for n, r in self.plan["scenarios"].items() if r["label"] == "benign" and r["rate"] > 0]
        self.assertEqual(noisy, ["family vacation over break"])            # the honest residual
        self.assertEqual(self.plan["scenarios"]["family vacation over break"]["severity"], {"MEDIUM": 10})


class TestPlannedIsNarrow(unittest.TestCase):
    RULE = [{"actor": "backupadmin", "titles": ["Ransomware warning sign"], "start": "2026-11-17T08:00:00",
             "end": "2026-11-17T16:00:00", "reason": "ticket 4411"}]

    def analyze(self, events):
        return K12Analyzer(P, b"k" * 32, planned=self.RULE).analyze(events)

    def test_matching_change_is_downgraded_but_visible(self):
        f = self.analyze([_e(SCHOOL, "backup_policy_changed", "backupadmin")])[0]
        self.assertEqual((f.severity, f.evidence["planned"], f.evidence["original_severity"]), ("LOW", "ticket 4411", "CRITICAL"))
        self.assertIn("(planned: ticket 4411)", f.summary)

    def test_other_actor_time_or_detector_not_downgraded(self):
        self.assertEqual(self.analyze([_e(SCHOOL, "backup_policy_changed", "intruder")])[0].severity, "CRITICAL")
        self.assertEqual(self.analyze([_e(SCHOOL + timedelta(hours=10), "backup_policy_changed", "backupadmin")])[0].severity,
                         "CRITICAL")
        staged = self.analyze([_e(SCHOOL, "backup_policy_changed", "backupadmin"),
                               _e(SCHOOL + timedelta(minutes=3), "shadow_copy_deleted", "backupadmin", target="FS01")])
        self.assertEqual((staged[0].title, staged[0].severity), ("Ransomware staging pattern", "CRITICAL"))

    def test_country_must_match(self):
        rule = [{"actor": "p@district.org", "titles": ["Sign-in from an unexpected country"], "countries": ["CA"],
                 "start": "2026-11-17", "end": "2026-11-18", "reason": "trip"}]
        f = K12Analyzer(P, b"k" * 32, planned=rule).analyze([_e(SCHOOL, "signin_success", "p@district.org", country="RU")])[0]
        self.assertEqual(f.severity, "MEDIUM")


class TestConfig(unittest.TestCase):
    def test_profile_overrides(self):
        cfg = load_config(None)
        cfg["profile_overrides"] = {"spray_min_accounts": 25}
        self.assertEqual(profile_from_config(cfg).spray_min_accounts, 25)
        cfg["profile_overrides"] = {"spray_min_acounts": 25}               # typo
        with self.assertRaises(ValueError):
            profile_from_config(cfg)
        self.assertTrue(any(l == "FAIL" and "spray_min_acounts" in m for l, m in doctor(cfg, "x")))

    def test_planned_entries_validated(self):
        cfg = load_config(None)
        cfg["planned"] = [{"actor": "x", "titles": ["Bulk export"]}]
        self.assertTrue(any(l == "FAIL" and "[[planned]] entry 1" in m for l, m in doctor(cfg, "x")))

    def test_planned_list_loads_from_toml(self):
        path = os.path.join(tempfile.mkdtemp(), "c.toml")
        with open(path, "w") as fh:
            fh.write('[[planned]]\nactor = "a"\ntitles = ["X"]\nstart = "2026-01-01"\nend = "2026-01-02"\n')
        self.assertEqual(load_config(path)["planned"][0]["actor"], "a")


def F(title, sev="HIGH", account="a", day=0, route="school-hours queue"):
    return {"title": title, "severity": sev, "threat": "staff_account_takeover", "account": account,
            "first_seen": f"2026-11-{17 + day:02d}T10:00:00+00:00", "route": route, "evidence": {}}


class TestPilot(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.p = Pilot(self.dir)
        self.t0 = datetime(2026, 11, 17, tzinfo=timezone.utc)

    def test_record_dedupe_and_escalation(self):
        self.assertEqual(self.p.record([F("Password spray")], fingerprint, self.t0), 1)
        self.assertEqual(self.p.record([F("Password spray", "CRITICAL")], fingerprint, self.t0), 0)
        self.assertEqual(next(iter(self.p.data["findings"].values()))["severity"], "CRITICAL")

    def test_csv_round_trip_and_validation(self):
        self.p.record([F("Password spray"), F("=HYPERLINK(\"http://x\")", account="b")], fingerprint, self.t0)
        path = os.path.join(self.dir, "r.csv")
        self.p.export_csv(path)
        with open(path, newline="") as fh:
            rows = list(csv.DictReader(fh))
        self.assertTrue(any(r["title"].startswith("'=") for r in rows))      # spreadsheet formula neutralized
        rows[0]["label"], rows[1]["label"] = "False alarm", "maybe"
        with open(path, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
        n, problems = self.p.import_csv(path)
        self.assertEqual((n, len(problems)), (1, 1))
        self.assertIn("false_alarm", [r["label"] for r in self.p.data["findings"].values()])

    def label_all(self, mapping):
        for r in self.p.data["findings"].values():
            r["label"] = mapping(r)

    def test_report_noisy_detector_and_not_yet(self):
        self.p.record([F("Sign-in from an unexpected country", "MEDIUM", account=f"u{i}", day=i % 10) for i in range(6)]
                      + [F("Ransomware staging pattern", "CRITICAL", account="svc", route="page now: x")],
                      fingerprint, self.t0)
        self.label_all(lambda r: "real" if "Ransomware" in r["title"] else "false_alarm")
        rep = self.p.report(CRIT, self.t0 + timedelta(days=21))
        self.assertEqual(rep["detectors"]["Sign-in from an unexpected country"]["precision"], 0.0)
        self.assertIn("home_countries", rep["suggestions"][0][1])
        self.assertFalse(rep["go"])                                         # noisy detector + too few CRITICAL labels

    def test_report_go(self):
        self.p.record([F(f"Ransomware staging pattern", "CRITICAL", account=f"s{i}") for i in range(6)]
                      + [F("Phishing link clicked", "HIGH", account=f"t{i}") for i in range(4)], fingerprint, self.t0)
        self.label_all(lambda r: "real")
        rep = self.p.report(CRIT, self.t0 + timedelta(days=15))
        self.assertTrue(rep["go"], rep["checks"])
        self.assertEqual(rep["critical_precision"], 1.0)

    def test_cli_record_on_collected_data(self):
        data = os.path.join(self.dir, "data", "2026-11-24")
        os.makedirs(data)
        for conn, recs in k12_report.sample_records().items():
            with open(os.path.join(data, f"{conn}.jsonl"), "w") as fh:
                fh.write("".join(json.dumps(r) + "\n" for r in recs))
        cfgp = os.path.join(self.dir, "collect.toml")
        with open(cfgp, "w") as fh:
            fh.write(f'[general]\ndata_dir = "{os.path.join(self.dir, "data")}"\nstate_dir = "{os.path.join(self.dir, "state")}"\n'
                     f'[alerts]\nsecret_file = "{os.path.join(self.dir, "key")}"\n')
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(pilot_main(["--config", cfgp, "record"]), 0)
            self.assertEqual(pilot_main(["--config", cfgp, "report"]), 0)
        self.assertIn("new finding(s) recorded", out.getvalue())
        self.assertIn("NOT YET", out.getvalue())                            # nothing labeled yet


if __name__ == "__main__":
    unittest.main(verbosity=2)
