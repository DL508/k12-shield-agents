import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from atd.learning.baseline import BaselineLearner, _percentile, _recon_exploit_gaps  # noqa: E402
from atd.eval.scenarios import build_suite  # noqa: E402
from atd.eval.harness import Evaluator  # noqa: E402
from atd.models import Event, Outcome  # noqa: E402

T0 = datetime(2026, 11, 20, 0, 0, 0, tzinfo=timezone.utc)


class TestPercentile(unittest.TestCase):
    def test_basic(self):
        self.assertEqual(_percentile([10], 0.5), 10)
        self.assertEqual(_percentile([0, 10], 0.5), 5)
        self.assertEqual(_percentile([1, 2, 3, 4], 0.5), 2.5)
        self.assertIsNone(_percentile([], 0.5))


class TestLearn(unittest.TestCase):
    def setUp(self):
        self.suite = build_suite(seed=7, n_each=40)
        self.benign = [e for s in self.suite if s.label == "benign" for e in s.events]
        self.humans = [e for s in self.suite if s.label == "human" and "fast" not in s.tags for e in s.events]

    def test_learns_intensity_baseline(self):
        cfg, report = BaselineLearner().learn(self.benign, self.humans)
        # learned rate should reflect benign traffic, above the p50 and the tiny default
        self.assertGreater(cfg.human_actions_per_min, 3.0)
        self.assertGreaterEqual(cfg.human_actions_per_min, report.rate_p50)

    def test_learns_floor_from_humans(self):
        cfg, report = BaselineLearner().learn(self.benign, self.humans)
        self.assertGreaterEqual(cfg.recon_to_exploit_floor_s, 60.0)
        self.assertLessEqual(cfg.recon_to_exploit_floor_s, 600.0)
        self.assertTrue(any("velocity floor" in n for n in report.notes))

    def test_learned_config_no_regression(self):
        cfg, _ = BaselineLearner().learn(self.benign, self.humans)
        r = Evaluator(base_config=cfg).run(self.suite)
        self.assertGreaterEqual(r.tpr_by_tag.get("fast", 0), 0.95)
        self.assertLessEqual(r.agentic_fpr, 0.15)
        self.assertEqual(r.confusion["benign"].get("agentic", 0), 0)

    def test_floor_robust_to_fast_outlier(self):
        # mostly-slow humans plus a couple of fast outliers: p25 must not collapse
        ev = []
        for i in range(20):  # slow humans: recon->exploit ~400s
            ip = f"10.0.0.{i}"
            ev.append(Event(ts=T0, source_ip=ip, event_type="vuln_scan", target="h", technique="nmap"))
            ev.append(Event(ts=T0 + timedelta(seconds=400), source_ip=ip, event_type="exploit_attempt",
                            target="h", technique="web.sqli", outcome=Outcome.FAILURE))
        for i in range(2):   # fast outliers: 5s
            ip = f"10.9.9.{i}"
            ev.append(Event(ts=T0, source_ip=ip, event_type="vuln_scan", target="h", technique="nmap"))
            ev.append(Event(ts=T0 + timedelta(seconds=5), source_ip=ip, event_type="exploit_attempt",
                            target="h", technique="web.sqli", outcome=Outcome.FAILURE))
        cfg, _ = BaselineLearner().learn([], ev)
        self.assertGreater(cfg.recon_to_exploit_floor_s, 100.0)   # not poisoned to ~5s

    def test_no_data_keeps_defaults(self):
        cfg, report = BaselineLearner().learn([], None)
        self.assertEqual(cfg.human_actions_per_min, 3.0)
        self.assertTrue(any("kept default" in n for n in report.notes))


if __name__ == "__main__":
    unittest.main(verbosity=2)
