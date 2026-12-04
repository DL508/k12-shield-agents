import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from atd.detection.focused import FocusedTargetDetector  # noqa: E402
from atd.detection.combined import CombinedDetector  # noqa: E402
from atd.detection.engine import DetectionEngine  # noqa: E402
from atd.detection.lowslow import LowAndSlowDetector  # noqa: E402
from atd.eval.scenarios import build_suite  # noqa: E402
from atd.eval.harness import Evaluator  # noqa: E402
from atd.models import Event, Outcome  # noqa: E402

T0 = datetime(2026, 11, 20, 0, 0, 0, tzinfo=timezone.utc)


def _ev(sec, et, tech, oc=Outcome.UNKNOWN, ip="6.6.6.6", tgt="crown01"):
    return Event(ts=T0 + timedelta(seconds=sec), source_ip=ip, event_type=et, target=tgt, technique=tech, outcome=oc)


def focused_breach():
    return [
        _ev(0, "port_scan", "nmap"), _ev(250, "vuln_scan", "nuclei"),
        _ev(700, "exploit_attempt", "web.sqli", Outcome.FAILURE),
        _ev(1200, "web_exploit", "web.sqli", Outcome.SUCCESS),
        _ev(1700, "privilege_escalation", None, Outcome.SUCCESS),
        _ev(2200, "data_access", None, Outcome.SUCCESS),
        _ev(2700, "exfiltration", None, Outcome.SUCCESS),
    ]


def failure_only():
    return [
        _ev(0, "port_scan", "nmap"), _ev(300, "vuln_scan", "nuclei"),
        _ev(700, "exploit_attempt", "web.sqli", Outcome.FAILURE),
        _ev(1200, "exploit_attempt", "web.xss", Outcome.FAILURE),
    ]


def benign():
    return [_ev(i * 300, "web_request", None, Outcome.SUCCESS) for i in range(10)]


class TestFocused(unittest.TestCase):
    def setUp(self):
        self.f = FocusedTargetDetector()

    def test_flags_single_host_breach(self):
        self.assertEqual(self.f.evaluate_source("6.6.6.6", focused_breach()).classification, "AGENTIC_OFFENSIVE")

    def test_breadth_detectors_miss_it(self):
        # neither the fast engine nor the low-and-slow (breadth) detector catches it
        self.assertNotEqual(DetectionEngine().evaluate_source("6.6.6.6", focused_breach()).classification, "AGENTIC_OFFENSIVE")
        self.assertNotEqual(LowAndSlowDetector().evaluate_source("6.6.6.6", focused_breach()).classification, "AGENTIC_OFFENSIVE")

    def test_failure_only_not_flagged(self):
        self.assertEqual(self.f.evaluate_source("6.6.6.6", failure_only()).classification, "BENIGN_OR_LOW")

    def test_benign_not_flagged(self):
        self.assertEqual(self.f.evaluate_source("6.6.6.6", benign()).classification, "BENIGN_OR_LOW")

    def test_combined_catches_with_rationale(self):
        d = CombinedDetector().evaluate_source("6.6.6.6", focused_breach())
        self.assertEqual(d.classification, "AGENTIC_OFFENSIVE")
        self.assertIn("focused", d.rationale)


class TestEvalFocused(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        suite = build_suite(seed=7, n_each=40)
        cls.engine = Evaluator().run(suite)
        cls.combined = Evaluator(detector_factory=lambda c: CombinedDetector(c)).run(suite)

    def test_focused_recall_recovered(self):
        self.assertEqual(self.engine.tpr_by_tag.get("focused"), 0.0)
        self.assertGreaterEqual(self.combined.tpr_by_tag.get("focused"), 0.9)

    def test_no_new_false_positives(self):
        self.assertLessEqual(self.combined.agentic_fpr, self.engine.agentic_fpr + 1e-9)
        self.assertEqual(self.combined.confusion["benign"].get("agentic", 0), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
