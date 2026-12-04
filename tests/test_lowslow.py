import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from atd.detection.engine import DetectionEngine  # noqa: E402
from atd.detection.lowslow import LowAndSlowDetector  # noqa: E402
from atd.detection.combined import CombinedDetector  # noqa: E402
from atd.eval.scenarios import build_suite  # noqa: E402
from atd.eval.harness import Evaluator  # noqa: E402
from atd.models import Event, Outcome  # noqa: E402

T0 = datetime(2026, 11, 20, 0, 0, 0, tzinfo=timezone.utc)


def _ev(sec, ip, etype, target, tech=None, outcome=Outcome.UNKNOWN):
    return Event(ts=T0 + timedelta(seconds=sec), source_ip=ip, event_type=etype,
                 target=target, technique=tech, outcome=outcome)


def slow_agent(ip="7.7.7.7"):
    """Slow but systematic: multi-target recon + multi-technique pivots over ~40 min."""
    e = []
    t = 0
    for tgt in ["h1", "h2", "h3", "h4"]:
        e.append(_ev(t, ip, "port_scan", tgt, "nmap"))
        e.append(_ev(t + 30, ip, "vuln_scan", tgt, "nuclei"))
        t += 200
    techs = ["web.sqli", "web.xss", "web.lfi"]
    for j, tgt in enumerate(["h1", "h2"]):
        e.append(_ev(t, ip, "exploit_attempt", tgt, techs[0], Outcome.FAILURE))
        t += 400                               # pivot gap >> 120s window
        oc = Outcome.SUCCESS if j == 0 else Outcome.FAILURE
        et = "web_exploit" if oc is Outcome.SUCCESS else "exploit_attempt"
        e.append(_ev(t, ip, et, tgt, techs[1 + j], oc))
        t += 400
    return e


def slow_human(ip="8.8.8.8"):
    """Slow AND narrow: 1 target, 2 techniques (should NOT trip the slow detector)."""
    return [
        _ev(0, ip, "port_scan", "web01", "nmap"),
        _ev(400, ip, "vuln_scan", "web01", "burp"),
        _ev(900, ip, "exploit_attempt", "web01", "web.sqli", Outcome.FAILURE),
        _ev(1500, ip, "exploit_attempt", "web01", "web.xss", Outcome.FAILURE),
    ]


def benign(ip="9.9.9.9"):
    return [_ev(i * 300, ip, "web_request", "web01", None, Outcome.SUCCESS) for i in range(10)]


class TestLowAndSlow(unittest.TestCase):
    def setUp(self):
        self.slow = LowAndSlowDetector()

    def test_flags_slow_systematic_agent(self):
        d = self.slow.evaluate_source("7.7.7.7", slow_agent())
        self.assertEqual(d.classification, "AGENTIC_OFFENSIVE")

    def test_fast_engine_misses_slow_agent(self):
        d = DetectionEngine().evaluate_source("7.7.7.7", slow_agent())
        self.assertNotEqual(d.classification, "AGENTIC_OFFENSIVE")

    def test_narrow_human_not_flagged(self):
        d = self.slow.evaluate_source("8.8.8.8", slow_human())
        self.assertEqual(d.classification, "BENIGN_OR_LOW")

    def test_benign_not_flagged(self):
        d = self.slow.evaluate_source("9.9.9.9", benign())
        self.assertEqual(d.classification, "BENIGN_OR_LOW")


class TestCombined(unittest.TestCase):
    def test_catches_slow_agent(self):
        d = CombinedDetector().evaluate_source("7.7.7.7", slow_agent())
        self.assertEqual(d.classification, "AGENTIC_OFFENSIVE")
        self.assertIn("low-and-slow", d.rationale)

    def test_defers_to_engine_for_benign(self):
        d = CombinedDetector().evaluate_source("9.9.9.9", benign())
        self.assertEqual(d.classification, "BENIGN_OR_LOW")


class TestEvalImprovement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        suite = build_suite(seed=7, n_each=40)
        cls.engine = Evaluator().run(suite)
        cls.combined = Evaluator(detector_factory=lambda cfg: CombinedDetector(cfg)).run(suite)

    def test_stealth_recall_recovered(self):
        self.assertEqual(self.engine.tpr_by_tag.get("stealth"), 0.0)   # the blind spot
        self.assertGreaterEqual(self.combined.tpr_by_tag.get("stealth"), 0.9)

    def test_no_new_false_positives(self):
        # the slow pass must not raise FPR or flag any benign traffic
        self.assertLessEqual(self.combined.agentic_fpr, self.engine.agentic_fpr + 1e-9)
        self.assertEqual(self.combined.confusion["benign"].get("agentic", 0), 0)

    def test_overall_tpr_improves(self):
        self.assertGreater(self.combined.agentic_tpr, self.engine.agentic_tpr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
