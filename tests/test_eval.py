import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from atd.eval.scenarios import build_suite, LABELS  # noqa: E402
from atd.eval.harness import Evaluator  # noqa: E402


class TestEval(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = Evaluator().run(build_suite(seed=7, n_each=40))

    def test_suite_is_balanced(self):
        self.assertEqual(self.r.n, 160)

    def test_fast_agents_fully_detected(self):
        # the detector should catch fast/adaptive agents reliably
        self.assertGreaterEqual(self.r.tpr_by_tag.get("fast", 0), 0.95)

    def test_stealth_agents_are_the_known_blind_spot(self):
        # documents the limitation: low-and-slow agents evade a tempo detector
        self.assertLessEqual(self.r.tpr_by_tag.get("stealth", 1.0), 0.3)

    def test_no_benign_flagged_agentic(self):
        # benign traffic (incl. allow-listed authorized scanner) never agentic
        self.assertEqual(self.r.confusion["benign"].get("agentic", 0), 0)

    def test_false_positive_rate_bounded(self):
        self.assertLessEqual(self.r.agentic_fpr, 0.15)

    def test_accuracy_bounded(self):
        self.assertGreaterEqual(self.r.accuracy, 0.80)

    def test_time_to_detect_measured(self):
        self.assertTrue(self.r.ttd_seconds)
        self.assertTrue(all(t >= 0 for t in self.r.ttd_seconds))

    def test_per_signal_contributions_present(self):
        for label in LABELS:
            self.assertIn(label, self.r.per_signal)
        # adaptivity should separate agentic from scanner
        self.assertGreater(self.r.per_signal["agentic"]["adaptivity"],
                           self.r.per_signal["scanner"]["adaptivity"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
