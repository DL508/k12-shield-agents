import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from atd.detection.engine import DetectionEngine  # noqa: E402

# reuse the demo's synthetic sessions
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import demo  # noqa: E402


class TestClassification(unittest.TestCase):
    def setUp(self):
        self.engine = DetectionEngine()

    def test_agentic(self):
        det = self.engine.evaluate(demo.agentic_session())[0]
        self.assertEqual(det.classification, "AGENTIC_OFFENSIVE")
        self.assertGreaterEqual(det.score, 0.55)
        self.assertGreater(det.signals["adaptivity"]["score"], 0.3)
        self.assertGreater(det.signals["velocity"]["score"], 0.5)

    def test_scanner(self):
        det = self.engine.evaluate(demo.scanner_session())[0]
        self.assertEqual(det.classification, "AUTOMATED_SCANNER")
        # scanner should NOT look adaptive
        self.assertLess(det.signals["adaptivity"]["score"], 0.33)

    def test_human(self):
        det = self.engine.evaluate(demo.human_session())[0]
        self.assertEqual(det.classification, "LIKELY_HUMAN")
        self.assertLess(det.signals["intensity"]["score"], 0.4)

    def test_allowlist(self):
        from atd.config import DetectionConfig
        cfg = DetectionConfig(allowlist_ips=["203.0.113.10"])
        eng = DetectionEngine(cfg)
        det = eng.evaluate(demo.agentic_session())[0]
        self.assertEqual(det.classification, "ALLOWLISTED")


if __name__ == "__main__":
    unittest.main(verbosity=2)
