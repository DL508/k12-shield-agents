import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from atd.correlation.correlator import CrossSourceCorrelator  # noqa: E402
from atd.detection.engine import DetectionEngine  # noqa: E402
import demo  # noqa: E402


class TestCorrelation(unittest.TestCase):
    def test_distributed_campaign_detected(self):
        events = demo.distributed_agentic_campaign()

        # per-source: nobody is flagged AGENTIC_OFFENSIVE
        per_source = DetectionEngine().evaluate(events)
        self.assertTrue(all(d.classification != "AGENTIC_OFFENSIVE" for d in per_source))

        # correlated: exactly one campaign, classified AGENTIC_OFFENSIVE
        campaigns = CrossSourceCorrelator().find_campaigns(events)
        self.assertEqual(len(campaigns), 1)
        c = campaigns[0]
        self.assertEqual(len(c.members), 3)
        self.assertEqual(c.detection.classification, "AGENTIC_OFFENSIVE")
        self.assertGreaterEqual(c.detection.score, 0.55)

    def test_handoff_links_recorded(self):
        events = demo.distributed_agentic_campaign()
        c = CrossSourceCorrelator().find_campaigns(events)[0]
        all_handoffs = [h for link in c.links for h in link.get("handoffs", [])]
        self.assertTrue(all_handoffs, "expected cross-source recon->exploit handoffs")

    def test_unrelated_sources_not_merged(self):
        # three independent single-source sessions against disjoint targets
        # should NOT be merged into a campaign
        from atd.models import Event, Outcome
        from datetime import datetime, timedelta, timezone
        t0 = datetime(2026, 11, 28, 5, 0, 0, tzinfo=timezone.utc)

        def mk(ip, host, tool):
            return [Event(ts=t0, source_ip=ip, event_type="port_scan", target=host, technique=tool)]

        events = mk("10.0.0.1", "alpha", "nmap") + mk("10.0.0.2", "bravo", "nmap") + mk("10.0.0.3", "charlie", "nmap")
        campaigns = CrossSourceCorrelator().find_campaigns(events)
        self.assertEqual(campaigns, [], "disjoint targets + ubiquitous tool must not form a campaign")


if __name__ == "__main__":
    unittest.main(verbosity=2)
