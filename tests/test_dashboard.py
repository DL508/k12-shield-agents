import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from atd.dashboard.build import render_dashboard  # noqa: E402
import dashboard as dash  # noqa: E402


class TestDashboard(unittest.TestCase):
    def test_sample_pipeline_produces_incidents(self):
        incs = dash.build_incidents(dash.sample_events())
        self.assertGreaterEqual(len(incs), 3)
        priorities = {i["priority"]["priority"] for i in incs}
        self.assertIn("CRITICAL", priorities)
        self.assertTrue(any(i["kind"] == "campaign" for i in incs))

    def test_renders_valid_html(self):
        incs = dash.build_incidents(dash.sample_events())
        html = render_dashboard(incs)
        self.assertTrue(html.lstrip().startswith("<!doctype html>"))
        self.assertIn("Incident Dashboard", html)
        self.assertIn("CRITICAL", html)

    def test_empty_incidents_renders(self):
        html = render_dashboard([])
        self.assertIn("No active incidents", html)

    def test_dynamic_text_is_escaped(self):
        # a malicious rationale (from attacker-controlled logs) must not inject HTML
        evil = [{
            "incident_id": "1.2.3.4", "kind": "source", "classification": "AGENTIC_OFFENSIVE",
            "confidence": "high", "score": 0.9, "signals": {}, "members": ["1.2.3.4"],
            "rationale": "<script>alert('xss')</script>", "state": "new",
            "first_seen": "t", "last_seen": "t", "alert_count": 1, "method": "fast engine",
            "priority": {"priority": "HIGH", "impact_factors": []},
        }]
        html = render_dashboard(evil)
        self.assertNotIn("<script>alert('xss')</script>", html)
        self.assertIn("&lt;script&gt;", html)


if __name__ == "__main__":
    unittest.main(verbosity=2)
