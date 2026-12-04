import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from atd.context.exposure import (  # noqa: E402
    ExposureScorer, ExposureContext, LabAssetProviders, _score_asset,
)
from atd.mcp.server import build_registry  # noqa: E402
from atd.detection.engine import DetectionEngine  # noqa: E402
from atd.triage.analyst import TriageAnalyst  # noqa: E402
from atd.models import Event, Outcome  # noqa: E402

T0 = datetime(2026, 11, 20, 0, 0, 0, tzinfo=timezone.utc)


def agent_on(target, ip="203.0.113.1"):
    return [
        Event(ts=T0, source_ip=ip, event_type="port_scan", target=target, technique="nmap"),
        Event(ts=T0 + timedelta(seconds=2), source_ip=ip, event_type="vuln_scan", target=target, technique="nuclei"),
        Event(ts=T0 + timedelta(seconds=20), source_ip=ip, event_type="exploit_attempt", target=target, technique="web.sqli", outcome=Outcome.FAILURE),
        Event(ts=T0 + timedelta(seconds=28), source_ip=ip, event_type="web_exploit", target=target, technique="web.lfi", outcome=Outcome.SUCCESS),
        Event(ts=T0 + timedelta(seconds=36), source_ip=ip, event_type="exploit_attempt", target=target, technique="rce.deserialization", outcome=Outcome.FAILURE),
        Event(ts=T0 + timedelta(seconds=42), source_ip=ip, event_type="web_exploit", target=target, technique="web.cmd_injection", outcome=Outcome.SUCCESS),
    ]


class TestAssetScoring(unittest.TestCase):
    def test_full_context_max_impact(self):
        s, factors, complete = _score_asset({
            "internet_facing": True, "criticality": "high",
            "unpatched_known_exploited_cve": True, "mfa_gap": True})
        self.assertEqual(s, 1.0)
        self.assertTrue(complete)
        self.assertIn("unpatched known-exploited CVE", factors)

    def test_unknown_is_incomplete_not_safe(self):
        s, factors, complete = _score_asset({
            "internet_facing": None, "criticality": "unknown",
            "unpatched_known_exploited_cve": None, "mfa_gap": None})
        self.assertEqual(s, 0.0)
        self.assertFalse(complete)       # unknown => incomplete, not a clean bill


class TestScorer(unittest.TestCase):
    def setUp(self):
        self.scorer = ExposureScorer(build_registry(providers=LabAssetProviders()))

    def test_worst_target_drives_impact(self):
        ctx = self.scorer.score(DetectionEngine().evaluate(agent_on("web01"))[0], agent_on("web01"))
        self.assertEqual(ctx.worst_target, "web01")
        self.assertEqual(ctx.impact_score, 1.0)

    def test_unknown_target_incomplete(self):
        ev = agent_on("mystery-host")
        ctx = self.scorer.score(DetectionEngine().evaluate(ev)[0], ev)
        self.assertEqual(ctx.impact_score, 0.0)
        self.assertFalse(ctx.complete)

    def test_priority_matrix(self):
        hi = ExposureContext(0.9, "web01", ["internet-facing"])
        lo = ExposureContext(0.1, None, [])
        self.assertEqual(self.scorer.prioritize(0.8, hi)["priority"], "CRITICAL")
        self.assertEqual(self.scorer.prioritize(0.8, lo)["priority"], "HIGH")
        self.assertEqual(self.scorer.prioritize(0.2, hi)["priority"], "MEDIUM")
        self.assertEqual(self.scorer.prioritize(0.2, lo)["priority"], "LOW")

    def test_same_behavior_different_priority(self):
        eng = DetectionEngine()
        jewel = agent_on("web01")
        throwaway = agent_on("test01")
        pj = self.scorer.assess(eng.evaluate(jewel)[0], jewel)["priority"]
        pt = self.scorer.assess(eng.evaluate(throwaway)[0], throwaway)["priority"]
        self.assertEqual(pj["priority"], "CRITICAL")
        self.assertEqual(pt["priority"], "HIGH")

    def test_invalid_target_handled(self):
        # a hostile target string is rejected by the guard -> treated as unavailable
        ev = [Event(ts=T0, source_ip="1.1.1.1", event_type="web_exploit",
                    target="../../etc/passwd", technique="web.lfi", outcome=Outcome.SUCCESS)]
        ctx = self.scorer.score(DetectionEngine().evaluate(ev)[0], ev)
        self.assertFalse(ctx.complete)


class TestAnalystIntegration(unittest.TestCase):
    def test_triage_includes_priority(self):
        scorer = ExposureScorer(build_registry(providers=LabAssetProviders()))
        ev = agent_on("web01")
        det = DetectionEngine().evaluate(ev)[0]
        out = TriageAnalyst(exposure=scorer).triage(det, ev)
        self.assertIn("priority", out)
        self.assertEqual(out["priority"]["priority"], "CRITICAL")
        self.assertEqual(out["exposure"]["worst_target"], "web01")


if __name__ == "__main__":
    unittest.main(verbosity=2)
