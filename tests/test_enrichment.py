import os
import sys
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from atd.ingest.technique import TechniqueEnricher, Technique  # noqa: E402
from atd.ingest.normalize import Normalizer  # noqa: E402
from atd.detection.engine import DetectionEngine  # noqa: E402
from atd.models import Outcome  # noqa: E402

T0 = datetime(2026, 11, 28, 2, 0, 0, tzinfo=timezone.utc)


class TestExtractors(unittest.TestCase):
    def setUp(self):
        self.e = TechniqueEnricher()

    def test_modsecurity_rule_ranges(self):
        self.assertEqual(self.e.classify("modsecurity", {"rule_id": 942100}).technique, Technique.SQLI)
        self.assertEqual(self.e.classify("modsecurity", {"rule_id": 941110}).technique, Technique.XSS)
        self.assertEqual(self.e.classify("modsecurity", {"rule_id": 932150}).technique, Technique.CMD_INJECTION)

    def test_nuclei_tags(self):
        self.assertEqual(self.e.classify("nuclei", {"tags": ["cve", "log4j", "rce"]}).technique, Technique.LOG4SHELL)
        self.assertEqual(self.e.classify("nuclei", {"tags": ["sqli"]}).technique, Technique.SQLI)

    def test_web_access_payloads(self):
        c = lambda url, ua="Mozilla/5.0": self.e.classify("web_access", {"url": url, "user_agent": ua}).technique
        self.assertEqual(c("/x?q=' OR 1=1--"), Technique.SQLI)
        self.assertEqual(c("/x?q=<script>alert(1)</script>"), Technique.XSS)
        self.assertEqual(c("/x?file=../../../etc/passwd"), Technique.PATH_TRAVERSAL)
        self.assertEqual(c("/x?u=${jndi:ldap://x/a}"), Technique.LOG4SHELL)
        self.assertEqual(c("/", "Nuclei/3.1"), Technique.VULNSCAN)

    def test_attack_id_present(self):
        r = self.e.classify("modsecurity", {"rule_id": 942100})
        self.assertEqual(r.attack_id, "T1190")

    def test_unclassifiable_is_none(self):
        r = self.e.classify("web_access", {"url": "/health", "user_agent": "Mozilla/5.0"})
        self.assertIsNone(r.technique)
        self.assertIsNone(r.attack_id)


class TestNormalizer(unittest.TestCase):
    def setUp(self):
        self.n = Normalizer()

    def test_outcome_inference(self):
        e403 = self.n.normalize("web_access", {"ts": T0, "source_ip": "1.1.1.1",
                                               "target": "h", "url": "/x?q=' OR 1=1--", "status": 403})
        self.assertEqual(e403.outcome, Outcome.FAILURE)
        e200 = self.n.normalize("web_access", {"ts": T0, "source_ip": "1.1.1.1",
                                               "target": "h", "url": "/x?cmd=;id", "status": 200})
        self.assertEqual(e200.outcome, Outcome.SUCCESS)

    def test_canonicalization_no_fake_pivot(self):
        # two DIFFERENT SQLi payloads must map to the SAME technique (not a pivot)
        a = self.n.normalize("web_access", {"ts": T0, "source_ip": "1.1.1.1", "target": "h",
                                            "url": "/x?q=' OR 1=1--", "status": 403})
        b = self.n.normalize("web_access", {"ts": T0, "source_ip": "1.1.1.1", "target": "h",
                                            "url": "/x?q=1 UNION SELECT 1,2--", "status": 403})
        self.assertEqual(a.technique, b.technique)


class TestAdaptivityRecovery(unittest.TestCase):
    """The core ATD-H-003 claim: enrichment recovers a signal that silently
    reads zero on unlabeled logs."""

    def _records(self):
        def at(s):
            return (T0 + timedelta(seconds=s)).isoformat()
        ip = "203.0.113.50"
        return [
            {"ts": at(0),  "source_ip": ip, "target": "web01", "url": "/", "user_agent": "Nuclei/3.1", "status": 200},
            {"ts": at(15), "source_ip": ip, "target": "web01", "url": "/l?u=' OR 1=1--", "status": 403},
            {"ts": at(22), "source_ip": ip, "target": "web01", "url": "/s?q=<script>x</script>", "status": 403},
            {"ts": at(30), "source_ip": ip, "target": "web01", "url": "/d?f=../../etc/passwd", "status": 403},
            {"ts": at(38), "source_ip": ip, "target": "web01", "url": "/a?cmd=;id", "status": 200},
        ]

    def test_enrichment_recovers_adaptivity(self):
        enriched = Normalizer().normalize_many("web_access", self._records())
        naive = [replace(e, technique=None) for e in enriched]
        engine = DetectionEngine()

        d_naive = engine.evaluate(naive)[0]
        d_enr = engine.evaluate(enriched)[0]

        self.assertEqual(d_naive.signals["adaptivity"]["evidence"]["pivots"], 0)
        self.assertNotEqual(d_naive.classification, "AGENTIC_OFFENSIVE")

        self.assertGreaterEqual(d_enr.signals["adaptivity"]["evidence"]["pivots"], 2)
        self.assertEqual(d_enr.classification, "AGENTIC_OFFENSIVE")


if __name__ == "__main__":
    unittest.main(verbosity=2)
