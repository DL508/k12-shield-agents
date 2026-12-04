import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from atd.collect.core import Response, load_config  # noqa: E402
from atd.collect.sources import KnowBe4Phishing, SourceError  # noqa: E402
from atd.k12.connectors import phishing_sim, to_events  # noqa: E402
from atd.k12.detectors import K12Analyzer  # noqa: E402
from atd.k12.risk import RiskScorer  # noqa: E402
from atd.k12.profiles import get_profile  # noqa: E402

M = ["@students."]
P = get_profile("mid_district")
NOW = datetime(2026, 11, 24, 20, 0, tzinfo=timezone.utc)


class TestConnector(unittest.TestCase):
    def test_knowbe4_shapes(self):
        clicked = phishing_sim({"user": {"email": "a@d.org"}, "clicked_at": "2026-11-20T10:00:00Z"}, M)
        self.assertEqual(clicked[0].event_type, "sim_clicked")
        entered = phishing_sim({"user": {"email": "a@d.org"}, "clicked_at": "2026-11-20T10:00:00Z",
                                "data_entered_at": "2026-11-20T10:01:00Z"}, M)
        self.assertEqual([e.event_type for e in entered], ["sim_data_entered"])   # data-entered wins
        both = phishing_sim({"user": {"email": "a@d.org"}, "clicked_at": "2026-11-20T10:00:00Z",
                             "reported_at": "2026-11-20T10:05:00Z"}, M)
        self.assertEqual(sorted(e.event_type for e in both), ["sim_clicked", "sim_reported"])

    def test_export_shape(self):
        e = phishing_sim({"email": "a@d.org", "event": "reported", "time": "2026-11-20T10:00:00Z"}, M)
        self.assertEqual(e[0].event_type, "sim_reported")

    def test_opened_only_is_noise(self):
        self.assertEqual(phishing_sim({"user": {"email": "a@d.org"}, "opened_at": "2026-11-20T10:00:00Z"}, M), [])


def sim_events(recs):
    return to_events("phishing_sim", recs, M)


class TestTrainingSummary(unittest.TestCase):
    def _summary(self, recs):
        return K12Analyzer(P, b"k" * 32).training(sim_events(recs), now=NOW)

    def test_recommendations_and_reporters(self):
        s = self._summary([{"user": {"email": "t5@d.org"}, "clicked_at": (NOW - timedelta(days=2)).isoformat()},
                           {"user": {"email": "t5@d.org"}, "data_entered_at": (NOW - timedelta(days=1)).isoformat()},
                           {"user": {"email": "rep@d.org"}, "reported_at": (NOW - timedelta(days=1)).isoformat()}])
        self.assertEqual(s["recommendations"][0]["account"], "t5@d.org")
        self.assertEqual(s["reporters"][0]["account"], "rep@d.org")
        self.assertGreater(s["adjustments"]["t5@d.org"], 0)        # failures raise
        self.assertLess(s["adjustments"]["rep@d.org"], 0)          # reporting lowers

    def test_window_excludes_old(self):
        s = self._summary([{"user": {"email": "t@d.org"}, "clicked_at": (NOW - timedelta(days=200)).isoformat()}])
        self.assertEqual((s["recommendations"], s["adjustments"]), ([], {}))

    def test_student_pseudonymized(self):
        s = self._summary([{"user": {"email": "s.1@students.d.org"}, "data_entered_at": (NOW - timedelta(days=1)).isoformat()}])
        acct = s["recommendations"][0]["account"]
        self.assertTrue(acct.startswith("student-"))
        self.assertNotIn("s.1@students", str(s))


class TestRiskIntegration(unittest.TestCase):
    def F(self, acct, sev, title, age=1):
        ts = (NOW - timedelta(hours=age)).isoformat()
        return {"account": acct, "account_group": "staff", "severity": sev, "threat": "staff_account_takeover",
                "title": title, "summary": "x", "first_seen": ts, "last_seen": ts}

    def test_failure_raises_reporter_credit_bounded_by_safeguard(self):
        findings = [self.F("t5@d.org", "MEDIUM", "Impossible travel"),
                    self.F("rep@d.org", "CRITICAL", "Suspicious mailbox rule")]
        adj = {"t5@d.org": 9, "rep@d.org": -9}
        by = {u.account: u for u in RiskScorer().score(findings, now=NOW, adjustments=adj)}
        self.assertGreater(by["t5@d.org"].score, 8)                # MEDIUM base (8) + bump
        self.assertGreaterEqual(by["rep@d.org"].score, 40)         # real CRITICAL stays HIGH+ despite credit
        self.assertIn("phishing-simulation", by["t5@d.org"].recommendation)


class TestKnowBe4Puller(unittest.TestCase):
    def test_pulls_tests_then_recipients(self):
        def http(method, url, data, headers):
            self.assertTrue(headers["Authorization"].startswith("Bearer "))
            if "security_tests?page=1" in url:
                return Response(200, [{"pst_id": 41, "started_at": "2026-11-20T00:00:00Z"}], {})
            if "security_tests?page" in url:
                return Response(200, [], {})
            if "/41/recipients?page=1" in url:
                return Response(200, [{"recipient_id": 1, "user": {"email": "t@d.org"},
                                       "clicked_at": "2026-11-20T10:00:00Z"}], {})
            return Response(200, [], {})
        items = list(KnowBe4Phishing("https://us.api.knowbe4.com", "tok", http).pull(
            NOW - timedelta(days=30), NOW))
        self.assertEqual(items[0][1]["user"]["email"], "t@d.org")
        self.assertEqual(to_events("phishing_sim", [items[0][1]], M)[0].event_type, "sim_clicked")

    def test_bad_token(self):
        with self.assertRaises(SourceError):
            list(KnowBe4Phishing("https://us.api.knowbe4.com", "x",
                                 lambda *a: Response(401, {}, {})).pull(NOW - timedelta(days=1), NOW))


class TestReportSection(unittest.TestCase):
    def test_section_renders(self):
        from atd.k12.report import render_k12_report
        a = K12Analyzer(P, b"k" * 32)
        a.analyze(sim_events([{"user": {"email": "t5@d.org"}, "clicked_at": (NOW - timedelta(days=1)).isoformat()},
                              {"user": {"email": "t5@d.org"}, "data_entered_at": (NOW - timedelta(days=1)).isoformat()}]))
        html = render_k12_report([], "D", training=a.training(now=NOW))
        self.assertIn("Phishing training", html)
        self.assertIn("refresher", html)


if __name__ == "__main__":
    unittest.main(verbosity=2)
