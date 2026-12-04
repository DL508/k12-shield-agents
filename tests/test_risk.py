import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from atd.k12.risk import RiskScorer, format_risk  # noqa: E402
from atd.k12.report import render_k12_report  # noqa: E402

NOW = datetime(2026, 11, 24, 20, 0, tzinfo=timezone.utc)


def F(acct, sev, threat, title, age_h=1, group="staff"):
    ts = (NOW - timedelta(hours=age_h)).isoformat()
    return {"account": acct, "account_group": group, "severity": sev, "threat": threat,
            "title": title, "summary": "x", "first_seen": ts, "last_seen": ts}


class TestScoring(unittest.TestCase):
    def test_diverse_signals_beat_repeats(self):
        diverse = [F("a@d.org", "HIGH", "staff_account_takeover", "Phishing link clicked"),
                   F("a@d.org", "HIGH", "student_account_compromise", "Impossible travel"),
                   F("a@d.org", "CRITICAL", "staff_account_takeover", "Suspicious mailbox rule")]
        repeats = [F("b@d.org", "HIGH", "staff_account_takeover", "Password spray"),
                   F("b@d.org", "HIGH", "staff_account_takeover", "Password spray"),
                   F("b@d.org", "HIGH", "staff_account_takeover", "Password spray")]
        risks = {u.account: u for u in RiskScorer().score(diverse + repeats, now=NOW)}
        self.assertEqual(risks["a@d.org"].band, "CRITICAL")
        self.assertGreater(risks["a@d.org"].score, risks["b@d.org"].score)
        self.assertEqual(risks["a@d.org"].distinct_types, 3)

    def test_cross_system_counted(self):
        fs = [F("a@d.org", "HIGH", "staff_account_takeover", "Phishing link clicked"),      # email
              F("a@d.org", "HIGH", "ransomware", "EDR: command-and-control activity on pc"),  # filter/endpoint
              F("a@d.org", "MEDIUM", "staff_account_takeover", "Impossible travel")]         # identity
        u = RiskScorer().score(fs, now=NOW)[0]
        self.assertGreaterEqual(len(u.surfaces), 2)

    def test_recency_decay_rolls_down(self):
        fresh = RiskScorer().score([F("a@d.org", "CRITICAL", "ransomware", "Ransomware staging pattern", age_h=1)], now=NOW)
        old = RiskScorer().score([F("a@d.org", "CRITICAL", "ransomware", "Ransomware staging pattern", age_h=24 * 6)], now=NOW)
        self.assertGreater(fresh[0].score, old[0].score)

    def test_window_excludes_stale(self):
        self.assertEqual(RiskScorer(window_days=14).score(
            [F("a@d.org", "CRITICAL", "ransomware", "x", age_h=24 * 20)], now=NOW), [])

    def test_bands(self):
        self.assertEqual(RiskScorer().score([F("a@d.org", "LOW", "ransomware", "x")], now=NOW), [])             # 2 -> below 5, dropped
        self.assertEqual(RiskScorer().score([F("a@d.org", "MEDIUM", "ransomware", "x")], now=NOW)[0].band, "LOW")  # 8
        self.assertEqual(RiskScorer().score([F("a@d.org", "CRITICAL", "ransomware", "x")], now=NOW)[0].band, "HIGH")  # 40

    def test_recommendation_by_threat(self):
        theft = RiskScorer().score([F("r@d.org", "CRITICAL", "student_records_theft", "Bulk export of student records")], now=NOW)[0]
        self.assertIn("breach-notification", theft.recommendation)
        takeover = RiskScorer().score([F("t@d.org", "CRITICAL", "staff_account_takeover", "Suspicious mailbox rule")], now=NOW)[0]
        self.assertIn("reset the password", takeover.recommendation)

    def test_unknown_accounts_excluded(self):
        self.assertEqual(RiskScorer().score([F("multiple / unknown", "HIGH", "ransomware", "x")], now=NOW), [])

    def test_student_token_stays_hidden(self):
        risks = RiskScorer().score([F("student-abc123", "CRITICAL", "student_account_compromise", "Impossible travel", group="student"),
                                    F("student-abc123", "HIGH", "student_account_compromise", "Password spray", group="student")], now=NOW)
        self.assertEqual(risks[0].account, "student-abc123")
        self.assertEqual(risks[0].group, "student")


class TestReportIntegration(unittest.TestCase):
    def test_section_and_banner_render(self):
        fs = [F("a@d.org", "HIGH", "staff_account_takeover", "Phishing link clicked"),
              F("a@d.org", "CRITICAL", "staff_account_takeover", "Suspicious mailbox rule")]
        html = render_k12_report(fs, "Test District")
        self.assertIn("People at risk", html)
        self.assertIn("are high-risk across multiple systems", html)

    def test_format_empty(self):
        self.assertIn("No accounts", format_risk([]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
