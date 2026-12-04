import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from atd.collect.sources import FileDrop  # noqa: E402
from atd.k12.connectors import content_filter, to_events, to_events_stats  # noqa: E402
from atd.k12.detectors import K12Analyzer, detect_web_threats  # noqa: E402
from atd.k12.profiles import get_profile  # noqa: E402

M = ["@students."]
P = get_profile("mid_district")
T0 = datetime(2026, 11, 24, 15, 0, tzinfo=timezone.utc)


def cf(**r):
    return content_filter({"time": "2026-11-24T15:00:00Z", "device": "cart-17",
                           "user": "s.9@students.district.org", "ip": "10.1.1.9", **r}, M)


class TestConnectorSecurityOnly(unittest.TestCase):
    def test_security_categories_mapped_domain_only(self):
        e = cf(category="Malware", url="https://evil.example/drop?token=SECRET", action="blocked")[0]
        self.assertEqual((e.event_type, e.detail["category"], e.detail["url_domain"]),
                         ("web_malware_block", "malware", "evil.example"))
        self.assertNotIn("SECRET", str(e.detail))
        self.assertEqual(cf(category="Command and Control", action="blocked")[0].event_type, "web_c2_block")
        self.assertEqual(cf(category="Phishing", action="blocked")[0].event_type, "web_phish_block")

    def test_wellbeing_and_browsing_dropped(self):
        for cat in ("Self Harm", "Bullying", "Adult", "Social Media", "Games", "Search", "News"):
            self.assertEqual(cf(category=cat, action="blocked"), [], f"{cat} must not be ingested")

    def test_allowed_pages_dropped(self):
        self.assertEqual(cf(category="Malware", action="allowed"), [])

    def test_unknown_category_dropped_allowlist(self):
        self.assertEqual(cf(category="Some New Category", action="blocked"), [])


class TestDetector(unittest.TestCase):
    def _blocks(self, etype, n, cat):
        return to_events("content_filter", [{"time": (T0 + timedelta(minutes=i)).isoformat(), "device": "lib-pc3",
                                             "user": "s.9@students.district.org", "category": cat, "url": "bad.example",
                                             "action": "blocked"} for i in range(n)], M)

    def test_c2_is_critical(self):
        fs = detect_web_threats(self._blocks("web_c2_block", 3, "Botnet"), P)
        self.assertEqual((fs[0].severity, fs[0].threat), ("CRITICAL", "ransomware"))

    def test_malware_is_high_above_threshold(self):
        self.assertEqual(detect_web_threats(self._blocks("web_malware_block", 3, "Malware"), P), [])   # below 6
        fs = detect_web_threats(self._blocks("web_malware_block", 7, "Malware"), P)
        self.assertEqual(fs[0].severity, "HIGH")

    def test_student_pseudonymized_in_report(self):
        ev = self._blocks("web_c2_block", 3, "Botnet")
        out = K12Analyzer(P, b"k" * 32).to_dicts([f for f in K12Analyzer(P, b"k" * 32).analyze(ev)])
        self.assertTrue(any(d["account"].startswith("student-") for d in out))
        self.assertNotIn("s.9@students", str(out))


class TestFileDropMinimization(unittest.TestCase):
    def test_non_security_rows_never_stored(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "securly_1.csv"), "w") as fh:
            fh.write("Timestamp,User,Device,IP,Category,URL,Action\n"
                     "2026-11-24T15:00:00Z,s.9@students.d.org,pc3,10.1.1.9,Botnet,http://bad.example/c2?id=x,blocked\n"
                     "2026-11-24T15:01:00Z,s.9@students.d.org,pc3,10.1.1.9,Self Harm,http://help.example/page,blocked\n")
        feeds = {"securly": {"pattern": "securly_*.csv", "connector": "content_filter", "defaults": {"vendor": "securly"},
                             "columns": {"time": "Timestamp", "user": "User", "device": "Device", "ip": "IP",
                                         "category": "Category", "url": "URL", "action": "Action"}}}
        rows = [r for _, r in FileDrop(d, feeds).read().get("content_filter", [])]
        self.assertEqual(len(rows), 1)                       # self-harm row never written
        self.assertEqual(rows[0]["url"], "bad.example")       # domain only


class TestRobustness(unittest.TestCase):
    """Regression for the batch-abort bug: a malformed record must be skipped, not
    crash the whole normalization (which would mean no report for the school)."""

    def test_malformed_records_skipped_good_survive(self):
        to_events_stats.clear()
        bad = {
            "entra_signin": [{}, {"userPrincipalName": "a@d.org"},        # missing timestamp
                             {"createdDateTime": "2026-11-24T15:00:00Z", "userPrincipalName": "ok@d.org",
                              "status": {"errorCode": 0}, "ipAddress": "1.1.1.1"}],
            "windows_security": [{"EventID": "notanumber"}, {},
                                 {"EventID": 4625, "TimeCreated": "2026-11-24T15:00:00Z", "TargetUserName": "u"}],
            "google_reports": [{}, {"actor": {}}],
            "sis_audit": [{"time": None, "user": "x", "action": "export", "record_count": "oops"}],
        }
        total = sum(len(to_events(k, v, M)) for k, v in bad.items())
        self.assertGreaterEqual(total, 2)                     # the two valid records survive
        # good entra record still normalizes
        self.assertEqual(to_events("entra_signin", [{"createdDateTime": "2026-11-24T15:00:00Z",
                                                     "userPrincipalName": "t@d.org", "status": {"errorCode": 0},
                                                     "ipAddress": "1.1.1.1"}], M)[0].event_type, "signin_success")


if __name__ == "__main__":
    unittest.main(verbosity=2)
