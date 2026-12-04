import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from atd.alerts.channels import GoogleChatChannel, NtfyChannel  # noqa: E402
from atd.alerts.notifier import AlertNotifier  # noqa: E402
from atd.collect.cli import doctor, run_once  # noqa: E402
from atd.collect.core import Response, load_config  # noqa: E402
from atd.k12.connectors import sso_access  # noqa: E402
from atd.k12.detectors import detect_identity, detect_sso  # noqa: E402
from atd.k12.pipeline import build_findings, load_dir  # noqa: E402
from atd.k12.profiles import get_profile  # noqa: E402

M = ["@students."]
P = get_profile("mid_district")
KIT = os.path.join(os.path.dirname(__file__), "..", "kit", "collect.example.toml")


def rec(**r):
    r.setdefault("time", "2026-11-24T15:00:00Z")          # 10:00 local, a Tuesday
    r.setdefault("provider", "clever")
    return sso_access(r, M)


class TestConnector(unittest.TestCase):
    def test_clever_and_classlink_vocabulary(self):
        self.assertEqual(rec(event="Login_success", user_id="1")[0].event_type, "signin_success")
        self.assertEqual(rec(event="Login_failure", user_id="1")[0].event_type, "signin_failure")
        self.assertEqual(rec(event="Login_success", method="Impersonation", user_id="1")[0].event_type, "sso_impersonation")
        self.assertEqual(rec(event="Failed", email="a@d.org", provider="classlink")[0].event_type, "signin_failure")
        self.assertEqual(rec(event="Controlled Access", provider="classlink")[0].event_type, "sso_vendor_access")
        self.assertEqual(rec(event="Password Reset", email="a@d.org")[0].event_type, "sso_password_reset")
        self.assertEqual(rec(event="App launched", user_id="1"), [])                 # not a security event

    def test_identity_and_group(self):
        e = rec(event="Login_success", user_id="77", user_type="Student")[0]
        self.assertEqual((e.actor, e.detail["group"]), ("clever:77", "student"))
        e = rec(event="Login_success", user_id="77", email="T.Lee@District.org", user_type="Teacher")[0]
        self.assertEqual((e.actor, e.detail["group"]), ("t.lee@district.org", "staff"))   # email links to M365/Google


def imp(hour_utc, target_type="Student", admin="1", n=1, day=24):
    out = []
    for i in range(n):
        out += rec(time=(datetime(2026, 11, day, hour_utc, tzinfo=timezone.utc) + timedelta(minutes=i)).isoformat(),
                   event="Login_success", method="Impersonation", user_id=admin, user_type="Staff",
                   target_user=f"u{i}", target_type=target_type)
    return out


class TestDetectors(unittest.TestCase):
    def test_routine_support_impersonation_is_quiet(self):
        self.assertEqual(detect_sso(imp(15), P, set()), [])

    def test_staff_target_is_high(self):
        self.assertEqual(detect_sso(imp(15, "Teacher"), P, set())[0].severity, "HIGH")

    def test_bulk_and_after_hours(self):
        self.assertEqual(detect_sso(imp(15, n=10), P, set())[0].severity, "MEDIUM")          # bulk, in hours
        self.assertEqual(detect_sso(imp(4, n=10), P, set())[0].severity, "HIGH")             # bulk at 23:00 local

    def test_compromised_admin_is_critical(self):
        self.assertEqual(detect_sso(imp(15), P, {"clever:1"})[0].severity, "CRITICAL")

    def test_vendor_access(self):
        day = detect_sso(rec(event="Controlled Access", provider="classlink"), P, set())[0]
        night = detect_sso(rec(event="Controlled Access", provider="classlink", time="2026-11-25T06:15:00Z"), P, set())[0]
        self.assertEqual((day.severity, night.severity), ("LOW", "MEDIUM"))

    def test_portal_spray_feeds_identity_detector(self):
        evs = []
        for i in range(12):
            evs += rec(time=f"2026-11-24T19:00:{i:02d}Z", event="Login_failure", user_id=f"s{i}",
                       user_type="Student", ip="45.67.89.10")
        fs, _ = detect_identity(evs, P)
        self.assertEqual((fs[0].title, fs[0].threat), ("Password spray", "student_account_compromise"))


class TestExportFlow(unittest.TestCase):
    def test_clever_csv_through_file_drop(self):
        tmp = tempfile.mkdtemp()
        cfg = load_config(KIT)
        cfg["general"].update(data_dir=os.path.join(tmp, "d"), state_dir=os.path.join(tmp, "s"))
        cfg["filedrop"].update(enabled=True, inbox=os.path.join(tmp, "inbox"))
        os.makedirs(cfg["filedrop"]["inbox"])
        row = "2026-11-25T03:4{m}:00Z,stl-01,Staff,Impersonation,Login_success,73.4.4.4,teacher-{m},Teacher\n"
        header = "Timestamp,Clever ID,User Type,Authentication Method,Event,IP Address,Impersonated User,Impersonated User Type\n"
        for name in ("clever_week1.csv", "clever_week1_again.csv"):          # overlapping weekly exports
            with open(os.path.join(cfg["filedrop"]["inbox"], name), "w") as fh:
                fh.write(header + row.format(m=0) + row.format(m=1))
        summary = run_once(cfg)
        self.assertEqual(summary["filedrop"], 2)                             # duplicates dropped
        _, fs = build_findings("mid_district", load_dir(cfg["general"]["data_dir"]), b"k" * 32)
        self.assertTrue(any(f["title"] == "Unusual account impersonation" for f in fs))

    def test_doctor_warns_without_sso_feed(self):
        cfg = load_config(None)
        cfg["filedrop"].update(enabled=True, feeds={"sis": {"connector": "sis_audit", "pattern": "sis_*"}})
        self.assertTrue(any(l == "WARN" and "Clever/ClassLink" in m for l, m in doctor(cfg, "x")))


class Rec:
    def __init__(self):
        self.posts = []

    def __call__(self, m, u, d, h):
        self.posts.append(u)
        return Response(200, {}, {})


class TestStaleFindingsDoNotPage(unittest.TestCase):
    def setUp(self):
        self._old = {k: os.environ.get(k) for k in ("ATD_GCHAT_WEBHOOK", "ATD_NTFY_TOPIC")}
        os.environ.update(ATD_GCHAT_WEBHOOK="https://chat.example", ATD_NTFY_TOPIC="t")

    def tearDown(self):
        for k, v in self._old.items():
            os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)

    def test_old_finding_goes_to_team_not_phone(self):
        team, phone = Rec(), Rec()
        n = AlertNotifier(P, {"team_channels": ["team"], "oncall_channels": ["phone"], "stale_hours": 12},
                          tempfile.mkdtemp(), {"team": GoogleChatChannel("team", "ATD_GCHAT_WEBHOOK", http=team),
                                               "phone": NtfyChannel("phone", "https://ntfy.sh", "ATD_NTFY_TOPIC", http=phone)})
        night = datetime(2026, 11, 28, 7, 0, tzinfo=timezone.utc)            # Sat 02:00 local
        base = {"severity": "CRITICAL", "threat": "staff_account_takeover", "summary": "x", "account": "a",
                "actions": [], "source_ips": []}
        old = dict(base, title="Old", first_seen="2026-11-24T10:00:00+00:00", last_seen="2026-11-24T10:00:00+00:00")
        fresh = dict(base, title="Fresh", first_seen="2026-11-28T06:50:00+00:00", last_seen="2026-11-28T06:50:00+00:00")
        r1 = n.process([old], night)
        self.assertEqual((len(team.posts), len(phone.posts), r1.paged), (1, 0, False))
        r2 = n.process([fresh], night)
        self.assertEqual((len(phone.posts), r2.paged), (1, True))


if __name__ == "__main__":
    unittest.main(verbosity=2)
