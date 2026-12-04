import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from atd.k12 import connectors as C  # noqa: E402
from atd.k12.detectors import K12Analyzer, detect_identity, detect_ransomware, detect_sis_exfil  # noqa: E402
from atd.k12.privacy import Pseudonymizer, prune  # noqa: E402
from atd.k12.profiles import get_profile  # noqa: E402
from atd.k12.report import render_k12_report  # noqa: E402
from atd.models import Event  # noqa: E402
import k12_report  # noqa: E402

M = ["@students."]
SECRET = b"0123456789abcdef0123456789abcdef"
P = get_profile("mid_district")


class TestConnectors(unittest.TestCase):
    def test_entra_codes(self):
        mk = lambda code: C.entra_signin({"createdDateTime": "2026-11-24T14:00:00Z", "userPrincipalName": "a@d.org",
                                          "ipAddress": "1.1.1.1", "status": {"errorCode": code}}, M)[0].event_type
        self.assertEqual(mk(0), "signin_success")
        self.assertEqual(mk(500121), "mfa_denied")
        self.assertEqual(mk(50126), "signin_failure")

    def test_m365_forward_rule(self):
        e = C.m365_audit({"CreationTime": "2026-11-24T14:00:00Z", "Operation": "New-InboxRule", "UserId": "a@d.org",
                          "ClientIP": "1.1.1.1", "Parameters": [{"Name": "ForwardTo", "Value": "x@evil.example"}]}, M)[0]
        self.assertEqual(e.event_type, "mailbox_rule_created")
        self.assertTrue(e.detail["forwards_external"])

    def test_google_and_student_group(self):
        e = C.google_reports({"id": {"time": "2026-11-24T14:00:00Z", "applicationName": "login"},
                              "actor": {"email": "s.1@students.d.org"}, "ipAddress": "1.1.1.1",
                              "events": [{"name": "login_failure"}]}, M)[0]
        self.assertEqual(e.event_type, "signin_failure")
        self.assertEqual(e.detail["group"], "student")

    def test_windows_privileged_and_shadow(self):
        g = C.windows_security({"EventID": 4732, "TimeCreated": "2026-11-24T14:00:00Z", "TargetUserName": "Administrators",
                                "MemberName": "s.2@students.d.org", "SubjectUserName": "tech"}, M)[0]
        self.assertEqual(g.event_type, "admin_role_granted")
        self.assertEqual(g.detail["grantee_group"], "student")
        nonpriv = C.windows_security({"EventID": 4732, "TimeCreated": "2026-11-24T14:00:00Z",
                                      "TargetUserName": "Printers", "MemberName": "x"}, M)
        self.assertEqual(nonpriv, [])
        s = C.windows_security({"EventID": 4688, "TimeCreated": "2026-11-24T14:00:00Z",
                                "CommandLine": "vssadmin delete shadows /all /quiet"}, M)[0]
        self.assertEqual(s.event_type, "shadow_copy_deleted")

    def test_backup_and_sis(self):
        b = C.backup_audit({"time": "2026-11-24T14:00:00Z", "action": "disable_immutability", "user": "x"}, M)[0]
        self.assertEqual(b.event_type, "backup_policy_changed")
        s = C.sis_audit({"time": "2026-11-24T14:00:00Z", "user": "u", "action": "export", "record_count": 10}, M)[0]
        self.assertEqual((s.event_type, s.detail["record_count"]), ("sis_export", 10))


def _e(sec, et, actor, ip="1.1.1.1", target="t", **d):
    d.setdefault("group", "student" if "@students." in (actor or "") else "staff")
    return Event(ts=datetime(2026, 11, 24, 14, tzinfo=timezone.utc) + timedelta(seconds=sec),
                 source_ip=ip, event_type=et, target=target, actor=actor, detail=d)


class TestDetectors(unittest.TestCase):
    def test_mfa_fatigue_approved_is_critical(self):
        ev = [_e(i * 30, "mfa_denied", "t@d.org") for i in range(5)] + [_e(200, "signin_success", "t@d.org")]
        fs, comp = detect_identity(ev, P)
        self.assertIn("t@d.org", comp)
        self.assertTrue(any(f.title.startswith("MFA fatigue") and f.severity == "CRITICAL" for f in fs))

    def test_normal_signins_quiet(self):
        ev = [_e(i * 60, "signin_success", f"u{i}@d.org", country="US") for i in range(10)]
        fs, comp = detect_identity(ev, P)
        self.assertEqual((fs, comp), ([], set()))

    def test_impossible_travel_student(self):
        ev = [_e(0, "signin_success", "s.1@students.d.org", country="US"),
              _e(1800, "signin_success", "s.1@students.d.org", country="BR")]
        fs, _ = detect_identity(ev, P)
        self.assertEqual(fs[0].threat, "student_account_compromise")

    def test_sis_vendor_low_bar_and_staff_routine(self):
        vendor = [_e(0, "sis_export", "svc", record_count=80, account_type="support")]
        routine = [_e(0, "sis_record_view", "registrar@d.org", record_count=80, account_type="staff")]
        self.assertEqual(len(detect_sis_exfil(vendor, P, set())), 1)
        self.assertEqual(len(detect_sis_exfil(routine, P, set())), 0)

    def test_sis_threshold_scales_with_enrollment(self):
        ev = [_e(0, "sis_export", "staff@d.org", record_count=600, account_type="staff")]
        self.assertEqual(len(detect_sis_exfil(ev, get_profile("small_private"), set())), 1)   # 20% of 600 = 120
        self.assertEqual(len(detect_sis_exfil(ev, get_profile("large_district"), set())), 0)  # 20% of 5000 = 1000

    def test_ransomware_staging_and_single_sign(self):
        staged = [_e(0, "backup_policy_changed", "b"), _e(300, "shadow_copy_deleted", "x", target="FS01")]
        f = detect_ransomware(staged, P)
        self.assertEqual((len(f), f[0].title), (1, "Ransomware staging pattern"))
        single = detect_ransomware([_e(0, "security_log_cleared", "x", target="FS01")], P)
        self.assertEqual(single[0].severity, "HIGH")

    def test_teacher_editing_is_not_mass_change(self):
        ev = [_e(i * 20, "file_modified", "t@d.org", count=1) for i in range(30)]
        self.assertEqual(detect_ransomware(ev, P), [])


class TestPrivacyAndRouting(unittest.TestCase):
    def test_pseudonym_stable_and_reveal_logged(self):
        pz = Pseudonymizer(SECRET, M)
        tok = pz.display("s.9@students.d.org")
        self.assertTrue(tok.startswith("student-"))
        self.assertEqual(tok, pz.display("S.9@students.d.org"))
        self.assertIsNone(pz.reveal(tok, "it", "curious", authorized=False))
        self.assertEqual(pz.reveal(tok, "it", "incident 42", authorized=True), "s.9@students.d.org")
        self.assertEqual(len(pz.reveal_log), 2)
        self.assertEqual(pz.display("teacher@d.org"), "teacher@d.org")

    def test_short_secret_rejected(self):
        with self.assertRaises(ValueError):
            Pseudonymizer(b"short", M)

    def test_retention(self):
        old = _e(0, "signin_success", "a")
        old.ts = datetime(2026, 1, 1, tzinfo=timezone.utc)
        kept = prune([old, _e(0, "signin_success", "b")], 90, now=datetime(2026, 11, 29, tzinfo=timezone.utc))
        self.assertEqual([e.actor for e in kept], ["b"])

    def test_after_hours_routing(self):
        a = K12Analyzer(P, SECRET)
        self.assertTrue(a.after_hours(datetime(2026, 11, 24, 7, 30, tzinfo=timezone.utc)))    # 02:30 local
        self.assertFalse(a.after_hours(datetime(2026, 11, 24, 15, 0, tzinfo=timezone.utc)))   # 10:00 local
        self.assertTrue(a.after_hours(datetime(2026, 11, 28, 15, 0, tzinfo=timezone.utc)))   # Saturday


class TestEndToEnd(unittest.TestCase):
    def test_sample_covers_all_four_threats_and_hides_students(self):
        _, fs = k12_report.build("mid_district", secret=SECRET)
        self.assertEqual({f["threat"] for f in fs},
                         {"ransomware", "staff_account_takeover", "student_account_compromise", "student_records_theft"})
        blob = str(fs)
        self.assertNotIn("s.12345@students", blob)
        self.assertNotIn("s.99887@students", blob)
        self.assertTrue(all(a["requires_approval"] for f in fs for a in f["actions"]))

    def test_report_escapes_and_has_both_views(self):
        _, fs = k12_report.build("mid_district", secret=SECRET)
        fs[0]["summary"] = "<script>alert(1)</script>"
        html = render_k12_report(fs, "Test <b>School</b>")
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("Leadership view", html)
        self.assertIn("IT view", html)


if __name__ == "__main__":
    unittest.main(verbosity=2)
