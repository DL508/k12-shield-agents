import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from atd.collect.core import Response, load_config  # noqa: E402
from atd.collect.sources import DefenderEndpoint  # noqa: E402
from atd.k12.connectors import edr_alert, to_events  # noqa: E402
from atd.k12.detectors import K12Analyzer, detect_edr  # noqa: E402
from atd.k12.identity import IdentityMap  # noqa: E402
from atd.k12.pipeline import identity_from_config  # noqa: E402
from atd.k12.profiles import get_profile  # noqa: E402

M = ["@students."]
P = get_profile("mid_district")
T0 = datetime(2026, 11, 25, 8, 0, tzinfo=timezone.utc)


# ---------------- EDR ----------------

def edr(**r):
    return edr_alert({"time": "2026-11-25T08:00:00Z", "device": "lab-07", "user": "teacher7@district.org", **r}, M)


class TestEdrConnector(unittest.TestCase):
    def test_vendor_vocabularies(self):
        self.assertEqual(edr(category="Ransomware", severity="high", status="active")[0].event_type, "edr_ransomware")
        self.assertEqual(edr(tactic="Credential Access", severity="5")[0].event_type, "edr_credential_theft")
        self.assertEqual(edr(tactic="Lateral Movement", severity="4")[0].event_type, "edr_lateral")
        self.assertEqual(edr(title="Malware Quarantined", severity="medium", status="quarantined")[0].detail["remediated"], True)
        self.assertEqual(edr(title="Botnet beacon", severity="high")[0].event_type, "edr_c2")

    def test_low_severity_noise_dropped(self):
        self.assertEqual(edr(title="Informational event", severity="low"), [])

    def test_high_severity_unclassified_kept_generic(self):
        self.assertEqual(edr(title="Unusual logon pattern", severity="high")[0].event_type, "edr_alert")

    def test_no_file_contents_stored(self):
        e = edr(category="Malware", severity="high", title="Trojan:Win32/X", filepath="C:\\Users\\student\\secret.docx")[0]
        self.assertNotIn("secret.docx", str(e.detail))


class TestEdrDetector(unittest.TestCase):
    def _mk(self, recs):
        return to_events("edr_alert", recs, M)

    def test_ransomware_and_credential_theft_on_one_device(self):
        ev = self._mk([{"time": T0.isoformat(), "device": "lab-07", "user": "teacher7@district.org",
                        "category": "Ransomware", "severity": "high", "status": "active"},
                       {"time": T0.isoformat(), "device": "lab-07", "user": "teacher7@district.org",
                        "tactic": "Credential Access", "severity": "5"}])
        fs = detect_edr(ev, P, set())
        titles = {(f.threat, f.severity) for f in fs}
        self.assertIn(("ransomware", "CRITICAL"), titles)
        self.assertIn(("staff_account_takeover", "CRITICAL"), titles)

    def test_blocked_ransomware_is_high_not_critical(self):
        ev = self._mk([{"time": T0.isoformat(), "device": "d", "category": "Ransomware",
                        "severity": "high", "status": "remediated"}])
        self.assertEqual(detect_edr(ev, P, set())[0].severity, "HIGH")

    def test_single_cleaned_malware_is_quiet_but_recurring_is_medium(self):
        one = self._mk([{"time": T0.isoformat(), "device": "d", "category": "Malware",
                         "severity": "medium", "status": "quarantined"}])
        self.assertEqual(detect_edr(one, P, set()), [])
        many = self._mk([{"time": (T0 + timedelta(minutes=i)).isoformat(), "device": "d", "category": "Malware",
                          "severity": "medium", "status": "quarantined"} for i in range(3)])
        self.assertEqual(detect_edr(many, P, set())[0].severity, "MEDIUM")


class TestDefenderEndpointPuller(unittest.TestCase):
    def test_extracts_device_and_user_from_evidence(self):
        def http(method, url, data, headers):
            if "login.microsoftonline" in url:
                return Response(200, {"access_token": "t"}, {})
            return Response(200, {"value": [{"id": "a1", "createdDateTime": "2026-11-25T08:00:00Z",
                "category": "Ransomware", "severity": "high", "status": "inProgress", "title": "Ransom:Win32/Conti",
                "evidence": [{"@odata.type": "#microsoft.graph.security.deviceEvidence", "deviceDnsName": "lab-07"},
                             {"@odata.type": "#microsoft.graph.security.userEvidence",
                              "userAccount": {"userPrincipalName": "teacher7@district.org"}}]}]}, {})
        items = list(DefenderEndpoint("t", "c", "s", http).pull(T0, T0 + timedelta(hours=1)))
        self.assertEqual(items[0][1]["device"], "lab-07")
        self.assertEqual(items[0][1]["user"], "teacher7@district.org")
        self.assertEqual(to_events("edr_alert", [items[0][1]], M)[0].event_type, "edr_ransomware")


# ---------------- Identity map ----------------

class TestIdentityMap(unittest.TestCase):
    def _ev(self, platform, actor, country, sec=0):
        if platform == "entra":
            r = {"createdDateTime": (T0 + timedelta(seconds=sec)).isoformat(), "userPrincipalName": actor,
                 "ipAddress": "1.1.1.1", "status": {"errorCode": 0}, "location": {"countryOrRegion": country}}
            return to_events("entra_signin", [r], M)
        r = {"id": {"time": (T0 + timedelta(seconds=sec)).isoformat(), "uniqueQualifier": str(sec),
                    "applicationName": "login"}, "actor": {"email": actor}, "ipAddress": "2.2.2.2",
             "country": country, "events": [{"name": "login_success"}]}
        return to_events("google_reports", [r], M)

    def test_canonical_and_apply_preserves_group(self):
        im = IdentityMap({"S.12345@students.district.org": "stu-889"})
        ev = to_events("google_reports", [{"id": {"time": T0.isoformat(), "uniqueQualifier": "q", "applicationName": "login"},
                                           "actor": {"email": "s.12345@students.district.org"}, "ipAddress": "1.1.1.1",
                                           "events": [{"name": "login_success"}]}], M)
        g0 = ev[0].detail["group"]
        im.apply(ev)
        self.assertEqual(ev[0].actor, "stu-889")
        self.assertEqual(ev[0].detail["actor_raw"], "s.12345@students.district.org")
        self.assertEqual(ev[0].detail["group"], g0)             # still "student" -> stays pseudonymized

    def test_links_impossible_travel_across_platforms(self):
        ev = self._ev("entra", "jane.last@district.org", "US", 0) + self._ev("google", "jlast@apps.district.org", "BR", 3600)
        self.assertNotIn("Impossible travel", [f.title for f in K12Analyzer(P, b"k" * 32).analyze(list(ev))])
        im = IdentityMap({"jane.last@district.org": "staff-jl", "jlast@apps.district.org": "staff-jl"})
        im.apply(ev)
        fs = K12Analyzer(P, b"k" * 32).analyze(ev)
        self.assertIn(("Impossible travel", "staff-jl"), [(f.title, f.actor) for f in fs])

    def test_student_canonical_still_pseudonymized(self):
        im = IdentityMap({"s.1@students.district.org": "stu-1", "s1g@apps.district.org": "stu-1"})
        ev = self._ev("entra", "s.1@students.district.org", "US", 0) + self._ev("google", "s1g@apps.district.org", "BR", 3600)
        # mark both as student group manually (entra student email already has marker)
        for e in ev:
            e.detail["group"] = "student"
        im.apply(ev)
        a = K12Analyzer(P, b"k" * 32)
        out = a.to_dicts(a.analyze(ev))
        self.assertTrue(all("stu-1" not in d["account"] for d in out))   # canonical student id hidden
        self.assertTrue(any(d["account"].startswith("student-") for d in out))

    def test_from_file_and_config(self):
        d = tempfile.mkdtemp()
        path = os.path.join(d, "a.csv")
        with open(path, "w") as fh:
            fh.write("identifier,canonical,display\nA@d.org,p1,Person One\nflast,p1,\n")
        im = IdentityMap.from_file(path)
        self.assertEqual((im.canonical("a@d.org"), im.canonical("FLAST"), len(im)), ("p1", "p1", 2))
        cfg = load_config(None)
        self.assertIsNone(identity_from_config(cfg))                      # disabled -> None
        cfg["identity"] = {"enabled": True, "aliases_file": path}
        self.assertEqual(len(identity_from_config(cfg)), 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
