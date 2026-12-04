import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from atd.collect.cli import doctor, run_once  # noqa: E402
from atd.collect.core import Response, load_config  # noqa: E402
from atd.collect.sources import (DefenderEmail, GoogleAlertCenter, ProofpointTAP, SourceError,  # noqa: E402
                                 _domain)
from atd.k12.connectors import email_security  # noqa: E402
from atd.k12.detectors import K12Analyzer, detect_identity, detect_phishing  # noqa: E402
from atd.k12.profiles import get_profile  # noqa: E402
from atd.models import Event  # noqa: E402
import k12_report  # noqa: E402

T0 = datetime(2026, 11, 24, 13, 0, tzinfo=timezone.utc)
M = ["@students."]
P = get_profile("mid_district")


class Http:
    def __init__(self, handler):
        self.handler, self.calls = handler, []

    def __call__(self, method, url, data, headers):
        self.calls.append((method, url, data.decode() if data else "", headers))
        if url.startswith("https://login.microsoftonline.com/"):
            return Response(200, {"access_token": "tok"}, {})
        return self.handler(method, url, data.decode() if data else "", headers)


def ev(sec, etype, actor, **d):
    d.setdefault("group", "student" if "@students." in actor else "staff")
    return Event(ts=T0 + timedelta(seconds=sec), source_ip="1.1.1.1", event_type=etype, target="email",
                 actor=actor, detail=d)


class TestConnectorAndMinimization(unittest.TestCase):
    def test_event_mapping(self):
        e = lambda **r: email_security({"time": "2026-11-24T13:00:00Z", "user": "a@d.org", **r}, M)
        self.assertEqual(e(event="clicked", classification="phish")[0].event_type, "phish_clicked")
        self.assertEqual(e(event="delivered", classification="spam"), [])                 # spam ignored
        self.assertEqual(e(event="delivered", classification="impostor")[0].detail["classification"], "bec")
        self.assertEqual(e(event="reported")[0].event_type, "phish_reported")

    def test_domain_only(self):
        self.assertEqual(_domain("https://evil.example/login?token=x&u=s.1@students.d.org"), "evil.example")
        self.assertEqual(_domain('"Payroll" <hr@Lure.example>'), "lure.example")


class TestPullers(unittest.TestCase):
    def test_defender_three_queries_and_minimized_output(self):
        def h(method, url, body, headers):
            q = json.loads(body)["Query"]
            if q.startswith("EmailEvents"):
                rows = [{"Timestamp": "2026-11-24T13:40:00Z", "NetworkMessageId": "m1", "RecipientEmailAddress": "T@d.org",
                         "SenderFromDomain": "lure.example", "ThreatTypes": "Phish", "Subject": "Your pay stub"}]
            elif q.startswith("EmailPostDeliveryEvents"):
                rows = [{"Timestamp": "2026-11-24T14:00:00Z", "NetworkMessageId": "m1", "RecipientEmailAddress": "t@d.org",
                         "ActionType": "Phish ZAP"}]
            else:
                rows = [{"Timestamp": "2026-11-24T13:52:00Z", "NetworkMessageId": "m1", "AccountUpn": "t@d.org",
                         "Url": "https://lure.example/pay?token=SECRET", "ActionType": "ClickAllowed",
                         "ThreatTypes": "Phish", "IPAddress": "10.0.0.3"}]
            return Response(200, {"results": rows}, {})
        http = Http(h)
        items = list(DefenderEmail("t", "c", "s", http).pull(T0, T0 + timedelta(hours=2)))
        self.assertEqual([r["event"] for _, r in items], ["delivered", "removed", "clicked"])
        blob = json.dumps([r for _, r in items])
        for leaked in ("pay stub", "SECRET", "/pay"):
            self.assertNotIn(leaked, blob)
        self.assertEqual(items[0][1]["user"], "t@d.org")
        self.assertTrue(all("ThreatHunting" not in c[1] for c in http.calls))             # sanity: hunting URL used
        self.assertEqual(sum("runHuntingQuery" in c[1] for c in http.calls), 3)

    def test_defender_license_hint(self):
        with self.assertRaises(SourceError) as cm:
            list(DefenderEmail("t", "c", "s", Http(lambda *a: Response(400, {}, {}))).pull(T0, T0 + timedelta(hours=1)))
        self.assertIn("Plan 2", str(cm.exception))

    def test_proofpoint_hourly_windows_and_mapping(self):
        def h(method, url, body, headers):
            self.assertTrue(headers["Authorization"].startswith("Basic "))
            return Response(200, {
                "messagesDelivered": [{"GUID": "g1", "messageTime": "2026-11-24T13:10:00Z", "sender": "hr@lure.example",
                                       "recipient": ["a@d.org", "b@d.org"], "subject": "Pay",
                                       "threatsInfoMap": [{"classification": "phish", "campaignId": "c-1"}]}],
                "clicksPermitted": [{"id": "k1", "clickTime": "2026-11-24T13:20:00Z", "recipient": "a@d.org",
                                     "url": "https://lure.example/x?y=z", "clickIP": "10.0.0.9", "classification": "phish"}],
                "clicksBlocked": [{"id": "k2", "clickTime": "2026-11-24T13:21:00Z", "recipient": "b@d.org",
                                   "url": "https://lure.example/x", "classification": "phish"}],
                "messagesBlocked": [{"GUID": "g9", "recipient": ["c@d.org"]}]}, {})
        http = Http(h)
        items = list(ProofpointTAP("https://tap-api-v2.proofpoint.com", "p", "s", http).pull(T0, T0 + timedelta(hours=3)))
        self.assertEqual(len(http.calls), 3)                                    # 3 one-hour intervals
        events = sorted({(r["user"], r["event"]) for _, r in items})
        self.assertEqual(events, [("a@d.org", "clicked"), ("a@d.org", "delivered"),
                                  ("b@d.org", "click_blocked"), ("b@d.org", "delivered")])
        self.assertNotIn("Pay", json.dumps([r for _, r in items]))

    def test_google_alert_center(self):
        page = {"alerts": [
            {"alertId": "A1", "type": "Phishing reclassification", "source": "Gmail phishing",
             "data": {"maliciousEntity": {"fromHeader": "Bad <x@lure.example>"},
                      "messages": [{"recipient": "s.4@students.d.org", "date": "2026-11-24T13:00:00Z",
                                    "messageId": "q", "subjectText": "free robux"}]}},
            {"alertId": "A2", "type": "Leaked password", "source": "Google identity", "data": {}}]}

        class Svc:
            def alerts(self):
                return self

            def list(self, **kw):
                return self

            def execute(self):
                return page
        items = list(GoogleAlertCenter(lambda: Svc()).pull(T0, T0 + timedelta(hours=1)))
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0][1]["sender_domain"], "lure.example")
        self.assertNotIn("robux", json.dumps(items[0][1]))


class TestDetection(unittest.TestCase):
    def _run(self, events, profile=P):
        identity, comp = detect_identity(events, profile)
        return detect_phishing(events, profile, identity, comp), comp

    def test_click_then_takeover_is_critical(self):
        evs = [ev(0, "phish_clicked", "t@d.org", url_domain="lure.example")]
        evs += [ev(600 + i * 30, "mfa_denied", "t@d.org") for i in range(5)] + [ev(800, "signin_success", "t@d.org")]
        (fs, at_risk), comp = self._run(evs)
        self.assertEqual(fs[0].title, "Phishing click followed by suspicious sign-in")
        self.assertEqual(fs[0].severity, "CRITICAL")
        self.assertIn("t@d.org", comp)

    def test_click_alone_is_high(self):
        (fs, at_risk), _ = self._run([ev(0, "phish_clicked", "t@d.org", url_domain="lure.example")])
        self.assertEqual((fs[0].title, fs[0].severity, at_risk), ("Phishing link clicked", "HIGH", {"t@d.org"}))

    def test_received_then_travel_without_click_data(self):
        evs = [ev(0, "phish_delivered", "s.1@students.d.org", sender_domain="lure.example", campaign="c"),
               ev(3600, "signin_success", "s.1@students.d.org", country="US"),
               ev(5400, "signin_success", "s.1@students.d.org", country="BR")]
        (fs, _), _ = self._run(evs)
        self.assertTrue(any(f.title == "Phishing email followed by suspicious sign-in"
                            and f.threat == "student_account_compromise" for f in fs))

    def test_campaign_threshold_scales_and_removal(self):
        evs = [ev(0, "phish_delivered", f"u{i}@d.org", campaign="c", message_id="m") for i in range(10)]
        (small, _), _ = self._run(evs, get_profile("small_private"))
        (mid, _), _ = self._run(evs, P)
        self.assertEqual((len(small), len(mid)), (1, 0))
        removed = evs + [ev(60, "phish_removed", f"u{i}@d.org", message_id="m") for i in range(10)]
        (fs, _), _ = self._run(removed, get_profile("small_private"))
        self.assertEqual(fs[0].severity, "MEDIUM")                       # all purged, nobody clicked

    def test_mailbox_rule_after_click_escalates(self):
        evs = [ev(0, "phish_clicked", "t@d.org", url_domain="lure.example"),
               ev(900, "mailbox_rule_created", "t@d.org", forwards_external=True)]
        a = K12Analyzer(P, b"k" * 32)
        rule = [f for f in a.analyze(evs) if f.title == "Suspicious mailbox rule"][0]
        self.assertEqual(rule.severity, "CRITICAL")


class TestCollectionIntegration(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.cfg = load_config(None)
        self.cfg["general"].update(data_dir=os.path.join(self.tmp, "d"), state_dir=os.path.join(self.tmp, "s"))

    def test_run_once_writes_email_security(self):
        os.environ["ATD_MS_CLIENT_SECRET"] = "x"
        try:
            self.cfg["microsoft"].update(enabled=False, tenant_id="t", client_id="c")
            self.cfg["email_security"].update(enabled=True, providers=["defender"])
            row = {"Timestamp": "2026-11-24T13:40:00Z", "NetworkMessageId": "m", "RecipientEmailAddress": "a@d.org",
                   "SenderFromDomain": "lure.example", "ThreatTypes": "Phish"}
            http = Http(lambda m, u, body, h: Response(200, {"results": [row] if json.loads(body)["Query"]
                                                                .startswith("EmailEvents") else []}, {}))
            s = run_once(self.cfg, http=http)
            self.assertEqual(s["email.defender"], 1)
        finally:
            os.environ.pop("ATD_MS_CLIENT_SECRET")

    def test_doctor_email_checks(self):
        self.assertTrue(any(l == "WARN" and "phishing" in m for l, m in doctor(self.cfg, "x")))
        self.cfg["email_security"].update(enabled=True, providers=["proofpoint"])
        self.assertTrue(any(l == "FAIL" and "ATD_PP_PRINCIPAL" in m for l, m in doctor(self.cfg, "x")))

    def test_sample_day_chain_and_no_message_content(self):
        _, fs = k12_report.build("mid_district", secret=b"k" * 32)
        titles = {f["title"] for f in fs}
        self.assertIn("Phishing click followed by suspicious sign-in", titles)
        self.assertIn("Phishing campaign reached 24 inboxes", titles)
        self.assertNotIn("subject", json.dumps(fs).lower())


if __name__ == "__main__":
    unittest.main(verbosity=2)
