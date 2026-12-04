import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from atd.alerts.channels import (DeliveryError, EmailChannel, GoogleChatChannel, NtfyChannel,  # noqa: E402
                                 TeamsWorkflowChannel, build_channels)
from atd.alerts.notifier import AlertNotifier  # noqa: E402
from atd.collect.cli import doctor  # noqa: E402
from atd.collect.core import Response, load_config  # noqa: E402
from atd.k12.profiles import get_profile  # noqa: E402
import k12_report  # noqa: E402

IN_HOURS = datetime(2026, 11, 24, 15, 0, tzinfo=timezone.utc)      # Tue 10:00 local
AFTER = datetime(2026, 11, 24, 7, 30, tzinfo=timezone.utc)          # Tue 02:30 local
DIGEST = datetime(2026, 11, 24, 13, 5, tzinfo=timezone.utc)         # Tue 08:05 local
ENV = {"ATD_TEAMS_WEBHOOK": "https://teams.example/hook", "ATD_GCHAT_WEBHOOK": "https://chat.example/hook",
       "ATD_NTFY_TOPIC": "xyz-secret-topic", "ATD_SMTP_PASSWORD": "pw"}


def F(sev, title="MFA fatigue — prompt approved", threat="staff_account_takeover", account="teacher3@district.org",
      first="2026-11-24T14:10:00+00:00"):
    return {"severity": sev, "threat": threat, "title": title, "summary": "Something happened.", "account": account,
            "first_seen": first, "last_seen": first, "source_ips": ["185.220.101.7"],
            "actions": [{"action": "Revoke sessions", "requires_approval": True}]}


class Rec:
    """Fake HTTP transport that records posts."""
    def __init__(self, status=200):
        self.status, self.posts = status, []

    def __call__(self, method, url, data, headers):
        self.posts.append((url, data.decode(), headers))
        return Response(self.status, {}, {})


class FakeSMTP:
    sent = []

    def __init__(self, host, port, timeout=30):
        self.log = []

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def starttls(self):
        self.log.append("tls")

    def login(self, u, p):
        self.log.append(("login", u, p))

    def send_message(self, m):
        FakeSMTP.sent.append((m["Subject"], m["To"], m.get_content(), list(self.log)))


class EnvCase(unittest.TestCase):
    def setUp(self):
        self._old = {k: os.environ.get(k) for k in ENV}
        os.environ.update(ENV)
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        for k, v in self._old.items():
            os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)


class TestChannels(EnvCase):
    def test_teams_adaptive_card(self):
        http = Rec(202)
        TeamsWorkflowChannel("teams", "ATD_TEAMS_WEBHOOK", http=http).send("URGENT: x", [F("CRITICAL")], "https://r", True)
        body = json.loads(http.posts[0][1])
        att = body["attachments"][0]
        self.assertEqual(att["contentType"], "application/vnd.microsoft.card.adaptive")
        self.assertIn("teacher3@district.org", json.dumps(att["content"]))

    def test_minimal_channels_leak_nothing(self):
        for ch in (GoogleChatChannel("c", "ATD_GCHAT_WEBHOOK", minimal=True, http=Rec()),
                   NtfyChannel("n", "https://ntfy.sh", "ATD_NTFY_TOPIC", minimal=True, http=Rec())):
            ch.send("URGENT", [F("CRITICAL")], "https://r", True)
            payload = ch.http.posts[0][1]
            self.assertNotIn("teacher3", payload)
            self.assertNotIn("185.220", payload)
            self.assertIn("Staff account takeover", payload)

    def test_ntfy_urgent_and_public_server_guard(self):
        n = NtfyChannel("n", "https://ntfy.sh", "ATD_NTFY_TOPIC", http=Rec())
        n.send("URGENT", [F("CRITICAL")], "", True)
        url, _, headers = n.http.posts[0]
        self.assertTrue(url.endswith("/xyz-secret-topic"))
        self.assertEqual(headers["Priority"], "urgent")
        self.assertIn("off-site", NtfyChannel("n", "https://ntfy.sh", "ATD_NTFY_TOPIC", minimal=False).check())

    def test_email(self):
        FakeSMTP.sent.clear()
        EmailChannel("email", "relay", 587, "mon@d.org", ["it@d.org"], "mon", "ATD_SMTP_PASSWORD",
                     smtp_factory=FakeSMTP).send("URGENT: x", [F("CRITICAL")], "https://r", True)
        subj, to, body, log = FakeSMTP.sent[0]
        self.assertTrue(subj.startswith("[URGENT]"))
        self.assertEqual((to, log), ("it@d.org", ["tls", ("login", "mon", "pw")]))
        self.assertIn("need approval", body)

    def test_missing_secret_and_http_error(self):
        os.environ.pop("ATD_GCHAT_WEBHOOK")
        with self.assertRaises(DeliveryError):
            GoogleChatChannel("c", "ATD_GCHAT_WEBHOOK", http=Rec()).send("s", [F("HIGH")], "", False)
        with self.assertRaises(DeliveryError):
            TeamsWorkflowChannel("t", "ATD_TEAMS_WEBHOOK", http=Rec(500)).send("s", [F("HIGH")], "", False)


class TestPolicy(EnvCase):
    def make(self, team_status=200, max_per_hour=5):
        self.team, self.oncall, self.email = Rec(team_status), Rec(), Rec()
        chans = {"teams": TeamsWorkflowChannel("teams", "ATD_TEAMS_WEBHOOK", http=self.team),
                 "oncall": NtfyChannel("oncall", "https://ntfy.sh", "ATD_NTFY_TOPIC", http=self.oncall),
                 "email": GoogleChatChannel("email", "ATD_GCHAT_WEBHOOK", http=self.email)}
        cfg = {"team_channels": ["teams"], "oncall_channels": ["oncall"], "digest_channels": ["email"],
               "digest_hours": [7, 12], "max_immediate_per_hour": max_per_hour, "report_url": "https://r"}
        return AlertNotifier(get_profile("mid_district"), cfg, os.path.join(self.tmp, "state"), chans)

    def test_critical_in_hours_team_only(self):
        r = self.make().process([F("CRITICAL")], IN_HOURS)
        self.assertEqual((len(r.sent_now), r.paged, len(self.team.posts), len(self.oncall.posts)), (1, False, 1, 0))

    def test_critical_after_hours_pages_oncall(self):
        r = self.make().process([F("CRITICAL")], AFTER)
        self.assertTrue(r.paged)
        self.assertEqual((len(self.team.posts), len(self.oncall.posts)), (1, 1))

    def test_dedupe_and_escalation(self):
        n = self.make()
        n.process([F("MEDIUM")], DIGEST)                       # queued and sent in the 07:00 digest
        self.assertEqual(len(self.email.posts), 1)
        n.process([F("MEDIUM")], DIGEST)                       # same finding: nothing
        self.assertEqual((len(self.email.posts), len(self.team.posts)), (1, 0))
        r = n.process([F("CRITICAL")], DIGEST)                 # got worse: immediate
        self.assertEqual((len(r.sent_now), len(self.team.posts)), (1, 1))
        n.process([F("CRITICAL")], IN_HOURS)                   # repeated critical: nothing
        self.assertEqual(len(self.team.posts), 1)

    def test_non_critical_waits_for_digest_once_per_slot(self):
        n = self.make()
        r = n.process([F("HIGH")], datetime(2026, 11, 24, 11, 0, tzinfo=timezone.utc))   # 06:00 local
        self.assertEqual((r.queued != [], len(self.email.posts)), (True, 0))
        n.process([F("HIGH")], DIGEST)
        n.process([F("HIGH", title="Another"), F("HIGH")], DIGEST)                       # same slot
        self.assertEqual(len(self.email.posts), 1)
        n.process([], datetime(2026, 11, 24, 17, 1, tzinfo=timezone.utc))              # 12:01 slot
        self.assertEqual(len(self.email.posts), 2)                                       # carries "Another"

    def test_flood_control(self):
        crit = [F("CRITICAL", title=f"Spray {i}") for i in range(8)]
        r = self.make(max_per_hour=5).process(crit, IN_HOURS)
        self.assertEqual((len(r.sent_now), r.summarized, len(self.team.posts)), (5, 3, 6))

    def test_flood_control_never_summarizes_ransomware(self):
        crit = [F("CRITICAL", title=f"Spray {i}") for i in range(5)]
        crit.append(F("CRITICAL", title="Ransomware staging pattern", threat="ransomware", account="svc"))
        n = self.make(max_per_hour=5)
        n.process(crit, IN_HOURS)
        individual = [p[1] for p in self.team.posts if "more urgent finding" not in p[1]]
        self.assertTrue(any("Ransomware staging pattern" in b for b in individual))

    def test_fallback_then_retry(self):
        n = self.make(team_status=500)
        r = n.process([F("CRITICAL")], IN_HOURS)                 # team down -> falls back to other channels
        self.assertEqual(len(r.sent_now), 1)
        self.assertTrue(self.email.posts)
        n2 = self.make(team_status=500)
        n2.channels["email"].http.status = 500
        n2.channels["oncall"].http.status = 500
        r2 = n2.process([F("CRITICAL", title="New one")], IN_HOURS)
        self.assertEqual(r2.sent_now, [])                          # nothing got through: stays unsent
        n2.channels["teams"].http.status = 200
        self.assertEqual(len(n2.process([F("CRITICAL", title="New one")], IN_HOURS).sent_now), 1)

    def test_dry_run_sends_and_saves_nothing(self):
        n = self.make()
        r = n.process([F("CRITICAL")], AFTER, dry_run=True)
        self.assertEqual(len(r.planned), 2)
        self.assertEqual((self.team.posts, self.oncall.posts), ([], []))
        self.assertFalse(os.path.exists(n.path))

    def test_sample_school_day_routes_and_hides_students(self):
        _, findings = k12_report.build("mid_district", secret=b"k" * 32)
        n = self.make(max_per_hour=10)
        n.process(findings, IN_HOURS)
        blob = json.dumps([p[1] for p in self.team.posts + self.email.posts])
        self.assertIn("Bulk export of student records", blob)
        self.assertNotIn("s.12345@students", blob)
        self.assertNotIn("s.99887@students", blob)


class TestConfigAndCli(EnvCase):
    def test_doctor_alert_checks(self):
        cfg = load_config(None)
        cfg["alerts"].update(enabled=True, team_channels=["teams", "ghost"],
                             channels={"teams": {"type": "teams_workflow", "url_env": "ATD_TEAMS_WEBHOOK"}})
        cfg["general"]["state_dir"] = cfg["general"]["data_dir"] = self.tmp
        res = doctor(cfg, "x")
        self.assertTrue(any(l == "FAIL" and "'ghost'" in m for l, m in res))
        self.assertTrue(any(l == "WARN" and "co-owner" in m for l, m in res))
        self.assertTrue(any(l == "WARN" and "no on-call channel" in m for l, m in res))

    def test_unknown_channel_type(self):
        with self.assertRaises(ValueError):
            build_channels({"x": {"type": "carrier_pigeon"}})

    def test_cli_dry_run_on_collected_data(self):
        from atd.alerts.__main__ import main
        data = os.path.join(self.tmp, "data", "2026-11-24")
        os.makedirs(data)
        for conn, recs in k12_report.sample_records().items():
            with open(os.path.join(data, f"{conn}.jsonl"), "w") as fh:
                fh.write("".join(json.dumps(r) + "\n" for r in recs))
        kit = os.path.join(os.path.dirname(__file__), "..", "kit", "collect.example.toml")
        with open(kit) as fh:
            txt = fh.read()
        txt = txt.replace('data_dir = "data"', f'data_dir = "{os.path.join(self.tmp, "data")}"')
        txt = txt.replace('state_dir = "state"', f'state_dir = "{os.path.join(self.tmp, "state")}"')
        txt = txt.replace('secret_file = ".atd_secret"', "")
        cfgp = os.path.join(self.tmp, "collect.toml")
        with open(cfgp, "w") as fh:
            fh.write(txt + f'\n')
        cwd = os.getcwd()
        os.chdir(self.tmp)
        try:
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(["--config", cfgp, "run", "--dry-run"])
        finally:
            os.chdir(cwd)
        self.assertEqual(code, 0)
        self.assertIn("findings=", out.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=2)
