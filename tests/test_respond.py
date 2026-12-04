import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from atd.alerts.channels import GoogleChatChannel, NtfyChannel  # noqa: E402
from atd.alerts.notifier import fingerprint  # noqa: E402
from atd.collect.core import Response, load_config  # noqa: E402
from atd.k12.pipeline import build_raw  # noqa: E402
from atd.respond import __main__ as cli  # noqa: E402
from atd.respond.core import (ADScriptExecutor, GoogleExecutor, MicrosoftExecutor, Responder,  # noqa: E402
                              ResponseError, resolve_provider, safe_identity)
from atd.respond.web import page_get, page_post  # noqa: E402
import k12_report  # noqa: E402

DOMAINS = {"district.org": "microsoft", "students.district.org": "google"}


class Http:
    def __init__(self, status=204):
        self.status, self.calls = status, []

    def __call__(self, method, url, data, headers):
        if "login.microsoftonline.com" in url:
            return Response(200, {"access_token": "t"}, {})
        self.calls.append((method, url, json.loads(data) if data else None))
        return Response(self.status, {}, {})


class Spy:
    def __init__(self):
        self.calls = []

    def run(self, action, account, evidence):
        self.calls.append((action, account))
        return {"ok": True, "detail": f"{action} done", **({"temp_password": "Tmp#Pass1word!x"} if action == "reset_password" else {})}


def responder(execute=True, **extra):
    cfg = {"execute": execute, "domains": DOMAINS, "protected_accounts": ["superintendent@district.org"],
           "protected_patterns": ["breakglass"], "max_actions_per_hour": 10, "min_severity": "HIGH"}
    cfg.update(extra)
    spy = Spy()
    r = Responder(cfg, tempfile.mkdtemp(), {"microsoft": spy, "google": spy, "ad": ADScriptExecutor()})
    analyzer, raw = build_raw("mid_district", k12_report.sample_records(), b"k" * 32)
    new = r.propose(raw, analyzer.to_dicts(raw), fingerprint)
    return r, spy, new


def find(r, account_contains):
    return next(p for p in r.data["proposals"].values() if account_contains in p["account"])


class TestProposals(unittest.TestCase):
    def test_providers_and_identity_safety(self):
        self.assertEqual(resolve_provider("s.1@students.district.org", DOMAINS), "google")
        self.assertEqual(resolve_provider("t@district.org", DOMAINS), "microsoft")
        self.assertEqual(resolve_provider("clever:12", DOMAINS), "manual")
        self.assertEqual(resolve_provider("svc-legacy", DOMAINS), "ad")
        self.assertEqual(resolve_provider("x@elsewhere.org", DOMAINS), "manual")
        with self.assertRaises(ResponseError):
            safe_identity("x'; Remove-ADUser -Identity admin; '")

    def test_sample_day_proposals_grouped_and_pseudonymized(self):
        r, _, new = responder()
        accounts = sorted(p["account"] for p in new)
        self.assertEqual(accounts.count("teacher3@district.org"), 1)        # 4 findings -> 1 request
        self.assertIn("svc-legacy", accounts)                               # ransomware -> AD disable script
        student = next(p for p in new if "students." in p["account"])
        self.assertTrue(student["display"].startswith("student-"))          # shown pseudonymized
        self.assertEqual(student["provider"], "google")
        analyzer, raw = build_raw("mid_district", k12_report.sample_records(), b"k" * 32)
        self.assertEqual(r.propose(raw, analyzer.to_dicts(raw), fingerprint), [])   # no duplicates


class TestApproval(unittest.TestCase):
    def test_guards(self):
        r, _, _ = responder()
        pid = find(r, "teacher3")["id"]
        with self.assertRaises(ResponseError):
            r.approve(pid, "")                                              # approver required
        with self.assertRaises(ResponseError):
            r.approve(pid, "J. Smith", ["delete_everything"])               # not offered
        with self.assertRaises(ResponseError):
            r.approve(pid, "J. Smith", now=datetime.now(timezone.utc) + timedelta(days=2))   # expired

    def test_protected_account_blocked(self):
        r, _, _ = responder(protected_accounts=["teacher3@district.org"])
        p = find(r, "teacher3")
        self.assertEqual(p["status"], "blocked")
        with self.assertRaises(ResponseError):
            r.approve(p["id"], "J. Smith")

    def test_dry_run_changes_nothing(self):
        r, spy, _ = responder(execute=False)
        out = r.approve(find(r, "teacher3")["id"], "J. Smith")
        self.assertEqual(spy.calls, [])
        self.assertTrue(all(x.get("dry_run") for x in out["results"]))

    def test_execute_audit_and_password_never_stored(self):
        r, spy, _ = responder()
        out = r.approve(find(r, "teacher3")["id"], "J. Smith")
        self.assertEqual([c[0] for c in spy.calls], ["revoke_sessions", "reset_password"])
        self.assertEqual(out["results"][1]["temp_password"], "Tmp#Pass1word!x")   # returned once to approver
        with open(r.audit_path) as fh:
            audit = fh.read()
        with open(r.path) as fh:
            stored = fh.read()
        self.assertIn("J. Smith", audit)
        self.assertNotIn("Tmp#Pass1word!x", audit + stored)

    def test_rate_limit(self):
        r, _, _ = responder(max_actions_per_hour=2)
        r.approve(find(r, "teacher3")["id"], "A")                           # 2 actions
        with self.assertRaises(ResponseError):
            r.approve(find(r, "students.")["id"], "A")

    def test_undo_disable_only(self):
        r, spy, _ = responder()
        pid = find(r, "teacher3")["id"]
        r.approve(pid, "A", ["disable_account"])
        r.undo(pid, "A")
        self.assertEqual(spy.calls[-1][0], "enable_account")
        pid2 = find(r, "students.")["id"]
        r.approve(pid2, "A", ["revoke_sessions"])
        with self.assertRaises(ResponseError):
            r.undo(pid2, "A")                                               # sign-outs can't be undone


class TestExecutors(unittest.TestCase):
    def test_microsoft_calls(self):
        http = Http()
        m = MicrosoftExecutor("t", "c", "s", http)
        m.run("revoke_sessions", "t@district.org", {})
        m.run("disable_account", "t@district.org", {})
        res = m.run("reset_password", "t@district.org", {})
        self.assertTrue(http.calls[0][1].endswith("/users/t%40district.org/revokeSignInSessions"))
        self.assertEqual(http.calls[1][2], {"accountEnabled": False})
        self.assertTrue(http.calls[2][2]["passwordProfile"]["forceChangePasswordNextSignIn"])
        pw = res["temp_password"]
        self.assertTrue(len(pw) >= 16 and any(c.isdigit() for c in pw) and any(c.isupper() for c in pw))
        with self.assertRaises(ResponseError):
            MicrosoftExecutor("t", "c", "s", Http(403)).run("revoke_sessions", "t@district.org", {})

    def test_google_calls(self):
        calls = []

        class Users:
            def signOut(self, userKey):
                calls.append(("signOut", userKey))
                return self

            def update(self, userKey, body):
                calls.append(("update", userKey, body))
                return self

            def execute(self):
                return {}

        class Svc:
            def users(self):
                return Users()
        g = GoogleExecutor(lambda: Svc())
        g.run("revoke_sessions", "s.1@students.district.org", {})
        g.run("disable_account", "s.1@students.district.org", {})
        self.assertEqual(calls, [("signOut", "s.1@students.district.org"),
                                 ("update", "s.1@students.district.org", {"suspended": True})])

    def test_ad_script_and_injection_refused(self):
        ad = ADScriptExecutor()
        self.assertEqual(ad.run("disable_account", "svc-legacy", {})["script"], "Disable-ADAccount -Identity 'svc-legacy'")
        with self.assertRaises(ResponseError):
            ad.run("disable_account", "x'; Remove-ADUser -Identity admin; '", {})


class TestWeb(unittest.TestCase):
    def test_opening_link_never_acts(self):
        r, spy, _ = responder()
        p = find(r, "teacher3")
        self.assertEqual(page_get(r, p["id"], "wrong")[0], 404)
        status, html = page_get(r, p["id"], r.token(p["id"]))
        self.assertEqual(status, 200)
        self.assertIn("did not change anything", html)
        self.assertEqual((spy.calls, r.data["proposals"][p["id"]]["status"]), ([], "proposed"))

    def test_post_needs_both_tokens_and_name(self):
        r, spy, _ = responder()
        pid = find(r, "teacher3")["id"]
        form = {"t": [r.token(pid)], "decision": ["approve"], "approver": ["J. Smith"]}
        self.assertEqual(page_post(r, pid, form)[0], 403)                  # missing form token
        form["csrf"] = [r.token(pid, "approve")]
        status, html = page_post(r, pid, form)
        self.assertEqual(status, 200)
        self.assertIn("shown only now", html)
        self.assertEqual(len(spy.calls), 2)

    def test_escaping(self):
        r, _, _ = responder()
        p = find(r, "teacher3")
        p["summary"] = "<script>alert(1)</script>"
        self.assertNotIn("<script>alert(1)", page_get(r, p["id"], r.token(p["id"]))[1])


class TestNotify(unittest.TestCase):
    def test_missing_webhook_is_reported_not_fatal(self):
        os.environ.pop("ATD_TEAMS_WEBHOOK", None)
        r, _, new = responder()
        cfg = load_config(None)
        cfg["alerts"]["channels"] = {"teams": {"type": "teams_workflow", "url_env": "ATD_TEAMS_WEBHOOK"}}
        cfg["respond"]["notify_channels"] = ["teams"]
        problems = []
        self.assertEqual(cli.notify(cfg, r, new, problems), 0)
        self.assertTrue(problems and "ATD_TEAMS_WEBHOOK" in problems[0])

    def test_links_never_go_to_minimal_channels(self):
        os.environ.update(ATD_GCHAT_WEBHOOK="https://chat.example", ATD_NTFY_TOPIC="t")
        try:
            r, _, new = responder()
            chat, phone = Http(200), Http(200)
            cfg = load_config(None)
            cfg["alerts"]["channels"] = {"chat": {"type": "google_chat", "url_env": "ATD_GCHAT_WEBHOOK"},
                                         "phone": {"type": "ntfy", "topic_env": "ATD_NTFY_TOPIC"}}
            cfg["respond"].update(notify_channels=["chat", "phone"], approval_url="https://atd.school.internal")
            orig = cli.build_channels
            cli.build_channels = lambda spec: {"chat": GoogleChatChannel("chat", "ATD_GCHAT_WEBHOOK", http=chat),
                                               "phone": NtfyChannel("phone", "https://ntfy.sh", "ATD_NTFY_TOPIC", http=phone)}
            try:
                sent = cli.notify(cfg, r, new)
            finally:
                cli.build_channels = orig
            self.assertEqual(len(phone.calls), 0)
            self.assertEqual(sent, len([p for p in new if p["status"] == "proposed"]))
            self.assertIn("https://atd.school.internal/a/", json.dumps(chat.calls))
        finally:
            for k in ("ATD_GCHAT_WEBHOOK", "ATD_NTFY_TOPIC"):
                os.environ.pop(k, None)


if __name__ == "__main__":
    unittest.main(verbosity=2)
