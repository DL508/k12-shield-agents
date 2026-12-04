import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from atd.collect.cli import doctor, main, run_once  # noqa: E402
from atd.collect.core import Response, State, Store, load_config  # noqa: E402
from atd.collect.sources import FileDrop, WazuhBridge, wazuh_to_record  # noqa: E402
import k12_report  # noqa: E402

NOW = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)


def fake_http(routes):
    calls = []

    def t(method, url, data, headers):
        calls.append((method, url))
        for m, prefix, resp in routes:
            if method == m and url.startswith(prefix):
                return resp(url) if callable(resp) else resp
        return Response(404, {}, {})
    t.calls = calls
    return t


TOKEN = ("POST", "https://login.microsoftonline.com/", Response(200, {"access_token": "tok"}, {}))
SIGNIN = lambda i, code=0: {"id": f"s{i}", "createdDateTime": "2026-11-29T11:00:00Z", "userPrincipalName": f"u{i}@d.org",
                            "ipAddress": "203.0.113.9", "status": {"errorCode": code}, "location": {"countryOrRegion": "US"}}


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.cfg = load_config(None)
        g = self.cfg["general"]
        g["data_dir"], g["state_dir"] = os.path.join(self.tmp, "data"), os.path.join(self.tmp, "state")
        os.environ["ATD_MS_CLIENT_SECRET"] = "secret"

    def tearDown(self):
        os.environ.pop("ATD_MS_CLIENT_SECRET", None)

    def lines(self, connector):
        out = []
        for day in os.listdir(self.cfg["general"]["data_dir"]):
            p = os.path.join(self.cfg["general"]["data_dir"], day, f"{connector}.jsonl")
            if os.path.exists(p):
                with open(p) as fh:
                    out += [json.loads(l) for l in fh]
        return out

    def enable_ms(self, signins=True, audit=()):
        ms = self.cfg["microsoft"]
        ms.update(enabled=True, tenant_id="t", client_id="c", signins=signins, audit_content_types=list(audit))


class TestLaneA(Fixture):
    def test_graph_paging_checkpoint_and_dedupe(self):
        self.enable_ms()
        page2 = "https://graph.microsoft.com/v1.0/auditLogs/signIns?page=2"
        http = fake_http([TOKEN,
                          ("GET", page2, Response(200, {"value": [SIGNIN(3)]}, {})),
                          ("GET", "https://graph.microsoft.com/", Response(200, {"value": [SIGNIN(1), SIGNIN(2)],
                                                                                 "@odata.nextLink": page2}, {}))])
        s = run_once(self.cfg, http=http, now=NOW)
        self.assertEqual(s["microsoft.signins"], 3)
        self.assertEqual(len(self.lines("entra_signin")), 3)
        self.assertEqual(State(self.cfg["general"]["state_dir"]).checkpoint("microsoft.signins"), "2026-11-29T12:00:00Z")
        s2 = run_once(self.cfg, http=http, now=NOW + timedelta(minutes=5))      # overlap window re-reads
        self.assertEqual(s2["microsoft.signins"], 0)                           # duplicates dropped

    def test_m365_windows_are_24h_max(self):
        self.enable_ms(signins=False, audit=["Audit.Exchange"])
        self.cfg["general"]["lookback_hours"] = 30
        rec = {"Id": "a1", "CreationTime": "2026-11-29T10:00:00", "Operation": "New-InboxRule", "UserId": "t@d.org",
               "ClientIP": "1.2.3.4", "Parameters": [{"Name": "ForwardTo", "Value": "x@evil.example"}]}
        http = fake_http([TOKEN,
                          ("POST", "https://manage.office.com/", Response(200, {}, {})),
                          ("GET", "https://manage.office.com/", Response(200, [{"contentUri": "https://blob/1"}], {})),
                          ("GET", "https://blob/", Response(200, [rec], {}))])
        run_once(self.cfg, http=http, now=NOW)
        content_calls = [u for m, u in http.calls if "subscriptions/content" in u]
        self.assertEqual(len(content_calls), 2)                                # 30h split into 24h + 6h
        self.assertEqual(len(self.lines("m365_audit")), 1)                     # same record deduped

    def test_google_pages(self):
        self.cfg["google"].update(enabled=True, applications=["login"])
        pages = [{"items": [{"id": {"time": "2026-11-29T11:00:00Z", "uniqueQualifier": "q1", "applicationName": "login"},
                             "actor": {"email": "s.1@students.d.org"}, "ipAddress": "1.1.1.1",
                             "events": [{"name": "login_success"}]}], "nextPageToken": "p2"},
                 {"items": [{"id": {"time": "2026-11-29T11:05:00Z", "uniqueQualifier": "q2", "applicationName": "login"},
                             "actor": {"email": "t@d.org"}, "events": [{"name": "login_failure"}]}]}]

        class Svc:
            def activities(self):
                return self

            def list(self, **kw):
                self.kw = kw
                return self

            def execute(self):
                return pages[0] if self.kw.get("pageToken") is None else pages[1]
        run_once(self.cfg, google_factory=lambda: Svc(), now=NOW)
        self.assertEqual(len(self.lines("google_reports")), 2)

    def test_failure_isolated_and_checkpoint_held(self):
        self.enable_ms()
        self.cfg["google"].update(enabled=True, applications=["login"])
        http = fake_http([TOKEN, ("GET", "https://graph.microsoft.com/", Response(403, {}, {}))])

        class Empty:
            def activities(self):
                return self

            def list(self, **kw):
                return self

            def execute(self):
                return {"items": []}
        s = run_once(self.cfg, http=http, google_factory=lambda: Empty(), now=NOW)
        self.assertIn("AuditLog.Read.All", s["microsoft.signins"])
        self.assertEqual(s["google.reports"], 0)                                # Google still ran
        st = State(self.cfg["general"]["state_dir"])
        self.assertIsNone(st.checkpoint("microsoft.signins"))                  # not advanced on failure
        self.assertFalse(st.data["status"]["microsoft.signins"]["ok"])

    def test_missing_secret_is_explained(self):
        self.enable_ms()
        os.environ.pop("ATD_MS_CLIENT_SECRET")
        s = run_once(self.cfg, http=fake_http([]), now=NOW)
        self.assertIn("ATD_MS_CLIENT_SECRET", s["microsoft.signins"])


class TestLaneBC(Fixture):
    def _wazuh_lines(self):
        win = lambda eid, chan, rid, **ev: {"agent": {"id": "003"}, "data": {"win": {
            "system": {"eventID": str(eid), "systemTime": "2026-11-29T11:00:00.1234567Z", "computer": "DC01",
                       "eventRecordID": str(rid), "channel": chan}, "eventdata": ev}}}
        return [win(4625, "Security", 1, targetUserName="teacher1", ipAddress="203.0.113.5"),
                win(7045, "System", 2, serviceName="svcupd", subjectUserName="-"),
                {"data": {"office365": {"Id": "o1", "Operation": "FileDeleted", "UserId": "t@d.org",
                                         "CreationTime": "2026-11-29T11:00:00"}}},
                {"rule": {"id": "5715"}, "full_log": "sshd: accepted"}]

    def test_wazuh_mapping(self):
        conn, rid, rec = wazuh_to_record(self._wazuh_lines()[0])
        self.assertEqual((conn, rec["EventID"], rec["TargetUserName"], rec["Computer"]),
                         ("windows_security", 4625, "teacher1", "DC01"))
        self.assertNotIn("SubjectUserName", wazuh_to_record(self._wazuh_lines()[1])[2])   # "-" dropped

    def test_bridge_offsets_partial_lines_and_rotation(self):
        path = os.path.join(self.tmp, "archives.json")
        lines = self._wazuh_lines()
        with open(path, "w") as fh:
            fh.write("".join(json.dumps(l) + "\n" for l in lines) + '{"partial":')
        st = State(self.cfg["general"]["state_dir"])
        b = WazuhBridge(path, st)
        out = b.read()
        self.assertEqual((len(out["windows_security"]), len(out["m365_audit"]), b.unmapped), (2, 1, 1))
        with open(path, "a") as fh:                                               # finish the partial line
            fh.write(' 1}\n' + json.dumps(lines[0]) + "\n")
        self.assertEqual(len(WazuhBridge(path, st).read().get("windows_security", [])), 1)
        with open(path, "w") as fh:                                               # rotation: file shrinks
            fh.write(json.dumps(lines[1]) + "\n")
        self.assertEqual(len(WazuhBridge(path, st).read()["windows_security"]), 1)

    def test_filedrop_maps_columns_and_moves_file(self):
        inbox = os.path.join(self.tmp, "inbox")
        os.makedirs(inbox)
        with open(os.path.join(inbox, "sis_1.csv"), "w") as fh:
            fh.write("When,Who,From,What,Table,Rows,Kind\n2026-11-29T07:31:00Z,ps-support,203.0.113.44,export,students,2400,support\n")
        feeds = {"sis": {"pattern": "sis_*.csv", "connector": "sis_audit", "defaults": {"sis": "PowerSchool"},
                         "columns": {"time": "When", "user": "Who", "ip": "From", "action": "What",
                                     "object": "Table", "record_count": "Rows", "account_type": "Kind"}}}
        out = FileDrop(inbox, feeds).read()
        rec = out["sis_audit"][0][1]
        self.assertEqual((rec["user"], rec["record_count"], rec["sis"]), ("ps-support", "2400", "PowerSchool"))
        self.assertTrue(os.path.exists(os.path.join(inbox, "processed", "sis_1.csv")))
        self.assertEqual(FileDrop(inbox, feeds).read(), {})                       # not imported twice

    def test_retention_prune(self):
        st = State(self.cfg["general"]["state_dir"])
        store = Store(self.cfg["general"]["data_dir"], st)
        for d in ("2026-07-01", "2026-11-28"):
            os.makedirs(os.path.join(store.dir, d))
        self.assertEqual(store.prune(90, NOW), ["2026-07-01"])


class TestDoctorAndEndToEnd(Fixture):
    def test_doctor_flags_problems(self):
        res = doctor(self.cfg, os.path.join(self.tmp, "missing.toml"))
        msgs = " | ".join(m for lvl, m in res if lvl == "FAIL")
        self.assertIn("missing", msgs)
        self.assertIn("account-takeover detection will be blind", msgs)
        key = os.path.join(self.tmp, "sa.json")
        with open(key, "w") as fh:
            fh.write("{}")
        os.chmod(key, 0o644)
        self.cfg["google"].update(enabled=True, service_account_file=key, delegated_admin="a@d.org")
        res = doctor(self.cfg, "x")
        self.assertTrue(any(lvl == "WARN" and "chmod 600" in m for lvl, m in res))

    def test_collected_data_feeds_k12_report(self):
        inbox = os.path.join(self.tmp, "inbox")
        os.makedirs(inbox)
        with open(os.path.join(inbox, "sis_1.csv"), "w") as fh:
            fh.write("Timestamp,User,IP Address,Action,Table,Rows,Account Type\n"
                     "2026-11-29T07:31:00Z,ps-support-svc,203.0.113.44,export,students,2400,support\n")
        self.cfg["filedrop"].update(enabled=True, inbox=inbox, feeds=load_config("kit/collect.example.toml")
                                    ["filedrop"]["feeds"] if os.path.exists("kit/collect.example.toml") else
                                    load_config(os.path.join(os.path.dirname(__file__), "..", "kit", "collect.example.toml"))["filedrop"]["feeds"])
        self.cfg["wazuh"].update(enabled=True, archives_path=os.path.join(self.tmp, "archives.json"))
        ev = lambda eid, rid, **e: {"agent": {"id": "1"}, "data": {"win": {"system": {
            "eventID": str(eid), "systemTime": "2026-11-29T08:00:00Z", "computer": "FS01", "eventRecordID": str(rid)},
            "eventdata": e}}}
        with open(self.cfg["wazuh"]["archives_path"], "w") as fh:
            fh.write(json.dumps(ev(1102, 1, subjectUserName="svc-legacy")) + "\n")
            fh.write(json.dumps(ev(4688, 2, subjectUserName="svc-legacy",
                                   commandLine="vssadmin.exe delete shadows /all /quiet")) + "\n")
        run_once(self.cfg, now=NOW)
        records = k12_report.load_dir(self.cfg["general"]["data_dir"])
        _, findings = k12_report.build("mid_district", records, secret=b"x" * 32)
        threats = {f["threat"] for f in findings}
        self.assertIn("student_records_theft", threats)
        self.assertIn("ransomware", threats)

    def test_init_creates_config_and_private_secrets_dir(self):
        cwd = os.getcwd()
        kit = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "kit", "collect.example.toml"))
        os.chdir(self.tmp)
        try:
            import atd.collect.cli as cli
            cli.KIT_EXAMPLE = kit
            self.assertEqual(main(["init", "--profile", "small_private"]), 0)
            with open("collect.toml") as fh:
                self.assertIn('profile = "small_private"', fh.read())
            self.assertEqual(os.stat("secrets").st_mode & 0o777, 0o700)
        finally:
            os.chdir(cwd)


if __name__ == "__main__":
    unittest.main(verbosity=2)
