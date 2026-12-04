import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import date, datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from atd.alerts.channels import GoogleChatChannel, NtfyChannel  # noqa: E402
from atd.alerts.notifier import AlertNotifier  # noqa: E402
from atd.collect.cli import doctor, main as collect_main  # noqa: E402
from atd.collect.core import Response, load_config  # noqa: E402
from atd.k12.calendar import SchoolCalendar, draft_calendar_toml, parse_ics  # noqa: E402
from atd.k12.detectors import K12Analyzer  # noqa: E402
from atd.k12.pipeline import build_findings, calendar_from_config  # noqa: E402
from atd.k12.profiles import get_profile  # noqa: E402
from atd.learning.baseline import BaselineLearner  # noqa: E402
from atd.models import Event, Outcome  # noqa: E402
import k12_report  # noqa: E402

P = get_profile("mid_district")
KIT = os.path.join(os.path.dirname(__file__), "..", "kit", "collect.example.toml")


def cal():
    c = load_config(KIT)
    c["calendar"]["enabled"] = True
    return calendar_from_config(c)


SCHOOL = datetime(2026, 11, 24, 15, 0, tzinfo=timezone.utc)      # Tue 10:00 local
BREAK = datetime(2026, 11, 25, 15, 0, tzinfo=timezone.utc)       # Wed 10:00 local, Thanksgiving break
TESTING = datetime(2027, 4, 14, 15, 0, tzinfo=timezone.utc)      # Wed 10:00 local, state testing


def ev(t, sec, etype, actor, ip="1.1.1.1", target="t", **d):
    d.setdefault("group", "student" if "@students." in (actor or "") else "staff")
    return Event(ts=t + timedelta(seconds=sec), source_ip=ip, event_type=etype, target=target, actor=actor,
                 outcome=Outcome.FAILURE if "failure" in etype else Outcome.SUCCESS, detail=d)


def titles(events, calendar=None):
    return [(f.title, f.severity) for f in K12Analyzer(P, b"k" * 32, calendar).analyze(events)]


class TestClassification(unittest.TestCase):
    def test_kinds(self):
        c = cal()
        self.assertEqual(c.classify(SCHOOL), ("school", ""))
        self.assertEqual(c.classify(BREAK), ("quiet", "Thanksgiving break"))
        self.assertEqual(c.classify(datetime(2026, 11, 11, 15, tzinfo=timezone.utc)), ("quiet", "Veterans Day"))
        self.assertEqual(c.classify(TESTING), ("testing", "State testing"))
        self.assertEqual(c.classify(datetime(2027, 7, 1, 15, tzinfo=timezone.utc)), ("quiet", "summer"))
        self.assertEqual(c.classify(datetime(2026, 11, 28, 15, tzinfo=timezone.utc))[0], "weekend")

    def test_local_time_not_utc(self):
        # 02:00 UTC on the 25th is still the evening of the 24th locally (a school day)
        self.assertEqual(cal().classify(datetime(2026, 11, 25, 2, 0, tzinfo=timezone.utc))[0], "school")


class TestIcsImport(unittest.TestCase):
    ICS = ("BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nDTSTART;VALUE=DATE:20260819\r\nSUMMARY:First Day of School\r\nEND:VEVENT\r\n"
           "BEGIN:VEVENT\r\nDTSTART;VALUE=DATE:20261221\r\nDTEND;VALUE=DATE:20270102\r\nSUMMARY:Winter\r\n  Break\r\nEND:VEVENT\r\n"
           "BEGIN:VEVENT\r\nDTSTART;VALUE=DATE:20261125\r\nDTEND;VALUE=DATE:20261128\r\nSUMMARY:Thanksgiving Holiday - No School\r\nEND:VEVENT\r\n"
           "BEGIN:VEVENT\r\nDTSTART;VALUE=DATE:20261111\r\nSUMMARY:Veterans Day\\, schools closed\r\nEND:VEVENT\r\n"
           "BEGIN:VEVENT\r\nDTSTART;VALUE=DATE:20270412\r\nDTEND;VALUE=DATE:20270501\r\nSUMMARY:STAAR Testing Window\r\nEND:VEVENT\r\n"
           "BEGIN:VEVENT\r\nDTSTART;VALUE=DATE:20261015\r\nSUMMARY:Picture Day\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")

    def test_parse_and_draft(self):
        evs = parse_ics(self.ICS)
        self.assertIn(("Winter Break", date(2026, 12, 21), date(2027, 1, 1)), evs)      # folded line, exclusive DTEND
        toml = draft_calendar_toml(evs)
        self.assertIn('term_start = "2026-08-19"', toml)
        self.assertIn('name = "Thanksgiving Holiday - No School", start = "2026-11-25", end = "2026-11-27"', toml)
        self.assertIn('name = "Veterans Day, schools closed", date = "2026-11-11"', toml)
        self.assertIn('name = "STAAR Testing Window", start = "2027-04-12", end = "2027-04-30"', toml)
        self.assertNotIn("Picture Day", toml)

    def test_cli(self):
        path = os.path.join(tempfile.mkdtemp(), "d.ics")
        with open(path, "w") as fh:
            fh.write(self.ICS)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(collect_main(["calendar-import", path]), 0)
        self.assertIn("[calendar]", out.getvalue())


class TestDetectionEffects(unittest.TestCase):
    def spray(self, t, who):
        return [ev(t, i * 10, "signin_failure", f"{who}{i}@{'students.' if who == 's' else ''}district.org",
                   ip="45.0.0.9") for i in range(12)]

    def test_testing_loosens_students_only(self):
        c = cal()
        self.assertIn(("Password spray", "HIGH"), titles(self.spray(SCHOOL, "s"), c))
        self.assertEqual(titles(self.spray(TESTING, "s"), c), [])                 # 12 < 10 x 2 during testing
        self.assertIn(("Password spray", "HIGH"), titles(self.spray(TESTING, "t"), c))   # staff unchanged

    def test_breaks_tighten_data_movement(self):
        c = cal()
        sis = lambda t: [ev(t, 0, "sis_export", "registrar@district.org", record_count=300, account_type="staff")]
        self.assertEqual(titles(sis(SCHOOL), c), [])                               # 300 < 500
        self.assertEqual(titles(sis(BREAK), c)[0][0], "Bulk export of student records")   # 300 >= 250 on break
        files = lambda t: [ev(t, i, "file_modified", "t@district.org", count=1) for i in range(120)]
        self.assertEqual(titles(files(SCHOOL), c), [])
        self.assertIn("mass file changes", titles(files(BREAK), c)[0][0])

    def test_breaks_raise_severity(self):
        c = cal()
        clear = lambda t: [ev(t, 0, "security_log_cleared", "svc", target="FS01")]
        self.assertEqual(titles(clear(SCHOOL), c)[0][1], "HIGH")
        self.assertEqual(titles(clear(BREAK), c)[0][1], "CRITICAL")
        grant = lambda t: [ev(t, 0, "admin_role_granted", "it@district.org", target="Global Admin", grantee_group="staff")]
        self.assertEqual(titles(grant(SCHOOL), c)[0][1], "HIGH")
        self.assertEqual(titles(grant(BREAK), c)[0][1], "CRITICAL")

    def test_findings_are_labelled_and_break_counts_as_after_hours(self):
        a = K12Analyzer(P, b"k" * 32, cal())
        f = a.analyze([ev(BREAK, 0, "security_log_cleared", "svc", target="FS01")])[0]
        self.assertEqual(f.evidence["calendar"], "Thanksgiving break")
        self.assertIn("(during Thanksgiving break)", f.summary)
        self.assertTrue(a.after_hours(BREAK))                 # 10:00 on a break day
        self.assertFalse(a.after_hours(SCHOOL))

    def test_no_calendar_no_change(self):
        self.assertEqual(titles(self.spray(TESTING, "s")), [("Password spray", "HIGH")])


class Rec:
    def __init__(self):
        self.n = 0

    def __call__(self, *a):
        self.n += 1
        return Response(200, {}, {})


class TestAlertsAndBaselines(unittest.TestCase):
    def setUp(self):
        os.environ.update(ATD_GCHAT_WEBHOOK="https://x", ATD_NTFY_TOPIC="t")

    def tearDown(self):
        os.environ.pop("ATD_GCHAT_WEBHOOK", None)
        os.environ.pop("ATD_NTFY_TOPIC", None)

    def notifier(self, c):
        self.team, self.phone, self.mail = Rec(), Rec(), Rec()
        return AlertNotifier(P, {"team_channels": ["team"], "oncall_channels": ["phone"], "digest_channels": ["mail"],
                                 "digest_hours": [7, 12]}, tempfile.mkdtemp(),
                             {"team": GoogleChatChannel("team", "ATD_GCHAT_WEBHOOK", http=self.team),
                              "phone": NtfyChannel("phone", "https://ntfy.sh", "ATD_NTFY_TOPIC", http=self.phone),
                              "mail": GoogleChatChannel("mail", "ATD_GCHAT_WEBHOOK", http=self.mail)}, c)

    F = lambda self, sev, t: {"severity": sev, "threat": "ransomware", "title": f"x{sev}", "summary": "s", "account": "a",
                              "actions": [], "first_seen": t.isoformat(), "last_seen": t.isoformat()}

    def test_break_day_pages_and_digest_is_weekly(self):
        c = cal()
        n = self.notifier(c)
        self.assertTrue(n.process([self.F("CRITICAL", BREAK)], BREAK).paged)       # 10:00 on a break day
        n.process([self.F("HIGH", BREAK)], BREAK)                                 # Wednesday of break: held
        self.assertEqual(self.mail.n, 0)
        winter_monday = datetime(2026, 12, 28, 14, 0, tzinfo=timezone.utc)        # 09:00 local, winter break
        n.process([], winter_monday)
        self.assertEqual(self.mail.n, 1)

    def test_baseline_skips_atypical_days(self):
        c = cal()
        benign = [ev(SCHOOL, i * 60, "web_request", f"u{i % 3}@district.org") for i in range(20)] + \
                 [ev(BREAK, i, "web_request", "u9@district.org") for i in range(200)]
        _, report = BaselineLearner().learn(benign, None, c)
        self.assertTrue(any("skipped" in n for n in report.notes))
        self.assertEqual(report.benign_sources, 1)                               # only the school-day source remains

    def test_doctor(self):
        cfg = load_config(None)
        self.assertTrue(any(l == "WARN" and "No school calendar" in m for l, m in doctor(cfg, "x")))
        cfg["calendar"].update(enabled=True, term_start="2026-08-19", term_end="2027-06-04")
        self.assertTrue(any(l == "WARN" and "no testing windows" in m for l, m in doctor(cfg, "x")))

    def test_sample_day_with_calendar(self):
        _, fs = build_findings("mid_district", k12_report.sample_records(), b"k" * 32, cal())
        staging = next(f for f in fs if f["title"] == "Ransomware staging pattern")
        self.assertEqual(staging["evidence"]["calendar"], "Thanksgiving break")


if __name__ == "__main__":
    unittest.main(verbosity=2)
