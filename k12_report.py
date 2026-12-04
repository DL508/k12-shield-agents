"""Build the K-12 school security report.

    python k12_report.py                              # sample data, mid-size district
    python k12_report.py --profile small_private      # private independent school
    python k12_report.py --profile large_district --serve

To use real data, export each source as JSON lines into a folder named after the
connector (entra_signin.jsonl, m365_audit.jsonl, google_reports.jsonl,
windows_security.jsonl, sis_audit.jsonl, backup_audit.jsonl) and pass --data DIR.
The pseudonymization secret is created once in .atd_secret and never leaves
this machine.
"""
from __future__ import annotations

import argparse
import os
import secrets
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))

from atd.k12.pipeline import build_findings, identity_from_config, load_dir, load_secret  # noqa: E402,F401
from atd.k12.profiles import PROFILES  # noqa: E402
from atd.k12.report import render_k12_report  # noqa: E402


def sample_records():
    """A realistic (synthetic) school day; times are UTC, school is UTC-5."""
    D = "2026-11-24T"
    spray_ip, bad_ip = "185.220.101.7", "185.220.101.7"
    staff = [f"teacher{i}@district.org" for i in range(1, 13)]
    entra = [{"createdDateTime": f"{D}14:0{i // 2}:{(i % 2) * 30:02d}Z", "userPrincipalName": u,
              "ipAddress": spray_ip, "status": {"errorCode": 50126}, "appDisplayName": "Office 365",
              "location": {"countryOrRegion": "NL"}} for i, u in enumerate(staff)]
    # MFA fatigue on one teacher, then the prompt is approved
    entra += [{"createdDateTime": f"{D}14:1{i}:00Z", "userPrincipalName": "teacher3@district.org",
               "ipAddress": bad_ip, "status": {"errorCode": 500121}, "appDisplayName": "Office 365",
               "location": {"countryOrRegion": "NL"}} for i in range(5)]
    entra.append({"createdDateTime": f"{D}14:16:00Z", "userPrincipalName": "teacher3@district.org",
                  "ipAddress": bad_ip, "status": {"errorCode": 0}, "appDisplayName": "Office 365",
                  "location": {"countryOrRegion": "NL"}})
    # normal staff sign-ins
    entra += [{"createdDateTime": f"{D}13:{10 + i}:00Z", "userPrincipalName": f"staff{i}@district.org",
               "ipAddress": "10.0.0.5", "status": {"errorCode": 0}, "appDisplayName": "Teams",
               "location": {"countryOrRegion": "US"}} for i in range(5)]
    m365 = [{"CreationTime": f"{D}14:22:00Z", "Operation": "New-InboxRule", "UserId": "teacher3@district.org",
             "ClientIP": bad_ip, "Parameters": [{"Name": "ForwardTo", "Value": "drop@freemail.example"},
                                                 {"Name": "Name", "Value": "."}]}]
    google = [
        {"id": {"time": f"{D}15:00:00Z", "applicationName": "login"}, "actor": {"email": "s.12345@students.district.org"},
         "ipAddress": "73.12.4.9", "country": "US", "events": [{"name": "login_success"}]},
        {"id": {"time": f"{D}15:40:00Z", "applicationName": "login"}, "actor": {"email": "s.12345@students.district.org"},
         "ipAddress": "177.8.2.1", "country": "BR", "events": [{"name": "login_success"}]},
    ] + [{"id": {"time": f"{D}16:{i:02d}:00Z", "applicationName": "drive"}, "actor": {"email": "teacher7@district.org"},
          "ipAddress": "10.0.0.8", "events": [{"name": "edit"}]} for i in range(20)]
    sis = [
        {"time": "2026-11-24T07:31:00Z", "user": "ps-support-svc", "ip": "203.0.113.44", "action": "export",
         "object": "students", "record_count": 2400, "account_type": "support", "sis": "PowerSchool"},
        {"time": "2026-11-24T07:33:00Z", "user": "ps-support-svc", "ip": "203.0.113.44", "action": "export",
         "object": "teachers", "record_count": 260, "account_type": "support", "sis": "PowerSchool"},
        {"time": f"{D}15:05:00Z", "user": "registrar@district.org", "ip": "10.0.0.20", "action": "view",
         "object": "students", "record_count": 30, "account_type": "staff", "sis": "PowerSchool"},
    ]
    windows = [
        {"EventID": 1102, "TimeCreated": "2026-11-25T08:02:00Z", "Computer": "FS01", "SubjectUserName": "svc-legacy", "IpAddress": "10.0.3.9"},
        {"EventID": 4688, "TimeCreated": "2026-11-25T08:05:00Z", "Computer": "FS01", "SubjectUserName": "svc-legacy",
         "IpAddress": "10.0.3.9", "CommandLine": "vssadmin.exe delete shadows /all /quiet"},
        {"EventID": 4732, "TimeCreated": "2026-11-24T19:10:00Z", "Computer": "LAB-PC22", "SubjectUserName": "labtech",
         "TargetUserName": "Administrators", "MemberName": "s.99887@students.district.org", "IpAddress": "10.0.9.22"},
    ] + [{"EventID": 7045, "TimeCreated": f"2026-11-25T08:1{i}:00Z", "Computer": f"SRV0{i}", "SubjectUserName": "svc-legacy",
          "ServiceName": "svcupd", "IpAddress": "10.0.3.9"} for i in range(5)]
    backup = [{"time": "2026-11-25T07:58:00Z", "user": "backupadmin", "ip": "10.0.3.9", "action": "change_retention",
               "target": "nightly-fs01", "product": "Veeam"}]
    # phishing: a payroll lure reaches 24 staff; teacher3 clicks 20 minutes before the MFA-fatigue attack
    lure = [f"teacher{i}@district.org" for i in range(1, 13)] + [f"staff{i}@district.org" for i in range(12)]
    email = [{"time": f"{D}13:40:00Z", "user": u, "event": "delivered", "classification": "phish",
              "sender_domain": "sch00l-payroll.example", "campaign": "payroll-lure", "message_id": "m-77",
              "vendor": "defender"} for u in lure]
    email.append({"time": f"{D}13:52:00Z", "user": "teacher3@district.org", "event": "clicked",
                  "classification": "phish", "url_domain": "sch00l-payroll.example", "campaign": "payroll-lure",
                  "message_id": "m-77", "ip": "10.0.0.31", "vendor": "defender"})
    email += [{"time": f"{D}14:35:00Z", "user": u, "event": "removed", "classification": "phish",
               "message_id": "m-77", "vendor": "defender"} for u in lure[:10]]
    email += [{"time": f"{D}13:58:00Z", "user": u, "event": "reported", "classification": "phish",
               "campaign": "payroll-lure", "vendor": "defender"} for u in lure[12:15]]
    # SSO portal exports: a spray against student portal accounts, a tech lead
    # impersonating teachers late at night, and an after-hours vendor support session
    sso = [{"time": f"{D}19:0{i // 2}:{(i % 2) * 30:02d}Z", "user_id": f"stu-{i:03d}", "user_type": "Student",
            "method": "Clever Badges", "event": "Login_failure", "ip": "45.67.89.10", "provider": "clever"}
           for i in range(12)]
    sso += [{"time": f"2026-11-25T03:4{i}:00Z", "user_id": "stl-01", "user_type": "Staff", "method": "Impersonation",
             "event": "Login_success", "ip": "73.4.4.4", "target_user": f"teacher-{i}", "target_type": "Teacher",
             "provider": "clever"} for i in range(2)]
    sso.append({"time": "2026-11-25T06:15:00Z", "email": "support@classlink", "user_type": "Vendor",
                "event": "Controlled Access", "provider": "classlink"})
    # phishing-simulation results (authorized staff training): one repeat failer, one reporter
    sim = [{"user": {"email": "teacher5@district.org"}, "pst_id": 41, "clicked_at": "2026-11-18T13:00:00Z", "vendor": "knowbe4"},
           {"user": {"email": "teacher5@district.org"}, "pst_id": 42, "data_entered_at": "2026-11-21T13:00:00Z", "vendor": "knowbe4"},
           {"user": {"email": "aide2@district.org"}, "pst_id": 42, "reported_at": "2026-11-21T13:05:00Z", "vendor": "knowbe4"}]
    return {"phishing_sim": sim, "sso_access": sso, "email_security": email, "entra_signin": entra, "m365_audit": m365, "google_reports": google,
            "windows_security": windows, "sis_audit": sis, "backup_audit": backup}


def build(profile_name="mid_district", records=None, secret=None):
    return build_findings(profile_name, records if records is not None else sample_records(),
                          secret or secrets.token_bytes(32))


def main():
    ap = argparse.ArgumentParser(description="Build the K-12 school security report.")
    ap.add_argument("--profile", default="mid_district", choices=sorted(PROFILES))
    ap.add_argument("--data", help="folder of <connector>.jsonl files (default: built-in sample)")
    ap.add_argument("--days", type=int, default=7, help="with --data: how many recent day folders to read")
    ap.add_argument("--config", help="collect.toml with a [calendar] section (adds calendar awareness)")
    ap.add_argument("--school", default="Sample School District")
    ap.add_argument("--out", default="school-security-report.html")
    ap.add_argument("--serve", action="store_true")
    ap.add_argument("--risk", action="store_true", help="also print the ranked per-user risk list")
    ap.add_argument("--training", action="store_true", help="also print phishing-training recommendations")
    a = ap.parse_args()
    cal, note, planned, idmap, training = None, "", None, None, None
    if a.config:
        from atd.collect.core import load_config
        from atd.k12.pipeline import calendar_from_config
        cfg = load_config(a.config)
        cfg["general"]["profile"] = a.profile
        cal = calendar_from_config(cfg)
        planned = cfg.get("planned")
        idmap = identity_from_config(cfg)
    records = load_dir(a.data, a.days) if a.data else sample_records()
    analyzer, findings = build_findings(a.profile, records, load_secret(), cal, planned, idmap)
    from datetime import datetime, timezone
    _times = [datetime.fromisoformat(f["last_seen"].replace("Z", "+00:00")) for f in findings if f.get("last_seen")]
    _now = max(_times) if _times else datetime.now(timezone.utc)
    training = analyzer.training(now=_now)
    if cal is not None:
        from datetime import datetime, timezone
        label = cal.label(datetime.now(timezone.utc))
        if label:
            note = (f"Calendar: {label}. Few people should be active, so unusual activity is treated more seriously "
                    "and urgent alerts page the on-call contact.")
    with open(a.out, "w", encoding="utf-8") as fh:
        fh.write(render_k12_report(findings, a.school, note, training=training))
    if a.risk:
        from atd.k12.risk import RiskScorer, format_risk
        print(format_risk(RiskScorer().score(findings, now=_now, adjustments=training["adjustments"])))
    if a.training:
        from atd.k12.training import format_training
        print(format_training(training))
    print(f"Report written to {os.path.abspath(a.out)} ({len(findings)} finding(s), profile {a.profile}).")
    if a.serve:
        import webbrowser
        webbrowser.open("file://" + os.path.abspath(a.out))


if __name__ == "__main__":
    main()
