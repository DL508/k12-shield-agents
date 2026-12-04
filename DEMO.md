# Demo

A five-minute tour using the built-in **sample school day**. All data is synthetic — no real
students or staff — so it's completely safe to run and to screenshot.

![Demo](assets/demo.gif)

## 1. See the report (no setup beyond Python)

```bash
git clone https://github.com/DL508/k12-shield-agents
cd k12-shield-agents
python k12_report.py --serve        # builds the report and opens it in your browser
```

You get two views of the same sample day.

**Leadership view** — one tile per threat, plain language, with the decisions a principal or
superintendent needs to make:

![Leadership view](assets/report-leadership.png)

**IT view** — the detail, most urgent first, with the account (students shown as codes),
where the alert routes, and the first steps to take:

![IT view](assets/report-it.png)

## 2. What the sample day contains

The sample weaves one realistic attack chain through a normal school day. The monitor pulls it
apart into these findings (students appear as pseudonyms like `student-3e8e5e02`):

```
CRITICAL  student_records_theft       Bulk export of student records
CRITICAL  staff_account_takeover      Phishing click followed by suspicious sign-in
CRITICAL  staff_account_takeover      Password spray with a successful login
CRITICAL  staff_account_takeover      MFA fatigue — prompt approved
CRITICAL  staff_account_takeover      Suspicious mailbox rule
CRITICAL  student_account_compromise  Administrator rights granted
CRITICAL  ransomware                  Ransomware staging pattern
HIGH      staff_account_takeover      Phishing campaign reached 24 inboxes
HIGH      student_account_compromise  Impossible travel
HIGH      student_account_compromise  Password spray
HIGH      staff_account_takeover      Unusual account impersonation
MEDIUM    staff_account_takeover      Vendor support accessed the sign-in portal
```

Notice the chain: a phishing email → a teacher clicks → an MFA-fatigue push → a successful
foreign sign-in → a mail-forwarding rule. The monitor reports the story in order.

## 3. See the live dashboard

```bash
python dashboard.py --serve
```

## 4. Measure accuracy on the test scenarios

The built-in evaluation set has 11 attacks and 11 *benign situations that look like attacks*
(testing-day typos, a registrar's export, staff traveling abroad, a backup change). It shows how
much the school calendar and "planned activity" declarations reduce false alarms:

```text
K-12 evaluation — profile mid_district  (columns: no calendar / + calendar / + planned activity)
  attack detection:    91% / 100% / 100%
  benign false alarms: 46% / 36% /  9%
```

```bash
python monitor.py pilot evaluate
```

## 5. Try the health check and a dry run

```bash
python monitor.py collect init --profile mid_district   # creates collect.toml
python monitor.py collect doctor                        # plain-language status of every source
python monitor.py alerts run --dry-run                  # shows what would be alerted; sends nothing
```

![Terminal](assets/terminal.png)

---

**Next:** to connect your school's real systems, follow
[`SCHOOL_SECURITY_RUNBOOK.md`](SCHOOL_SECURITY_RUNBOOK.md) (plain-language, start to finish) or
[`COLLECTION_SETUP.md`](COLLECTION_SETUP.md) (exact clicks per vendor). Everything in this demo
used synthetic data; your real data stays on your own server, and student names are hidden.
