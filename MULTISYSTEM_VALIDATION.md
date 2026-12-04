# Multi-System Validation & Feature Roadmap

**Date:** 2026-11-30 · **Result:** PASS — multi-system coexistence, cross-platform correlation,
and performance all validated. Two real robustness bugs found and fixed. Securly was not
supported; a security-only content-filter connector was added. 235 tests pass.

---

## Part 1 — Can it connect to multiple systems at once?

| System | Status | Connector(s) |
|---|---|---|
| **Google Workspace** | ✅ Supported | `google_reports` (sign-ins, admin, Drive), `GoogleAlertCenter` (phishing) |
| **Microsoft 365 / Entra (O365)** | ✅ Supported | `entra_signin`, `m365_audit`, `DefenderEmail` |
| **Securly** (and Lightspeed / GoGuardian / iboss) | ✅ **Added in this pass** | `content_filter` — **security categories only** |

### Coexistence
Records from Google + O365 + M365 audit were normalized together into one event stream with no
conflict; each source's events carry a `group` (student/staff) and route to the right detectors.

### Cross-platform correlation (a strength, verified)
The identity detectors key on the **account (email)**, not the platform. So a person's Google and
O365 activity is analyzed **together automatically**. In the test, `teacher3@district.org` with an
**O365 MFA-fatigue** attack *and* a **Google impossible-travel** sign-in produced **both** findings
under one identity:

```
teacher3 (O365 + Google) -> [('MFA fatigue — prompt approved', 'CRITICAL'), ('Impossible travel', 'HIGH')]
```

> This works for free when usernames match across platforms. When they differ (Google `s.12345@…` vs
> O365 `first.last@…`), the new **identity map (F3, delivered)** links them.

### Collection layer
With Microsoft and Google both enabled, one `run` pulled and wrote both (`entra_signin.jsonl` and
`google_reports.jsonl`); a failure in one source never blocks the other (checkpoints only advance on
success), which was already covered by tests and re-confirmed here.

---

## Part 2 — Bugs found and fixed

### 🐞 BUG-1 (high severity): one malformed record aborted the whole batch
A record missing a timestamp (`entra_signin`) or with a non-numeric `EventID` (`windows_security`)
raised and **aborted normalization of the entire batch**. Because normalization runs at report-build
time, a single bad stored log line from a vendor would have meant **no report at all** for the
school that day — a silent, total failure exactly when the school needs the report.

**Fix:** `to_events` is now resilient — each record is normalized in isolation and a malformed one is
skipped (counted in `to_events_stats`), never allowed to abort the batch. The two connectors that
threw now also skip bad records cleanly. Verified: malformed records are dropped, valid records in
the same batch still process. Regression test added (`tests/test_content_filter.py::TestRobustness`).

### 🐞 BUG-2 (gap): Securly was not supported
The build connected to Google and O365 but had **no content-filter connector** — Securly was a
documented gap (K12-G-011). **Fixed:** added a `content_filter` connector (Part 3).

*(A third, minor hygiene issue — `atd/collect/__main__.py` running on import — was found and fixed in
the prior deep vet; see `VALIDATION_REPORT.md`.)*

---

## Part 3 — Securly / content-filter support (new, privacy-bounded)

The standing privacy rule is **security telemetry only** — no student browsing, searches, or
safety/wellbeing flags (self-harm, bullying), which stay with the filter under its own policy. The
new connector enforces that by design:

- **Allow-list, not block-list.** Only malware, exploit, spyware, cryptomining, phishing, and
  **botnet / command-and-control** categories are kept. Unknown categories are **dropped**, so a new
  category can never leak student browsing in.
- **Domain only.** The site's domain is stored, never the full URL (paths and tokens are stripped).
- **Minimized before storage.** For the export/drop path, non-security rows are discarded *before*
  anything is written to disk — self-harm and social-media rows never land on the server.
- **New detector — infected devices.** Repeated **command-and-control** blocks from one device →
  CRITICAL ("device is calling out to criminals; ransomware often follows"); repeated malware blocks
  → HIGH. Mapped to the ransomware tile as an early-warning precursor. Students stay pseudonymized.

Set up via a `securly_*.csv` export into `inbox/` (see `kit/collect.example.toml` →
`[filedrop.feeds.securly]`). Works the same for Lightspeed, GoGuardian, and iboss by mapping columns.

---

## Part 4 — Performance

Google + O365 traffic, mixed benign + attacks, measured end to end:

| Events | Normalize | Analyze | Total |
|---:|---|---|---|
| 10,000 | 0.03 s (~347k/s) | 0.01 s (~858k/s) | ~0.04 s |
| 50,000 | 0.23 s (~218k/s) | 0.06 s (~817k/s) | ~0.29 s |
| 100,000 | 0.56 s (~178k/s) | 0.16 s (~635k/s) | ~0.72 s |

**Conclusion:** a large district's daily identity volume is processed in **well under a second per
pass** on a modest server, with no database required (incidents persist to an atomic JSON store).
The K-12 analyzer is near-linear in event count.

**Scaling notes (not bugs):**
- The spray→success check scans events per spraying IP: O(spray-IPs × events). Bounded in practice
  (few spraying IPs); worth revisiting only for pathological single-IP sprays at millions of events.
- The engine's cross-source *campaign* correlator is O(n²) over active sources (`ATD-H-014`), but it
  is **not** on the K-12 analysis path — the K-12 detectors do not use it.
- For very large districts (multi-million events/day), an incremental/windowed mode and an optional
  SQLite/Redis store are the right next step (roadmap **F9**).

---

## Part 5 — New features to improve the build for K-12

Prioritized, with the reason each matters to a school. ✅ = delivered in this pass.

### High value
- **F1 ✅ Content-filter security connector (Securly/Lightspeed/GoGuardian/iboss).** Catches infected
  devices and C2 callbacks — the step before ransomware. *(Extend to Fortinet/Palo Alto threat logs.)*
- **F2 ✅ Endpoint / EDR connector** (Microsoft Defender for Endpoint via Graph; CrowdStrike / Jamf via
  export). Detects ransomware behavior, command-and-control, credential theft, lateral movement, and malware;
  blocked attempts are still raised. The strongest infection signal.
- **F3 Cross-platform identity map.** An aliases file linking a person's Google, O365, SIS, and
  portal usernames, so a takeover on one platform raises risk on their others even when usernames
  differ. (Surfaced by the correlation test above.)
- **F4 ✅ Malformed-record resilience** (done) **+ surface skipped-record counts in `doctor`** so a
  data-quality problem with a feed is visible rather than silent.
- **F5 Vendor-specific SIS parsers** (PowerSchool/Infinite Campus/Veracross/Blackbaud native formats)
  and **MDM asset inventory** (Intune/Jamf/Mosyle/Google Admin) for device and exposure context.

### Medium value
- **F6 Per-user risk score.** Combine a person's signals across platforms into one rolling risk
  number, so "this teacher clicked a phish *and* signed in from abroad *and* made a mailbox rule"
  surfaces as one high-risk account, not three separate findings.
- **F7 Weekly trend report & metrics** (incidents over time, time-to-detect, repeat offenders) for
  leadership and for the pilot.
- **F8 Cyber-insurance readiness report** (K12-G-013): MFA coverage, immutable backups, endpoint
  protection, patch SLAs — mapped to common insurer questionnaires.
- **F9 Two-way chat approvals** — approve/reject response actions from buttons in Teams/Google Chat,
  and **SOAR/ticketing** hooks (ServiceNow/Jira/Freshservice).
- **F10 HR joiner/mover/leaver checks** (K12-G-015): flag active accounts for staff who have left.
- **F11 Auto-tuning from pilot labels** — apply the pilot's suggested thresholds with one command.

### Added since
- **✅ Phishing-training results** (KnowBe4 / export, read-only): simulation failures drive training and nudge
  risk up; reporting lowers it. No sending capability is included — that stays with an authorized platform.

### Scale / breadth
- **F12 Streaming/incremental analysis + optional SQLite/Redis store** for very large districts.
- **F13 Building/IoT network monitoring** (cameras, door access, PA, VoIP) via firewall flow
  (K12-G-010).
- **F14 LMS connectors** (Classroom/Canvas/Schoology) (K12-G-016).
- **F15 Multi-school / MSP mode** — one deployment covering several schools with separate baselines
  and reports (K12-G-017).
- **F16 MFA-coverage & posture dashboard** — who still lacks MFA, which admin accounts are exposed.

---

## Summary

The build connects to Google Workspace and O365 together, correlates a person's activity across both
automatically, and handles a large district's volume in under a second. Two robustness issues were
found and fixed (the batch-abort bug was the important one). Securly is now supported, security-only,
with student privacy enforced at both the connector and the storage layer. The two highest-impact features identified — the EDR connector (F2) and the cross-platform identity map
(F3) — are now built and tested.
