# Changelog

## 1.4.0 — 2026-11-30

- **Verification for users:** `TESTING.md` methodology, a one-command `verify.py` (PASS/FAIL from the repo
  root), and a committed `test-results.txt` of expected output. Browser-upload publishing guide (`PUBLISH.md`).
  Added a "Benefits for a school district" section to the README and regenerated screenshots to show the
  People-at-risk and Phishing-training sections.
- **Documentation expanded for capabilities and extensibility:** new `CAPABILITIES.md` (complete catalog of
  connectors, threats, events, outputs, commands, and config, generated from the code) and `docs/EXTENDING.md`
  (step-by-step guides to add connectors, detectors, pullers, alert channels, and profiles, with the `Event`
  and `K12Finding` contracts). Added a `docs/` index and cross-linked README, CONTRIBUTING, and ARCHITECTURE.


- **New: phishing-training results** (`phishing_sim` connector + `src/atd/k12/training.py`). Reads
  simulation outcomes from KnowBe4 (Reporting API) or any platform's export — who clicked, entered
  data in the sim, or reported it. Produces training recommendations and top-reporter credit, and
  nudges the per-user risk score (failures up, reporting down) with a safeguard so a credit can never
  hide a real HIGH/CRITICAL incident. Shown as a "Phishing training" report section and
  `k12_report.py --training`. **Reads results only — it never sends simulations.**
- 267 tests.

## 1.3.0 — 2026-11-30

- **New: per-user risk score** (`src/atd/k12/risk.py`). Collapses each person's findings across all systems
  into one rolling 0–100 score and band, with recency decay and a reward for diverse signals over repeats
  (several different warning signs on one account = treat as compromised). Surfaced as a "People at risk"
  section in the report, a leadership banner, and `k12_report.py --risk`. Built on the identity map so
  cross-platform signals aggregate; students stay pseudonymized.
- Report hardened against partial findings.
- 257 tests.

## 1.2.0 — 2026-11-30

- **New: EDR connector** (`edr_alert`) — Microsoft Defender for Endpoint (Graph `alerts_v2`),
  CrowdStrike, and Jamf Protect (via export). Detects ransomware behavior, command-and-control,
  credential theft, lateral movement, and malware; blocked attempts are still raised; only
  detection metadata is read (no file contents).
- **New: cross-platform identity map** (`[identity]`) — links a person's usernames across Google,
  O365, AD, SIS, and the portal to one canonical id, so a takeover on one platform raises risk on
  the others and findings group by person. Impossible travel now spans platforms; students stay
  pseudonymized.
- 247 tests.

## 1.1.0 — 2026-11-30

- **Multi-system validation** (`MULTISYSTEM_VALIDATION.md`): confirmed Google Workspace + O365
  coexistence and automatic cross-platform correlation by account; measured performance
  (100k events in ~0.7s).
- **Fixed (high):** a single malformed record no longer aborts a normalization batch — one bad
  vendor log line could previously mean no report for the school. Resilient `to_events` + connector
  guards + regression test.
- **New: Securly / content-filter connector** (`content_filter`), security categories only
  (malware / phishing / command-and-control), domain-only, non-security rows dropped before storage;
  infected-device / C2 detector mapped to the ransomware tile.
- Prioritized feature roadmap for K-12 added.

## 1.0.0 — 2026-11-30

First public release.

- Detection engine for agentic/automated intrusions (velocity, adaptivity, low-and-slow,
  focused-breach, cross-source correlation) with an evaluation harness and per-signal ROC.
- K-12 layer: deployment profiles; connectors for Microsoft 365/Entra, Google Workspace,
  Active Directory/Windows, the student information system, email security (Defender/Proofpoint/
  Google), backups, and the Clever/ClassLink portal; detectors for the four priority K-12 threats.
- Student-privacy controls: HMAC pseudonyms, authorized logged reveal, 90-day retention.
- Collection kit (three lanes), self-hosted; `doctor` health checks.
- Alerts (Teams/Google Chat/email/ntfy) with dedup, escalation, after-hours paging, digests.
- School-calendar awareness; `[[planned]]` activity and `[profile_overrides]` tuning.
- Approval-gated response actions (separate least-privilege app, dry-run first).
- Pilot / shadow-mode workflow with labeling, per-detector precision, and GO / NOT YET.
- Dashboard, leadership + IT reports, and a full non-technical runbook.
- 226 automated tests; deep vet in `VALIDATION_REPORT.md`.
