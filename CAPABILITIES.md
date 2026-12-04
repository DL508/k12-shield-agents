# Capabilities Reference

A complete, accurate catalog of what K-12 Shield Agents can do today (v1.4.0). It is the single place
to understand the system's capabilities. To *add* capabilities, see [`docs/EXTENDING.md`](docs/EXTENDING.md).

- **What it is:** a defensive, self-hosted, privacy-first security monitor for schools.
- **What it does:** reads logs the school already produces, normalizes them, detects the threats school
  IT ranks highest, scores per-user risk, and drives human-approved response — all on your own server.
- **What it never does:** attack, scan, or probe anything; monitor student content/browsing/wellbeing;
  send phishing or any deceptive messages; move data off your infrastructure.

---

## 1. Data sources & connectors

Each connector maps one source family's raw records into the common event vocabulary (§3). "Collected by"
is how records reach the connector.

| System | Connector | Collected by | Produces (normalized events) |
|---|---|---|---|
| Microsoft 365 / Entra sign-ins | `entra_signin` | Graph `signIns` (`GraphSignIns`) | signin_success/failure, mfa_denied, account_lockout |
| Microsoft 365 unified audit | `m365_audit` | Management Activity API (`M365Audit`) or Wazuh O365 bridge | mailbox_rule_created, oauth_consent, admin_role_granted, file_modified/deleted/renamed |
| Google Workspace | `google_reports` | Admin SDK Reports (`GoogleReports`) + GeoIP | signin_success/failure, mfa_denied, admin_role_granted, oauth_consent, file_*, mailbox_rule_created |
| Active Directory / Windows | `windows_security` | Wazuh agent → `WazuhBridge` | signin_*, account_lockout, account_created, admin_role_granted, service_installed, shadow_copy_deleted, backup_deleted, security_log_cleared, security_tool_disabled |
| Student information system | `sis_audit` | export → file drop | sis_export, sis_record_view |
| Backup consoles (Veeam, Datto…) | `backup_audit` | export → file drop | backup_deleted, backup_policy_changed, backup_job_disabled |
| Email security | `email_security` | `DefenderEmail` (Graph hunting), `ProofpointTAP`, `GoogleAlertCenter`, or export | phish_delivered/removed/clicked/click_blocked/reported |
| SSO portals (Clever, ClassLink) | `sso_access` | export → file drop | signin_*, mfa_denied, sso_impersonation, sso_password_reset, sso_vendor_access |
| Content filter (Securly, Lightspeed, GoGuardian, iboss) | `content_filter` | export → file drop | web_malware_block, web_c2_block, web_phish_block (security categories only, domain only) |
| Endpoint / EDR (Defender for Endpoint, CrowdStrike, Jamf) | `edr_alert` | `DefenderEndpoint` (Graph `alerts_v2`) or export | edr_ransomware, edr_c2, edr_credential_theft, edr_lateral, edr_exploit, edr_malware, edr_alert |
| Phishing-simulation results (KnowBe4) | `phishing_sim` | `KnowBe4Phishing` API or export | sim_clicked, sim_data_entered, sim_reported, training_overdue/completed (reads results only) |

**Collection kit (three lanes):** Lane A = cloud APIs (no SIEM needed), Lane B = Wazuh bridge for on-prem,
Lane C = export drop folder. Features: per-source checkpoints, duplicate drop, atomic JSON storage, 90-day
retention, resilient normalization (one malformed record never aborts a batch), and a plain-language
`doctor` health check.

---

## 2. Threats detected

| Threat (leadership tile) | Detectors | Catches |
|---|---|---|
| **Staff / student account takeover** | `detect_identity`, `detect_post_compromise`, `detect_phishing`, `detect_sso` | password spray (± success), MFA fatigue, brute force, impossible travel, unexpected country, suspicious mailbox rules, unverified OAuth grants, admin rights granted, phishing click→takeover chains, SSO impersonation, vendor portal access |
| **Student records theft** | `detect_sis_exfil` | bulk SIS exports (per account per hour; far lower bar for vendor/support accounts — the PowerSchool vector) |
| **Ransomware** | `detect_ransomware`, `detect_web_threats`, `detect_edr` | backup tampering, shadow-copy deletion, cleared logs, disabled security tools, a service pushed to many hosts, mass file changes, a "staging" combination, infected-device C2/malware blocks, EDR ransomware behavior / lateral movement / credential theft |

Students and staff are baselined separately. Severity and routing adapt to the school calendar (§4).

---

## 3. Normalized event vocabulary

Every connector emits `Event`s in one common language, so detectors are source-independent.

- **Identity/access:** signin_success, signin_failure, mfa_denied, account_lockout, account_created,
  admin_role_granted, oauth_consent, mailbox_rule_created
- **SSO:** sso_impersonation, sso_vendor_access, sso_password_reset
- **Student records:** sis_export, sis_record_view
- **Ransomware / endpoint:** file_modified/deleted/renamed, backup_deleted/policy_changed/job_disabled,
  shadow_copy_deleted, security_log_cleared, security_tool_disabled, service_installed,
  edr_ransomware/c2/credential_theft/lateral/exploit/malware/alert, web_malware_block/c2_block/phish_block
- **Email:** phish_delivered/removed/clicked/click_blocked/reported
- **Training:** sim_clicked, sim_data_entered, sim_reported, training_overdue/completed

The `Event` schema (ts, source_ip, event_type, target, actor, technique, outcome, detail) is documented in
[`docs/EXTENDING.md`](docs/EXTENDING.md).

---

## 4. Cross-cutting capabilities

- **Cross-platform identity map** (`[identity]`) — links a person's usernames across Google, O365, AD, SIS,
  and the portal to one canonical id, so signals aggregate and impossible travel can span platforms.
- **Per-user risk score** (`risk`) — collapses a person's signals across all systems into one rolling
  0–100 score (recency decay + a reward for diverse signals over repeats). Shown in the report and
  `k12_report.py --risk`.
- **Phishing-training results** (`phishing_sim` + `training`) — reads simulation outcomes to produce
  training recommendations and nudge risk (failures up, reporting down, with a safeguard so a credit can't
  hide a real incident). Reads results only — never sends.
- **School-calendar awareness** (`[calendar]`) — breaks/holidays/summer/testing change thresholds, severity,
  routing, digests, and what baselines learn from. Import from `.ics` with `collect calendar-import`.
- **Planned activity** (`[[planned]]`) — declare known legitimate work (a reporting export, a maintenance
  window, a staff trip) so matching findings drop to LOW with the reason, shown but not paging anyone.
- **Threshold tuning** (`[profile_overrides]`) — adjust any profile threshold without code, driven by the
  pilot report's suggestions.
- **Baseline learning** — fit intensity/velocity thresholds from the site's own benign/human traffic.
- **Privacy** — student identifiers are keyed-HMAC pseudonyms everywhere; real identities are revealed only
  through an authorized, logged call; data is deleted after 90 days and never sent to outside AI services.

---

## 5. Outputs

- **Report** (`k12_report.py`) — a single HTML file with a **Leadership view** (threat tiles, a high-risk
  banner, decisions needed) and an **IT view** (People-at-risk ranking, findings, Phishing-training section,
  approval-required actions, evidence). Students pseudonymized.
- **Dashboard** (`dashboard.py`) — a live incident dashboard.
- **Alerts** (`alerts`) — channels: Microsoft Teams (Workflows), Google Chat, email, ntfy phone push, generic
  webhook. Policy: dedup, escalation re-alerts, after-hours paging for CRITICAL only (stale findings don't
  page), school-hours digests, flood control (ransomware never summarized), fallback + retry, and a
  privacy-`minimal` mode for off-site channels.
- **Approval-gated response** (`respond`) — one-click sign-out / password reset / disable via Microsoft Graph
  and Google Directory, or a reviewed PowerShell script for AD. Separate least-privilege app; opening a link
  only shows a confirmation; protected accounts refused; hourly cap; dry-run first; audit log; undo.
- **Pilot / shadow mode** (`pilot`) — record findings, label them in a spreadsheet, get per-detector precision,
  volume per week, tuning suggestions, and a GO / NOT YET recommendation before go-live.

---

## 6. Command reference

Run from the project folder (no environment setup needed):

| Command | Does |
|---|---|
| `python monitor.py collect init --profile …` | create `collect.toml` and folders |
| `python monitor.py collect doctor [--live]` | plain-language health check of every source |
| `python monitor.py collect run [--once\|--every N]` | collect from all enabled sources |
| `python monitor.py collect calendar-import file.ics` | draft a `[calendar]` section |
| `python monitor.py alerts test` | send a test to every channel |
| `python monitor.py alerts run [--dry-run]` | deliver alerts (or preview) |
| `python monitor.py pilot record\|export\|import\|report\|evaluate` | the shadow-mode pilot workflow |
| `python monitor.py respond sync\|list\|approve\|reject\|undo\|serve` | approval-gated response actions |
| `python k12_report.py [--data DIR][--config F][--days N][--risk][--training][--serve]` | build the report |
| `python dashboard.py [--serve]` | build the live dashboard |

---

## 7. Configuration reference (`collect.toml`)

| Section | Purpose |
|---|---|
| `[general]` | profile, data/state dirs, retention, lookback |
| `[microsoft]` | O365/Entra app (sign-ins, audit, and Defender email/endpoint) |
| `[google]` | Google Workspace service account |
| `[wazuh]` | on-prem Windows/AD bridge |
| `[filedrop]` + `[filedrop.feeds.*]` | export drop folder (SIS, backup, SSO, content filter, EDR, phishing-sim) |
| `[edr]` | endpoint detection (Defender for Endpoint) |
| `[phishing_sim]` | KnowBe4 / simulation results |
| `[email_security]` | Defender / Proofpoint / Google phishing |
| `[geoip]` | add countries to Google/SSO sign-ins |
| `[identity]` | cross-platform identity map |
| `[calendar]` | school calendar |
| `[[planned]]` | planned legitimate activity |
| `[profile_overrides]` | threshold tuning |
| `[pilot]` | go-live criteria |
| `[alerts]` + `[alerts.channels.*]` | alert routing and channels |
| `[respond]` | response-action app (write access; off by default) |

Full annotated example: `kit/collect.example.toml`.

---

## 8. Deployment profiles

`small_private` (≈600 students), `mid_district` (≈2,500), `large_district` (≈5,000). They differ in
scale-sensitive thresholds (31 tunable fields), likely SIS, collector recommendation, and staffing
assumptions. Any field can be overridden per-site via `[profile_overrides]`.

---

## 9. Boundaries (what it will not do)

- No offensive capability — it never scans, exploits, or probes.
- No student content, browsing, searches, or wellbeing flags — security events only. (Content-filter data is
  restricted to security categories and domains.)
- No phishing-sending tooling — it reads simulation *results* only; run simulations from an authorized
  platform (KnowBe4, Microsoft Attack Simulation Training, GoPhish) for consenting **staff**, never students.
- Nothing leaves your infrastructure, and nothing is sent to outside AI services.

See [`K12_ASSESSMENT.md`](K12_ASSESSMENT.md) for fit-and-gap detail, [`VALIDATION_REPORT.md`](VALIDATION_REPORT.md)
and [`MULTISYSTEM_VALIDATION.md`](MULTISYSTEM_VALIDATION.md) for validation, and
[`docs/EXTENDING.md`](docs/EXTENDING.md) to add new functionality.
