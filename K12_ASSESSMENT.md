# K-12 Fit-and-Gap Assessment

**Audience:** school/district IT staff. **Scope:** a private independent school,
a 2,000–3,000-student district (200–300 staff), and a 4,000–5,000-student
district, operated by anyone from a single IT generalist to a dedicated team,
self-hosted on-prem or in the cloud, open source only. **Boundary:** security
telemetry only — sign-ins, admin changes, data access, backups, servers, network
threats. No monitoring of student content, browsing for wellbeing, or
communications (that stays with Lightspeed / GoGuardian / Securly under their own
policies). Every response action requires human approval.

## 1. What changes for K-12

The defender was built around autonomous attackers exploiting exposed services.
Schools are attacked mostly through **identities and vendors**, so the pivot
adds an identity- and data-centric layer on top of the existing detectors:

- About half of surveyed schools reported a cyber incident last year, and over
  11,600 incidents needed escalation among MS-ISAC's K-12 members in 2025–26;
  87% named phishing among their most common incidents; two-thirds of districts
  have a security team of one or two people (CIS / MS-ISAC / CoSN, *State of K-12
  Cybersecurity 2026*).
- Student identity harm is now districts' top concern, yet few feel confident
  addressing it (Clever, *Cybersecure 2026*).
- The PowerSchool breach (Dec 2024) used a **compromised credential** on a
  vendor support portal and a built-in **export tool** to dump the students and
  teachers tables — no malware, no exploit. Detection therefore has to watch
  *who exports how much*, including vendor/support accounts.
- CISA's priority steps for K-12 remain MFA, patching known-exploited
  vulnerabilities, tested backups, and minimizing exposure.

Sources: cisecurity.org/insights/white-papers/state-k-12-cybersecurity-report-2026 ·
clever.com Cybersecure 2026 report · techtarget.com and securityweek.com PowerSchool
coverage · cisa.gov/safeguard-k-12 · documentation.wazuh.com (office365 module).

## 2. Existing modules: fit for K-12

| Module | Fit | Notes |
|---|---|---|
| Fast tempo engine | **Adapt** | Still the right tool for exposed services (VPN, web portals, remote access). Less central in SaaS-first schools. |
| Low-and-slow / focused / combined detectors | **Applicable** | Map to on-prem AD and server intrusions; focused-breach logic complements ransomware staging. |
| Cross-source correlation | **Applicable** | Catches password sprays and probes distributed across many IPs. |
| Technique enrichment | **Adapt** | Needs FortiGate / Palo Alto threat-log mappings (gap K12-G-011). |
| Time normalization | **Applicable** | Essential: mixes cloud APIs with on-prem servers. |
| Baseline learning | **Adapt** | Must learn per group (student vs staff) and per school calendar (K12-G-012). |
| Exposure / priority scoring | **Adapt** | Needs an asset inventory; schools rarely have a CMDB — use MDM inventories (K12-G-009). |
| Stateful incidents, dedup, lifecycle | **Applicable** | As built. |
| Hardened AI triage + read-only MCP guard | **Optional** | Off by default; enable if a GPU host exists. |
| Eval harness / ROC | **Adapt** | Needs K-12 scenarios (K12-G-014). |
| IT dashboard | **Applicable** | The new K-12 report adds the leadership view. |

## 3. Built in this iteration (`src/atd/k12/`, `k12_report.py`)

- **Deployment profiles** — `small_private`, `mid_district`, `large_district`;
  thresholds scale with enrollment (the student-records alert level is 20% of
  enrollment for normal accounts, 50 records for vendor/support accounts).
- **Connectors** — Microsoft Entra sign-ins, Microsoft 365 unified audit,
  Google Workspace Reports API, Windows Security / Active Directory, a generic
  SIS audit format (PowerSchool, Infinite Campus, Veracross, Blackbaud), and a
  generic backup-console audit format.
- **Detectors for the four priority threats**
  - *Staff account takeover / student account compromise:* password spray (and
    spray-then-success), MFA fatigue (and approved prompt), brute force,
    impossible travel, unexpected country, suspicious mailbox rules (external
    forwarding / hiding mail), unverified OAuth grants, admin rights granted
    (CRITICAL when a student is involved). Escalates when the account already
    shows signs of takeover.
  - *Student records theft:* bulk SIS export per account per hour, with a much
    lower bar for vendor/support/integration accounts (the PowerSchool vector).
  - *Ransomware:* backup tampering, shadow-copy deletion, security-log clearing,
    security-tool disabling, the same service pushed to many hosts, mass file
    changes; two or more together raise a single CRITICAL "staging" finding.
- **Privacy** — keyed-HMAC pseudonyms for students everywhere they are shown;
  authorized, logged reveal; 90-day retention pruning; secret kept in a local
  `.atd_secret` file.
- **Routing** — CRITICAL after hours pages the profile's on-call contact;
  CRITICAL in hours goes straight to IT; everything else waits for the
  school-hours queue.
- **Report** — one HTML file with a plain-language *leadership view* (four
  threat tiles, decisions needed) and a detailed *IT view* (findings, accounts,
  approval-required actions, evidence).

Validated by 18 K-12 tests (129 total passing). The sample school day covers all
four threats; no student identifier appears in output.

## 4. System coverage

| Your system | Log source | Collector path | Connector | Status |
|---|---|---|---|---|
| Microsoft 365 / Entra | Unified audit; sign-in logs | Kit Lane A (Management Activity API + Graph), or Wazuh's Office 365 module via the bridge | `m365_audit`, `entra_signin` | Built end to end; Graph license tier [verify] |
| Google Workspace | Admin SDK Reports (login, admin, drive, token) | Kit Lane A (direct Reports API) + optional GeoIP | `google_reports` | Built end to end |
| On-prem Active Directory / Windows | Security + System event logs | Wazuh agent → kit Lane B bridge | `windows_security` | Built end to end |
| Clever / ClassLink | Clever access logs; ClassLink audit logs + login history | Export to drop folder (no API) | `sso_access` | Built; export columns [verify]; delay = export cadence |
| PowerSchool, Infinite Campus, Veracross, Blackbaud | SIS audit/export logs | Vendor export or API [verify per vendor] | `sis_audit` (generic) | Built generic; vendor parsers gap (K12-G-005) |
| Google Classroom, Canvas, Schoology, Seesaw | LMS audit | Varies | — | Gap, low priority (K12-G-016) |
| Google Admin, Intune, Jamf, Mosyle | Device inventory/compliance | API | — | Gap (K12-G-009) |
| Fortinet, Palo Alto | Firewall / IPS / flow | Syslog to collector | core enrichment | Partial (K12-G-011) |
| Endpoint / EDR (Defender for Endpoint, CrowdStrike, Jamf Protect) | Device alerts | Graph `alerts_v2` or export | `edr_alert` | **Built** |
| Identity across systems (Google/O365/AD/SIS/portal) | aliases map | directory/SIS export (CSV) | `[identity]` | **Built** |
| Per-user risk (all systems) | derived from findings | — | `risk` scorer | **Built** |
| Phishing-sim results / training | outcomes only | KnowBe4 API or export | `phishing_sim` | **Built (read-only)** |
| Lightspeed, GoGuardian, Securly, iboss | Filter blocks (security categories only) | Export to drop folder | `content_filter` | **Built** (Securly/export); extend Fortinet/Palo Alto threat logs (K12-G-011) |
| Email security | Phish delivered / clicked / removed / reported | Kit Lane A (Defender hunting, Proofpoint SIEM API, Google Alert Center) or export drop | `email_security` | Built end to end; Defender email data needs MDO Plan 2 [verify] |
| Backups | Backup console audit | Syslog/API | `backup_audit` (generic) | Built generic |
| HR system | Joiner/mover/leaver | Export | — | Gap (K12-G-015) |
| VoIP, door access, PA, copiers, cameras | Rarely useful logs | Firewall flow export (NetFlow/sFlow/IPFIX) | — | Gap (K12-G-010) |

## 5. Gap backlog

| ID | Priority | Gap | Why it matters |
|---|---|---|---|
| K12-G-001 | critical | ~~Collector deployment kit~~ **Built** — `src/atd/collect/`, `kit/`, `COLLECTION_SETUP.md`: three lanes (cloud APIs, Wazuh bridge, export drop), checkpoints, dedupe, 90-day retention, `doctor`, systemd/Docker | No SIEM today; nothing works until logs flow. |
| K12-G-002 | high | ~~Google Workspace collection path~~ **Built** — direct Reports API puller; no Wazuh needed | Google-first schools have no official Wazuh integration. |
| K12-G-003 | high | ~~Entra sign-in logs via Graph~~ **Built** — Graph puller; license tier still [verify] | MFA-denial and location detail; license-dependent. |
| K12-G-004 | high | ~~Clever / ClassLink SSO connector~~ **Built (export-based)** — Clever access logs and ClassLink audit/login exports via the drop folder; portal sign-ins feed the takeover detectors; impersonation and vendor-access detectors; stale findings don't page at night. Neither vendor offers a sign-in log API, so detection is delayed by the export cadence | One stolen SSO account opens every app. |
| K12-G-005 | high | **Vendor-specific SIS parsers + vendor-account inventory** | The PowerSchool vector was a vendor support path. |
| K12-G-006 | high | ~~Email security connector~~ **Built** — Defender for Office 365 (Graph hunting), Proofpoint TAP/Essentials, Google Alert Center, export drop; data minimized to domains; detects clicks, phish→sign-in chains, campaigns; escalates post-click mailbox rules | Phishing is the #1 vector; a clicked phish should raise identity risk. |
| K12-G-007 | high | ~~Alert delivery~~ **Built** — `src/atd/alerts/`: Teams (Workflows), Google Chat, email, ntfy on-call push, webhook; dedupe, escalation re-alerts, school-hours digests, flood control (ransomware never summarized), fallback and retry, privacy-minimal mode | Routing is decided but not yet sent anywhere. |
| K12-G-008 | med-high | ~~Approval-gated response actions~~ **Built** — separate least-privilege app (`src/atd/respond/`): revoke sessions / reset password / disable via Microsoft Graph and Google Directory, reviewed PowerShell for AD; link opens a confirmation only, named approval required; protected accounts, hourly cap, expiry, identity validation, audit log, undo, dry-run first | Lets a lone IT generalist act in one click. |
| K12-G-009 | medium | **Asset inventory from MDM** for exposure scoring | Schools rarely have a CMDB. |
| K12-G-010 | medium | **Building/IoT flow detection + segmentation check** | Cameras, door access, PA, VoIP, copiers. |
| K12-G-011 | medium | ~~Content-filter connector~~ **Built (Securly/Lightspeed/GoGuardian/iboss, security categories only)** — infected-device / C2 detection, domain-only, non-security rows dropped before storage. Firewall/IPS threat-log parsing still open. | Network-side ransomware and C2 signals. |
| K12-G-012 | medium | ~~Calendar-aware baselines~~ **Built** — `src/atd/k12/calendar.py` + `.ics` import: student thresholds loosened in testing windows; data-movement thresholds tightened and ransomware/admin-grant severity raised in breaks; break days route as after-hours; weekly digests in breaks; baselines learn from regular school days only | Breaks, summer, testing windows look nothing like term time. |
| K12-G-013 | medium | **Cyber-insurance posture report** | MFA coverage, immutable backups, endpoint protection, patching. |
| K12-G-014 | medium | ~~K-12 eval scenarios + lab validation~~ **Built** — `src/atd/k12/evaluation.py` (11 attack and 11 benign look-alike scenarios), `[[planned]]` activity, `[profile_overrides]`, and the shadow-mode pilot (`python -m atd.pilot`): spreadsheet labeling, per-detector precision, volume per week, tuning suggestions, GO / NOT YET | Measured rates, not assumed ones. |
| K12-G-015 | low-med | **HR lifecycle checks** | Leavers' accounts still active. |
| K12-G-016 | low | **LMS connectors** | Mostly content; lower security value. |
| K12-G-017 | low | **Multi-school mode** | For a consortium or MSP running several schools. |

## 5a. Measured on the K-12 evaluation set (mid-size district, 10 randomized cases per scenario)

| | No calendar | + calendar | + planned activity |
|---|---|---|---|
| Attack detection (11 attack scenarios) | 91% | 100% | 100% |
| Benign false alarms (11 look-alike scenarios) | 46% | 36% | 9% |

- **The calendar** catches a staff account exporting records over break (below the school-day bar) and silences
  testing-day typos from the school's shared address.
- **Planned activity** removes the three legitimate-but-alarming cases: the state-reporting export, a backup
  retention change, and conference travel. Ransomware staging by the same backup admin is still CRITICAL.
- **The honest residual** is families traveling abroad over break. It stays a MEDIUM digest item, because no school
  can declare every family trip.
- **These are synthetic scenarios:** they show the logic works and where noise comes from. Real rates come from the
  pilot on each school's own data (`COLLECTION_SETUP.md` step 12).

## 6. Privacy and compliance design

Public districts: FERPA, COPPA, CIPA, and state student-privacy and
breach-notification laws. Independent schools that receive no federal education
funds often fall outside FERPA but still face COPPA, state breach-notification
law, and contractual duties. The design minimizes exposure under all of them:
all data on the school's infrastructure; security telemetry only; student
identifiers pseudonymized in every output; real identities revealed only through
an authorized, logged call; 90-day raw retention. This is engineering guidance,
not legal advice — confirm obligations with counsel.

## 7. Honest limits

- Thresholds are starting points; calibrate with the baseline learner over 2–4
  weeks of real data, per group and per school calendar.
- Vendor log fields marked *[verify]* must be confirmed against each tenant and
  license tier.
- Synthetic validation proves the logic, not production false-positive rates.
- The profiles assume one timezone per school (`utc_offset_hours`).
