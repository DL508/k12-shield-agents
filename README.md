<div align="center">

<img src="assets/banner.png" alt="K-12 Shield Agents" width="100%">

# K-12 Shield Agents

**Open-source, self-hosted, privacy-first security monitoring built for schools.**
It reads the logs your school already has and tells you, in plain language, when something
looks like an attack — a stolen staff password, a misused student account, bulk theft of
student records, or the early signs of ransomware. It **never attacks, scans, or probes
anything.** A smoke detector, not a fire drill.

[![License: MIT](https://img.shields.io/github/license/DL508/k12-shield-agents)](LICENSE)
[![CI](https://github.com/DL508/k12-shield-agents/actions/workflows/ci.yml/badge.svg)](https://github.com/DL508/k12-shield-agents/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/DL508/k12-shield-agents?include_prereleases)](https://github.com/DL508/k12-shield-agents/releases)
[![Stars](https://img.shields.io/github/stars/DL508/k12-shield-agents?style=flat)](https://github.com/DL508/k12-shield-agents/stargazers)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Tests](https://img.shields.io/badge/tests-226%20passing-brightgreen)
![Scope](https://img.shields.io/badge/scope-defensive%20only-0a7)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen)](CONTRIBUTING.md)

[**Demo**](DEMO.md) · [**Beginner Runbook**](SCHOOL_SECURITY_RUNBOOK.md) · [**Setup Guide**](COLLECTION_SETUP.md) · [**Report an issue**](https://github.com/DL508/k12-shield-agents/issues)

<img src="assets/demo.gif" alt="Demo" width="90%">

</div>

---

## Why I built this

I built K-12 Shield Agents because schools are attacked constantly and defended by almost no one.
About half of districts report a cyber incident each year, phishing is the top way in, and the
typical district has a security team of one or two people — often a single IT generalist already
running everything else. Meanwhile the data at stake belongs to children. Enterprise security
monitoring exists, but it's priced for banks, not elementary schools.

So this is a free, open-source, self-hosted alternative that a non-specialist can actually run: it
reads the logs schools already generate (Microsoft 365, Google, the student information system,
email, the Clever/ClassLink portal), flags the few events that matter, explains them in plain
English, and — only ever with a human's approval — helps act on them. Student privacy is built in,
not bolted on. It's deliberately **defensive only**: it watches and warns; it never touches anyone
else's systems.

If it helps one school catch a stolen password before it becomes a ransomware headline, it was
worth building.

## Benefits for a school district

- **Protection a small team can actually run.** Built for the one or two people who are the whole IT
  department — plain-language alerts, a `doctor` self-check, and a report a principal can read.
- **Free and self-hosted.** No per-seat licensing; runs on a small server you already have. The budget cost is
  staff time, not a six-figure SOC contract.
- **Covers the threats that actually hit schools** — phishing-driven account takeover, student-record theft,
  and ransomware — across Microsoft, Google, the SIS, email, endpoints, the content filter, and the sign-in
  portal, correlated into one picture per person.
- **Student privacy by design.** Security events only; student identities pseudonymized; data stays on your
  server; nothing goes to outside AI services — which helps with FERPA/COPPA posture (confirm with counsel).
- **Faster, calmer response.** After-hours paging only for the truly urgent, a school-hours digest for the
  rest, and one-click, human-approved containment when you choose to enable it.
- **Insurance- and audit-friendly.** Measurable detection, an audit log, and a validation methodology
  (`TESTING.md`) you can show an insurer or board.
- **Prove it before you trust it.** A 2–4 week shadow-mode pilot measures accuracy on your own data and gives a
  plain GO / NOT YET before anything pages a phone or touches an account.

## What it watches for

The four threats school IT teams rank highest:

| Threat | What it looks like | Example warning sign |
|---|---|---|
| 🔒 **Ransomware** | Criminals locking school files for ransom | Backups changed or deleted, then one program pushed to many servers |
| 👤 **Staff account takeover** | A stolen staff password, usually from phishing | Dozens of rejected sign-in prompts, then one approved from abroad |
| 🎒 **Student account compromise** | Someone else using a student's login | One student signing in from two countries within an hour |
| 📄 **Student records theft** | Bulk copying from the student information system | A vendor support account exporting thousands of records at 2 a.m. |

## Features

**At a glance:** 11 source connectors · 10 collection pullers · 8 detectors across 3 threat areas · cross-platform identity + per-user risk · calendar awareness · alerts, dashboard, reports, pilot, and approval-gated response · 267 tests. Full catalog in [CAPABILITIES.md](CAPABILITIES.md).

- 🧩 **Connects what you already run** — Microsoft 365 / Entra, Google Workspace, Active
  Directory / Windows, your SIS (PowerSchool, Infinite Campus, Veracross, Blackbaud), email
  security (Defender, Proofpoint, Google), **endpoint/EDR (Defender for Endpoint, CrowdStrike, Jamf)**,
  **content filters (Securly, Lightspeed, GoGuardian, iboss — security categories only)**, backups,
  and the Clever / ClassLink portal.
- 🔗 **Cross-platform identity map** — links a person's accounts across systems, so a takeover on one
  platform raises risk on their others and findings group by person.
- 📈 **Per-user risk score** — collapses a person's signals across all systems into one rolling number, so a
  stolen account with several warning signs surfaces as one high-risk person, not scattered findings.
- 🎓 **Phishing-training results** — reads outcomes from your authorized simulation platform (KnowBe4 or any
  export): failures drive training recommendations and nudge risk up, reporting lowers it. It reads results
  only — it never sends simulations.
- 🛰️ **No SIEM required** — a self-hosted collection kit pulls logs directly from cloud APIs, with
  a bridge to Wazuh for on-prem servers and a drop-folder for exports.
- 🕵️ **Detection tuned to schools** — password spray, MFA fatigue, impossible travel, phishing
  click → takeover chains, bulk SIS exports, and ransomware staging — students and staff baselined
  separately.
- 📅 **Calendar-aware** — knows breaks, holidays, summer, and state-testing windows, so a quiet
  holiday and a busy testing day aren't treated the same.
- 🙈 **Privacy-first** — student identities are pseudonymized everywhere and revealed only through
  an authorized, logged request; data stays on your server; nothing goes to outside AI services.
- 🔔 **Alerts that respect your time** — Teams, Google Chat, email, or phone push, with
  deduplication, after-hours paging for urgent findings only, and a school-hours digest for the rest.
- ✅ **Human-approved response** — optional one-click *sign out / reset password / disable account*,
  where opening the link only shows a confirmation and a named person must approve.
- 📊 **Pilot before you trust it** — a shadow-mode workflow measures accuracy on your own data and
  gives a clear **GO / NOT YET** before anything pages a phone.
- 📖 **Written for non-experts** — a complete plain-language runbook, a leadership one-pager, and a
  dashboard anyone can read.

## Screenshots

<div align="center">
<img src="assets/report-leadership.png" alt="Leadership view" width="48%">
<img src="assets/report-it.png" alt="IT view" width="48%">
</div>

The IT view shows the **People-at-risk** ranking (per-user risk across all systems) and the
**Phishing-training** results. See the full walkthrough in [**DEMO.md**](DEMO.md).

## How it works

```
   Your systems            Collection kit            Detection              Output
 ┌────────────────┐   ┌──────────────────────┐  ┌────────────────┐  ┌──────────────────┐
 │ Microsoft 365  │   │ Lane A  cloud APIs    │  │ normalize to   │  │ leadership + IT  │
 │ Google         │─► │ Lane B  Wazuh bridge  │─►│  common events │─►│   report         │
 │ AD / Windows   │   │ Lane C  export drop   │  │ K-12 detectors │  │ alerts (dedup,   │
 │ SIS · email    │   │ (checkpoints, dedup,  │  │ calendar-aware │  │   paging, digest)│
 │ Clever/ClassL. │   │  90-day retention)    │  │ pseudonymized  │  │ approval-gated   │
 └────────────────┘   └──────────────────────┘  └────────────────┘  │   response       │
       read-only            self-hosted             on your server  └──────────────────┘
```

The detection core began as a defensive engine for spotting automated/agentic intrusions; the K-12
layer builds school-specific connectors, detectors, and privacy controls on top. Engine internals
are in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Quick start (sample data, ~10 minutes)

You only need Python 3.11+.

```bash
git clone https://github.com/DL508/k12-shield-agents
cd k12-shield-agents

python k12_report.py --serve        # the school report (leadership + IT views)
python dashboard.py --serve         # the live dashboard
python monitor.py pilot evaluate    # accuracy on the built-in test scenarios
python -m unittest discover -s tests # 226 tests, standard library only
```

Then connect your real systems with the [**beginner runbook**](SCHOOL_SECURITY_RUNBOOK.md).

## Measured results (built-in evaluation set, synthetic)

11 attack scenarios and 11 benign look-alikes (testing-day typos, a registrar's export, staff
traveling abroad, a backup change), 10 randomized runs each:

| | No calendar | + calendar | + planned activity |
|---|---|---|---|
| **Attacks detected** | 91% | 100% | 100% |
| **False alarms on look-alikes** | 46% | 36% | **9%** |

These measure the *logic* on synthetic data. Real false-positive rates come from the 2–4 week pilot
on each school's own systems — which is why the pilot is a required step before go-live.

## Privacy & safety

- **Defensive and read-only.** The only component that can change an account is the optional
  response app, which runs as a separate least-privilege identity, acts only on human approval,
  refuses protected accounts, and ships disabled.
- **Security events only.** Never student content, browsing, or messages.
- **Students pseudonymized** by default; real names revealed only through an authorized, logged call.
- **Your data stays yours** — on your server, deleted after 90 days, never sent to outside AI services.
- Use it only on systems you own or are responsible for. This is engineering guidance, not legal
  advice; confirm FERPA/COPPA/state obligations with counsel.
- **No phishing-sending tooling, by design.** This project reads phishing-*simulation results* to drive
  training and risk; it never composes or sends deceptive messages. Run authorized simulations from a
  purpose-built platform (KnowBe4, Microsoft Attack Simulation Training, GoPhish) for consenting staff only —
  never students.

## Documentation

| Doc | For whom |
|---|---|
| [SCHOOL_SECURITY_RUNBOOK.md](SCHOOL_SECURITY_RUNBOOK.md) | **Start here.** Non-technical, start-to-finish setup and run guide. |
| [CAPABILITIES.md](CAPABILITIES.md) | **Complete capability catalog** — every connector, threat, event, output, command, and config. |
| [docs/EXTENDING.md](docs/EXTENDING.md) | **Developer guide** — how to add connectors, detectors, channels, and profiles. |
| [GETTING_STARTED.md](GETTING_STARTED.md) | The 10-minute "just show me the dashboard" version. |
| [COLLECTION_SETUP.md](COLLECTION_SETUP.md) | Exact clicks to connect each system (Microsoft, Google, SIS, etc.). |
| [DEMO.md](DEMO.md) | A guided tour of the sample day. |
| [K12_ASSESSMENT.md](K12_ASSESSMENT.md) | What it does, what it covers, and its limits (technical). |
| [VALIDATION_REPORT.md](VALIDATION_REPORT.md) | The security review behind this release. |
| [MULTISYSTEM_VALIDATION.md](MULTISYSTEM_VALIDATION.md) | Multi-system (Google+O365+Securly) validation, performance, and the feature roadmap. |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | The underlying detection engine internals. |

## Tech stack

- **Python 3.11+**, standard library for the detection core and all 226 tests (no install needed to run them).
- **Optional:** `google-api-python-client` / `google-auth` (Google collection), `geoip2` (sign-in
  countries), Pillow (regenerating the demo images).
- **Pairs with free open-source infrastructure:** Wazuh (on-prem log collection), ntfy (phone push).
- No database required for a single-node school; incidents persist to an atomic JSON store.

## Roadmap

Open items from the assessment, contributions welcome:

- Vendor-specific SIS parsers and MDM asset inventory
- Firewall threat-log parsing and building-system (camera, door, PA, VoIP) network monitoring
- A cyber-insurance readiness report
- HR joiner/mover/leaver account-lifecycle checks
- Learning-platform (Classroom/Canvas/Schoology) connectors
- Multi-school / consortium mode

## Contributing

Defensive contributions are very welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). New detectors
need both an attack case and a benign look-alike case. Please read [SECURITY.md](SECURITY.md)
before reporting a vulnerability.

## License

[MIT](LICENSE) © 2026 DL508. Free to use, modify, and share. Protect your schools.

## Acknowledgements

Shaped by public guidance from **CISA's K-12 cybersecurity program**, the **CIS / MS-ISAC / CoSN**
State of K-12 Cybersecurity reporting, and the many school IT teams doing a lot with a little.
Built to pair with open-source tools like **Wazuh** and **ntfy**.
