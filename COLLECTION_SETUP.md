# Log Collection Setup — for School IT

This kit gets security logs from your school systems into the files the school
security report reads. Budget one afternoon for a small school and a day for a
district with on-prem servers. Everything is read-only: the kit never changes
anything in Microsoft, Google, Active Directory, or your SIS.

## Pick your path

| Your school | Lanes to set up | Skip |
|---|---|---|
| Google-first independent school, Chromebooks/Macs, no Windows servers | A (Google) + C (SIS/backup exports) | B — no Wazuh needed |
| Microsoft 365 school, no on-prem servers | A (Microsoft) + C | B |
| District with Active Directory, file/backup servers | A (Microsoft and/or Google) + B (Wazuh) + C | — |

Every school should also connect its email protection (step 6): phishing is the most common way in.

- **Lane A** pulls from cloud APIs directly (sign-ins, mailbox rules, admin changes, file activity).
- **Lane B** uses the free Wazuh agent for Windows servers and domain controllers.
- **Lane C** imports exports from your SIS and backup console that you drop into a folder.

## 1. Install (any Linux server or VM; 2 CPU / 4 GB RAM is plenty for a district)

```
sudo mkdir -p /opt/agentic-threat-defense && cd /opt/agentic-threat-defense
# copy the project here (unzip the tar file)
sudo useradd --system --home /opt/agentic-threat-defense atd
python3 -m pip install -r requirements-collect.txt     # only needed for Google / GeoIP
export PYTHONPATH=/opt/agentic-threat-defense/src
python3 -m atd.collect init --profile mid_district    # or small_private / large_district
```

This creates `collect.toml`, plus `data/`, `state/`, `inbox/`, and a private `secrets/` folder.

## 2. Microsoft 365 / Entra ID (Lane A)

1. Entra admin center → **App registrations** → **New registration**. Name it `School Security Collector`.
2. **API permissions** → Add → Microsoft Graph → *Application permissions*: `AuditLog.Read.All`, `Directory.Read.All`.
   Add → Office 365 Management APIs → *Application permissions*: `ActivityFeed.Read`.
   Click **Grant admin consent**.
3. **Certificates & secrets** → New client secret. Copy the value once.
4. Make sure **audit logging** is on in Microsoft Purview (it is by default for most tenants).
5. In `collect.toml`: set `enabled = true`, `tenant_id`, and `client_id`. Then put the secret in an environment
   variable, never in the file:
   `sudo mkdir -p /etc/atd && echo 'ATD_MS_CLIENT_SECRET=paste-here' | sudo tee /etc/atd/collect.env && sudo chmod 600 /etc/atd/collect.env`

> **[verify]** Reading sign-in logs through the API needs an Entra ID P1-level license or higher.
> Check your Microsoft 365 Education plan. Without it, the unified audit log still works; `doctor` shows a clear message.

## 3. Google Workspace (Lane A)

1. Google Cloud console → create a project → enable the **Admin SDK API**.
2. Create a **service account**, then a **JSON key**. Save it as `secrets/google-sa.json`, then run `chmod 600 secrets/google-sa.json`.
3. Google Admin console → Security → Access and data control → API controls → **Manage domain-wide delegation** →
   Add new: the service account's client ID with scope
   `https://www.googleapis.com/auth/admin.reports.audit.readonly`.
4. In `collect.toml`: set `enabled = true` and `delegated_admin` to an admin account's email.

Google audit data can arrive with a delay, sometimes hours, so a sign-in may appear in a later pass.
Google does not supply sign-in countries. To get impossible-travel detection for Google accounts, turn on
`[geoip]` with the free MaxMind GeoLite2-Country database.

## 4. Windows servers and Active Directory (Lane B — districts)

1. Install Wazuh using the official quickstart at documentation.wazuh.com (single-node is fine).
2. Install the Wazuh agent on **domain controllers, file servers, and backup servers**.
3. Turn on the Windows auditing the detectors need (Group Policy → Computer Configuration → Windows Settings →
   Security Settings → **Advanced Audit Policy Configuration**):
   - Logon/Logoff → *Audit Logon*: Success, Failure · *Audit Account Lockout*: Failure
   - Account Management → *User Account Management* and *Security Group Management*: Success
   - Detailed Tracking → *Audit Process Creation*: Success
   - System → *Audit Security System Extension*: Success
   - Also enable: Administrative Templates → System → Audit Process Creation → **Include command line in process creation events**
4. Apply `kit/wazuh/agent-windows-snippet.xml` to the agents and `kit/wazuh/manager-ossec-snippet.xml` to the manager.
   The manager setting writes all events to `archives.json`; restart Wazuh.
5. Run the collector **on the Wazuh manager** (or mount `/var/ossec/logs/archives` read-only). Set `[wazuh] enabled = true`.

Firewalls and content filters can send syslog to the manager now. Wazuh stores it, but the K-12 detectors
don't score it yet (planned: gap K12-G-011).

## 5. Exports: SIS, backups, and sign-in portals (Lane C)

1. Ask your SIS vendor (PowerSchool, Infinite Campus, Veracross, Blackbaud) for a scheduled export of the
   **audit log of data exports and report downloads**, including user, time, IP, rows, and account type
   (staff, vendor, or support). **[verify]** Availability differs by vendor and plan.
2. Have it saved nightly into `inbox/` as `sis_<anything>.csv`. Backup consoles: `backup_<anything>.csv`.
3. In `collect.toml`, under `[filedrop.feeds.*].columns`, change each right-hand value to the column name in
   *your* file. Set `[filedrop] enabled = true`. Imported files move to `inbox/processed/`.

### Sign-in portals: Clever and ClassLink

One stolen portal login opens every learning app at once, so collect these too. Neither vendor offers a
sign-in log API, so they come in as exports:

- **Clever:** Dashboard → Authentication → **Access logs** → Export CSV. Each export covers up to 7 days and
  reaches back up to 60 days, and Clever emails the file to the admin who requested it. Save it into `inbox/` as
  `clever_<date>.csv`. Weekly is the minimum; daily is better. Overlapping exports are fine, because repeated
  rows are dropped. Impersonations by Clever admins and School Tech Leads are included.
- **ClassLink:** Management Console → Security Center → **Audit logs**, including the *controlled access* tab
  (ClassLink staff entering your environment for support), plus Analytics **login history**. Export both and save
  them into `inbox/` as `classlink_<date>.csv`. Ask ClassLink whether your plan can schedule these exports **[verify]**.
- Open one real export and change the column names in `[filedrop.feeds.clever]` and `[filedrop.feeds.classlink]`
  to match it exactly **[verify]**. If the export has an email column, map it: that links portal sign-ins to the
  same person's Google or Microsoft activity.

**What it catches:** password sprays and repeated failures against portal accounts (through the same detectors
as Microsoft and Google sign-ins); impersonation of staff accounts, impersonation outside school hours or in bulk,
and impersonation from an admin account showing takeover signs; and any vendor support access.

Because these arrive as exports, portal findings can be hours or days old. Urgent ones still go to the team
channel, but they don't page the on-call phone at night once they're more than 12 hours old (`stale_hours`).

## 6. Email security — phishing (all schools)

Phishing is how most school account takeovers start, so this step connects your email protection.
Set up whichever of these you have:

- **Microsoft Defender for Office 365:** add the Graph *application* permission `ThreatHunting.Read.All` to the
  collector app from step 2 and grant admin consent. Provider name: `defender`. **[verify]** The email hunting
  data needs Defender for Office 365 Plan 2 (included in some Education A5 plans). Without it, `doctor` and `run`
  say so plainly; use one of the options below instead.
- **Proofpoint TAP or Proofpoint Essentials:** in the Proofpoint dashboard, create a service credential
  (Settings → Connected Applications). Put the two values in `ATD_PP_PRINCIPAL=` and `ATD_PP_SECRET=`.
  Provider name: `proofpoint`. Essentials customers set `proofpoint_base_url` to their region's SIEM host.
  The kit makes one request per hour of data, well under Proofpoint's 1,800-per-day limit.
- **Google Workspace (Gmail):** add the scope `https://www.googleapis.com/auth/apps.alerts` to the same
  domain-wide delegation entry from step 3 (scopes are comma-separated). Provider name: `google_alerts`.
  Google doesn't report link clicks, so here the kit watches for *phishing received → suspicious sign-in*.
- **Any other gateway** (Mimecast, Abnormal, Barracuda, …): export threat and click logs nightly into `inbox/`
  as `email_*.csv` and map the columns in `[filedrop.feeds.email]`. The event column must say `delivered`,
  `removed`, `clicked`, `click_blocked`, or `reported`.

Then set `[email_security] enabled = true` and list your providers, for example `providers = ["defender"]`.

**What is stored:** only the recipient, the sender's *domain*, and the link's *domain*. Subjects, message
bodies, and full links are dropped before anything touches disk.

**What it catches:** a phishing link clicked (HIGH); a click, or for Google a received phish, followed by a
suspicious sign-in on that account (CRITICAL); a campaign reaching many inboxes, with how many still have it,
clicked, or reported it; and mailbox rules or app grants made right after a click (escalated to CRITICAL).

### Phishing-training results (KnowBe4 or export) — optional

Turns your authorized phishing-simulation outcomes into training recommendations and a risk nudge. It reads
results only; run the simulations themselves from your platform (KnowBe4, Microsoft Attack Simulation
Training, GoPhish) for consenting **staff** — never students. For KnowBe4, set `[phishing_sim] enabled = true`,
your region URL, and `ATD_KB4_TOKEN`. For any other platform, export results to `inbox/` as `phish_sim_*.csv`
with an Action column of `clicked`, `data_entered`, `reported`, or `overdue`.

### Content filter (Securly / Lightspeed / GoGuardian / iboss) — optional

Catches infected devices calling out to criminals (a step before ransomware). Export the filter's
**blocked-event** log to `inbox/` as `securly_*.csv` and map the columns in
`[filedrop.feeds.securly]`. Only security categories (malware, phishing, command-and-control) are
kept, and only the site domain is stored — student browsing, searches, and safety/wellbeing flags
are never ingested.

## 7. Check everything

```
python3 -m atd.collect doctor --live     # tests the Microsoft sign-in without reading data
python3 -m atd.collect run --once
python3 -m atd.collect doctor            # now also shows what was collected, per source
```

Fix every `[FAIL]` line. `[warn]` lines are coverage gaps worth knowing about.

## 8. Alerts — so nobody has to keep the report open

How it behaves:
- **Urgent (CRITICAL):** sent immediately to the team channel. Outside school hours it also pages the on-call phone.
- **Everything else:** collected into a digest at 7:00 and 12:00 on school days.
- **No repeats:** each finding is sent once, and again only if it gets worse.
- **Flood control:** more than 5 urgent alerts in an hour become one summary. Ransomware warnings are always sent individually.
- **Old findings don't wake anyone:** an urgent finding more than 12 hours old (common with weekly exports) goes to the team channel but doesn't page at night.
- **Fallback:** if the team channel is down, the other channels are tried, and anything undelivered is retried 5 minutes later.

Set up the channels you use (each secret goes in `/etc/atd/collect.env`, never in `collect.toml`):

1. **Microsoft Teams.** In the target channel, open **Workflows** and choose the template that posts to a channel
   when a webhook request is received. Copy the URL into `ATD_TEAMS_WEBHOOK=`.
   **Add a second staff member as co-owner of the workflow.** Teams workflows belong to a person, and they stop
   working if that person leaves. (Older "Incoming Webhook" connectors were retired in May 2026 and won't work.)
2. **Google Chat.** In the space: **Apps & integrations → Webhooks → Add webhook**. Copy the URL into `ATD_GCHAT_WEBHOOK=`.
   Then set `team_channels = ["chat"]`.
3. **Email digest.** Point `[alerts.channels.email]` at your SMTP relay. Microsoft 365 often has authenticated SMTP
   turned off **[verify]**; an internal relay or Google's SMTP relay service is simpler. A password, if needed, goes in `ATD_SMTP_PASSWORD=`.
4. **On-call phone.** Install the free **ntfy** app on the on-call phone. Pick a long, random topic name (on the
   public server, the topic name is the password) and put it in `ATD_NTFY_TOPIC=`. Subscribe to it in the app.
   With the public server, keep `minimal = true`: the phone gets only "CRITICAL: Ransomware warning — open the report".
   Self-host ntfy (open source) if you want details on the phone.
5. In `collect.toml`: set `[alerts] enabled = true` and `report_url`, and list your channels in `team_channels`,
   `oncall_channels`, and `digest_channels`.

During the pilot (step 12), leave `oncall_channels` empty: nobody gets paged until the pilot says GO.

Then test:

```
python3 -m atd.alerts test             # every channel should say "delivered" — check each one actually arrived
python3 -m atd.alerts run --dry-run    # shows what would be sent right now, sends nothing
python3 -m atd.collect doctor          # includes alert channel checks and last delivery status
```

Digests run on weekdays only; school holidays and breaks aren't modeled yet (planned: K12-G-012).

### Teach it your school calendar (recommended)

A quiet holiday week and a busy state-testing day both look "unusual" to a system that doesn't know the
calendar. Most districts publish theirs as an `.ics` file. Draft the configuration from it:

```
python3 -m atd.collect calendar-import district-calendar.ics
```

Review the printed `[calendar]` section, since names are matched by keywords and anything it didn't recognize is
left out. Then paste it into `collect.toml` and set `enabled = true`. What changes:

- **Testing windows:** student sign-in alert levels are doubled (typos spike); staff levels stay the same.
- **Breaks, holidays, summer:**
  - Bulk student-record exports and mass file changes alert at half the usual volume.
  - Ransomware warning signs and new admin rights are raised to CRITICAL.
  - The whole day counts as after-hours, so urgent findings page on-call.
  - Digests drop to Mondays only (`quiet_digest`).
- **Learning "normal":** breaks, weekends and testing days are left out of baseline learning.
- **Findings and the report** say "(during Winter break)" and similar, so readers have the context.

## 9. Run it continuously

```
sudo cp kit/systemd/atd-collect.service kit/systemd/atd-report.* kit/systemd/atd-alerts.* /etc/systemd/system/
sudo chown -R atd:atd /opt/agentic-threat-defense
sudo systemctl daemon-reload
sudo systemctl enable --now atd-collect.service atd-report.timer atd-alerts.timer
```

This collects every 5 minutes, checks for alerts every 5 minutes, and rebuilds the report every 15 minutes. To run it with Docker instead:
`docker compose -f kit/docker-compose.collect.yml up -d`.

## 10. Keep the collector itself safe

- Every permission is read-only. Never grant the app write or mail-send rights.
- Secrets live only in `/etc/atd/collect.env` and `secrets/` (both private). Rotate the Microsoft secret yearly.
- Restrict who can log in to this server and read `data/`. It holds account names and IP addresses.
- Raw data is deleted after 90 days (`retention_days`). Student names are hidden in every report.

## 11. Response actions — optional, one-click and approval-gated

This lets IT act on a finding in one click: sign the account out everywhere, reset its password, or disable it.
It's the only part that can **change** accounts, so it is built to be hard to misuse:

- It runs as its **own OS user** with its **own app permissions and secrets**; the collector can't use them.
- **Opening a link never acts.** Email scanners and chat previews open links automatically, so the link only shows
  a confirmation page. A named person must press Approve.
- **Protected accounts** (superintendent, IT admins, break-glass) are never actioned. An **hourly cap** stops a
  flood of forged findings from locking people out. Requests **expire** after 24 hours.
- Account names from logs are **validated** before they reach an API or a script. On-prem Active Directory gets a
  **PowerShell script to review and run**, so no domain-admin password is stored.
- Every decision is written to `state/respond-audit.jsonl`. Temporary passwords are **shown once** and never stored.
  Disabled accounts can be re-enabled with `undo`.

Set it up:

1. `sudo useradd --system atd-respond`. Create `/etc/atd/respond.env`, owned by `atd-respond` with `chmod 600`,
   holding `ATD_RESPOND_MS_SECRET=` and the notification webhook (for example `ATD_TEAMS_WEBHOOK=`).
2. **Microsoft:** a *new* app registration, "School Security Responder", with application permissions
   `User.RevokeSessions.All`, `User.EnableDisableAccount.All`, `User.Read.All`, and for password resets
   `User-PasswordProfile.ReadWrite.All` **[verify]**. Grant admin consent. Give it **no** directory roles: Microsoft
   then refuses to reset admin accounts through it, which is the point.
3. **Google:** a *separate* service account with domain-wide delegation for
   `https://www.googleapis.com/auth/admin.directory.user.security` (sign out) and
   `https://www.googleapis.com/auth/admin.directory.user` (suspend, reset) **[verify]**. Save the key as
   `secrets/google-respond-sa.json`, owned by `atd-respond`, with `chmod 600`.
4. In `collect.toml` `[respond]`, set:
   - `domains`: which directory manages which email domain
   - `protected_accounts`
   - `notify_channels`
   - `approval_url`: an *internal* address
5. **Finish the pilot first (step 12), then run a dry-run week** (`execute = false`): `python3 -m atd.respond sync`, then approve a few links.
   Everything is recorded, nothing changes. When it looks right, set `execute = true`.
6. Install `kit/systemd/atd-respond-sync.*` and `atd-respond-web.service`. Put the approval pages behind your
   internal reverse proxy with staff sign-in. **Never expose them to the internet.**

Day to day: an "Approval needed" message arrives in Teams or Chat. Open the link, check the account and the actions,
type your name, and press Approve. You can also use the command line: `python3 -m atd.respond list`, then
`approve ID --by "Your Name"`. Give a temporary password to the person in person or by phone, never by email.
Revoking sessions can take a few minutes to take effect.

## 12. Pilot before going live (2–4 weeks, shadow mode)

Every threshold starts as a sensible default, not a measurement of *your* school. Before anyone gets paged at night
or uses one-click actions, measure how the system behaves on your own data:

1. **Shadow mode:** keep `oncall_channels = []` (no paging) and `[respond] execute = false`. Alerts still reach the
   team channel and digests.
2. Enable `kit/systemd/atd-pilot-record.timer`, or run `python3 -m atd.pilot record` hourly. Each finding is recorded once.
3. Once or twice a week: `python3 -m atd.pilot export review.csv`, open it in Excel or Google Sheets, and fill in
   the **label** column for each row:
   - `real`: an actual problem
   - `false_alarm`: nothing happened
   - `expected`: correct but harmless, like a planned job
   - `unsure`

   Then run `python3 -m atd.pilot import review.csv`.
4. `python3 -m atd.pilot report` shows, for each detector, how often it was right. It also shows alerts and pages per
   week, specific tuning suggestions, and a **GO / NOT YET** check (criteria in `[pilot]`).

Tune with two tools, both in `collect.toml`:

- **`[[planned]]`** for known, legitimate work that looks like an attack, such as the state-reporting export, a backup
  change window, or a staff trip abroad. Matching findings are shown as LOW with the reason, not hidden.
- **`[profile_overrides]`** to adjust a threshold the report flags, for example `spray_min_accounts = 15`.

When the report says GO: add the on-call channel, run a dry-run week of response actions, then set `execute = true`.

`python3 -m atd.pilot evaluate` runs the built-in K-12 test set, which is useful after changing thresholds.

## Troubleshooting

| `doctor` says | Fix |
|---|---|
| environment variable ATD_MS_CLIENT_SECRET is not set | Step 2.5; for systemd, check `/etc/atd/collect.env` |
| Graph denied sign-in logs (403) | Grant admin consent for `AuditLog.Read.All`; check license (step 2 note) |
| Management Activity API … returned 401/403 | Grant admin consent for `ActivityFeed.Read`; wait about 1 hour after first enabling audit |
| key file is readable by other users | `chmod 600 secrets/google-sa.json` |
| cannot read …/archives.json | Turn on `logall_json`, restart Wazuh, run the collector on the manager |
| Data …: newest is an old date | That source stopped; see its "Last run" line for the error |
| Alert channel … set ATD_… | Add that variable to `/etc/atd/collect.env`, then restart the timer |
| Last delivery via teams … HTTP 4xx | The workflow was turned off or its owner left; recreate it and add a co-owner |
| no on-call channel | Add the ntfy channel (step 8.4) so urgent after-hours findings reach a phone |
| Defender hunting query rejected … Plan 2 | Your license lacks the email hunting data; use Proofpoint or an email export (step 6) |
| Email security off | Step 6: phishing is otherwise invisible |
| No Clever/ClassLink feed | Step 5, sign-in portals: export access/audit logs into `inbox/` |
| No school calendar | Step 8, calendar: `calendar-import` your district's .ics file |
| Approval page says "Link not valid" | The link is for another server or was mistyped; use `python -m atd.respond list` |
| "hourly action limit reached" | Working as intended during a flood; act manually or wait, then check why so many findings appeared |
| Pilot report says NOT YET | Label the rest of the findings, apply the suggestions, keep shadow mode; re-run the report weekly |
| A legitimate job keeps alerting | Declare it as a `[[planned]]` entry (named account, detector, time window) |
| Microsoft Graph returned 403 on reset | The responder app lacks the reset permission, or the account is an admin (do it manually) |
