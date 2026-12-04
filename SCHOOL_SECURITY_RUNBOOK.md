# Running Your School Security Monitor — A Complete Beginner's Guide

**Who this is for:** a school or district staff member with no IT or coding background who has been asked to
set up and run the security monitor. You do not need to be technical. You will copy and paste a few commands,
fill in a settings file, and click through a couple of admin websites. A handful of steps need someone with
access to your Microsoft or Google admin account — this guide tells you exactly what to ask them for.

**What this is:** a tool that reads security logs from the systems your school already uses (Microsoft 365,
Google Workspace, your student information system, email, the Clever/ClassLink portal) and tells you, in plain
language, when something looks like an attack — a stolen staff password, a student account being misused,
someone copying student records in bulk, or the early signs of ransomware.

**What this is NOT:** it does not attack, scan, probe, or test anything. It is not a "penetration test." It only
*reads* activity you already have and *tells you* about it. It never changes an account unless a named staff
member clicks Approve. Think of it as a smoke detector, not a fire drill.

**Time:** about 10 minutes to see it working with sample data; a half day to a day to connect your real systems;
then it runs by itself.

> Two companion files go deeper where needed:
> - `COLLECTION_SETUP.md` — the exact clicks for each system (Microsoft, Google, etc.). This guide tells you *when*
>   to open it.
> - `GETTING_STARTED.md` — the quick "just show me the dashboard" version.

---

## Part A — See it working in 10 minutes (sample data, nothing to connect)

This builds your confidence before you touch any real systems. It uses made-up data, so it's completely safe.

### A1. Install Python (one time)

Python is the free program that runs this tool.

- **Windows:** open the Microsoft Store, search **Python 3.12**, click **Get**.
- **Mac:** go to <https://www.python.org/downloads/>, download the macOS installer, and run it.
- **Linux:** usually already installed; if not, `sudo apt install python3`.

### A2. Get the project onto your computer

If you were given a file named `agentic-threat-defense.tar` or a `.zip`, double-click to unzip it. Remember the
folder it creates (for example, in Downloads).

### A3. Open a terminal in that folder

A "terminal" is a window where you type commands.

- **Windows:** open the folder, click the address bar at the top, type `cmd`, press Enter.
- **Mac:** open the **Terminal** app, type `cd ` (with a space), drag the folder onto the window, press Enter.
- **Linux:** right-click the folder → "Open Terminal Here".

### A4. Make the sample report

Type this and press Enter (on Mac/Linux use `python3` if `python` doesn't work):

```
python k12_report.py --serve
```

A web page opens showing a sample school day. Click between the **Leadership view** (plain-language, one tile per
threat) and the **IT view** (details and recommended steps). This is exactly what you'll see with real data,
except the accounts will be yours and students' names will be hidden.

You can also open the simple live dashboard with `python dashboard.py --serve`.

**If nothing happens:** see *Troubleshooting* at the end — usually Python wasn't added to your system's PATH, or
you need to type `python3` instead of `python`.

Once you've seen the sample report, you're ready to connect real systems. The rest of this guide is the real setup.

---

## Part B — What you need to run it for real

- **A computer that stays on.** A small always-on Linux server or virtual machine is ideal (2 processors, 4 GB of
  memory is plenty, even for a 5,000-student district). A spare always-on computer works for a small school. It
  does **not** need to be powerful.
- **About a day of time**, spread over setup and checking.
- **Access to your admin consoles,** or a colleague who has it. Specifically you'll need someone who can sign in to:
  - your **Microsoft 365 admin center** (if you use Microsoft), and/or
  - your **Google Workspace Admin console** (if you use Google),
  - your **student information system** (PowerSchool, Infinite Campus, Veracross, or Blackbaud),
  - your **email security** product and your **Clever or ClassLink** portal.

  You won't be changing anything in those systems — you'll be turning on read-only logs and copying a few settings.
- **Nothing to buy.** The software is free and open source. The only cost is staff time and a computer to run it on.

> **Who to ask for help:** three steps (creating a "read-only app" in Microsoft or Google, and installing on a
> server) are the most technical. If you're not comfortable, this is the moment to ask your IT person, your
> managed-service provider, or a regional education service agency. This guide marks each of those steps with
> **⚑ Ask for help here** and tells you the exact words to use.

---

## Part C — Install it on the always-on computer

1. Copy the project folder onto the server (unzip the `.tar` file there).
2. Open a terminal in the folder.
3. Create the starter settings file by typing (run every command from inside the project folder):

   ```
   python3 monitor.py collect init --profile mid_district
   ```

   Use `small_private` for an independent school, or `large_district` for 4,000+ students. This creates a settings
   file called **`collect.toml`** and four folders (`data`, `state`, `inbox`, `secrets`). You'll edit
   `collect.toml` in the next part.

---

## Part D — Connect your systems

You only connect the systems you actually use. Pick your path:

| Your school looks like… | Connect these | Skip |
|---|---|---|
| Google school, Chromebooks/Macs, no Windows servers | Google + email + the Clever/ClassLink portal + your SIS | Microsoft, Windows servers |
| Microsoft 365 school, no on-prem servers | Microsoft + email + portal + SIS | Google, Windows servers |
| District with Windows servers and Active Directory | Microsoft and/or Google + Windows servers + email + portal + SIS | — |

You edit the `collect.toml` file to turn each one on. Open it in any text editor (Notepad, TextEdit, or `nano`
on Linux). Each section starts with `enabled = false`; change it to `true` for the ones you use, and fill in the
blanks. **Passwords and secret keys never go in this file** — the file points to a separate, protected location
for those, and the guide below shows you where.

For the **exact buttons to click** in each admin console, open **`COLLECTION_SETUP.md`** and follow the matching
step. Here's the overview and what to ask for:

### Microsoft 365 / Entra  ⚑ Ask for help here
- **What it watches:** staff and student sign-ins, failed-login sprays, "MFA fatigue" attacks, suspicious mailbox
  rules, risky app approvals, admin changes, and (with email security on) phishing.
- **What to ask your Microsoft admin for:** "Please create a read-only app registration called *School Security
  Collector* with the Microsoft Graph permissions `AuditLog.Read.All` and `Directory.Read.All`, and the Office 365
  Management permission `ActivityFeed.Read`, and grant admin consent. Then give me the Tenant ID, the Application
  (client) ID, and a client secret." Those three values go in `collect.toml`; the secret goes in the protected file.
- Details: `COLLECTION_SETUP.md`, step 2.

### Google Workspace  ⚑ Ask for help here
- **What it watches:** the same sign-in and account activity for Google schools, plus Google's phishing alerts.
- **What to ask your Google admin for:** "Please create a read-only service account, enable the Admin SDK API, and
  add domain-wide delegation for the scope `admin.reports.audit.readonly`. Give me the JSON key file and the email
  of a Workspace admin it can act as."
- Details: `COLLECTION_SETUP.md`, step 3.

### Windows servers / Active Directory (districts only)  ⚑ Ask for help here
- **What it watches:** sign-ins to servers, new admin accounts, and the warning signs of ransomware (deleted
  backups, cleared logs, a program pushed to many servers at once).
- This uses a free tool called **Wazuh**. Your IT person installs it and a small "agent" on your important servers.
- Details: `COLLECTION_SETUP.md`, step 4.

### Your student information system, backups, and the Clever/ClassLink portal (exports)
- **What it watches:** bulk exports of student records (the PowerSchool-style breach), changes to backups, and
  misuse of the sign-in portal.
- These don't have a live connection, so you set up a **scheduled export** (a nightly or weekly CSV file) that lands
  in the `inbox/` folder. You tell the tool which columns in your export mean what.
- Details: `COLLECTION_SETUP.md`, step 5.

### Email security (phishing) — every school should do this
- **What it watches:** phishing emails delivered, clicked, and reported. A click that's followed by a suspicious
  sign-in becomes an urgent finding.
- Works with Microsoft Defender, Proofpoint, Google, or an export from any other product.
- Details: `COLLECTION_SETUP.md`, step 6.

> You don't have to connect everything on day one. Start with your main identity system (Microsoft **or** Google)
> plus email. You can add the rest later; the tool simply watches more as you connect more.

---

## Part E — Add your school calendar (recommended, 15 minutes)

A quiet holiday week and a busy state-testing day both look "unusual" to a tool that doesn't know your calendar.
Teaching it the calendar cuts false alarms and makes it treat break-time activity more seriously (because almost
no one should be active then).

1. Download your district's calendar as an `.ics` file (most publish one).
2. Run:
   ```
   python3 monitor.py collect calendar-import district-calendar.ics
   ```
3. It prints a ready-made `[calendar]` section. **Read it over** — it guesses from the event names — then paste it
   into `collect.toml` and set `enabled = true`.

Details: `COLLECTION_SETUP.md`, step 8.

---

## Part F — Turn it on and check that it's working

1. **Store your secrets safely.** Put the Microsoft client secret (and any other passwords) in a separate protected
   file, not in `collect.toml`. On the server:
   ```
   sudo mkdir -p /etc/atd
   echo 'ATD_MS_CLIENT_SECRET=paste-the-secret-here' | sudo tee /etc/atd/collect.env
   sudo chmod 600 /etc/atd/collect.env
   ```
   (`chmod 600` means only the server owner can read it.) Protect the Google key file the same way:
   `chmod 600 secrets/google-sa.json`.

2. **Run the self-check.** This is your best friend. It tells you what's working and what still needs fixing, in
   plain language:
   ```
   python3 monitor.py collect doctor
   ```
   Read every line. `[ ok ]` is good. `[warn]` is a gap worth knowing about. **`[FAIL]` must be fixed** — each one
   tells you how. A common first message is "set ATD_MS_CLIENT_SECRET," which means step F1 above.

3. **Do a first collection.** Once `doctor` is happy:
   ```
   python3 monitor.py collect run --once
   ```
   Then run `doctor` again — it now shows how many records came from each system. If a system shows nothing, its
   line explains why.

---

## Part G — See your real results

Build the report from the data you just collected:

```
python3 k12_report.py --data data --config collect.toml --serve
```

The same two views you saw in Part A appear, now with your own activity. **Student names are shown as codes**
(like `student-3e8e5e02`); only an authorized staff member can reveal a real name, and every reveal is recorded.

If the report says "no findings," that's good news — it only lists likely problems, so a quiet result means
nothing suspicious was found in that period.

---

## Part H — Send alerts to your team (but not to phones yet)

So nobody has to keep the report open, the tool can post findings to Teams, Google Chat, or email.

1. In `collect.toml`, under `[alerts]`, set `enabled = true` and fill in `report_url` and your channels.
2. **Leave `oncall_channels` empty for now** — this means *no phone paging yet*. We turn that on only after the
   pilot (Part I) proves the alerts are trustworthy.
3. Set up your channel (a Teams Workflow, a Google Chat webhook, or your email relay). Exact clicks:
   `COLLECTION_SETUP.md`, step 7.
4. Test it:
   ```
   python3 monitor.py alerts test
   ```
   Every channel should say "delivered," and you should actually see the test message arrive. Then:
   ```
   python3 monitor.py alerts run --dry-run
   ```
   This shows what *would* be sent without sending anything.

---

## Part I — The pilot: watch quietly for 2–4 weeks and teach it (the most important part)

Every alert level starts as a sensible guess, not a measurement of *your* school. Before anyone gets paged or the
tool can touch an account, you run it in **shadow mode** and measure how it does on your real data. This is what
separates a trustworthy system from a noisy one.

During the pilot: alerts go to the team channel only, nobody is paged, and the tool never changes anything.

1. **Let it run.** Set it to collect and record on a schedule (your IT person installs the included timers, or you
   run these by hand once or twice a day):
   ```
   python3 monitor.py collect run --once
   python3 monitor.py pilot record
   ```
2. **Label the findings.** Once or twice a week:
   ```
   python3 monitor.py pilot export review.csv
   ```
   Open `review.csv` in Excel or Google Sheets. For each row, type one word in the **label** column:
   - `real` — an actual problem
   - `false_alarm` — nothing was wrong
   - `expected` — correct but harmless (for example, a planned export)
   - `unsure`

   Save, then feed your labels back in:
   ```
   python3 monitor.py pilot import review.csv
   ```
3. **Read the pilot report:**
   ```
   python3 monitor.py pilot report
   ```
   It shows, for each detector, how often it was right; how many alerts and pages per week; specific tuning
   suggestions; and a clear **GO** or **NOT YET** at the bottom.
4. **Tune when the report suggests it,** using two simple tools in `collect.toml`:
   - **Planned activity:** declare known, legitimate work that looks alarming — the state-reporting export, a backup
     maintenance window, a staff trip abroad. Matching findings are shown as low priority *with the reason*, not
     hidden. (Example entries are in `collect.toml`.)
   - **Threshold adjustments:** if the report says a detector is too sensitive, it tells you the exact setting to
     change (for example, `spray_min_accounts = 15`) in the `[profile_overrides]` section.

Repeat the label-and-report cycle weekly until the report says **GO**.

---

## Part J — Go live, in stages (only after a GO)

1. **Turn on after-hours paging.** Add your on-call channel (an ntfy phone notification is included and free) to
   `oncall_channels`. Now urgent findings page the on-call person at night; everything else waits for the daily
   digest. Setup: `COLLECTION_SETUP.md`, step 7.
2. **Optional: one-click response actions.** This lets IT sign an account out, reset its password, or disable it
   directly from an alert. It's the only part that can *change* an account, so it's deliberately careful:
   - It runs as a separate account with its own permissions.
   - **Opening the alert link only shows a confirmation page** — nothing happens until a named person types their
     name and clicks Approve.
   - Protected accounts (the superintendent, IT admins) are never touched; there's an hourly limit; requests expire.
   - **Run it in trial mode for a week first** (`execute = false`): approvals are recorded, nothing changes. Only
     when that looks right do you set `execute = true`.
   - Full setup, including the admin permissions to request: `COLLECTION_SETUP.md`, step 11.

Your IT person installs the included scheduled jobs so collection, reports, and alerts run automatically from then
on (`COLLECTION_SETUP.md`, step 9).

---

## Part K — Keeping it running

- **Each morning:** glance at the report or your team channel. Act on anything urgent.
- **Each week:** skim the digest. During the pilot, label the week's findings.
- **Each month:** run `python3 monitor.py collect doctor` to confirm every system is still sending data. If a line says
  the newest data is an old date, that source stopped — the message tells you which one and why.
- **When a finding appears,** the IT view already lists the first steps for that kind of threat. In short:
  - *Account takeover / phishing:* sign the account out, reset its password, remove any bad mailbox rule.
  - *Student records theft:* suspend the account (including vendor accounts), rotate the SIS credentials, and start
    the breach-notification check with counsel.
  - *Ransomware signs:* isolate the affected computers, confirm an offline backup is intact, and activate your
    incident response plan and cyber insurer.

---

## Part L — Safety, privacy, and the rules

- **It only reads; it never attacks.** Every connection is read-only. It cannot and does not probe or test your
  systems.
- **Use it only on systems you own or are responsible for.** Never point it at anyone else's.
- **Student privacy is built in.** Only security events are collected — never what students read, write, or browse.
  Student names are hidden by default and revealed only through an authorized, recorded request. Logs stay on your
  own computer, are deleted after 90 days, and are never sent to outside AI services.
- **Keep the server itself locked down.** Limit who can sign in to it and read the `data` folder (it holds account
  names and addresses). Keep secrets only in the protected `/etc/atd/collect.env` and `secrets/` locations.
- **This is guidance, not legal advice.** Student-privacy laws (FERPA, COPPA, and state laws) vary; confirm your
  obligations with counsel.

---

## Troubleshooting (quick reference)

| What you see | What to do |
|---|---|
| "python is not recognized" (Windows) | Re-run the Python installer and tick **Add Python to PATH**, or install from the Microsoft Store. |
| "command not found: python" (Mac/Linux) | Type `python3` instead of `python`. |
| Browser shows code instead of a page | Open the file ending in **`.html`**, not the `.py` file. |
| `doctor` says "set ATD_MS_CLIENT_SECRET" | Do Part F1 (put the secret in `/etc/atd/collect.env`). |
| `doctor` says a Graph permission was denied (403) | Your admin needs to grant the read-only permission and consent (Part D). |
| `doctor`: "No Microsoft or Google source enabled" | Turn on your identity system in `collect.toml` — without it, takeovers are invisible. |
| Report shows "no findings" | Usually good: it only lists likely problems. |
| Pilot report says NOT YET | Keep shadow mode, label the rest of the findings, apply the suggestions, re-run weekly. |
| A legitimate job keeps alerting | Declare it as a planned-activity entry in `collect.toml` (Part I). |

---

## Glossary (plain language)

- **Account takeover** — a criminal using a staff or student's stolen password.
- **MFA (multi-factor sign-in)** — the second step (a code or phone tap) after a password. "MFA fatigue" is an
  attacker spamming approval prompts hoping someone taps Approve.
- **Phishing** — a fake email tricking someone into entering their password or clicking a bad link.
- **Ransomware** — criminals locking your files and demanding payment.
- **SIS (student information system)** — PowerSchool, Infinite Campus, Veracross, Blackbaud: where student records
  live.
- **SSO portal** — Clever or ClassLink: the single sign-on page that opens every learning app.
- **Log** — a record a system keeps of what happened (who signed in, what changed). This tool reads logs.
- **Shadow mode / pilot** — running quietly to measure accuracy before anyone is paged or any account is changed.
- **Finding** — one thing the tool flagged, with a plain-language explanation and recommended steps.

---

## Who to ask for help

- **The ⚑ steps** (Microsoft/Google read-only app, Windows servers): your IT staff, your managed-service provider,
  or a regional education service agency. Show them `COLLECTION_SETUP.md`.
- **Anything in this guide:** the two companion files, `GETTING_STARTED.md` and `COLLECTION_SETUP.md`, have more
  detail, and `K12_ASSESSMENT.md` explains what the system does and its limits for a technical reader.

You don't have to do it all at once. Connect one system, see it work, then add the next.
