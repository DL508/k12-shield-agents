# Getting Started — No Coding or Security Experience Needed

> This page shows the dashboard with sample data in ~10 minutes. To connect your school's real systems and run it
> for real, follow **`SCHOOL_SECURITY_RUNBOOK.md`** — the complete start-to-finish guide.

This guide gets you from nothing to a working **threat dashboard** on your own
computer in about 15 minutes. You do not need to know how to code, and you do not
need any penetration-testing knowledge.

**What this tool is, in one sentence:** it reads security logs and shows you, on a
simple dashboard, which activity looks like an automated AI attacker and how
urgent each one is.

**What it is NOT:** it never attacks, scans, or touches any computer. It only
*reads* activity you give it and *shows* you what it found. Use it to watch over
systems you own or are responsible for.

---

## What you need

- A computer (Windows, Mac, or Linux).
- About 15 minutes.
- That's it. No internet connection is required after you download it.

---

## Part 1 — See it working with built-in example data (5 minutes)

### Step 1: Install Python (one time only)

Python is the free program that runs this tool.

- **Windows:** Open the Microsoft Store, search for **Python 3.12**, click
  **Get**. (Or download from python.org and, on the first screen of the
  installer, tick the box **"Add Python to PATH"** before clicking Install.)
- **Mac:** Go to <https://www.python.org/downloads/>, download the macOS
  installer, and run it.
- **Linux:** Python is usually already installed. If not: `sudo apt install python3`.

To check it worked, open a terminal (see Step 3) and type `python --version`
(on Mac/Linux try `python3 --version`). You should see a number like `3.12.x`.

### Step 2: Download this project

If you were given a file named `agentic-threat-defense.tar` or a `.zip`,
double-click it to unzip, and remember the folder it creates (for example, in
your Downloads).

### Step 3: Open a terminal in that folder

A "terminal" is a window where you type commands.

- **Windows:** Open the project folder in File Explorer. Click the address bar at
  the top, type `cmd`, and press Enter. A black window opens, already in the
  right place.
- **Mac:** Open the **Terminal** app. Type `cd ` (with a space), then drag the
  project folder onto the window, then press Enter.
- **Linux:** Right-click the folder and choose "Open Terminal Here", or `cd` into it.

### Step 4: Run the dashboard

Type this one line and press Enter (use `python3` instead of `python` on
Mac/Linux if `python` doesn't work):

```
python dashboard.py
```

You'll see a message like:

```
Dashboard written to .../atd-dashboard.html
4 incident(s). Open the file in your browser.
```

### Step 5: Open the dashboard

In the project folder you'll now find a file called **`atd-dashboard.html`**.
Double-click it. It opens in your web browser and shows four example incidents,
color-coded by urgency. 🎉

> Tip: `python dashboard.py --serve` does Steps 4 and 5 together — it builds the
> dashboard and opens it in your browser automatically.

---

## Part 2 — Read the dashboard

Each **card** is one incident — a single attacker address, or a *campaign* (one
attacker using several addresses at once, which the tool automatically groups).

- The colored tag (top-left) is the **priority**:
  - **CRITICAL** — looks like a real automated attacker, on an important,
    exposed system. Look at this first.
  - **HIGH** — a confirmed attacker, but on a less valuable system.
  - **MEDIUM** — weaker signs, but on an important system. Worth a glance.
  - **LOW** — probably background scanning noise.
- The **badge** (Agentic / Scanner / Human) is what kind of activity it looks like.
- **Method** tells you which detector noticed it (for example, "focused detector"
  caught a quiet break-in on a single machine).
- The **bars** show the clues that led to the decision.
- The short sentence explains, in plain terms, why it was flagged.

The tool only observes and prioritizes. Deciding what to do about an incident is
always up to a person.

---

## Part 3 — Use your own data (optional)

The example above uses made-up data. To watch your own systems, you give the tool
a file of log events. It's a plain text file where **each line is one event**,
written like this:

```
{"ts": "2026-11-29T09:00:00Z", "source_ip": "203.0.113.10", "event_type": "port_scan", "target": "web01", "technique": "nmap"}
{"ts": "2026-11-29T09:00:20Z", "source_ip": "203.0.113.10", "event_type": "exploit_attempt", "target": "web01", "technique": "web.sqli", "outcome": "failure"}
```

Save that as `my-events.jsonl`, then run:

```
python dashboard.py --events my-events.jsonl
```

Each event needs a time (`ts`), who it came from (`source_ip`), what happened
(`event_type`), and what it targeted (`target`). `technique` and `outcome`
(`success` / `failure`) are optional but make detection much stronger. Getting
your real logs into this format is the one step that may need help from whoever
manages your logging — share the `COLLECTION_SETUP.md` with them; it explains the sources.

---

## If something goes wrong

- **"python is not recognized" (Windows):** Python wasn't added to PATH. Re-run
  the installer, tick **"Add Python to PATH"**, and restart the terminal. Or
  install from the Microsoft Store (which does this for you).
- **"command not found: python" (Mac/Linux):** type `python3` instead of `python`.
- **The browser shows code instead of a page:** make sure you opened the file
  ending in **`.html`**, not `dashboard.py`.
- **Nothing shows on the dashboard:** with your own data, it only shows likely
  threats — "no incidents" can simply mean nothing suspicious was found.

---

## A note on staying safe and legal

This is a **defensive** tool. Only use it with logs from systems you own or are
authorized to protect. It does not perform any attack, and it should not be
pointed at anyone else's systems. For anything beyond this dashboard (connecting
real log sources, running it continuously, adding an AI assistant for triage),
see `docs/ARCHITECTURE.md`, or hand those to a technical colleague.
