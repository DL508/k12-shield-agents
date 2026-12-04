# Validation Report

**Project:** K-12 Shield Agents — defensive, self-hosted security monitor for schools
**Date:** 2026-11-30 · **Result:** PASS (one minor hygiene fix applied; no security or correctness bugs)

## Scope and method

A deep vet of the whole build before open-sourcing: the full automated test suite, a static
security review, a focused manual review of the two highest-risk areas (the write-access
response app and the student-privacy code), and a check that every command the documentation
promises actually runs. Emphasis was placed on the paths that can change accounts or expose
student identities.

## Results

**Automated tests.** 226 tests pass (`python -m unittest discover -s tests`). They cover each
connector, every detector (attack *and* benign cases), the privacy pseudonymization and reveal
log, calendar logic, alert routing and dedup, the response app's guards and executors, the
collection kit, and the evaluation/pilot workflow.

**Imports.** All 59 modules import cleanly with no side effects.

**Static security scan.** No `eval` / `exec` / `os.system` / `subprocess` / `shell=True` /
`pickle` / `yaml.load` / `verify=False` anywhere in the source. No bare `except:`. No secrets
printed or written to logs. All datetimes are timezone-aware (no naive/aware comparison that
could crash on real data).

**Response app (the only component with write access) — manual review.**
- Every account name and group name from logs is validated against a strict allow-list
  (`safe_identity`, `_SAFE_GROUP`) before it can reach an API URL or a generated PowerShell
  command, so a crafted name cannot inject.
- Approval link tokens are compared with `hmac.compare_digest` (constant-time); acting requires
  both the link token and a separate form token plus a typed approver name; opening a link only
  renders a confirmation page.
- Protected accounts are refused at proposal time; an hourly action cap limits blast radius;
  proposals expire; the app starts in dry-run (`execute = false`).
- The Active Directory path emits a script to review and run and never stores domain credentials;
  password resets use `Read-Host -AsSecureString`, so no password is embedded.
- Temporary passwords are returned to the approver once and are stripped from the proposal store
  and the audit log.
- `undo` re-enables only accounts the app disabled (irreversible actions are never "undone").

**Student-privacy code — manual review.**
- Student identifiers are keyed-HMAC pseudonyms (stable for correlation, not reversible without
  the local secret, which is created `chmod 600` and never leaves the machine).
- Real identities are revealed only through an explicit, authorized call that is logged.
- Raw data is pruned after 90 days.
- The pilot CSV export neutralizes spreadsheet formula injection (`=`, `+`, `-`, `@` prefixes).
- Alert channels marked `minimal` carry only severity and threat category — no names or IPs —
  for anything that leaves the school's own tenant.

**Documentation and commands.** The commands in `GETTING_STARTED.md`, `COLLECTION_SETUP.md`, and
`SCHOOL_SECURITY_RUNBOOK.md` were run and verified: `k12_report.py`, `dashboard.py`,
`monitor.py collect init|doctor`, and `monitor.py pilot evaluate` all behave as documented.

## Issue found and fixed

- **`atd/collect/__main__.py` executed its CLI on import** (missing the `if __name__ == "__main__"`
  guard the other entry points have). Harmless in normal use, but it tripped introspection tools.
  **Fixed**: guard added; `python -m atd.collect` still works and import-all is now clean.

## Known limitations (documented, not defects)

1. External API calls (Microsoft Graph, Google, Proofpoint, the response actions) are tested
   against simulated responses that follow each vendor's published schema, not a live tenant. The
   first `doctor --live` / dry run on real systems is the true integration test.
2. Detection thresholds are sensible starting points measured on synthetic data; the 2–4 week
   pilot calibrates them to each school. Real false-positive rates come from the pilot.
3. A few vendor fields and permissions are marked `[verify]` in the docs (Defender licensing,
   SIS/portal export columns, the response app's reset permission).
4. `protected_patterns` uses substring matching, which can over-protect (e.g. an account
   containing "admin"). This is intentional: it fails safe by never auto-actioning such accounts.
5. Each school profile assumes a single timezone.

## Conclusion

The build is internally consistent, well-tested, and free of security or correctness defects in
this review. The one hygiene issue is fixed. The system is safe to release as open source; the
limitations above are inherent to a tool that must be calibrated and connected to a specific
school's systems, and are called out wherever a reader will meet them.
