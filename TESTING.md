# Testing & Verification Methodology

How to verify this build yourself — that it detects the right things, keeps student data private, never does
anything offensive, and behaves safely. Everything here runs on the project's own synthetic sample data with
only the Python standard library (nothing external, nothing sent). Run all commands **from the project root**.

The companion evidence: [`VALIDATION_REPORT.md`](VALIDATION_REPORT.md) (deep security vet),
[`MULTISYSTEM_VALIDATION.md`](MULTISYSTEM_VALIDATION.md) (multi-system + performance), and
[`test-results.txt`](test-results.txt) (the expected output of the checks below).

## 1. One command — the fastest check

```bash
python verify.py
```

It runs seven checks and prints a PASS/FAIL table (exit code 0 = all passed). Expected output is committed in
[`test-results.txt`](test-results.txt):

| Check | Verifies |
|---|---|
| A. Modules import | the whole package loads cleanly |
| B. Test suite | all 267 automated tests pass |
| C. Evaluation | ~100% of attack scenarios detected, ≤15% false alarms on benign look-alikes |
| D. Sample report | all four priority threats are caught |
| E. Privacy | no raw student identifier appears in output |
| F. Per-user risk | a person's signals collapse into one high-risk account |
| G. Response safety | crafted account names are rejected; protected accounts are refused |

## 2. The full automated test suite

```bash
python -m unittest discover -s tests -v        # 267 tests across 27 files
python -m unittest tests.test_content_filter   # one module
```

Coverage spans every connector, every detector (each with an **attack case and a benign look-alike case**),
the privacy pseudonymization and reveal log, the calendar logic, alert routing/dedup/paging, the response
app's guards and executors, the collection kit, the identity map, the per-user risk score, and the
phishing-training results. Per-file counts are in `test-results.txt`.

## 3. Detection accuracy (the evaluation set)

```bash
python monitor.py pilot evaluate
```

This scores 11 attack scenarios and 11 **benign situations that look like attacks** (testing-day typos, a
registrar's export, staff traveling abroad, a backup change), showing how the calendar and planned-activity
declarations cut false alarms:

```
attack detection:    91% / 100% / 100%      (no calendar / + calendar / + planned activity)
benign false alarms: 46% / 36% /  9%
```

Interpretation: the logic detects attacks reliably and the false-alarm sources are known and tunable. These
are **synthetic** rates — your real rates come from the pilot (§6).

## 4. See the outputs

```bash
python k12_report.py --serve                   # leadership + IT views, People-at-risk, Phishing-training
python dashboard.py --serve                    # live dashboard
python k12_report.py --risk --training --out /tmp/r.html   # also print the ranked lists
```

Verify by eye: students appear as `student-xxxx` codes; the four threat tiles reflect the findings; the
People-at-risk section collapses teacher3's chain into one CRITICAL account; the Phishing-training section
lists who needs a refresher and who reported.

## 5. Targeted safety & privacy checks

```bash
# Privacy — no student identifier leaks into findings or the report
python -c "import k12_report; _,fs=k12_report.build('mid_district',secret=b'x'*32); assert 's.12345@students' not in str(fs); print('no student id leak')"

# Content filter — security categories only, domains only (wellbeing/browsing dropped)
python -c "from atd.k12.connectors import content_filter as c; print('self-harm dropped:', c({'category':'Self Harm','action':'blocked','user':'s@d'},['@students.'])==[]); print('malware kept, domain only:', c({'category':'Malware','url':'https://evil.example/x?t=SECRET','action':'blocked'},[])[0].detail['url_domain'])"

# Response app — starts in dry-run, rejects injection, protects accounts (see test_respond.py)
python -m unittest tests.test_respond -v
```

The response app ships with `execute = false`: approvals are recorded but nothing changes until you
deliberately enable it after a trial week.

## 6. The real verification — pilot on your own data

Synthetic tests prove the *logic*; only your own data proves the *rates*. Run the 2–4 week shadow-mode pilot:

```bash
python monitor.py pilot record        # hourly during the pilot
python monitor.py pilot export review.csv   # label findings: real / false_alarm / expected / unsure
python monitor.py pilot import review.csv
python monitor.py pilot report        # per-detector precision, volume/week, GO / NOT YET
```

Full procedure: [`SCHOOL_SECURITY_RUNBOOK.md`](SCHOOL_SECURITY_RUNBOOK.md) §12.

## 7. Record your results

| Check | Result (PASS/FAIL) | Notes |
|---|---|---|
| `python verify.py` (7/7) | | |
| Full test suite (267) | | |
| Evaluation (attacks ≥90%, false alarms ≤15%) | | |
| Report renders; students pseudonymized | | |
| Content filter: wellbeing dropped, domains only | | |
| Response app: dry-run default, injection rejected | | |
| Pilot GO / NOT YET (your data) | | |

## 8. Continuous verification

CI (`.github/workflows/ci.yml`) runs the full suite plus the sample report and evaluation on every push and
pull request (Python 3.11 and 3.12), so the checks above stay green as the project changes.
