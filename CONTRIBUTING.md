# Contributing to K-12 Shield Agents

Thanks for helping protect schools. This project is defensive only: contributions must help
schools *detect and respond to* threats against systems they own. We will not accept offensive
or attack tooling.

## Ground rules

- **Defensive scope.** No scanning, exploitation, or attack code. The system reads logs and
  recommends human-approved responses — keep it that way.
- **Student privacy first.** Never log, store, or display student identifiers in the clear. Use
  the pseudonymization in `src/atd/k12/privacy.py`. Don't add anything that collects student
  *content* (what they read, write, or browse) — this tool handles security events only.
- **Standard library core.** The detection core and tests run on the Python standard library.
  Optional connectors may use extra packages behind `[project.optional-dependencies]`.

## Adding functionality

See [docs/EXTENDING.md](docs/EXTENDING.md) for step-by-step guides to adding a connector, detector, collection puller, alert channel, or profile — with the `Event` and `K12Finding` contracts and the privacy rules every contribution must follow.

## Getting set up

```bash
git clone https://github.com/DL508/k12-shield-agents
cd k12-shield-agents
python -m unittest discover -s tests          # 226 tests, no install needed
python k12_report.py --serve                  # see the sample report
```

## Before you open a pull request

1. Add or update tests. New detectors need both an attack case and a benign look-alike case
   (see `src/atd/k12/evaluation.py`).
2. Run the suite: `PYTHONPATH=src python -m unittest discover -s tests`.
3. Keep documentation in step with the code (the `doctor` command and the runbook are part of
   the product).
4. For anything touching the response app (`src/atd/respond/`), explain the safety implications
   in the PR — it is the only component with write access.

## Reporting security issues

Please see `SECURITY.md` — do not open a public issue for a vulnerability.
