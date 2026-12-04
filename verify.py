"""Verify the build — run this from the project root:

    python verify.py

It checks imports, runs the full test suite, runs the evaluation set, builds the
sample report, and confirms the privacy, risk, and response-safety guarantees,
then prints a PASS/FAIL table. Exit code 0 = all passed. Uses only the standard
library and the project's own sample data (nothing external, nothing sent).
"""
import importlib
import io
import os
import pkgutil
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, ROOT)

results = []


def check(name):
    def deco(fn):
        try:
            ok, detail = fn()
        except Exception as e:  # noqa: BLE001
            ok, detail = False, f"{type(e).__name__}: {e}"
        results.append((name, ok, detail))
        return fn
    return deco


@check("A. All modules import cleanly")
def _a():
    import atd
    n = bad = 0
    for m in pkgutil.walk_packages(atd.__path__, "atd."):
        n += 1
        try:
            importlib.import_module(m.name)
        except Exception:  # noqa: BLE001
            bad += 1
    return bad == 0, f"{n} modules, {bad} failures"


@check("B. Full test suite passes")
def _b():
    loader = unittest.defaultTestLoader.discover(os.path.join(ROOT, "tests"))
    buf = io.StringIO()
    with redirect_stderr(buf), redirect_stdout(buf):
        res = unittest.TextTestRunner(stream=buf, verbosity=0).run(loader)
    return res.wasSuccessful(), f"{res.testsRun} tests, {len(res.failures)} failures, {len(res.errors)} errors"


@check("C. Evaluation: attacks detected, false alarms low")
def _c():
    from atd.k12.evaluation import EVAL_PLANNED, build_cases, eval_calendar, evaluate
    cases = build_cases()
    r = evaluate(cases, calendar=eval_calendar(), planned=EVAL_PLANNED)
    ok = r["attack_detection"] >= 0.9 and r["benign_false_alarm"] <= 0.15
    return ok, f"attacks {r['attack_detection']:.0%}, false alarms {r['benign_false_alarm']:.0%}"


@check("D. Sample report covers all four threats")
def _d():
    import k12_report
    _, fs = k12_report.build("mid_district", secret=b"verify-key-verify-key-verify-32x")
    threats = {f["threat"] for f in fs}
    need = {"ransomware", "staff_account_takeover", "student_account_compromise", "student_records_theft"}
    return need <= threats, f"{len(fs)} findings, threats={sorted(threats)}"


@check("E. Privacy: no raw student identifier in output")
def _e():
    import k12_report
    _, fs = k12_report.build("mid_district", secret=b"verify-key-verify-key-verify-32x")
    blob = str(fs)
    leaks = [s for s in ("s.12345@students", "s.99887@students", "@students.district.org") if s in blob]
    return not leaks, "no student identifiers in findings" if not leaks else f"LEAKED: {leaks}"


@check("F. Per-user risk collapses signals into one high-risk account")
def _f():
    import k12_report
    from datetime import datetime, timezone
    from atd.k12.risk import RiskScorer
    _, fs = k12_report.build("mid_district", secret=b"verify-key-verify-key-verify-32x")
    now = max(datetime.fromisoformat(f["last_seen"].replace("Z", "+00:00")) for f in fs)
    risks = RiskScorer().score(fs, now=now)
    crit = [u for u in risks if u.band == "CRITICAL"]
    return bool(crit), f"{len(risks)} at-risk; top={risks[0].account if risks else '-'} ({risks[0].band if risks else '-'})"


@check("G. Response app rejects crafted names and protects accounts")
def _g():
    from atd.respond.core import ResponseError, Responder, safe_identity
    import tempfile
    try:
        safe_identity("x'; Remove-ADUser admin; '")
        return False, "injection not rejected"
    except ResponseError:
        pass
    r = Responder({"protected_patterns": ["admin"], "domains": {}}, tempfile.mkdtemp(), {})
    return r.protected("it-admin@district.org"), "injection rejected; admin account protected"


def main():
    print("K-12 Shield Agents — build verification\n" + "=" * 52)
    for name, ok, detail in results:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}\n         {detail}")
    passed = sum(1 for _, ok, _ in results if ok)
    print("=" * 52)
    print(f"{passed}/{len(results)} checks passed — " + ("ALL PASS" if passed == len(results) else "SOME FAILED"))
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
