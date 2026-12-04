import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from atd.state.manager import StatefulDetectionManager  # noqa: E402
from atd.state.store import JsonFileStore, InMemoryStore  # noqa: E402
from atd.models import Event, Outcome  # noqa: E402
import demo  # noqa: E402

T0 = datetime(2026, 11, 28, 0, 0, 0, tzinfo=timezone.utc)


def scanner_for(ip):
    e = []
    hosts = [f"s{i:02d}" for i in range(12)]
    for i, h in enumerate(hosts):
        e.append(Event(ts=T0 + timedelta(seconds=i), source_ip=ip, event_type="port_scan", target=h, technique="masscan"))
    e.append(Event(ts=T0 + timedelta(seconds=40), source_ip=ip, event_type="exploit_attempt",
                   target=hosts[0], technique="log4shell-probe", outcome=Outcome.FAILURE))
    return e


def agentic_for(ip, base=T0):
    e = [
        Event(ts=base, source_ip=ip, event_type="port_scan", target="web01", technique="nmap"),
        Event(ts=base + timedelta(seconds=2), source_ip=ip, event_type="vuln_scan", target="web01", technique="nuclei"),
        Event(ts=base + timedelta(seconds=20), source_ip=ip, event_type="exploit_attempt", target="web01", technique="web.sqli", outcome=Outcome.FAILURE),
        Event(ts=base + timedelta(seconds=28), source_ip=ip, event_type="web_exploit", target="web01", technique="web.lfi", outcome=Outcome.SUCCESS),
        Event(ts=base + timedelta(seconds=36), source_ip=ip, event_type="exploit_attempt", target="web01", technique="rce.deserialization", outcome=Outcome.FAILURE),
        Event(ts=base + timedelta(seconds=42), source_ip=ip, event_type="web_exploit", target="web01", technique="web.cmd_injection", outcome=Outcome.SUCCESS),
    ]
    return e


class TestLifecycle(unittest.TestCase):
    def test_new_then_dedup(self):
        mgr = StatefulDetectionManager()
        ev = agentic_for("1.1.1.1")
        r1 = mgr.process(ev, now=T0 + timedelta(seconds=60))
        r2 = mgr.process(ev, now=T0 + timedelta(seconds=120))
        self.assertEqual(r1.new_alerts, ["1.1.1.1"])
        self.assertEqual(r2.new_alerts, [])
        self.assertEqual(r2.deduped, ["1.1.1.1"])
        self.assertEqual(mgr.get("1.1.1.1").alert_count, 1)

    def test_escalation_on_worsening(self):
        mgr = StatefulDetectionManager()
        mgr.process(scanner_for("2.2.2.2"), now=T0 + timedelta(seconds=60))
        self.assertEqual(mgr.get("2.2.2.2").peak_classification, "AUTOMATED_SCANNER")
        r = mgr.process(agentic_for("2.2.2.2", base=T0 + timedelta(seconds=100)),
                        now=T0 + timedelta(seconds=160))
        self.assertIn("2.2.2.2", r.escalations)
        self.assertEqual(mgr.get("2.2.2.2").peak_classification, "AGENTIC_OFFENSIVE")
        self.assertEqual(mgr.get("2.2.2.2").alert_count, 2)

    def test_expiry_and_reactivation(self):
        mgr = StatefulDetectionManager(expiry_s=600)
        ev = agentic_for("3.3.3.3")
        mgr.process(ev, now=T0 + timedelta(seconds=60))
        r_exp = mgr.process([], now=T0 + timedelta(seconds=800))
        self.assertIn("3.3.3.3", r_exp.expired)
        self.assertEqual(mgr.get("3.3.3.3").state, "expired")
        r_re = mgr.process(ev, now=T0 + timedelta(seconds=900))
        self.assertIn("3.3.3.3", r_re.escalations)
        self.assertEqual(mgr.get("3.3.3.3").state, "escalated")

    def test_campaign_precedence(self):
        mgr = StatefulDetectionManager()
        mgr.process(demo.distributed_agentic_campaign(), now=T0 + timedelta(seconds=60))
        opens = mgr.open_incidents()
        self.assertEqual(len(opens), 1)
        self.assertEqual(opens[0].kind, "campaign")

    def test_benign_not_tracked(self):
        mgr = StatefulDetectionManager()
        benign = [Event(ts=T0 + timedelta(seconds=i * 30), source_ip="4.4.4.4",
                        event_type="web_request", target="web01", outcome=Outcome.SUCCESS) for i in range(6)]
        r = mgr.process(benign, now=T0 + timedelta(seconds=200))
        self.assertEqual(r.new_alerts, [])
        self.assertEqual(mgr.open_incidents(), [])


class TestPersistence(unittest.TestCase):
    def test_reload_across_restart(self):
        path = os.path.join(tempfile.mkdtemp(), "incidents.json")
        m1 = StatefulDetectionManager(store=JsonFileStore(path))
        m1.process(agentic_for("5.5.5.5"), now=T0 + timedelta(seconds=60))
        # brand-new manager + store reading the same file
        m2 = StatefulDetectionManager(store=JsonFileStore(path))
        ids = [i.incident_id for i in m2.open_incidents()]
        self.assertIn("5.5.5.5", ids)

    def test_corrupt_store_starts_empty(self):
        path = os.path.join(tempfile.mkdtemp(), "incidents.json")
        with open(path, "w") as fh:
            fh.write("{ not valid json")
        store = JsonFileStore(path)   # must not raise
        self.assertEqual(store.all(), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
