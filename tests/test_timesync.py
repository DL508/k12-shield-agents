import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from atd.ingest.timesync import TimeNormalizer  # noqa: E402
from atd.detection.signals import velocity_signal  # noqa: E402
from atd.config import DetectionConfig  # noqa: E402
from atd.models import Event, Outcome  # noqa: E402

T0 = datetime(2026, 11, 20, 0, 0, 0, tzinfo=timezone.utc)


def mk(sensor, received_s, skew_s, etype, target, tech, outcome=Outcome.UNKNOWN):
    ts = T0 + timedelta(seconds=received_s + skew_s)
    return Event(ts=ts, source_ip="5.5.5.5", event_type=etype, target=target,
                 technique=tech, outcome=outcome,
                 detail={"sensor": sensor, "received_at": (T0 + timedelta(seconds=received_s)).isoformat()})


class TestTimeSync(unittest.TestCase):
    def test_utc_normalization_of_naive(self):
        naive = Event(ts=datetime(2026, 11, 20, 0, 0, 0), source_ip="1.1.1.1",
                      event_type="port_scan", target="h", technique="nmap")
        out, _ = TimeNormalizer().normalize([naive])
        self.assertIsNotNone(out[0].ts.tzinfo)

    def test_per_sensor_offset(self):
        events = [mk("waf", 0, 60, "port_scan", "web01", "nmap"),
                  mk("edr", 20, 0, "exploit_attempt", "web01", "web.sqli", Outcome.FAILURE)]
        _, report = TimeNormalizer().normalize(events)
        self.assertEqual(report.per_sensor_offset_s["waf"], 60.0)
        self.assertEqual(report.per_sensor_offset_s["edr"], 0.0)

    def test_velocity_recovered(self):
        cfg = DetectionConfig()
        events = [
            mk("waf", 0, 60, "port_scan", "web01", "nmap"),
            mk("waf", 2, 60, "vuln_scan", "web01", "nuclei"),
            mk("edr", 20, 0, "exploit_attempt", "web01", "web.sqli", Outcome.FAILURE),
        ]
        before = velocity_signal(events, cfg.recon_to_exploit_floor_s)
        norm, _ = TimeNormalizer().normalize(events)
        after = velocity_signal(norm, cfg.recon_to_exploit_floor_s)
        self.assertEqual(before.score, 0.0)          # skew hid the recon->exploit pair
        self.assertGreater(after.score, 0.8)          # real gap recovered

    def test_flags_large_skew(self):
        events = [mk("badclock", 0, 500, "port_scan", "h", "nmap"),
                  mk("ok", 10, 0, "vuln_scan", "h", "nuclei")]
        _, report = TimeNormalizer(max_skew_s=120).normalize(events)
        self.assertIn("badclock", report.skewed_sensors)
        self.assertNotIn("ok", report.skewed_sensors)

    def test_future_clamped(self):
        # sensor s1 is mostly on-time (median offset ~0), so a lone far-future
        # outlier is NOT explained by a clock offset and must be clamped.
        events = []
        for i in range(3):
            events.append(Event(ts=T0 + timedelta(seconds=i), source_ip="1.1.1.1",
                                 event_type="port_scan", target="h", technique="nmap",
                                 detail={"sensor": "s1", "received_at": (T0 + timedelta(seconds=i)).isoformat()}))
        events.append(Event(ts=T0 + timedelta(seconds=10_000), source_ip="1.1.1.1",
                            event_type="exploit_attempt", target="h", technique="web.sqli",
                            detail={"sensor": "s1", "received_at": (T0 + timedelta(seconds=2)).isoformat()}))
        _, report = TimeNormalizer().normalize(events)
        self.assertGreaterEqual(report.future_clamped, 1)

    def test_no_receipt_notes_uncorrected(self):
        e = Event(ts=T0, source_ip="1.1.1.1", event_type="port_scan", target="h", technique="nmap")
        _, report = TimeNormalizer().normalize([e])
        self.assertTrue(any("uncorrected" in n for n in report.notes))


if __name__ == "__main__":
    unittest.main(verbosity=2)
