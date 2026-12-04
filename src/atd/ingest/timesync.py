"""Time normalization at ingest (ATD-H-007).

The velocity signal measures the recon->exploit gap. If recon and exploit are
reported by different sensors whose clocks disagree, that gap is wrong — a fast
attack can read slow (evasion) or even negative (recon appears to follow exploit,
so no pair is found and velocity reads 0). Clock skew therefore silently defeats
the engine's strongest fast-path signal.

This pass, run before detection, does three things:
  1. forces every timestamp to timezone-aware UTC;
  2. corrects per-sensor clock skew against a trusted collector receipt time
     (`received_at`) using a robust median offset, so all sensors share one
     timeline;
  3. flags skewed sensors and clamps implausible future timestamps.

Where no receipt time is available it still normalizes to UTC and reports that
skew could not be corrected — it never silently trusts a skewed clock.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import timedelta, timezone
from statistics import median
from typing import Callable, Dict, List, Optional, Tuple

from ..models import Event, _parse_ts


def _default_sensor_of(e: Event) -> str:
    d = e.detail or {}
    return d.get("sensor") or d.get("enrichment_source") or "default"


@dataclass
class SkewReport:
    normalized: int = 0
    per_sensor_offset_s: Dict[str, float] = field(default_factory=dict)
    skewed_sensors: List[str] = field(default_factory=list)
    future_clamped: int = 0
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict:
        return {
            "normalized": self.normalized,
            "per_sensor_offset_s": {k: round(v, 2) for k, v in self.per_sensor_offset_s.items()},
            "skewed_sensors": self.skewed_sensors,
            "future_clamped": self.future_clamped,
            "notes": self.notes,
        }


class TimeNormalizer:
    def __init__(self, max_skew_s: float = 120.0, future_tolerance_s: float = 5.0,
                 sensor_of: Optional[Callable[[Event], str]] = None):
        self.max_skew_s = max_skew_s
        self.future_tolerance_s = future_tolerance_s
        self.sensor_of = sensor_of or _default_sensor_of

    def _received(self, e: Event):
        r = (e.detail or {}).get("received_at")
        return _parse_ts(r) if r is not None else None

    def normalize(self, events: List[Event]) -> Tuple[List[Event], SkewReport]:
        report = SkewReport()
        if not events:
            return [], report

        # 1. UTC + gather receipts per sensor
        prepared = []
        offsets_by_sensor: Dict[str, List[float]] = {}
        for e in events:
            ts = _parse_ts(e.ts)                      # ensures tz-aware UTC
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            sensor = self.sensor_of(e)
            received = self._received(e)
            prepared.append((e, ts, sensor, received))
            if received is not None:
                offsets_by_sensor.setdefault(sensor, []).append((ts - received).total_seconds())

        # 2. robust per-sensor offset (median), flag skew
        offset: Dict[str, float] = {}
        for sensor, offs in offsets_by_sensor.items():
            off = median(offs)
            offset[sensor] = off
            report.per_sensor_offset_s[sensor] = off
            if abs(off) > self.max_skew_s:
                report.skewed_sensors.append(sensor)

        if not offsets_by_sensor:
            report.notes.append("no receipt timestamps; normalized to UTC but clock skew uncorrected")

        # global upper bound for future clamping (trust the collector clock)
        receipts = [r for (_, _, _, r) in prepared if r is not None]
        max_received = max(receipts) if receipts else None

        # 3. apply correction + clamp future
        out: List[Event] = []
        for e, ts, sensor, received in prepared:
            off = offset.get(sensor, 0.0)
            corrected = ts - timedelta(seconds=off)
            if max_received is not None and corrected > max_received + timedelta(seconds=self.future_tolerance_s):
                corrected = max_received
                report.future_clamped += 1
            detail = dict(e.detail or {})
            detail["ts_original"] = ts.isoformat()
            if off:
                detail["ts_offset_s"] = round(off, 2)
            out.append(replace(e, ts=corrected, detail=detail))
            report.normalized += 1

        out.sort(key=lambda ev: ev.ts)
        return out, report
