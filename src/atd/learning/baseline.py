"""Baseline learning (ATD-H-004).

The hand-set thresholds in `DetectionConfig` are environment-agnostic guesses.
This fits the ones that are genuinely site-specific from the site's own traffic:

  * `human_actions_per_min` — the intensity baseline, learned as a high
    percentile of benign per-source action rates (so legitimate bursts sit
    below it rather than tripping the intensity signal).
  * `intensity_cap_multiple` — auto-tuned so even the most intense *benign*
    source scores below the intensity mid-threshold.
  * `recon_to_exploit_floor_s` — learned from labeled human sessions (a robust
    low percentile of their recon->exploit gaps), so "faster than a human"
    means faster than *this site's* humans. Uses a percentile, not the min, so
    one fast outlier can't poison the floor.

Everything is explainable: `learn()` returns the tuned config plus a report of
what was learned, what was kept at default, and why. It never learns from attack
traffic, and classification thresholds (relative to normalized signals) are left
for the eval-harness ROC work (follow-up), not guessed here.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field, replace
from typing import Dict, List, Optional, Tuple

from ..config import DetectionConfig
from ..models import Event, Phase


def _percentile(xs: List[float], q: float) -> Optional[float]:
    if not xs:
        return None
    s = sorted(xs)
    if len(s) == 1:
        return s[0]
    pos = q * (len(s) - 1)
    lo = int(pos)
    frac = pos - lo
    if lo + 1 < len(s):
        return s[lo] + frac * (s[lo + 1] - s[lo])
    return s[lo]


def _source_rates(events: List[Event], min_span_min: float = 0.5) -> Dict[str, float]:
    by: Dict[str, List] = defaultdict(list)
    for e in events:
        by[e.source_ip].append(e.ts)
    rates: Dict[str, float] = {}
    for ip, ts in by.items():
        if len(ts) < 2:
            continue
        span = (max(ts) - min(ts)).total_seconds() / 60.0
        span = max(span, min_span_min)
        rates[ip] = len(ts) / span
    return rates


def _recon_exploit_gaps(events: List[Event]) -> List[float]:
    by: Dict[str, List[Event]] = defaultdict(list)
    for e in events:
        by[e.source_ip].append(e)
    gaps: List[float] = []
    for evs in by.values():
        recon = [e for e in evs if e.phase is Phase.RECON]
        exploit = [e for e in evs if e.phase is Phase.EXPLOIT]
        best = None
        for r in recon:
            for x in exploit:
                if x.target == r.target and x.ts >= r.ts:
                    d = (x.ts - r.ts).total_seconds()
                    best = d if best is None else min(best, d)
        if best is not None:
            gaps.append(best)
    return gaps


@dataclass
class BaselineReport:
    benign_sources: int
    rate_p50: Optional[float]
    rate_p95: Optional[float]
    rate_max: Optional[float]
    learned_human_actions_per_min: float
    learned_intensity_cap_multiple: float
    learned_recon_to_exploit_floor_s: float
    allowlist_candidates: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict:
        return {
            "benign_sources": self.benign_sources,
            "rate_p50": round(self.rate_p50, 2) if self.rate_p50 else None,
            "rate_p95": round(self.rate_p95, 2) if self.rate_p95 else None,
            "rate_max": round(self.rate_max, 2) if self.rate_max else None,
            "learned_human_actions_per_min": self.learned_human_actions_per_min,
            "learned_intensity_cap_multiple": self.learned_intensity_cap_multiple,
            "learned_recon_to_exploit_floor_s": self.learned_recon_to_exploit_floor_s,
            "allowlist_candidates": self.allowlist_candidates,
            "notes": self.notes,
        }


class BaselineLearner:
    def __init__(self, base_config: Optional[DetectionConfig] = None,
                 rate_percentile: float = 0.95, floor_percentile: float = 0.25):
        self.base = base_config or DetectionConfig()
        self.rate_percentile = rate_percentile
        self.floor_percentile = floor_percentile

    def learn(self, benign_events: List[Event],
              human_events: Optional[List[Event]] = None, calendar=None) -> Tuple[DetectionConfig, BaselineReport]:
        base = self.base
        notes: List[str] = []
        if calendar is not None:                     # breaks and testing weeks distort "normal"
            before = len(benign_events)
            benign_events = calendar.typical(benign_events)
            human_events = calendar.typical(human_events) if human_events else human_events
            notes.append(f"calendar: learned from regular school days only ({before - len(benign_events)} "
                         f"event(s) on breaks, weekends or testing days skipped)")

        rates_by_ip = _source_rates(benign_events)
        rates = list(rates_by_ip.values())
        p50 = _percentile(rates, 0.50)
        p95 = _percentile(rates, self.rate_percentile)
        rmax = max(rates) if rates else None

        if p95:
            baseline = max(p95, 0.5)
            ratio_max = (rmax / baseline) if rmax else 1.0
            if ratio_max > 1.0:
                # cap so the most intense benign source scores ~0.35 (< intensity_mid 0.4)
                cap = max((ratio_max - 1.0) / 0.35 + 1.0, base.intensity_cap_multiple)
            else:
                cap = base.intensity_cap_multiple
            learned_rate = baseline
            learned_cap = cap
            notes.append(f"intensity baseline from p{int(self.rate_percentile*100)} of "
                         f"{len(rates)} benign source rates")
        else:
            learned_rate = base.human_actions_per_min
            learned_cap = base.intensity_cap_multiple
            notes.append("no benign rate data; kept default intensity baseline/cap")

        # auto-suggest (never auto-add) allow-list candidates: extreme-rate monitors
        allowlist_candidates = []
        if p95:
            for ip, r in rates_by_ip.items():
                if r > p95 * 4:
                    allowlist_candidates.append(ip)

        floor = base.recon_to_exploit_floor_s
        if human_events:
            gaps = _recon_exploit_gaps(human_events)
            if gaps:
                pf = _percentile(gaps, self.floor_percentile)
                floor = min(max(pf, 60.0), base.recon_to_exploit_floor_s * 2)
                notes.append(f"velocity floor from p{int(self.floor_percentile*100)} of "
                             f"{len(gaps)} human recon->exploit gaps")
            else:
                notes.append("no human recon->exploit pairs; kept default velocity floor")
        else:
            notes.append("no labeled human data; kept default velocity floor")

        cfg = replace(
            base,
            human_actions_per_min=round(learned_rate, 2),
            intensity_cap_multiple=round(learned_cap, 2),
            recon_to_exploit_floor_s=round(floor, 1),
        )
        report = BaselineReport(
            benign_sources=len(rates),
            rate_p50=p50, rate_p95=p95, rate_max=rmax,
            learned_human_actions_per_min=cfg.human_actions_per_min,
            learned_intensity_cap_multiple=cfg.intensity_cap_multiple,
            learned_recon_to_exploit_floor_s=cfg.recon_to_exploit_floor_s,
            allowlist_candidates=sorted(allowlist_candidates),
            notes=notes,
        )
        return cfg, report
