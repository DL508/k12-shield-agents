# Extending K-12 Shield Agents

How to add new functionality — a new data source, detector, alert channel, collection puller, or profile.
For *what already exists*, see [`../CAPABILITIES.md`](../CAPABILITIES.md). Please read the rules in
[`../CONTRIBUTING.md`](../CONTRIBUTING.md) first: contributions must be **defensive only**, **student-privacy
first**, and the detection core must run on the **Python standard library**.

## The pipeline at a glance

```
raw vendor records ─► connector (normalize) ─► Event[] ─► detectors ─► K12Finding[] ─► to_dicts()
                                                   │                          │            │
                                        identity map applies            calendar /     report · alerts ·
                                        (canonical actor)               planned        risk · pilot · respond
```

Two contracts hold the system together:

1. **The `Event`** — what every connector produces and every detector consumes.
2. **The `K12Finding`** — what every detector produces and the report/alerts/risk consume.

Learn those two and you can extend anything.

---

## The `Event` contract (`src/atd/models.py`)

```python
Event(
    ts: datetime,            # timezone-aware UTC (the normalizer enforces this)
    source_ip: str,          # "unknown" if not applicable
    event_type: str,         # from the shared vocabulary (CAPABILITIES §3); maps to a kill-chain Phase
    target: str,             # host / app / object the activity touched
    actor: Optional[str],    # the account (email/username/device); detectors group on this
    technique: Optional[str],# canonical attack-technique class, if any
    outcome: Outcome,        # SUCCESS | FAILURE | UNKNOWN
    detail: dict,            # everything else, incl. detail["group"] = "student"|"staff"
)
```

Rules every connector must follow:

- Set `detail["group"]` to `"student"` or `"staff"` (the `_ev` helper does this from `markers`). This is what
  keeps students pseudonymized downstream — never rely on the actor string alone.
- Put only **security-relevant metadata** in `detail`. Never full URLs (domains only), message bodies, file
  contents, student browsing, or wellbeing data.
- Add a new `event_type` to `EVENT_PHASE` in `models.py` only if it belongs to the kill chain; K-12-specific
  types live in the connectors and are consumed by the K-12 detectors directly.

---

## Add a new connector (a new data source)

A connector turns one source family's raw records into `Event`s. File: `src/atd/k12/connectors.py`.

```python
def my_source(r: Dict[str, Any], markers: List[str]) -> List[Event]:
    # 1. map the vendor's fields to a normalized event_type (use an allow-list for anything
    #    that could carry non-security data; unknown categories should be DROPPED, not kept)
    etype = _MY_MAP.get((r.get("action") or "").lower())
    if etype is None:
        return []                        # not security-relevant -> skip (privacy-safe default)
    # 2. minimize: domains not URLs, no bodies/contents
    return [_ev(r.get("time"), r.get("ip"), etype, r.get("target", "x"),
                r.get("user"), markers, outcome=Outcome.SUCCESS,
                category=etype, vendor=r.get("vendor", "my_source"))]

CONNECTORS = {
    "my_source": my_source,
    ...                                  # register it
}
```

Then:

- **Resilience is automatic:** `to_events()` wraps each record in try/except, so a malformed record is skipped,
  never allowed to abort the batch. Still, guard obvious bad input (missing timestamp → `return []`).
- **Storage minimization** (for export/file-drop sources): if the raw rows contain anything sensitive, drop or
  reduce them *before storage* in `FileDrop.read()` (see the `content_filter` and `email_security` branches in
  `src/atd/collect/sources.py`) so nothing sensitive ever lands on disk.
- **Wire a detector** (next section) that consumes your new event types.
- **Test:** add a `tests/test_*.py` covering the mapping, the privacy drop (sensitive input → not stored), and
  the detector. See `tests/test_content_filter.py` for the pattern.

---

## Add a collection puller (an API source)

A puller fetches raw records from an API; the connector then normalizes them. File:
`src/atd/collect/sources.py`.

```python
class MySource:
    connector = "my_source"              # which connector normalizes its output
    key = "my_source.api"                # checkpoint key

    def __init__(self, base_url, token, http: Transport = urllib_transport):
        self.base, self.token, self.http = base_url.rstrip("/"), token, http

    def pull(self, since: datetime, until: datetime) -> Iterator[Item]:
        r = self.http("GET", f"{self.base}/events?from={iso(since)}", None,
                      {"Authorization": f"Bearer {self.token}"})
        if r.status in (401, 403):
            raise SourceError("MySource refused the token — check the API key")   # clear, actionable
        if r.status != 200:
            raise SourceError(f"MySource returned {r.status}")
        for rec in r.body.get("items", []):
            yield rec["id"], rec          # (stable id for dedup, raw record)
```

Wire it in `src/atd/collect/cli.py`:

- Add it to `_windowed_sources()` (for time-window pullers) guarded by a config flag + secret-present check.
- Add a `doctor` line describing how to configure it and what it catches.
- Add its config section to `DEFAULTS` in `src/atd/collect/core.py` and to `kit/collect.example.toml`.

Conventions: read secrets from an environment variable named in config (never from the file); checkpoints
advance only on success (a failure loses nothing); one source failing never blocks the others; paginate
within vendor rate limits. Tests inject a fake `http` transport — see `tests/test_collect.py` and
`tests/test_email.py`.

---

## Add a detector

A detector reads `Event`s and emits `K12Finding`s. File: `src/atd/k12/detectors.py`.

```python
def detect_my_thing(events: List[Event], p: K12Profile) -> List[K12Finding]:
    out = []
    by_actor = defaultdict(list)
    for e in events:
        if e.event_type == "my_event":
            by_actor[e.actor or e.target].append(e)
    for actor, evs in by_actor.items():
        if len(evs) >= p.my_threshold:               # thresholds live on the profile
            out.append(K12Finding(
                threat="ransomware",                 # one of the tiles (CAPABILITIES §2)
                severity="CRITICAL",                 # CRITICAL | HIGH | MEDIUM | LOW
                title="Short title for the IT view",
                summary="Plain-language sentence a non-technical reader understands.",
                actor=actor, actor_group=_grp(evs[0]),   # _grp reads detail["group"]
                first_ts=min(e.ts for e in evs), last_ts=max(e.ts for e in evs),
                action_key="ransomware",             # picks the recommended actions (ACTIONS dict)
                source_ips=sorted({e.source_ip for e in evs}),
                evidence={"count": len(evs)}))
    return out
```

Wire it into `K12Analyzer.analyze()` (add it to the `findings = (...)` chain). Then:

- **Severity drives routing:** CRITICAL pages after hours; MEDIUM/LOW go to the digest. Keep LOW/informational
  findings LOW so they don't page.
- **Calendar-awareness (optional):** accept a `cal` argument and tighten thresholds / raise severity during
  quiet periods, as `detect_sis_exfil` and `detect_ransomware` do.
- **Risk & identity come for free:** because findings carry a canonical `actor` (the identity map runs before
  detection) and the risk scorer aggregates by account, a new detector's findings automatically feed per-user
  risk and group across platforms.
- **Thresholds go on the profile:** add fields to `K12Profile` in `src/atd/k12/profiles.py` with sensible
  defaults per profile; they become tunable via `[profile_overrides]` with no code change.
- **Tests are required:** every new detector needs **an attack case and a benign look-alike case** in
  `src/atd/k12/evaluation.py` plus a unit test. The benign case is what proves it won't flood a school.

---

## Add an alert channel

File: `src/atd/alerts/channels.py`. Subclass `Channel` (or `_HttpChannel`), implement `send()` and `check()`,
and register it in `build_channels()`.

```python
class MyChannel(_HttpChannel):
    kind = "my_channel"
    def check(self):
        return None if os.environ.get(self.url_env) else f"set {self.url_env}"
    def send(self, subject, alerts, report_url, urgent):
        self._post(_env(self.url_env, self.name), {"text": subject, "lines": render_lines(alerts, self.minimal, report_url)})
```

Respect `self.minimal` (minimal channels get severity + threat only, never names/IPs — for anything that
leaves the school's tenant). Read secrets from env. Add it to `build_channels()` and the example config.
See `tests/test_alerts.py`.

---

## Add or tune a profile

- **Tune one school:** put overrides in `[profile_overrides]` in `collect.toml` (e.g.
  `spray_min_accounts = 15`). No code. The pilot report suggests these.
- **Add a deployment profile:** add a `K12Profile(...)` to `PROFILES` in `src/atd/k12/profiles.py`.

---

## Extending the outputs

- **Report sections:** add a renderer in `src/atd/k12/report.py` (follow `_risk_section` / `_training_section`)
  and call it from `_it` or `_leadership`. All dynamic text must go through `_e()` (HTML-escaped — findings can
  carry attacker-influenced strings).
- **Risk inputs:** the scorer (`src/atd/k12/risk.py`) takes an optional `adjustments` map (account → delta);
  the training summary is one producer. Keep the safeguard that a credit can't pull a real HIGH/CRITICAL below
  HIGH.
- **Response executors:** add to `src/atd/respond/core.py`. Validate every argument with `safe_identity` /
  `_SAFE_GROUP` before it reaches an API or script, keep actions reversible-first, and never store credentials.

---

## Testing

```bash
python -m unittest discover -s tests          # the whole suite (no install needed)
python -m unittest tests.test_content_filter  # one module
```

A pull request should: add/adjust tests (attack + benign for detectors), keep the suite green, update
`CAPABILITIES.md` and the relevant setup docs, and — for anything touching `src/atd/respond/` — explain the
safety impact.

## The rules (non-negotiable)

- **Defensive only.** No scanning, exploitation, attack tooling, or message-sending.
- **Student privacy.** Security events only; pseudonymize via `detail["group"]`; domains not URLs; no contents.
- **Standard-library core.** Optional connectors may use extra packages behind
  `[project.optional-dependencies]`; the detection core and tests may not.
