> **Note.** This document describes the underlying defensive detection engine that the K-12 layer
> is built on. For setup and day-to-day use, start with the main `README.md` and
> `SCHOOL_SECURITY_RUNBOOK.md`. For the full capability catalog see `../CAPABILITIES.md`, and to add
> functionality see `EXTENDING.md`.

# Agentic Threat Defense (ATD)

A self-hosted, multi-agent **defensive** system for detecting and responding to
*agentic offensive frameworks* — the class of AI-driven attack tooling that the
Swiss NCSC flagged on 24 Nov 2026 as having caused the first confirmed
AI-agent-assisted compromises of Swiss critical infrastructure.

ATD is the **blue-team mirror** of that threat. It contains no scanning,
exploitation, or offensive capability of any kind. It ingests your telemetry,
recognises the behavioral signature of an autonomous attacker, and drives
human-approved defensive response — using your own self-hosted LLMs and MCP.

---

## 1. Threat model (from the NCSC advisory)

The advisory describes agents that *independently* search for vulnerabilities,
select attack tools, evaluate results, and plan/execute the next step — and that:

- compress recon → exploit to **machine speed** (a fraction of human time);
- **adapt** when blocked, switching to other known techniques;
- exploit the cheap entry points: **exposed services, weak/default passwords,
  known CVEs**;
- run **tirelessly**, 24/7, with no human rhythm.

### The key defensive insight

The very things that make an autonomous attacker dangerous also make it
**fingerprintable**. We separate three actors by behavior:

| Behavior                     | Agentic framework | Dumb scanner / botnet | Human operator |
|------------------------------|:-----------------:|:---------------------:|:--------------:|
| Machine-speed recon→exploit  |      **yes**      |        partial        |       no       |
| Adapts after a block (pivot) |      **yes**      |          no           |   yes (slow)   |
| Systematic broad coverage    |      **yes**      |          yes          |       no       |
| Sustained superhuman tempo   |      **yes**      |          yes          |       no       |

No single row is decisive. **Agentic = fast *and* adaptive** — the combination
a scanner lacks (not adaptive) and a human lacks (not fast). ATD scores exactly
that separation, so it can flag the agent without drowning the SOC in
scanner/botnet noise.

---

## 2. Architecture

Five layers. Layers 1–2 map directly onto the NCSC's six recommendations; 3–5
are the AI-assisted detection/response core that uses your self-hosted MCP+LLM.

```
                         ┌─────────────────────────────────────────┐
   telemetry  ─────────► │ 1. EXPOSURE REDUCTION (preventive)       │  ◄─ NCSC recs 1–4
   (logs, WAF, EDR,      │    attack-surface mgmt · cred hygiene ·  │
    netflow, IdP,        │    patch-gap (24h SLA) · MFA coverage ·  │
    honeypot/tarpit)     │    least-privilege analysis              │
        │                └─────────────────────────────────────────┘
        ▼
   ┌─────────────────┐   ┌─────────────────────────────────────────┐
   │ normalizer      │──►│ 2. DETECTION (behavioral)                │  ◄─ NCSC rec 5 +
   │ raw → Event     │   │    velocity · adaptivity · systematicity │     "technical
   └─────────────────┘   │    · intensity  → composite + class      │     indicators"
                         │    (src/atd/detection, config/rules)     │
                         └───────────────────┬─────────────────────┘
                                             ▼
   ┌─────────────────┐   ┌─────────────────────────────────────────┐
   │ 3. DECEPTION    │──►│ 4. AI TRIAGE (self-hosted LLM + MCP)     │
   │ tarpit/honeypot │   │    analyst agent assesses + recommends   │
   │ (agent-tripping)│   │    read-only MCP tools enrich evidence   │
   └─────────────────┘   └───────────────────┬─────────────────────┘
                                             ▼
                         ┌─────────────────────────────────────────┐
                         │ 5. RESPONSE (human-in-the-loop)          │  ◄─ NCSC rec 6
                         │    approval-gated, reversible-first:     │
                         │    rate-limit/tarpit · step-up MFA ·     │
                         │    isolate+snapshot · expedite patch     │
                         └─────────────────────────────────────────┘
```

### Why multi-agent, and why it's safe

The offensive tools are multi-agent because attacking is many sub-tasks. ATD is
multi-agent for the same reason — but every agent is **defensive and bounded**:

- a **detection agent** (deterministic engine, fully auditable);
- a **triage analyst agent** (LLM) that *assesses and recommends* only;
- **MCP tool agents** that are **read-only** — they look things up, they cannot
  change or attack anything;
- a **response step** that is **always human-approved** and reversible-first.

There is deliberately no autonomous actuator. The LLM never holds a tool that
can modify a system. That single constraint is what separates a blue-team
automation from the offensive frameworks the advisory warns about.

---

## 3. Components

| Path | What it is |
|------|------------|
| `src/atd/models.py` | Normalized `Event` / `Detection` schema. One normalizer per log source feeds this. |
| `src/atd/config.py` | All thresholds + human baselines. Calibrate to your environment. |
| `src/atd/detection/signals.py` | The four behavioral signals (velocity, adaptivity, systematicity, intensity). |
| `src/atd/detection/engine.py` | Scores signals, produces an explainable classification. |
| `src/atd/detection/lowslow.py` | **Low-and-slow detector (ATD-H-009)** — tempo-independent long-horizon signals that catch patient agents the fast engine misses. |
| `src/atd/detection/focused.py` | **Focused detector (ATD-H-010)** — depth-over-breadth; catches a single-host breach that reaches post-exploitation. |
| `src/atd/detection/combined.py` | **Combined detector** — runs fast + low-and-slow + focused, returns the stronger verdict; drop-in for the engine. |
| `src/atd/eval/roc.py` | **Per-signal ROC/AUC (ATD-H-016)** — quantifies each signal's discriminative power (adaptivity highest). |
| `dashboard.py` + `src/atd/dashboard/` | **Blue-team dashboard** — runs the pipeline and writes a self-contained HTML dashboard of prioritized incidents (no server/deps). |
| `src/atd/ingest/timesync.py` | **Time normalization (ATD-H-007)** — UTC + per-sensor clock-skew correction so velocity isn't corrupted. |
| `src/atd/correlation/correlator.py` | **Cross-source campaign correlation (ATD-H-001)** — groups distributed workers (one orchestrator, many IPs) into one campaign and scores it as a single actor. |
| `src/atd/ingest/technique.py` | **Technique enrichment (ATD-H-003)** — maps WAF/IDS/nuclei/access-log/auth signals to a canonical technique class so adaptivity stops silently undercounting. |
| `src/atd/ingest/normalize.py` | Raw source record → normalized `Event` (applies enrichment, infers event_type/outcome). One normalizer per source. |
| `src/atd/triage/llm_client.py` | OpenAI-compatible client for **self-hosted** LLMs (Ollama/vLLM/LM Studio). stdlib only. |
| `src/atd/triage/analyst.py` | Blue-team triage agent + deterministic offline fallback. |
| `src/atd/triage/hardening.py` | **Prompt-injection hardening (ATD-H-006)** — sanitise/isolate untrusted log text, validate output, and anchor to the engine so a compromised LLM can't downgrade a real detection. |
| `src/atd/mcp/guard.py` | **Read-only enforcement + arg validation (ATD-H-011)** — deny-by-default access, typed argument validators (reject SSRF/traversal/injection), result caps, audit logging. |
| `src/atd/mcp/server.py` | Self-hosted MCP server of **read-only** defensive tools, built over the guarded registry. |
| `src/atd/state/manager.py` | **Stateful manager (ATD-H-005)** — persistent incidents, alert dedup, cross-window memory, lifecycle (new→active→escalated→expired→reactivated). |
| `src/atd/state/store.py` | Pluggable alert store — in-memory + atomic JSON-file (durable, no DB). |
| `src/atd/learning/baseline.py` | **Baseline learning (ATD-H-004)** — fits intensity baseline and velocity floor from the site's own benign/human traffic. |
| `src/atd/context/exposure.py` | **Entry-vector scoring (ATD-H-002)** — asset exposure/criticality/patch/MFA context → impact score → agentic×impact priority (CRITICAL…LOW). |
| `src/atd/eval/scenarios.py` | **Eval scenario generators (ATD-H-015)** — labeled agentic/scanner/human/benign streams with hard cases. |
| `src/atd/eval/harness.py` | **Scorer** — confusion matrix, TPR/FPR/precision/F1, time-to-detect, per-signal contributions. |
| `config/rules/agentic_signatures.yml` | Sigma-style correlation rules for your SIEM. |
| `demo.py` | End-to-end demo separating agentic / scanner / human profiles. |
| `tests/` | Classification tests. |

---

## 4. Run it

**Schools (K-12), non-technical setup:** `SCHOOL_SECURITY_RUNBOOK.md` is the complete, plain-language,
start-to-finish guide (install → connect systems → pilot → go live), with a glossary and troubleshooting.

**Schools (K-12), reference:** see `K12_ASSESSMENT.md` for the fit-and-gap analysis and run
`python k12_report.py --profile small_private|mid_district|large_district --serve`
for the school security report (leadership view + IT view). To collect real logs
from your systems, follow `COLLECTION_SETUP.md` (`python monitor.py collect init|doctor|run` (or `python -m atd.collect …` with PYTHONPATH set)); alerts are
delivered by `python -m atd.alerts run` (step 8); a school calendar (`calendar-import`)
and optional approval-gated response actions (`python -m atd.respond`, step 11) complete the loop.

**New to this / not a coder?** Follow `GETTING_STARTED.md` — it walks through
install-to-dashboard with no prior coding or security experience.

See the dashboard immediately (built-in sample data, no setup beyond Python):

```bash
python dashboard.py --serve            # builds atd-dashboard.html and opens it
```

Core + demo need only Python 3.10+ (no pip install, nothing leaves your box):

```bash
PYTHONPATH=src python demo.py          # includes the distributed-campaign demo
PYTHONPATH=src python -m unittest discover -s tests -v
```

The demo walks through distributed-campaign correlation, technique enrichment,
prompt-injection hardening, the MCP tool guard, and the eval harness. See
`VALIDATION.md` for the full findings and the tracked hardening backlog.

Measure the detector against labeled scenarios:

```bash
PYTHONPATH=src python -c "from atd.eval.harness import run_eval; run_eval()"
```

On the built-in synthetic suite (seed 7) the detector catches **fast agents at
TPR 1.0** and **stealthy low-and-slow agents at TPR 0.0** (the known tempo-detector
blind spot), at FPR ~0.09 with zero benign traffic flagged agentic. These numbers
measure the logic on synthetic data; absolute real-world rates need lab/real
telemetry (ATD-H-015/016).

Fully self-hosted with a local LLM for live triage:

```bash
docker compose up -d
docker compose exec llm ollama pull llama3.1:8b
docker compose run --rm atd python demo.py
```

Self-hosted MCP server (read-only defensive tools):

```bash
pip install "mcp[cli]"
python -m atd.mcp.server          # connect your MCP client / blue-team agent
```

Point ATD at any OpenAI-compatible endpoint:

```bash
export ATD_LLM_BASE_URL="http://localhost:8000/v1"   # e.g. vLLM
export ATD_LLM_MODEL="your-model"
```

---

## 5. Integrating with your environment

1. **Normalizers** — write one small function per source (auth logs, WAF, EDR,
   netflow, IdP) that emits `Event`s. The engine needs nothing else.
2. **Calibrate** `config.py` against 2–4 weeks of your own baseline traffic.
   Especially `human_actions_per_min` and `recon_to_exploit_floor_s`.
3. **Allow-list** approved scanners / authorised pentest boxes / ASM vendors in
   `allowlist_ips` so they are surfaced but never alerted as hostile.
4. **MCP providers** — replace the stubs in `mcp/server.py` with real read-only
   connectors to your SIEM, CMDB, IdP, and vuln scanner.
5. **Response** — wire the approval-gated actions to your SOAR/ticketing. Keep
   the human gate. Keep actions reversible-first.

---

## 6. Scope & safety

ATD is intentionally **defense-only**:

- No component scans, probes, exploits, or contacts third-party systems.
- The "attacker" data in `demo.py` is synthetic log records used to exercise the
  detector — not instructions and not live traffic.
- The LLM is constrained to triage and recommendation; MCP tools are read-only;
  all state-changing response is human-approved.
- Attacker-controlled log text can't hijack triage: it is sanitised and isolated
  as data, the output is schema-validated, and the deterministic engine anchors
  the verdict so a compromised LLM cannot wave off a real detection (ATD-H-006).

Use it to defend systems you are responsible for. It does not help you attack
anything, by design.

---

## 7. Status & roadmap

Implemented and tested (see `VALIDATION.md` for the tracked backlog): detection
engine, cross-source correlation (H-001), technique enrichment (H-003),
prompt-injection-hardened triage (H-006), read-only MCP guard (H-011), eval
harness (H-015), baseline learning (H-004), entry-vector/priority scoring
(H-002), stateful incidents with dedup + lifecycle (H-005), low-and-slow
detection (H-009), time normalization / skew correction (H-007), focused
deep-intrusion detection (H-010), an evasion test suite (H-013), and per-signal
ROC analysis (H-016).

Every backlog item from the validation is now addressed, and a self-contained
blue-team dashboard ships with a non-coder setup guide (`GETTING_STARTED.md`).
Remaining work is operational surface rather than detection capability: ingest
normalizers for more sources, a FastAPI ingest/detections endpoint, an
agent-tripping tarpit, and — the standing caveat — a real/lab purple-team run to
confirm absolute rates (synthetic numbers measure logic, not production reality).
