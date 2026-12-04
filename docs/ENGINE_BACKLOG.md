> **Note.** This document describes the underlying defensive detection engine that the K-12 layer
> is built on. For setup and day-to-day use, start with the main `README.md` and
> `SCHOOL_SECURITY_RUNBOOK.md`.

# VALIDATION & Hardening Backlog

**System:** Agentic Threat Defense (ATD) — defensive detector for agentic offensive frameworks
**Validated:** 2026-11-28
**Baseline threat:** NCSC advisory (24 Nov 2026) + standard adversary modeling.

## Scope of this validation

ATD is validated against the **behavior** of the agentic-offensive threat class —
how such an agent acts and evades — not by dissecting the attack code of any
named offensive tool. For a blue-team detector that is the right unit of
analysis: what matters is whether the signals hold up against how an autonomous
attacker behaves, not the specific exploit modules inside one framework. Claims
that can only be confirmed against real telemetry are flagged **[needs
verification]**.

## Validation summary

| Dimension | Verdict | Notes |
|---|---|---|
| Threat-model coverage | Partial | Tempo/adaptation covered; **entry vector (weak creds / known CVEs) not scored** — ATD-H-002. |
| Velocity signal | Sound, evadable | Breaks on split-IP, injected jitter, passive recon — ATD-H-001/H-009. |
| Adaptivity signal | Strongest discriminator | Depends on technique labels — ATD-H-003. |
| Systematicity signal | Correctly down-weighted | Misses targeted single-host attacks — ATD-H-010. |
| Intensity signal | Weak by design | Agent measured **0.407** — LLM latency makes agents *slower* than scanners. Keep low weight. |
| Composite thresholds | Brittle | Hand-set; FP/FN rates **[needs verification]** — ATD-H-004/H-016. |
| Identity model | **Critical gap** | `source_ip` collapses under proxy/NAT/distributed workers — ATD-H-001. |
| State/operations | Missing | No persistence, dedup, cross-window memory — ATD-H-005. |
| LLM/MCP triage | Injection risk | Attacker-influenced log data reaches the prompt — ATD-H-006. |
| Completeness | Core + scaffold | Layers 1/3/5, ingest, API are stubs — ATD-H-015 and roadmap. |

## Key empirical findings (from the engine, not intuition)

1. **Intensity is a weak agentic signal.** The agentic demo session scores only
   `0.407` on intensity because an LLM-driven agent is often *slower per action*
   than a dumb scanner. A high-intensity source is more likely a scanner. Design
   already weights intensity lowest (0.20) — keep it there.
2. **Agentic = fast AND adaptive.** The separation holds on synthetic data
   (agentic 0.83 / scanner / human classify correctly), but this is **[needs
   verification]** on real traffic (3 synthetic sessions prove the *logic*, not
   the *rates*).
3. **Adaptivity is the load-bearing signal**, and it silently fails without
   `technique` enrichment — the single highest-value ingest dependency.

### Measured results (eval harness, 160 synthetic scenarios, seed 7)

Still **[needs verification]** on real telemetry — these measure the *logic* and
*relative* performance, not absolute real-world rates.

- **Agentic TPR: fast 1.00 always; stealth 0.00 (engine only) → 1.00 (combined).**
  The tempo engine is blind to patient agents; the low-and-slow detector (H-009)
  recovers them with zero new false positives. Narrow slow attackers remain an
  honest miss. Combined overall TPR 0.90, FPR 0.075.
- **FPR 0.092, precision 0.72, overall accuracy 0.86.** False agentic alarms come
  from noisy scanners (a coincidental pivot) and fast human operators.
- **Benign → agentic = 0.** No normal traffic (users, health checks, API clients)
  or allow-listed authorized scanner was flagged agentic.
- **Time-to-detect:** median ~92s across detected agentic scenarios.
- Per-class signal means confirm the separation: adaptivity agentic≈0.47 vs
  scanner≈0.08; intensity scanner≈0.60 vs agentic≈0.04 (agents are *slower*).

---

## Hardening backlog

Status: `done` · `in-progress` · `open`. Severity: `critical` · `high` · `medium`.

| ID | Severity | Status | Area | Issue → Fix |
|----|----------|--------|------|-------------|
| **ATD-H-001** | critical | **in-progress** | identity/detection | Per-`source_ip` windowing misses distributed agents (one orchestrator, many IPs). → **Cross-source campaign correlation** that groups sources by shared targets, distinctive-technique overlap, temporal co-activity, and cross-source recon→exploit *handoffs*, then evaluates the campaign as one actor. *(Being implemented this iteration — see `src/atd/correlation/`.)* |
| **ATD-H-002** | high | **in-progress** | layer 1 | Entry vector (exposed/unpatched/weakly-authed asset) not scored, though the advisory says that's how agents win. → **Exposure scoring** (`src/atd/context/exposure.py`): pulls asset context (internet-facing, criticality, unpatched known-exploited CVE, MFA gap) through the hardened read-only MCP tools, computes an impact score, and combines it with the agentic score into a triage priority (CRITICAL/HIGH/MEDIUM/LOW). Unknown context counts as 0 and is flagged incomplete — never read as "safe". Demo: same behavior scores CRITICAL on a crown jewel, HIGH on a test box, MEDIUM for a scanner on the crown jewel. |
| **ATD-H-003** | high | **in-progress** | ingest | Adaptivity depends on reliable `technique` labels most raw logs lack. → **Technique enrichment** mapping WAF rule IDs / nuclei tags / IDS messages / access-log payloads / auth events → a *canonical* technique class (coverage + right granularity so two SQLi payloads aren't a fake pivot). *(Implemented — `src/atd/ingest/`. Demo: identical logs read `AUTOMATED_SCANNER` without enrichment vs `AGENTIC_OFFENSIVE` with it.)* |
| **ATD-H-004** | high | **in-progress** | detection | Hand-set thresholds are brittle. → **Baseline learning** (`src/atd/learning/baseline.py`): fits `human_actions_per_min` and `intensity_cap_multiple` from a high percentile of benign per-source rates, and the velocity floor from a robust percentile of labeled human recon→exploit gaps (percentile not min, so one fast outlier can't poison it). Returns a tuned config + an explainable report; eval harness confirms no regression. *(Follow-up: per-service/per-hour baselines and classification-threshold ROC.)* |
| **ATD-H-005** | high | **in-progress** | ops | Stateless per batch: no persistence, dedup, or cross-window memory → repeated alerts, no lifecycle. → **Stateful manager** (`src/atd/state/`): persistent incident store (in-memory + atomic JSON-file backends), alert dedup (re-alert only on first detection / escalation / reactivation), cross-window campaign memory, and a lifecycle (new→active→escalated→expired→reactivated with TTL). Campaigns take precedence over member IPs. Demo: 4 windows of repeated activity yield 2 alerts, not 4; incidents survive restart. *(Follow-up: SQLite/Redis backend, operator resolve/ack API.)* |
| **ATD-H-006** | high | **in-progress** | triage | Attacker-controlled log content (URLs, UAs, payloads) reaches the LLM prompt = prompt-injection channel. → **Layered hardening** (`src/atd/triage/hardening.py`): sanitise control/zero-width/bidi/tag chars + neutralise role delimiters; isolate untrusted data in a random per-request sentinel block (instruction-sandwiched); strict enum/schema validation; force the approval + reversibility invariants on every action; **anchor to the deterministic engine so the LLM can't downgrade a strong detection to benign**; and surface injection attempts as IOCs. Demo: planted injection flagged + verdict held; compromised LLM's downgrade blocked. *(Open follow-up: enforce read-only MCP tool args — ATD-H-011.)* |
| **ATD-H-007** | medium | **in-progress** | ingest | Clock skew across sensors corrupts velocity (recon can appear *after* exploit → no pair → signal reads 0). → **Time normalizer** (`src/atd/ingest/timesync.py`): forces UTC, corrects per-sensor skew via a robust median offset against the collector receipt time, flags skewed sensors, clamps future outliers. Demo: a +60s WAF clock hid a fast attack (velocity 0.00); after sync the 18s gap is recovered (velocity 0.94). |
| ATD-H-008 | medium | in-progress | detection | Velocity/adaptivity pair by IP, so split-IP or injected jitter evades. → Behavioral clustering over per-IP pairing *(partially addressed by ATD-H-001 merging events across a campaign)*. |
| **ATD-H-009** | medium | **in-progress** | detection | Stealthy low-and-slow agents evade the tempo engine (eval-measured TPR 0.0). → **Low-and-slow detector** (`src/atd/detection/lowslow.py` + `combined.py`): tempo-independent long-horizon signals (kill-chain progression, long-horizon adaptivity, exploit-phase breadth, persistence), gated on exploit-phase reached + goal-directed + systematic. Combined detector returns the stronger of fast/slow. Eval: stealth TPR **0.0 → 1.0**, overall TPR 0.73 → 0.90, **FPR unchanged at 0.075, zero new benign false positives**. Narrow slow attackers (1 target, few techniques) remain an honest miss — indistinguishable from a cautious human. *(Follow-up: passive/no-recon direct-exploit indicator.)* |
| **ATD-H-010** | medium | **in-progress** | detection | Focused single-host attacks score low on breadth/systematicity — a successful breach reaching exfiltration on one host read BENIGN. → **Focused detector** (`src/atd/detection/focused.py`): depth-over-breadth — flags a source that reaches post-exploitation (ACTION phase) or lands a successful exploit with ordered progression, regardless of breadth. Folded into the combined detector. Eval: focused TPR **0.0 → 1.0**, no new false positives (failure-only scanners/humans and benign never reach success/ACTION). |
| **ATD-H-011** | medium | **in-progress** | mcp | "Read-only" was convention, not enforcement. → **Guarded tool registry** (`src/atd/mcp/guard.py`): deny-by-default access (only READ_ONLY tools can register or run; write/execute refused at registration), typed per-argument validation (IP/host/CVE/identity/limit) that rejects SSRF/traversal/injection/oversized values before the provider is touched, unexpected-arg rejection, result size caps, and value-free audit logging of denials. *(Implemented — demo blocks 6 attack args + a write-tool registration.)* |
| ATD-H-012 | medium | open | triage | Small self-hosted models hallucinate confident verdicts. → Confidence gating, structured-output constraints, keep deterministic fallback as the floor. |
| **ATD-H-013** | high | **in-progress** | testing | No evasion tests. → **Evasion suite** (`tests/test_evasion.py`): defeated techniques (split-IP, target-partitioned campaign, paced pivots, focused narrow breach, clock-skew-hidden velocity, log prompt-injection) plus a `TestDocumentedLimitations` group that asserts the known MISSES on purpose (minimal narrow slow agent, allow-list trust assumption, skew-uncorrectable-without-receipts) so a change that "fixes" one via FP inflation is surfaced. |
| ATD-H-014 | medium | open | scale | Pairwise correlation is O(n²) over active sources. → Blocking/bucketing by shared target before pairwise scoring; streaming windows. |
| **ATD-H-015** | high | **in-progress** | validation | Behavioral claims unproven / unmeasured. → **Eval harness** (`src/atd/eval/`): labeled scenario generators (agentic/scanner/human/benign, with hard cases) + scorer producing confusion matrix, agentic TPR/FPR/precision/F1, time-to-detect, and per-class signal contributions. Same harness scores real/lab telemetry once available. *(Implemented; see measured results below. Lab step — authorized red-team against a decoy range you own — still needed for absolute real-world rates.)* |
| **ATD-H-016** | high | **in-progress** | validation | FP/FN rates were unknown. → Now measured on synthetic data (below), plus **per-signal ROC/AUC** (`src/atd/eval/roc.py`): adaptivity AUC 0.76 (load-bearing, highest), velocity 0.64, composite 0.68, systematicity 0.48 (~chance), intensity 0.42 (<chance — agents are slower than scanners). Confirms the signal weighting empirically. Real/lab telemetry still required for absolute rates. |
