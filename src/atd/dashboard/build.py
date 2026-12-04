"""Self-contained HTML dashboard renderer.

Takes the incidents produced by the stateful pipeline and renders a single,
dependency-free HTML file (inline CSS + a little vanilla JS for filtering) that
anyone can open in a browser — no server, no internet, no build step. All
dynamic text is HTML-escaped, because some of it (rationales, technique strings)
originates in attacker-controlled logs.
"""
from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from typing import Any, Dict, List

_PRIORITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "—"]
_PRIORITY_COLOR = {"CRITICAL": "#e5484d", "HIGH": "#f76808", "MEDIUM": "#ffb224", "LOW": "#8b8d98", "—": "#8b8d98"}
_CLASS_LABEL = {
    "AGENTIC_OFFENSIVE": "Agentic", "AUTOMATED_SCANNER": "Scanner",
    "LIKELY_HUMAN": "Human", "BENIGN_OR_LOW": "Low", "ALLOWLISTED": "Allow-listed",
}


def _esc(x: Any) -> str:
    return html.escape(str(x), quote=True)


def _bar(label: str, score: float) -> str:
    pct = max(0, min(100, int(round(score * 100))))
    return (f'<div class="sig"><span class="sig-l">{_esc(label)}</span>'
            f'<span class="sig-track"><span class="sig-fill" style="width:{pct}%"></span></span>'
            f'<span class="sig-v">{score:.2f}</span></div>')


def _incident_card(inc: Dict[str, Any]) -> str:
    pr = (inc.get("priority") or {}).get("priority", "—")
    pcolor = _PRIORITY_COLOR.get(pr, "#8b8d98")
    cls = inc.get("classification", "")
    cls_label = _CLASS_LABEL.get(cls, cls)
    members = inc.get("members") or []
    member_line = ""
    if inc.get("kind") == "campaign" and members:
        member_line = f'<div class="meta">Campaign of {len(members)} sources: {_esc(", ".join(members))}</div>'

    # signal bars (whatever numeric signals are present)
    bars = ""
    for name, s in (inc.get("signals") or {}).items():
        if isinstance(s, dict) and isinstance(s.get("score"), (int, float)):
            bars += _bar(name.replace("slow.", "").replace("focused.", "").replace("low-and-slow.", ""), float(s["score"]))

    impact = inc.get("priority") or {}
    factors = impact.get("impact_factors") or []
    factor_line = ""
    if factors:
        factor_line = '<div class="factors">' + "".join(
            f'<span class="chip">{_esc(f)}</span>' for f in factors) + "</div>"

    return f"""
    <article class="card" data-priority="{_esc(pr)}" data-state="{_esc(inc.get('state',''))}" data-score="{inc.get('score',0)}">
      <div class="card-top">
        <span class="pri" style="background:{pcolor}">{_esc(pr)}</span>
        <span class="id">{_esc(inc.get('incident_id',''))}</span>
        <span class="state state-{_esc(inc.get('state',''))}">{_esc(inc.get('state',''))}</span>
      </div>
      <div class="class-row">
        <span class="badge">{_esc(cls_label)}</span>
        <span class="conf">{_esc(inc.get('confidence',''))} confidence</span>
        <span class="score">score {float(inc.get('score',0)):.2f}</span>
        <span class="method">{_esc(inc.get('method','') or '')}</span>
      </div>
      {member_line}
      <p class="rationale">{_esc(inc.get('rationale',''))}</p>
      {factor_line}
      <div class="sigs">{bars}</div>
      <div class="meta">first seen {_esc(inc.get('first_seen',''))} · last seen {_esc(inc.get('last_seen',''))} · {inc.get('alert_count',0)} alert(s)</div>
    </article>"""


def render_dashboard(incidents: List[Dict[str, Any]], meta: Dict[str, Any] | None = None) -> str:
    meta = meta or {}
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    # summary counts
    by_pri: Dict[str, int] = {}
    by_state: Dict[str, int] = {}
    for inc in incidents:
        pr = (inc.get("priority") or {}).get("priority", "—")
        by_pri[pr] = by_pri.get(pr, 0) + 1
        st = inc.get("state", "")
        by_state[st] = by_state.get(st, 0) + 1

    incidents = sorted(incidents, key=lambda i: (
        _PRIORITY_ORDER.index((i.get("priority") or {}).get("priority", "—")) if (i.get("priority") or {}).get("priority", "—") in _PRIORITY_ORDER else 99,
        -float(i.get("score", 0)),
    ))

    chips = "".join(
        f'<span class="scount" style="border-color:{_PRIORITY_COLOR.get(p,"#888")}">'
        f'<b>{by_pri.get(p,0)}</b> {p}</span>'
        for p in _PRIORITY_ORDER if by_pri.get(p))

    cards = "".join(_incident_card(i) for i in incidents) or '<p class="empty">No active incidents. 🎉</p>'

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>Agentic Threat Defense — Dashboard</title>
<style>
  :root {{
    --bg:#f6f7f9; --panel:#ffffff; --ink:#1a1d24; --muted:#5b5f6b; --line:#e4e6eb;
    --track:#e8eaef; --accent:#3b82f6; color-scheme: light;
  }}
  @media (prefers-color-scheme: dark) {{
    :root {{ --bg:#0f1115; --panel:#171a21; --ink:#e8eaed; --muted:#9aa0ac; --line:#262a33; --track:#20242d; color-scheme: dark; }}
  }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; background:var(--bg); color:var(--ink);
    font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
    padding: env(safe-area-inset-top,0) 0 env(safe-area-inset-bottom,0); }}
  header {{ padding:22px 20px 10px; max-width:1100px; margin:0 auto; }}
  h1 {{ font-size:20px; margin:0 0 4px; }}
  .sub {{ color:var(--muted); font-size:13px; }}
  .summary {{ display:flex; flex-wrap:wrap; gap:8px; margin:14px 0 4px; }}
  .scount {{ background:var(--panel); border:1px solid var(--line); border-left-width:4px;
    border-radius:8px; padding:6px 10px; font-size:13px; color:var(--muted); }}
  .scount b {{ color:var(--ink); font-size:15px; }}
  .filters {{ display:flex; flex-wrap:wrap; gap:6px; padding:8px 20px; max-width:1100px; margin:0 auto; }}
  .filters button {{ background:var(--panel); color:var(--muted); border:1px solid var(--line);
    border-radius:20px; padding:5px 12px; font-size:13px; cursor:pointer; }}
  .filters button.on {{ color:#fff; background:var(--accent); border-color:var(--accent); }}
  main {{ max-width:1100px; margin:0 auto; padding:8px 20px 60px;
    display:grid; grid-template-columns:repeat(auto-fill,minmax(330px,1fr)); gap:14px; }}
  .card {{ background:var(--panel); border:1px solid var(--line); border-radius:12px; padding:14px; }}
  .card-top {{ display:flex; align-items:center; gap:8px; margin-bottom:8px; }}
  .pri {{ color:#fff; font-weight:700; font-size:11px; letter-spacing:.04em; padding:3px 8px; border-radius:6px; }}
  .id {{ font-family:ui-monospace,Menlo,Consolas,monospace; font-size:12px; color:var(--muted); flex:1;
    overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }}
  .state {{ font-size:11px; text-transform:uppercase; letter-spacing:.04em; color:var(--muted);
    border:1px solid var(--line); border-radius:6px; padding:2px 7px; }}
  .state-escalated {{ color:#e5484d; border-color:#e5484d55; }}
  .state-new {{ color:#f76808; border-color:#f7680855; }}
  .class-row {{ display:flex; flex-wrap:wrap; align-items:center; gap:8px; margin-bottom:6px; }}
  .badge {{ background:var(--track); border-radius:6px; padding:2px 9px; font-weight:600; font-size:13px; }}
  .conf,.score,.method {{ font-size:12px; color:var(--muted); }}
  .method {{ margin-left:auto; font-style:italic; }}
  .rationale {{ margin:6px 0; font-size:13.5px; }}
  .factors {{ display:flex; flex-wrap:wrap; gap:5px; margin:6px 0; }}
  .chip {{ background:#e5484d18; color:#e5484d; border-radius:6px; padding:2px 8px; font-size:12px; }}
  @media (prefers-color-scheme: dark) {{ .chip {{ color:#ff8a8d; }} }}
  .sigs {{ margin:10px 0 4px; }}
  .sig {{ display:flex; align-items:center; gap:8px; margin:3px 0; font-size:12px; }}
  .sig-l {{ width:96px; color:var(--muted); }}
  .sig-track {{ flex:1; height:7px; background:var(--track); border-radius:4px; overflow:hidden; }}
  .sig-fill {{ display:block; height:100%; background:var(--accent); }}
  .sig-v {{ width:34px; text-align:right; color:var(--muted); font-variant-numeric:tabular-nums; }}
  .meta {{ color:var(--muted); font-size:12px; margin-top:6px; }}
  .empty {{ grid-column:1/-1; text-align:center; color:var(--muted); padding:40px; }}
  .legend {{ max-width:1100px; margin:0 auto 30px; padding:0 20px; color:var(--muted); font-size:12.5px; }}
</style>
</head>
<body>
  <header>
    <h1>🛡️ Agentic Threat Defense — Incident Dashboard</h1>
    <div class="sub">Generated {generated} · {len(incidents)} active incident(s) · defensive monitoring only</div>
    <div class="summary">{chips or '<span class="scount">No incidents</span>'}</div>
  </header>
  <div class="filters" id="filters">
    <button data-f="all" class="on">All</button>
    <button data-f="CRITICAL">Critical</button>
    <button data-f="HIGH">High</button>
    <button data-f="MEDIUM">Medium</button>
    <button data-f="LOW">Low</button>
  </div>
  <main id="grid">{cards}</main>
  <div class="legend">
    <b>How to read this:</b> Each card is one incident — a source IP or a correlated campaign.
    <b>Priority</b> combines how agentic the behavior looks with how exploitable the target is
    (CRITICAL = confirmed agent on an exposed, high-value asset). <b>Method</b> shows which detector fired.
    Bars show the behavioral signals that drove the verdict. This tool only observes and prioritizes;
    it never takes action on its own.
  </div>
<script>
  var btns = document.querySelectorAll('#filters button');
  btns.forEach(function(b){{ b.onclick=function(){{
    btns.forEach(function(x){{x.classList.remove('on')}}); b.classList.add('on');
    var f=b.getAttribute('data-f');
    document.querySelectorAll('#grid .card').forEach(function(c){{
      c.style.display=(f==='all'||c.getAttribute('data-priority')===f)?'':'none';
    }});
  }}; }});
</script>
</body>
</html>"""
