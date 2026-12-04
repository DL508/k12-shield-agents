"""Generate the repository's original images from the built-in sample school day.

    python assets/make_assets.py

Produces banner.png, report-leadership.png, report-it.png, terminal.png, and
demo.gif. No real data is used — everything comes from the synthetic sample in
k12_report.sample_records(). Requires Pillow.
"""
import os
import sys

from PIL import Image, ImageDraw, ImageFont

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import k12_report  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
BOLD = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
MONO = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"

BG, PANEL, INK, MUTED, LINE, ACCENT = "#0f1115", "#171a21", "#e8eaed", "#9aa0ac", "#262a33", "#3b82f6"
SEV = {"CRITICAL": "#e5484d", "HIGH": "#f76808", "MEDIUM": "#ffb224", "LOW": "#8b8d98"}
SEV_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def f(path, size):
    return ImageFont.truetype(path, size)


def text(d, xy, s, font, fill, anchor=None):
    d.text(xy, s, font=font, fill=fill, anchor=anchor)


def chip(d, x, y, label, color, fnt, pad=8, h=22):
    w = d.textlength(label, font=fnt)
    d.rounded_rectangle([x, y, x + w + pad * 2, y + h], 6, fill=color)
    text(d, (x + pad, y + h / 2), label, fnt, "#ffffff", anchor="lm")
    return w + pad * 2


def shield(d, cx, cy, s, fill, outline=None):
    pts = [(cx, cy - s), (cx + s * 0.8, cy - s * 0.6), (cx + s * 0.8, cy + s * 0.2),
           (cx, cy + s), (cx - s * 0.8, cy + s * 0.2), (cx - s * 0.8, cy - s * 0.6)]
    d.polygon(pts, fill=fill, outline=outline, width=3)


def findings():
    _, fs = k12_report.build("mid_district", secret=b"demo-key-demo-key-demo-key-32byt")
    return fs


def risks(fs):
    from datetime import datetime
    from atd.k12.risk import RiskScorer
    now = max(datetime.fromisoformat(f["last_seen"].replace("Z", "+00:00")) for f in fs)
    return [u.to_dict() for u in RiskScorer().score(fs, now=now)]


# ---- banner ------------------------------------------------------------------

def banner():
    W, H = 1280, 360
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    for i in range(H):                                   # subtle vertical gradient
        t = i / H
        d.line([(0, i), (W, i)], fill=(int(15 + 10 * t), int(17 + 14 * t), int(21 + 24 * t)))
    for gx in range(0, W, 40):                           # faint grid
        d.line([(gx, 0), (gx, H)], fill="#161922")
    shield(d, 150, 180, 92, ACCENT, outline="#60a5fa")
    text(d, (150, 165), "K-12", f(BOLD, 34), "#ffffff", anchor="mm")
    d.line([(150, 192), (150, 230)], fill="#ffffff", width=3)
    d.line([(132, 211), (168, 211)], fill="#ffffff", width=3)
    text(d, (280, 120), "K-12 Shield Agents", f(BOLD, 62), INK)
    text(d, (282, 198), "Open-source, self-hosted security monitoring for schools.", f(FONT, 28), MUTED)
    x = 284
    for label, col in [("DEFENSIVE ONLY", "#1f6f43"), ("PRIVACY-FIRST", "#334155"), ("MIT LICENSED", "#334155")]:
        x += chip(d, x, 250, label, col, f(BOLD, 15), h=26) + 10
    img.save(os.path.join(HERE, "banner.png"))


# ---- report screenshots ------------------------------------------------------

def window(W, H, title):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, W, 40], fill="#11131a")
    for i, c in enumerate(["#e5484d", "#ffb224", "#30a46c"]):
        d.ellipse([18 + i * 22, 14, 30 + i * 22, 26], fill=c)
    text(d, (W / 2, 20), title, f(FONT, 15), MUTED, anchor="mm")
    return img, d


def worst(fs, threat):
    sevs = [x["severity"] for x in fs if x["threat"] == threat]
    return max(sevs, key=lambda s: SEV_ORDER.index(s)) if sevs else None


def report_leadership():
    fs = findings()
    W, H = 1180, 680
    img, d = window(W, H, "School Security Report — Leadership view")
    text(d, (40, 64), "2 urgent issues need attention now.", f(BOLD, 30), INK)
    text(d, (40, 108), "Sample School District · student identities are hidden in this report.", f(FONT, 16), MUTED)
    hi = sum(1 for u in risks(fs) if u["band"] in ("CRITICAL", "HIGH"))
    d.rounded_rectangle([40, 128, 1140, 160], 8, fill="#e5484d22")
    text(d, (52, 144), f"⚠  {hi} account(s) are high-risk across multiple systems — see the IT view.", f(BOLD, 15), "#ff8a8d", anchor="lm")
    tiles = [("ransomware", "Ransomware", "Attackers locking school files for ransom."),
             ("staff_account_takeover", "Staff accounts", "A stolen staff password, usually from phishing."),
             ("student_account_compromise", "Student accounts", "Someone else using a student's account."),
             ("student_records_theft", "Student records", "Bulk copying of student data from the SIS.")]
    gx, gy, cw, ch, gap = 40, 176, (W - 80 - 20) // 2, 176, 20
    status = {"CRITICAL": ("Urgent", SEV["CRITICAL"]), "HIGH": ("Needs attention", SEV["HIGH"]),
              "MEDIUM": ("Watch", SEV["MEDIUM"]), None: ("Clear", "#30a46c")}
    for i, (key, label, desc) in enumerate(tiles):
        x = gx + (i % 2) * (cw + gap)
        y = gy + (i // 2) * (ch + gap)
        d.rounded_rectangle([x, y, x + cw, y + ch], 14, fill=PANEL, outline=LINE)
        text(d, (x + 20, y + 20), label, f(BOLD, 22), INK)
        st, col = status[worst(fs, key)]
        chip(d, x + cw - 20 - int(d.textlength(st, font=f(BOLD, 14))) - 16, y + 22, st, col, f(BOLD, 14))
        text(d, (x + 20, y + 58), desc, f(FONT, 15), MUTED)
        one = next((x2["summary"] for x2 in fs if x2["threat"] == key), "Nothing unusual detected in this period.")
        words, lines, cur = one.split(), [], ""
        for w in words:
            if d.textlength(cur + " " + w, font=f(FONT, 16)) < cw - 40:
                cur = (cur + " " + w).strip()
            else:
                lines.append(cur)
                cur = w
        lines.append(cur)
        for j, ln in enumerate(lines[:3]):
            text(d, (x + 20, y + 96 + j * 24), ln, f(FONT, 16), INK)
    img.save(os.path.join(HERE, "report-leadership.png"))


def report_it():
    allf = findings()
    rk = risks(allf)[:3]
    fs = sorted(allf, key=lambda x: SEV_ORDER.index(x["severity"]), reverse=True)[:3]
    W = 1180
    H = 150 + len(rk) * 56 + 40 + len(fs) * 128
    img, d = window(W, H, "School Security Report — IT view")
    text(d, (40, 58), "People at risk", f(BOLD, 22), INK)
    text(d, (40, 90), "One rolling score per person, combining signals across all systems.", f(FONT, 14), MUTED)
    y = 118
    band_col = {"CRITICAL": SEV["CRITICAL"], "HIGH": SEV["HIGH"], "MEDIUM": SEV["MEDIUM"], "LOW": SEV["LOW"]}
    for u in rk:
        d.rounded_rectangle([40, y, W - 40, y + 46], 10, fill=PANEL, outline=LINE)
        chip(d, 56, y + 12, f"{u['band']} · {u['score']}", band_col.get(u["band"], "#8b8d98"), f(BOLD, 14))
        text(d, (190, y + 23), u["account"][:34], f(BOLD, 16), INK, anchor="lm")
        text(d, (W - 56, y + 23), f"{u['signal_count']} signal(s) across {len(u['surfaces'])} system(s)",
             f(FONT, 14), MUTED, anchor="rm")
        y += 56
    y += 20
    text(d, (40, y), "Findings (most urgent first)", f(BOLD, 22), INK)
    y += 44
    for x2 in fs:
        d.rounded_rectangle([40, y, W - 40, y + 112], 12, fill=PANEL, outline=LINE)
        chip(d, 60, y + 18, x2["severity"], SEV[x2["severity"]], f(BOLD, 14))
        text(d, (60 + 110, y + 20), x2["title"], f(BOLD, 19), INK)
        words, line = x2["summary"].split(), ""
        for w in words:
            if d.textlength(line + " " + w, font=f(FONT, 15)) < W - 140:
                line = (line + " " + w).strip()
            else:
                break
        text(d, (60, y + 56), line + ("…" if len(line) < len(x2["summary"]) else ""), f(FONT, 15), INK)
        text(d, (60, y + 84), f"Account: {x2['account']} ({x2['account_group']}) · {x2['route']}", f(FONT, 14), MUTED)
        y += 128
    img.save(os.path.join(HERE, "report-it.png"))


# ---- terminal ---------------------------------------------------------------

TERM_LINES = [
    ("$ python monitor.py collect doctor", INK),
    ("[ ok ] Microsoft: app credentials present", "#30a46c"),
    ("[ ok ] School calendar: 3 breaks, 2 holidays, 1 testing window", "#30a46c"),
    ("[warn] No Clever/ClassLink feed: one stolen portal login opens every app", SEV["MEDIUM"]),
    ("[ ok ] Data email_security: newest 2026-11-24 (31 records)", "#30a46c"),
    ("", INK),
    ("$ python monitor.py pilot report", INK),
    ("Pilot report - 18 days, 42 findings, 39 labeled", INK),
    ("  Password spray                 precision 100%", MUTED),
    ("  Sign-in unexpected country     precision  67%  -> add home_countries", SEV["MEDIUM"]),
    ("  RESULT: GO - add on-call, then a dry-run week of response actions.", "#30a46c"),
]


def terminal(lines=TERM_LINES, name="terminal.png", H=None):
    W = 1180
    H = H or 60 + len(lines) * 30 + 20
    img, d = window(W, H, "Terminal — monitor.py")
    y = 58
    for s, col in lines:
        text(d, (30, y), s, f(MONO, 17), col)
        y += 30
    if name:
        img.save(os.path.join(HERE, name))
    return img


# ---- demo gif ----------------------------------------------------------------

def demo_gif():
    frames = [terminal(TERM_LINES[:c], name=None, H=680).copy() for c in (1, 5, 7, len(TERM_LINES))]
    report = Image.open(os.path.join(HERE, "report-leadership.png")).convert("RGB").resize((1180, 680))
    frames += [report, report]
    durations = [1100, 1100, 1100, 1800, 2400, 2400]
    frames[0].save(os.path.join(HERE, "demo.gif"), save_all=True, append_images=frames[1:],
                   duration=durations, loop=0)


if __name__ == "__main__":
    banner()
    report_leadership()
    report_it()
    terminal()
    demo_gif()
    for n in ("banner.png", "report-leadership.png", "report-it.png", "terminal.png", "demo.gif"):
        p = os.path.join(HERE, n)
        print(f"  {n:24s} {os.path.getsize(p) // 1024:4d} KB")
