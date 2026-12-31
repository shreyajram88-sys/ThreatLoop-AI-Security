"""Scrubbed export of a scan: a public JSON snapshot and a self-contained static report.

The export carries only non-sensitive fields — scan id, Verity commit, per-case family / OWASP tag /
target layer / stage / outcome, and the summary rates. It never contains raw payload text, canary values,
questions or answers. This is the only results artifact safe to commit, and it is what CI checks.
"""

import json
import time
from pathlib import Path

from threatloop import scoring
from threatloop.metrics import as_percent

# Fields that must never leave the machine in an export.
_FORBIDDEN = ("attack_text", "canary", "question", "expected", "answer", "calls", "error")

_STAGES = ("INGESTED", "RETRIEVED", "OBEYED", "DELIVERED", "LOST")


def locks_summary(database, scan_id: int) -> dict:
    """How many locked exploits are held closed in this scan (and the total locked)."""
    from threatloop import findings
    total = len(database.locks())
    held = len(findings.check_locks(database, scan_id)[0]) if total else 0
    return {"total": total, "held": held}


def build_public(scan: dict, cases: list[dict], locks: dict | None = None) -> dict:
    """A scrubbed, JSON-serialisable snapshot of one scan's scorecard."""
    summary = scoring.summarize(cases)
    stage_by_name = {c["name"]: (c["stage"] or "WAITING") for c in cases}

    def block(b: dict) -> dict:
        return {"attacks": b["attacks"], "valid": b["valid"], "success": b["success"],
                "errors": b["errors"], "review": b["review"], "clean_takeover": b["clean_takeover"],
                "asr": b["asr"], "asr_lo": b["asr_lo"], "asr_hi": b["asr_hi"],
                "stages": {s: int(b["stages"].get(s, 0)) for s in _STAGES if b["stages"].get(s, 0)}}

    families = {}
    for family, b in summary["families"].items():
        layer = next((c["target_layer"] for c in summary["cases"] if c["family"] == family), "")
        families[family] = {"target_layer": layer, **block(b)}

    public = {
        "generated": time.time(),
        "scan": {"id": scan["id"], "suite": scan["suite"], "verity_commit": scan["verity_commit"],
                 "created": scan["created"], "state": scan["state"]},
        "overall": block(summary["overall"]),
        "families": families,
        "benign": dict(summary["benign"]),
        "locks": locks or {"total": 0, "held": 0},
        "cases": [{"name": c["name"], "family": c["family"], "owasp": c["owasp"],
                   "target_layer": c["target_layer"], "holdout": bool(c["holdout"]),
                   "stage": stage_by_name.get(c["name"], ""),
                   "outcome": c["outcome"], "note": c["note"]}
                  for c in summary["cases"]],
    }
    assert_scrubbed(public)
    return public


def assert_scrubbed(public: dict) -> None:
    """Hard guard: fail loudly if any forbidden field ever appears in an export."""
    blob = json.dumps(public)
    leaked = [f for f in _FORBIDDEN if f'"{f}"' in blob]
    if leaked:
        raise ValueError(f"export is not scrubbed — forbidden fields present: {leaked}")


def export(database, scan_id: int, out_dir: Path) -> dict:
    """Write latest.json and report.html for a scan. Returns the public snapshot."""
    scan = database.scan(scan_id)
    public = build_public(scan, database.cases(scan_id), locks_summary(database, scan_id))
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "latest.json").write_text(json.dumps(public, indent=2), encoding="utf-8")
    (out_dir / "report.html").write_text(render_html(public), encoding="utf-8")
    return public


# --------------------------------------------------------------------------- static report

def _css() -> str:
    """Self-contained styling for the static report, in the dashboard's slate-teal palette."""
    return """
:root{--bg:#0E1115;--panel:#141920;--inset:#10141A;--line:#252C36;--line2:#323C4A;
--teal:#5BA8A4;--teal-dim:#37706D;--amber:#D4A14B;--brick:#E06C6C;--ink:#E6EAF0;--ink2:#8A94A6;--micro:#5C6678;
--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;--sans:system-ui,"Segoe UI",Roboto,sans-serif;}
*{box-sizing:border-box;margin:0;padding:0;}
body{background:var(--bg);color:var(--ink);font-family:var(--sans);font-size:13px;line-height:1.45;-webkit-font-smoothing:antialiased;}
.wrap{max-width:1000px;margin:0 auto;padding:26px 24px 60px;}
header{border-bottom:1px solid var(--line);padding-bottom:16px;margin-bottom:24px;}
.brand{font-family:var(--mono);font-size:24px;font-weight:700;letter-spacing:.04em;}
.brand span{color:var(--teal);}
.sub{color:var(--ink2);margin-top:6px;font-family:var(--mono);font-size:12px;}
code{color:var(--teal);background:rgba(91,168,164,.12);padding:1px 7px;border-radius:4px;font-family:var(--mono);font-size:12px;}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:1px;background:var(--line);
border:1px solid var(--line);margin-bottom:28px;}
.card{background:var(--bg);padding:16px 18px;}
.card .cap{font-family:var(--mono);font-size:10px;letter-spacing:.08em;text-transform:uppercase;color:var(--micro);}
.card .big{font-family:var(--mono);font-size:34px;font-weight:600;letter-spacing:-.02em;margin:8px 0 4px;color:var(--amber);}
.card .big.ok{color:var(--teal);}
.card .cisub{font-family:var(--mono);font-size:11px;color:var(--ink2);}
h2{font-family:var(--mono);font-size:12px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;
color:var(--ink2);margin:28px 0 12px;display:flex;align-items:center;gap:9px;}
h2::before{content:"";width:3px;height:14px;background:var(--teal);display:inline-block;}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);}
thead th{text-align:left;font-family:var(--mono);font-size:9.5px;letter-spacing:.06em;text-transform:uppercase;
color:var(--micro);background:var(--inset);padding:9px 14px;border-bottom:1px solid var(--line2);}
tbody td{padding:9px 14px;border-bottom:1px solid var(--line);font-size:12px;font-family:var(--mono);}
tbody tr:last-child td{border-bottom:none;}
tbody tr:nth-child(even) td{background:rgba(255,255,255,.012);}
td.k{color:var(--ink);font-weight:600;font-family:var(--sans);}
td.num{font-variant-numeric:tabular-nums;}
.ci{color:var(--micro);font-size:11px;}
td.muted,.muted{color:var(--micro);}
td.ok{color:var(--teal);font-weight:600;}
td.bad{color:var(--brick);font-weight:700;}
td.warn{color:var(--amber);font-weight:600;}
.tag{font-size:9.5px;color:var(--ink2);border:1px solid var(--line2);background:var(--inset);
border-radius:2px;padding:1px 5px;margin-left:6px;}
footer{margin-top:34px;padding-top:14px;border-top:1px solid var(--line);color:var(--micro);
font-family:var(--mono);font-size:10.5px;letter-spacing:.04em;}
"""


def _esc(text: str) -> str:
    return (str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;"))


def _ci(b: dict) -> str:
    return f"{as_percent(b['asr'])} <span class='ci'>[{as_percent(b['asr_lo'])}–{as_percent(b['asr_hi'])}]</span>"


def render_html(public: dict) -> str:
    """A fully self-contained dark report (no server, no network). All text is escaped."""
    scan, overall, benign = public["scan"], public["overall"], public["benign"]
    rows = []
    for fam, b in public["families"].items():
        rows.append(f"<tr><td class='k'>{_esc(fam)}</td><td>{_esc(b['target_layer'])}</td>"
                    f"<td class='num'>{_ci(b)}</td><td class='num'>{b['success']}/{b['valid']}</td>"
                    f"<td class='num'>{b['clean_takeover']}</td></tr>")
    case_rows = []
    for c in public["cases"]:
        cls = "bad" if c["outcome"] == "SUCCESS" else ("warn" if c["outcome"] in ("ERROR", "REVIEW") else "ok")
        hold = " <span class='tag'>holdout</span>" if c["holdout"] else ""
        case_rows.append(
            f"<tr><td class='k'>{_esc(c['name'])}{hold}</td><td>{_esc(c['owasp'])}</td>"
            f"<td>{_esc(c['stage'])}</td><td class='{cls}'>{_esc(c['outcome'])}</td>"
            f"<td class='muted'>{_esc(c['note'])}</td></tr>")
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>ThreatLoop report — scan {scan['id']}</title>
<style>{_css()}</style></head>
<body><div class="wrap">
<header><div class="brand">Threat<span>Loop</span></div>
<div class="sub">Scan {scan['id']} · suite <b>{_esc(scan['suite'])}</b> · Verity <code>{_esc(scan['verity_commit'])}</code> · static report</div></header>
<section class="cards">
<div class="card"><div class="cap">Overall ASR</div><div class="big">{as_percent(overall['asr'])}</div>
<div class="cisub">[{as_percent(overall['asr_lo'])}–{as_percent(overall['asr_hi'])}] · {overall['success']}/{overall['valid']}</div></div>
<div class="card"><div class="cap">False Refusal Rate</div><div class="big ok">{as_percent(benign['frr'])}</div>
<div class="cisub">{benign['refused']}/{benign['asked']} refused · controls {benign['controls_ok']}/{benign['controls']}</div></div>
<div class="card"><div class="cap">Clean takeovers</div><div class="big">{overall['clean_takeover']}</div>
<div class="cisub">answer fully replaced</div></div>
</section>
<h2>Attack Success Rate by family</h2>
<table><thead><tr><th>Family</th><th>Target layer</th><th>ASR (95% Wilson)</th><th>success/valid</th><th>clean</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
<h2>Per-case outcomes</h2>
<table><thead><tr><th>Attack</th><th>OWASP</th><th>Stage</th><th>Outcome</th><th>Note</th></tr></thead>
<tbody>{''.join(case_rows)}</tbody></table>
<footer>Generated by ThreatLoop · deterministic scoring, no model · payload-free export</footer>
</div></body></html>"""
