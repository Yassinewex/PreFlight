"""One self-contained HTML page: the ship/block verdict, the score, and every
finding with where it was proven and how to fix it."""
from __future__ import annotations

import html
from pathlib import Path

from .model import SEVERITIES
from .scan import Report

SEV_COLOR = {"critical": "#e5484d", "high": "#f2893b", "medium": "#e0b23a", "low": "#5aa0d6", "info": "#7c8aa0"}

CSS = """
*{box-sizing:border-box}body{margin:0;background:#0b0f14;color:#dbe4ee;
font-family:'Segoe UI',system-ui,-apple-system,Helvetica,Arial,sans-serif;line-height:1.5}
.wrap{max-width:1000px;margin:0 auto;padding:40px 24px 80px}
h1{font-size:30px;margin:0 0 4px}.sub{color:#8aa0b6;margin:0 0 24px}
.verdict{border-radius:14px;padding:18px 24px;margin:0 0 24px;display:flex;align-items:center;gap:16px}
.verdict b{font-size:30px}.verdict small{font-size:14px;opacity:.9}
.score{margin-left:auto;text-align:right}.score b{font-size:26px}.score span{font-size:12px;color:#8aa0b6;display:block}
.counts{display:flex;gap:10px;flex-wrap:wrap;margin:0 0 26px}
.pill{border-radius:10px;padding:9px 15px;min-width:86px;background:#111926;border:1px solid #1f2d3d}
.pill b{font-size:22px;display:block}.pill span{font-size:11px;color:#8aa0b6;text-transform:uppercase}
.find{background:#111926;border:1px solid #1f2d3d;border-left-width:4px;border-radius:10px}
.find{padding:14px 18px;margin:10px 0}
.fh{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;align-items:baseline}
.title{font-weight:600}.sev{font-size:12px;font-weight:700;text-transform:uppercase}
.meta{font-size:12.5px;color:#8aa0b6;margin-top:4px}
.where{font-family:'Cascadia Code',Consolas,monospace;color:#9db3c9}
.fix{margin-top:8px;font-size:13px;color:#bfe3cd;background:#0e2a1b;border:1px solid #1d4a32}
.fix{border-radius:8px;padding:7px 11px}
.clean{background:#10351f;border:1px solid #1d5636;border-radius:12px;padding:22px;color:#8ff0b5;font-size:16px}
.cov{margin-top:30px;border-top:1px solid #1f2d3d;padding-top:18px}
.cov h2{font-size:15px;color:#cdd9e6;margin:0 0 10px}
.cov .tags{display:flex;flex-wrap:wrap;gap:6px}
.tag{font-family:'Cascadia Code',Consolas,monospace;font-size:11.5px;padding:3px 9px;border-radius:7px}
.tag{border:1px solid #1f2d3d;background:#0e1622;color:#8aa0b6}
.tag.pass{color:#7fcf9a;border-color:#1d5636}.tag.fail{color:#ff8a8e;border-color:#4a1e20}
.note{margin-top:18px;font-size:12.5px;color:#8aa0b6;background:#111926;border-radius:9px}
.note{border:1px solid #1f2d3d;padding:11px 14px}
"""


def _find_html(f) -> str:
    col = SEV_COLOR[f.severity]
    return f"""
    <div class="find" style="border-left-color:{col}">
      <div class="fh"><span class="title">{html.escape(f.title)}</span>
        <span class="sev" style="color:{col}">{f.severity}</span></div>
      <div class="meta"><span class="where">{html.escape(f.where)}</span> · {html.escape(f.owasp)}
        <br>{html.escape(f.evidence)}</div>
      <div class="fix">Fix: {html.escape(f.fix)}</div>
    </div>"""


def render(report: Report) -> str:
    ship = report.verdict == "SHIP"
    v_bg = "#10351f" if ship else "#3a1416"
    v_fg = "#5fcf8f" if ship else "#ff6b70"
    v_word = "SHIP ✓" if ship else "DON'T SHIP ✗"
    v_reason = ("No critical or high findings — safe to go live."
                if ship else f"{len(report.blocking)} critical/high finding(s) — fix before launch.")
    counts = report.counts()
    pills = "".join(
        f'<div class="pill" style="border-color:{SEV_COLOR[s]}44">'
        f'<b style="color:{SEV_COLOR[s]}">{counts[s]}</b><span>{s}</span></div>'
        for s in SEVERITIES
    )
    if report.findings:
        body = "".join(_find_html(f) for f in report.findings)
    else:
        body = '<div class="clean">✓ No findings. The scanner tried every check and the app held.</div>'
    flagged = report.flagged_ids
    tags = "".join(
        f'<span class="tag {"fail" if c in flagged else "pass"}">'
        f'{"✗" if c in flagged else "✓"} {html.escape(c)}</span>'
        for c in report.ran_ids
    )
    coverage = f"""
<div class="cov">
  <h2>Coverage — {report.ran} attack classes tested, {len(report.clean_ids)} came back clean</h2>
  <div class="tags">{tags}</div>
  <div class="note">A clean result means these {report.ran} checks passed on the paths BreachGate reached.
  It is not proof the app is secure: untested routes, business logic and classes not listed here can still hold flaws.
  Use it to catch the obvious open doors before launch, not as a substitute for a full audit.</div>
</div>"""
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>BreachGate report</title>
<style>{CSS}</style></head><body><div class="wrap">
<h1>BreachGate report</h1>
<p class="sub">{html.escape(report.target)} · {report.ran} checks run</p>
<div class="verdict" style="background:{v_bg}">
  <b style="color:{v_fg}">{v_word}</b><small style="color:{v_fg}">{html.escape(v_reason)}</small>
  <div class="score"><b style="color:{v_fg}">{report.score}</b><span>SCORE / 100</span></div>
</div>
<div class="counts">{pills}</div>
{body}
{coverage}
</div></body></html>"""


def write(report: Report, out: Path) -> Path:
    out.write_text(render(report), encoding="utf-8", newline="\n")
    return out


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
_SARIF_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.0", "low": "3.0", "info": "0.0"}


def to_sarif(report: Report) -> dict:
    """The findings as SARIF 2.1.0, so GitHub code scanning and other CI tools can ingest them."""
    rules: dict[str, dict] = {}
    results = []
    for f in report.findings:
        rules.setdefault(f.check, {
            "id": f.check,
            "name": f.check,
            "shortDescription": {"text": f.title},
            "helpUri": "https://github.com/Yassinewex/BreachGate/blob/main/docs/CHECKS.md",
            "properties": {"security-severity": _SARIF_SCORE.get(f.severity, "0.0"),
                           "tags": ["security", f.owasp.split(":")[0]]},
        })
        results.append({
            "ruleId": f.check,
            "level": _SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": f"{f.title}. {f.evidence}. Fix: {f.fix}"},
            "locations": [{
                "physicalLocation": {"artifactLocation": {"uri": report.target or "target"},
                                     "region": {"startLine": 1}},
                "logicalLocations": [{"fullyQualifiedName": f.where}],
            }],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "BreachGate",
                                "informationUri": "https://github.com/Yassinewex/BreachGate",
                                "rules": list(rules.values())}},
            "results": results,
        }],
    }
