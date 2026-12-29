"""Scan history and the trend dashboard.

Every scan appends one line to `.tcv-history.jsonl` in the project. The
dashboard is a single self-contained HTML file with inline SVG charts (no
external scripts, works offline).
"""

from __future__ import annotations

import json
from collections import Counter
from html import escape
from pathlib import Path

from tcv.lingua import N_, inglese, tr
from tcv.models import SECURITY_CATEGORIES, Severity
from tcv.runner import run
from tcv.voto import in_cento, numero, valore

HISTORY_FILENAME = ".tcv-history.jsonl"
SEVERITIES = [s.value for s in Severity]
SEV_COLORS = {"critical": "#7f1d1d", "high": "#dc2626", "medium": "#f59e0b", "low": "#9ca3af",
              "info": "#d1d5db"}


def _git_commit(root: Path) -> str | None:
    if not (root / ".git").exists():
        return None
    res = run(["git", "rev-parse", "--short", "HEAD"], cwd=root, timeout=20)
    return res.stdout.strip() or None if res.returncode == 0 else None


def entry_for(result, version: str) -> dict:
    active = result.active
    by_sev = Counter(f.severity.value for f in active)
    sec_by_sev = Counter(f.severity.value for f in active if f.category in SECURITY_CATEGORIES)
    by_cat = Counter(f.category.value for f in active)
    rules = Counter(f"{f.tool}/{f.rule_id}" for f in active)
    return {
        "date": result.started,
        "tcv_version": version,
        "commit": _git_commit(result.root),
        "security": result.scores.security,
        "security_state": result.scores.security_state,
        "not_checked": result.scores.not_checked,
        "quality": result.scores.quality,
        "active": len(active),
        "suppressed": len(result.suppressed),
        "by_severity": {s: by_sev.get(s, 0) for s in SEVERITIES},
        "security_by_severity": {s: sec_by_sev.get(s, 0) for s in SEVERITIES},
        "by_category": dict(by_cat),
        "top_rules": rules.most_common(10),
        "tools_ok": sorted(r.name for r in result.runs if r.state.value == "ok"),
        "coverage_gaps": len(result.coverage_gaps()),
        "pending_review": sum(1 for f in active if not f.review),
        "new": result.baseline.new if result.baseline else None,
        "resolved": len(result.baseline.resolved) if result.baseline else None,
    }


def append(root: Path, entry: dict) -> Path:
    path = root / HISTORY_FILENAME
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return path


def load(root: Path) -> list[dict]:
    path = root / HISTORY_FILENAME
    if not path.is_file():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return sorted(out, key=lambda e: e.get("date", ""))


# ------------------------------------------------------------------ charts
W, H, PAD_L, PAD_R, PAD_T, PAD_B = 720, 220, 40, 12, 12, 28


def _x(i: int, n: int) -> float:
    return PAD_L + (W - PAD_L - PAD_R) * (i / (n - 1) if n > 1 else 0.5)


def _y(v: float, vmax: float) -> float:
    return PAD_T + (H - PAD_T - PAD_B) * (1 - (v / vmax if vmax else 0))


def _axes(vmax: float, labels: list[str]) -> str:
    parts = []
    for frac in (0, 0.5, 1):
        v = vmax * frac
        y = _y(v, vmax)
        parts.append(f"<line x1='{PAD_L}' x2='{W - PAD_R}' y1='{y:.1f}' y2='{y:.1f}' class='grid'/>"
                     f"<text x='{PAD_L - 6}' y='{y + 4:.1f}' class='ax' text-anchor='end'>{v:.0f}</text>")
    n = len(labels)
    step = max(1, n // 8)
    for i, lab in enumerate(labels):
        if i % step == 0 or i == n - 1:
            parts.append(f"<text x='{_x(i, n):.1f}' y='{H - 8}' class='ax' text-anchor='middle'>"
                         f"{escape(lab)}</text>")
    return "".join(parts)


def _tratti(valori: list) -> list[list[tuple[int, float]]]:
    """I punti (posto, valore) in tratti continui: dove il valore non c'e' la linea si interrompe."""
    tratti: list[list[tuple[int, float]]] = [[]]
    for i, v in enumerate(valori):
        if v is None:
            tratti.append([])
        else:
            tratti[-1].append((i, v))
    return [t for t in tratti if t]


def line_chart(series: dict[str, tuple[list, str]], labels: list[str], vmax: float) -> str:
    n = len(labels)
    body = [_axes(vmax, labels)]
    for name, (values, color) in series.items():
        tratti = _tratti(values)
        for tratto in tratti:
            pts = " ".join(f"{_x(i, n):.1f},{_y(v, vmax):.1f}" for i, v in tratto)
            body.append(f"<polyline points='{pts}' fill='none' stroke='{color}' stroke-width='2.5'/>")
        for i, v in (punto for tratto in tratti for punto in tratto):
            body.append(f"<circle cx='{_x(i, n):.1f}' cy='{_y(v, vmax):.1f}' r='3.5' fill='{color}'>"
                        f"<title>{escape(name)} {labels[i]}: {v:g}</title></circle>")
    legend = "".join(f"<span class='lg'><i style='background:{c}'></i>{escape(k)}</span>"
                     for k, (_, c) in series.items())
    return f"<div class='legend'>{legend}</div><svg viewBox='0 0 {W} {H}' role='img'>{''.join(body)}</svg>"


def stacked_bars(rows: list[dict[str, int]], labels: list[str]) -> str:
    n = len(labels)
    vmax = max([sum(r.values()) for r in rows] + [1])
    bw = max(4.0, min(40.0, (W - PAD_L - PAD_R) / max(n, 1) * 0.6))
    body = [_axes(vmax, labels)]
    for i, r in enumerate(rows):
        acc = 0.0
        for sev in reversed(SEVERITIES):
            v = r.get(sev, 0)
            if not v:
                continue
            y1, y2 = _y(acc + v, vmax), _y(acc, vmax)
            body.append(f"<rect x='{_x(i, n) - bw / 2:.1f}' y='{y1:.1f}' width='{bw:.1f}' "
                        f"height='{y2 - y1:.1f}' fill='{SEV_COLORS[sev]}'>"
                        f"<title>{labels[i]} {sev}: {v}</title></rect>")
            acc += v
    legend = "".join(f"<span class='lg'><i style='background:{SEV_COLORS[s]}'></i>{s}</span>"
                     for s in SEVERITIES)
    return f"<div class='legend'>{legend}</div><svg viewBox='0 0 {W} {H}' role='img'>{''.join(body)}</svg>"


def _delta(cur, prev, higher_is_better: bool = False) -> str:
    if prev is None or cur is None:
        return ""
    d = cur - prev
    if not d:
        return ""
    good = (d > 0) == higher_is_better
    return f" <span class='{'good' if good else 'bad'}'>({d:+d})</span>"


def render_dashboard(project: str, entries: list[dict]) -> str:
    # Lines written by older versions may lack some fields.
    entries = [{"active": 0, "suppressed": 0, "pending_review": 0, "quality": 100, **e}
               for e in entries if isinstance(e, dict) and e.get("date") and "security" in e]
    if not entries:
        body = tr("<p>Nessuna scansione registrata: eseguire prima <code>tcv scan</code>.</p>")
    else:
        labels = [e["date"][5:10] for e in entries]
        scores = line_chart({tr("Sicurezza"): ([valore(e) for e in entries], "#2563eb"),
                             tr("Probabili difetti"): ([e["quality"] for e in entries], "#16a34a")},
                            labels, 100)
        bars = stacked_bars([e.get("by_severity", {}) for e in entries], labels)
        last, prev = entries[-1], (entries[-2] if len(entries) > 1 else None)
        cards = "".join(
            f"<div class='card'><span>{tr(lab)}</span><b>{testo}</b>"
            f"{_delta(last[k], prev.get(k) if prev else None, better)}</div>"
            for lab, k, testo, better in ((N_("Sicurezza"), "security", in_cento(last), True),
                                          (N_("Probabili difetti"), "quality", f"{last['quality']}/100", True),
                                          (N_("Attivi"), "active", last["active"], False),
                                          (N_("Da rivedere"), "pending_review", last["pending_review"], False)))
        rows = []
        for i, e in enumerate(reversed(entries)):
            p = entries[-i - 2] if len(entries) - i - 2 >= 0 else None
            sev = e.get("security_by_severity", {})
            rows.append(
                f"<tr><td>{escape(e['date'][:16].replace('T', ' '))}</td>"
                f"<td class='mono'>{escape(e.get('commit') or '-')}</td>"
                f"<td>{numero(e)}{_delta(e['security'], p['security'] if p else None, True)}</td>"
                f"<td>{e['quality']}{_delta(e['quality'], p['quality'] if p else None, True)}</td>"
                f"<td>{e['active']}{_delta(e['active'], p['active'] if p else None)}</td>"
                f"<td>{sev.get('critical', 0)}/{sev.get('high', 0)}/{sev.get('medium', 0)}</td>"
                f"<td>{e['suppressed']}</td><td>{e.get('coverage_gaps', 0)}</td>"
                f"<td>{escape(e.get('tcv_version', ''))}</td></tr>")
        top = "".join(f"<tr><td class='mono'>{escape(r)}</td><td>{c}</td></tr>"
                      for r, c in last.get("top_rules", []))
        intestazioni = tr("<tr><th>Data (UTC)</th><th>Commit</th><th>Sicurezza</th><th>Difetti</th><th>Attivi</th>\n"
                          "<th>Sicurezza crit/high/med</th><th>Soppressi</th><th>Strumenti mancanti</th>"
                          "<th>Versione</th></tr>")
        body = f"""
<div class='cards'>{cards}</div>
<h2>{tr("Punteggi")}</h2>{scores}
<h2>{tr("Risultati attivi per gravita'")}</h2>{bars}
<h2>{tr("Regole piu' frequenti (ultima scansione)")}</h2>
<table>{tr("<tr><th>Regola</th><th>Risultati</th></tr>")}{top}</table>
<h2>{tr("Scansioni")}</h2>
<table>{intestazioni}
{''.join(rows)}</table>"""
    registrate = tr("{n} scansioni registrate in {file}", n=len(entries), file=HISTORY_FILENAME)
    return f"""<!DOCTYPE html>
<html lang="{'en' if inglese() else 'it'}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{tr("Andamento")} - {escape(project)}</title>
<style>
body{{font:14px/1.45 system-ui,-apple-system,Segoe UI,sans-serif;margin:0;color:#111;background:#f6f7f9}}
main{{max-width:1000px;margin:0 auto;padding:24px}} h1{{font-size:20px;margin:0 0 4px}} h2{{font-size:16px;margin:28px 0 8px}}
svg{{width:100%;height:auto;background:#fff;border:1px solid #e5e7eb;border-radius:8px}}
.grid{{stroke:#eef0f3}} .ax{{font-size:11px;fill:#6b7280}}
.legend{{display:flex;gap:14px;font-size:12px;margin-bottom:4px}} .lg i{{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:4px}}
.cards{{display:flex;gap:12px;flex-wrap:wrap;margin-top:16px}} .card{{background:#fff;border:1px solid #e5e7eb;border-radius:8px;padding:12px 16px;min-width:140px}}
.card span{{color:#6b7280;font-size:12px;display:block}} .card b{{font-size:24px}}
table{{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e5e7eb}}
th,td{{text-align:left;padding:6px 8px;border-bottom:1px solid #eef0f3}} th{{background:#f1f3f6}}
.mono{{font-family:ui-monospace,Consolas,monospace;font-size:12px}} .bad{{color:#b91c1c}} .good{{color:#15803d}}
.muted{{color:#6b7280;font-size:12px}}
</style></head><body><main>
<h1>{tr("Andamento")} &ndash; {escape(project)}</h1>
<div class='muted'>{registrate}</div>
{body}
</main></body></html>
"""


def write_dashboard(root: Path, path: Path) -> Path:
    path.write_text(render_dashboard(root.name, load(root)), encoding="utf-8")
    return path
