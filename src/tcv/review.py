"""Assisted review.

Flow:
1. `tcv scan --format review` writes `review.md`: every active finding with
   its id, the surrounding code and the expected answer format.
2. A reviewer (a person or an AI assistant) reads it and writes a verdicts
   file (JSON).
3. `tcv review apply verdicts.json` stores the verdicts in the project
   (`.tcv-reviews.json`), keyed by the finding fingerprint.
4. Every later scan applies them. If the flagged code changes, the
   fingerprint changes and the finding comes back for a new review.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from tcv.models import Finding, Severity, Status

REVIEWS_FILENAME = ".tcv-reviews.json"
VERDICTS = ("false_positive", "confirmed", "uncertain")
REVIEW_CONTEXT = 8


def load_reviews(root: Path) -> dict[str, dict]:
    path = root / REVIEWS_FILENAME
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{REVIEWS_FILENAME} non valido: {exc}") from exc
    return {r["fingerprint"]: r for r in data.get("reviews", []) if r.get("fingerprint")}


def _campi_obbligatori(i: int, r: dict) -> tuple:
    """Impronta, verdetto e motivo di un verdetto; ValueError col numero del verdetto se uno manca o non vale."""
    fp, verdict, reason = r.get("fingerprint"), r.get("verdict"), (r.get("reason") or "").strip()
    if not fp:
        raise ValueError(f"verdetto {i}: manca 'fingerprint'")
    if verdict not in VERDICTS:
        raise ValueError(f"verdetto {i}: 'verdict' deve essere uno tra {', '.join(VERDICTS)}")
    if not reason:
        raise ValueError(f"verdetto {i}: 'reason' e' obbligatorio")
    return fp, verdict, reason


def _verdetto_valido(i: int, r) -> dict:
    """Un verdetto del file controllato e ripulito; ValueError col numero del verdetto se non vale."""
    if not isinstance(r, dict):
        raise ValueError(f"verdetto {i}: deve essere un oggetto")
    fp, verdict, reason = _campi_obbligatori(i, r)
    sev = r.get("severity")
    if sev is not None and sev not in {s.value for s in Severity}:
        raise ValueError(f"verdetto {i}: 'severity' non valida: {sev}")
    scade = r.get("scade")
    if scade is not None and not valida_scadenza(scade):
        raise ValueError(f"verdetto {i}: 'scade' deve essere una data AAAA-MM-GG o una versione (es. 2.0)")
    return {
        "fingerprint": fp, "verdict": verdict, "reason": reason,
        "severity": sev, "fix": (r.get("fix") or "").strip() or None,
        "reviewer": (r.get("reviewer") or "").strip() or None,
        "scade": str(scade) if scade is not None else None,
    }


def validate_verdicts(data: dict) -> list[dict]:
    items = data.get("reviews") if isinstance(data, dict) else data
    if not isinstance(items, list):
        raise ValueError("il file dei verdetti deve contenere una lista 'reviews'")
    return [_verdetto_valido(i, r) for i, r in enumerate(items, 1)]


def valida_scadenza(valore) -> bool:
    """Una data (2027-03-31) o una versione del progetto (2.0, v1.4.2)."""
    import re

    from tcv.scadenze import data
    testo = str(valore).strip()
    return bool(data(testo)) or bool(re.fullmatch(r"v?\d+(?:\.\d+){0,3}", testo))


def store_verdicts(root: Path, verdicts: list[dict]) -> tuple[int, int]:
    """Merge into .tcv-reviews.json. Returns (added, updated)."""
    current = load_reviews(root)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    added = updated = 0
    for v in verdicts:
        if v["fingerprint"] in current:
            updated += 1
        else:
            added += 1
        current[v["fingerprint"]] = {**v, "date": now}
    payload = {"version": 1, "reviews": sorted(current.values(), key=lambda r: r["fingerprint"])}
    (root / REVIEWS_FILENAME).write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return added, updated


def apply_reviews(findings: list[Finding], reviews: dict[str, dict], root: Path | None = None) -> int:
    """I verdetti salvati entrano nei risultati con la stessa impronta. Un verdetto con `scade` (una data o una
    versione del progetto) passata non vale piu': il risultato torna da rivedere."""
    from tcv.scadenze import scaduta
    applied = 0
    for f in findings:
        r = reviews.get(f.fingerprint or "")
        if not r or f.status is Status.SUPPRESSED:
            continue
        passata = scaduta(str(r["scade"]), root or Path(".")) if r.get("scade") else None
        if passata:
            f.notes.append(f"Verdetto {r.get('verdict')} {passata}: il risultato torna da rivedere ({r.get('reason')})")
            continue
        applied += 1
        f.review = {k: r.get(k) for k in ("verdict", "reason", "severity", "fix", "reviewer", "date", "scade")}
        if r["verdict"] == "false_positive":
            f.suppress(f"revisione: falso positivo - {r['reason']}")
            continue
        label = "confermato" if r["verdict"] == "confirmed" else "incerto"
        f.notes.append(f"Revisione ({label}): {r['reason']}")
        if r.get("severity") and r["severity"] != f.severity.value:
            if f.original_severity is None:
                f.original_severity = f.severity
            f.severity = Severity(r["severity"])
            f.notes.append(f"Gravita' impostata in revisione: {r['severity']}")
        if r.get("fix"):
            f.notes.append(f"Correzione proposta: {r['fix']}")
    return applied


def render_review_document(result, src) -> str:
    """Markdown packet for a reviewer. Only active, not yet reviewed findings."""
    pending = [f for f in result.active if not f.review]
    from tcv.scoring import priority

    pending.sort(key=lambda f: (-priority(f), f.path or "", f.line or 0))
    lines = [
        f"# Revisione - {result.root.name}",
        "",
        f"Scansione: {result.started} - risultati da rivedere: {len(pending)} "
        f"(gia rivisti e ancora validi: {sum(1 for f in result.active if f.review)})",
        "",
        "## Istruzioni",
        "",
        "Per ogni risultato leggere il codice e decidere:",
        "",
        "- `false_positive`: non e' un problema reale in questo contesto (spiegare perche')",
        "- `confirmed`: e' un problema reale (si puo' correggere la gravita' e proporre una correzione)",
        "- `uncertain`: servono informazioni che il codice mostrato non contiene",
        "",
        "Rispondere con un file JSON e applicarlo con `tcv review apply <file>`:",
        "",
        "```json",
        '{"reviews": [',
        '  {"fingerprint": "<id>", "verdict": "false_positive", "reason": "<motivo>"},',
        '  {"fingerprint": "<id>", "verdict": "confirmed", "reason": "<motivo>", '
        '"severity": "high", "fix": "<correzione proposta>"}',
        "]}",
        "```",
        "",
        "Il motivo e' obbligatorio. Se il codice segnalato cambia, il risultato torna da rivedere.",
        "",
    ]
    if result.coverage_gaps():
        lines += ["Copertura incompleta: " + "; ".join(result.coverage_gaps()), ""]
    for i, f in enumerate(pending, 1):
        lines += [
            f"## {i}. [{f.severity.value}] {f.tool}/{f.rule_id}",
            "",
            f"- id: `{f.fingerprint}`",
            f"- posizione: `{f.path}:{f.line}`" if f.line else f"- posizione: `{f.path}`",
            f"- categoria: {f.category.value}" + (f" - {', '.join(f.cwe)}" if f.cwe else ""),
            f"- descrizione: {f.message}",
        ]
        if f.also_reported_by:
            lines.append(f"- segnalato anche da: {', '.join(f.also_reported_by)}")
        for n in f.notes:
            lines.append(f"- nota: {n}")
        if f.trace:
            lines.append("- percorso dei dati:")
            lines += [f"  {n}. `{p}:{ln}` {text}" for n, (p, ln, text) in enumerate(f.trace, 1)]
        lines.append("")
        code = _context(f, src)
        if code:
            lang = (f.path or "").rsplit(".", 1)[-1] if "." in (f.path or "") else ""
            lines += [f"```{lang}", code, "```", ""]
    return "\n".join(lines)


def _context(f: Finding, src) -> str:
    from tcv.models import Category

    if f.category is Category.SECRET or not f.line:
        return ""
    lines = src.lines(f.path)
    if not lines:
        return ""
    from tcv.tools.secrets import maschera, valori_nudi
    nudi = valori_nudi(f.path)
    lo, hi = max(1, f.line - REVIEW_CONTEXT), min(len(lines), f.line + REVIEW_CONTEXT)
    return "\n".join(f"{'>' if n == f.line else ' '}{n:>5}  {maschera(lines[n - 1][:300], nudi)}"
                     for n in range(lo, hi + 1))
