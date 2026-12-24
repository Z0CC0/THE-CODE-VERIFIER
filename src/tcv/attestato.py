"""Attestato di verifica: una pagina da stampare (o salvare in PDF dal browser) per chi riceve il programma.

Dice cosa e' stato verificato, quando, con quale versione di TCV e di ogni strumento, i due
punteggi, quanti problemi aperti per gravita' e quali sono quelli gravi. In fondo le impronte
SHA-256 del report completo e della SBOM: chi riceve l'attestato e il report puo' controllare
che siano gli stessi (Get-FileHash su Windows, shasum -a 256 altrove).
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from html import escape
from pathlib import Path

from tcv import __version__

SICUREZZA = {"security", "secret", "dependency", "supply-chain"}
ORDINE = ["critical", "high", "medium", "low", "info"]


def _impronta(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def crea(report_dir: Path, nome: str | None = None) -> str:
    """Il testo HTML dell'attestato dal report in report_dir. ValueError se il report manca."""
    report = report_dir / "report.json"
    try:
        dati = json.loads(report.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise ValueError(f"manca {report}: prima una verifica (tcv verifica)") from None
    attivi = [f for f in dati.get("findings", []) if f.get("status") == "active" and not f.get("in_test")]
    conta = {s: sum(1 for f in attivi if f.get("severity") == s and f.get("category") in SICUREZZA) for s in ORDINE}
    gravi = [f for f in attivi if f.get("severity") in ("critical", "high") and f.get("category") in SICUREZZA]
    strumenti = [t for t in dati.get("tools", []) if t.get("state") == "ok"]
    progetto = dati.get("project") or {}
    titolo = nome or Path(str(dati.get("root") or report_dir.parent)).name
    impronta_report = _impronta(report)
    impronta_sbom = _impronta(report_dir / "sbom.cdx.json")
    s = dati.get("scores") or {}
    righe_gravi = "".join(
        f"<tr><td>{escape(str(f.get('severity')))}</td><td>{escape(str(f.get('tool')))}</td>"
        f"<td><code>{escape(str(f.get('path') or '-'))}{':' + str(f['line']) if f.get('line') else ''}</code></td>"
        f"<td>{escape(' '.join(str(f.get('message') or '').split())[:160])}</td></tr>" for f in gravi[:25])
    righe_strumenti = "".join(f"<tr><td>{escape(str(t.get('name')))}</td><td>{escape(str(t.get('version') or '-'))}"
                              f"</td></tr>" for t in strumenti)
    oggi = datetime.now(timezone.utc).isoformat(timespec="minutes").replace("T", " ")
    commit = (progetto.get("commit") or "") if isinstance(progetto, dict) else ""
    return f"""<!DOCTYPE html>
<html lang="it"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Attestato di verifica - {escape(titolo)}</title>
<style>
body{{font-family:Segoe UI,system-ui,sans-serif;max-width:900px;margin:30px auto;color:#111827;line-height:1.45}}
h1{{font-size:24px;margin-bottom:4px}}.sotto{{color:#6b7280;margin-top:0}}
.punti{{display:flex;gap:16px;margin:18px 0}}.punto{{border:1px solid #e5e7eb;border-radius:10px;padding:12px 18px}}
.punto b{{font-size:28px;display:block}}table{{border-collapse:collapse;width:100%;margin:8px 0 18px}}
td,th{{border:1px solid #e5e7eb;padding:5px 8px;text-align:left;font-size:13px;vertical-align:top}}
th{{background:#f9fafb}}code{{font-size:12px}}.impronte code{{word-break:break-all}}
@media print{{body{{margin:10mm}}}}
</style></head><body>
<h1>Attestato di verifica del codice</h1>
<p class="sotto">{escape(titolo)} &middot; verificato il {escape(str(dati.get('started') or '-'))} con THE CODE VERIFIER
{escape(str(dati.get('version') or '-'))}{(' &middot; commit ' + escape(commit)) if commit else ''}</p>
<div class="punti">
<div class="punto">Sicurezza<b>{escape(str(s.get('security', '-')))}/100</b></div>
<div class="punto">Probabili difetti<b>{escape(str(s.get('quality', '-')))}/100</b></div>
<div class="punto">Strumenti usati<b>{len(strumenti)}</b></div>
</div>
<h2>Problemi di sicurezza aperti</h2>
<table><tr>{''.join(f'<th>{x}</th>' for x in ORDINE)}</tr>
<tr>{''.join(f'<td>{conta[x]}</td>' for x in ORDINE)}</tr></table>
{('<h2>Problemi gravi (critical e high)</h2><table><tr><th>Gravita</th><th>Strumento</th><th>Dove</th><th>Cosa</th></tr>'
  + righe_gravi + '</table>') if gravi else '<p><b>Nessun problema di sicurezza critical o high aperto.</b></p>'}
<h2>Strumenti</h2>
<table><tr><th>Strumento</th><th>Versione</th></tr>{righe_strumenti}</table>
<h2>Impronte</h2>
<div class="impronte">
<p>report.json (SHA-256): <code>{escape(impronta_report or '-')}</code></p>
<p>sbom.cdx.json (SHA-256): <code>{escape(impronta_sbom or 'non presente')}</code></p>
<p>Per controllare che il report sia quello di questo attestato: <code>Get-FileHash report.json</code> (Windows) o
<code>shasum -a 256 report.json</code>; l'impronta deve essere uguale.</p>
</div>
<p class="sotto">Attestato scritto il {escape(oggi)} UTC da THE CODE VERIFIER {escape(__version__)}. L'analisi automatica
riduce i rischi ma non dimostra l'assenza di difetti: e' un controllo, non una garanzia.</p>
</body></html>
"""
