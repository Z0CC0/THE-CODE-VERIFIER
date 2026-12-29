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
from tcv.lingua import N_, messaggio_di, tr
from tcv.voto import avviso, in_cento, non_valutabile, parziale

SICUREZZA = {"security", "secret", "dependency", "supply-chain"}
ORDINE = ["critical", "high", "medium", "low", "info"]


def _impronta(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def _leggi(report: Path) -> dict:
    try:
        return json.loads(report.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise ValueError(tr("manca {report}: prima una verifica (tcv verifica)", report=report)) from None


def _riga_grave(f: dict) -> str:
    dove = escape(str(f.get("path") or "-")) + (":" + str(f["line"]) if f.get("line") else "")
    cosa = escape(" ".join(messaggio_di(f).split())[:160])
    return (f"<tr><td>{escape(str(f.get('severity')))}</td><td>{escape(str(f.get('tool')))}</td>"
            f"<td><code>{dove}</code></td><td>{cosa}</td></tr>")


def _sezione_gravi(gravi: list[dict]) -> str:
    if not gravi:
        return tr("<p><b>Nessun problema di sicurezza critical o high aperto.</b></p>")
    return (tr("<h2>Problemi gravi (critical e high)</h2><table><tr><th>Gravita</th><th>Strumento</th><th>Dove</th>"
               "<th>Cosa</th></tr>") + "".join(_riga_grave(f) for f in gravi[:25]) + "</table>")


def _righe_strumenti(strumenti: list[dict]) -> str:
    return "".join(f"<tr><td>{escape(str(t.get('name')))}</td><td>{escape(str(t.get('version') or '-'))}</td></tr>"
                   for t in strumenti)


def _commit(progetto) -> str:
    commit = (progetto.get("commit") or "") if isinstance(progetto, dict) else ""
    return (" &middot; commit " + escape(commit)) if commit else ""


def crea(report_dir: Path, nome: str | None = None) -> str:
    """Il testo HTML dell'attestato dal report in report_dir. ValueError se il report manca."""
    report = report_dir / "report.json"
    dati = _leggi(report)
    conta, gravi = _problemi_di_sicurezza(dati.get("findings", []))
    strumenti = [t for t in dati.get("tools", []) if t.get("state") == "ok"]
    titolo = nome or Path(str(dati.get("root") or report_dir.parent)).name
    return tr(_PAGINA).format(
        titolo=escape(titolo), **_intestazione(dati), n_strumenti=len(strumenti),
        intestazioni="".join(f"<th>{x}</th>" for x in ORDINE),
        conteggi="".join(f"<td>{conta[x]}</td>" for x in ORDINE), gravi=_sezione_gravi(gravi),
        strumenti=_righe_strumenti(strumenti), impronta_report=escape(_impronta(report) or "-"),
        impronta_sbom=escape(_impronta(report_dir / "sbom.cdx.json") or tr("non presente")),
        oggi=escape(datetime.now(timezone.utc).isoformat(timespec="minutes").replace("T", " ")),
        tcv=escape(__version__))


def _problemi_di_sicurezza(findings: list[dict]) -> tuple[dict[str, int], list[dict]]:
    """Quanti problemi di sicurezza aperti per gravita' (fuori dai collaudi) e quelli critical e high."""
    attivi = [f for f in findings if f.get("status") == "active" and not f.get("in_test")]
    conta = {s: sum(1 for f in attivi if f.get("severity") == s and f.get("category") in SICUREZZA) for s in ORDINE}
    gravi = [f for f in attivi if f.get("severity") in ("critical", "high") and f.get("category") in SICUREZZA]
    return conta, gravi


def _intestazione(dati: dict) -> dict[str, str]:
    """Quando e con quale versione e' stata fatta la verifica, il commit e i due punteggi. Se il voto di sicurezza
    non vale per tutto il codice lo dice il titolo, non una nota in fondo."""
    s = dati.get("scores") or {}
    testata = tr("Attestato di verifica del codice")
    if parziale(s):
        testata = tr("Attestato di verifica parziale del codice")
    elif non_valutabile(s):
        testata = tr("Attestato di verifica del codice, sicurezza non valutabile")
    perche = avviso(s)
    return {"quando": escape(str(dati.get("started") or "-")), "versione": escape(str(dati.get("version") or "-")),
            "commit": _commit(dati.get("project") or {}), "sicurezza": escape(in_cento(s)),
            "qualita": escape(str(s.get("quality", "-"))), "testata": escape(testata),
            "avviso": f"<p><b>{escape(perche)}</b></p>\n" if perche else ""}


_PAGINA = N_("""<!DOCTYPE html>
<html lang="it"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>{testata} - {titolo}</title>
<style>
body{{font-family:Segoe UI,system-ui,sans-serif;max-width:900px;margin:30px auto;color:#111827;line-height:1.45}}
h1{{font-size:24px;margin-bottom:4px}}.sotto{{color:#6b7280;margin-top:0}}
.punti{{display:flex;gap:16px;margin:18px 0}}.punto{{border:1px solid #e5e7eb;border-radius:10px;padding:12px 18px}}
.punto b{{font-size:28px;display:block}}table{{border-collapse:collapse;width:100%;margin:8px 0 18px}}
td,th{{border:1px solid #e5e7eb;padding:5px 8px;text-align:left;font-size:13px;vertical-align:top}}
th{{background:#f9fafb}}code{{font-size:12px}}.impronte code{{word-break:break-all}}
@media print{{body{{margin:10mm}}}}
</style></head><body>
<h1>{testata}</h1>
<p class="sotto">{titolo} &middot; verificato il {quando} con THE CODE VERIFIER
{versione}{commit}</p>
<div class="punti">
<div class="punto">Sicurezza<b>{sicurezza}</b></div>
<div class="punto">Probabili difetti<b>{qualita}/100</b></div>
<div class="punto">Strumenti usati<b>{n_strumenti}</b></div>
</div>
{avviso}<h2>Problemi di sicurezza aperti</h2>
<table><tr>{intestazioni}</tr>
<tr>{conteggi}</tr></table>
{gravi}
<h2>Strumenti</h2>
<table><tr><th>Strumento</th><th>Versione</th></tr>{strumenti}</table>
<h2>Impronte</h2>
<div class="impronte">
<p>report.json (SHA-256): <code>{impronta_report}</code></p>
<p>sbom.cdx.json (SHA-256): <code>{impronta_sbom}</code></p>
<p>Per controllare che il report sia quello di questo attestato: <code>Get-FileHash report.json</code> (Windows) o
<code>shasum -a 256 report.json</code>; l'impronta deve essere uguale.</p>
</div>
<p class="sotto">Attestato scritto il {oggi} UTC da THE CODE VERIFIER {tcv}. L'analisi automatica
riduce i rischi ma non dimostra l'assenza di difetti: e' un controllo, non una garanzia.</p>
</body></html>
""")
