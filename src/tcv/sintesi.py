"""Il riassunto di un progetto in parole semplici (summary.read): una frase che dice com'e' andata, quattro numeri
con un nome che capisce anche chi non programma, i tre problemi peggiori con il titolo della pagina della regola,
quanti ne sistema TCV da solo e dove sono i report.

I quattro gruppi (`secchio`), presi dalla categoria e dallo strumento di ogni risultato:
- security: categoria security, secret o supply-chain (Sicurezza);
- deps: categoria dependency (Librerie vecchie);
- complexity: lo strumento complexity, le regole di complessita' degli altri strumenti (C901, PLR0912, PLR0915,
  ogni regola con «complex» nel nome) e il codice duplicato di jscpd (Codice difficile);
- bugs: tutto il resto, cioe' i probabili difetti (Errori nel codice).
Si contano i risultati attivi che contano nel punteggio (tcv.esporta.contano: non nei collaudi, negli esempi o nel
codice morto, salvo segreti e librerie), di gravita' almeno low e senza un verdetto «falso positivo» in vigore: quelli
di livello info (indizi, usi da guardare, stile) restano nel report e in risultati.list, ma non nei quattro numeri.
Gravi = critical o high. Lo stesso conto lo fa `risultati.list counted=true bucket=...`, cosi' i numeri della finestra
tornano.
"""

from __future__ import annotations

import re
from datetime import datetime

from tcv.lingua import N_, inglese, messaggio_di, tr

SECCHI = ("security", "bugs", "deps", "complexity")
ETICHETTE = {"security": N_("Sicurezza"), "bugs": N_("Errori nel codice"), "deps": N_("Librerie vecchie"),
             "complexity": N_("Codice difficile")}
AIUTI = {
    "security": N_("Falle che qualcuno potrebbe sfruttare: dati che arrivano da fuori, segreti nel codice, permessi."),
    "bugs": N_("Punti dove il programma probabilmente sbaglia o si blocca."),
    "deps": N_("Librerie usate dal programma con difetti di sicurezza noti: vanno aggiornate."),
    "complexity": N_("Funzioni troppo lunghe o intricate, e codice copiato: difficili da capire e da correggere."),
}
GRAVI = ("critical", "high")
PRIMI = 3
_SICUREZZA = {"security", "secret", "supply-chain"}
_COMPLESSITA = re.compile(r"complex", re.IGNORECASE)
_REGOLE_COMPLESSITA = {"C901", "PLR0912", "PLR0915"}


def secchio(f: dict) -> str:
    """Il gruppo di un risultato: security, deps, complexity o bugs."""
    categoria = str(f.get("category") or "")
    if categoria in _SICUREZZA:
        return "security"
    if categoria == "dependency":
        return "deps"
    regola = str(f.get("rule_id") or "")
    if f.get("tool") in ("complexity", "jscpd") or regola in _REGOLE_COMPLESSITA or _COMPLESSITA.search(regola):
        return "complexity"
    return "bugs"


def conta(f: dict, verdetto: dict | None = None) -> bool:
    """Attivo, conta nel punteggio, non e' di livello info e non ha un verdetto «falso positivo» in vigore
    (`verdetto`: quello salvato adesso, se c'e'; altrimenti quello entrato nel report)."""
    from tcv.esporta import contano
    rv = verdetto if verdetto is not None else (f.get("review") or {})
    return (f.get("status") == "active" and f.get("severity") != "info" and contano(f)
            and rv.get("verdict") != "false_positive")


_TITOLI: dict[tuple, str] = {}


def titolo(f: dict) -> str:
    """Il problema in parole semplici: il titolo della pagina della regola, per le librerie il nome e la versione,
    altrimenti il messaggio dello strumento (nella lingua in uso, su una riga)."""
    from tcv import pagine
    from tcv.esporta import pulito
    if f.get("category") == "dependency" and f.get("package"):
        dati = {"pacchetto": f["package"], "versione": f.get("version") or "", "corretta": f.get("fixed_in") or ""}
        if f.get("fixed_in"):
            return tr("La libreria {pacchetto} {versione} ha una falla nota: va aggiornata alla {corretta}", **dati)
        return tr("La libreria {pacchetto} {versione} ha una falla nota", **dati)
    chiave = (f.get("tool"), f.get("rule_id"), inglese())
    if chiave not in _TITOLI:
        p = pagine.trova(f.get("tool"), f.get("rule_id"))
        _TITOLI[chiave] = str(p.get("titolo") or "") if p and p.get("nome") != "*" else ""
    return _TITOLI[chiave] or pulito(messaggio_di(f), 140)


def dove(f: dict) -> str:
    return (f.get("path") or "-") + (f":{f['line']}" if f.get("line") else "")


def ora_locale(iso) -> str:
    """Una data ISO nell'ora di questo computer: «24/12 11:28»."""
    try:
        d = datetime.fromisoformat(str(iso))
    except (TypeError, ValueError):
        return str(iso or "-")
    if d.tzinfo is not None:
        d = d.astimezone()
    return d.strftime("%d/%m %H:%M")


def riassunto(fonte) -> dict:
    """Il riassunto di un progetto (una tcv.prompt.Fonte: report e verdetti in vigore)."""
    from tcv import esporta, progetti
    file = esporta.file_del_report(fonte.dati)
    base = {"project": fonte.nome, "id": (fonte.progetto or {}).get("id"), "path": str(fonte.codice),
            "data": str(fonte.dati), "report_pdf": file.get("pdf"), "report_txt": file.get("txt"),
            "report_folder": str(fonte.dati / "tcv-report")}
    r = fonte.report
    if r is None:
        return {**base, "checked": None, "score": None, "quality": None, "state": "never", "all_active": 0,
                "verdict": tr("Mai controllato: premi Controlla"),
                "detail": tr("TCV non ha ancora guardato questo progetto."), "active": 0, "serious": 0,
                "buckets": [_secchio_vuoto(k) for k in SECCHI], "top": [], "fixable": 0}
    contati = [f for f in fonte.findings if conta(f, fonte.verdetto(f))]
    conti = {k: [0, 0] for k in SECCHI}
    for f in contati:
        c = conti[secchio(f)]
        c[0] += 1
        c[1] += f.get("severity") in GRAVI
    gravi = sum(c[1] for c in conti.values())
    if gravi:
        frase = (tr("Da sistemare: 1 problema grave") if gravi == 1
                 else tr("Da sistemare: {n} problemi gravi", n=gravi))
    else:
        frase = tr("Tutto a posto: nessun problema grave")
    s = r.get("scores") or {}
    return {**base, "checked": r.get("started"), "score": s.get("security"), "quality": s.get("quality"),
            "state": "fix" if gravi else "ok", "verdict": frase, "detail": _dettaglio(r, s, file),
            "active": len(contati), "serious": gravi,
            "buckets": [{**_secchio_vuoto(k), "count": conti[k][0], "serious": conti[k][1]} for k in SECCHI],
            "top": _peggiori(contati), "all_active": sum(1 for f in fonte.findings if f.get("status") == "active"),
            "fixable": sum(1 for f in contati if progetti._correggibile(f))}


def _peggiori(contati: list[dict]) -> list[dict]:
    """I tre problemi peggiori, nell'ordine del report (gia' dal piu' urgente), uno per titolo: lo stesso problema
    in piu' posti si mostra una volta sola, con quanti posti sono (`places`)."""
    per_titolo: dict[str, dict] = {}
    for f in contati:
        t = titolo(f)
        if t in per_titolo:
            per_titolo[t]["places"] += 1
        else:
            per_titolo[t] = {"id": str(f.get("fingerprint")), "title": t, "where": dove(f),
                             "severity": f.get("severity"), "bucket": secchio(f), "places": 1}
    return list(per_titolo.values())[:PRIMI]


def _secchio_vuoto(k: str) -> dict:
    return {"key": k, "label": tr(ETICHETTE[k]), "hint": tr(AIUTI[k]), "count": 0, "serious": 0}


def _dettaglio(r: dict, s: dict, file: dict) -> str:
    parti = []
    if s.get("security") is not None:
        parti.append(tr("sicurezza {n}/100", n=s["security"]))
    parti.append(tr("controllato il {quando}", quando=ora_locale(r.get("started"))))
    if file.get("pdf") and file.get("txt"):
        parti.append(tr("report PDF e TXT salvati"))
    elif file.get("pdf") or file.get("txt"):
        parti.append(tr("report salvato"))
    return " · ".join(parti)


def testo(d: dict) -> str:
    """Il riassunto da leggere nel terminale."""
    righe = [f"{d['project']}: {d['verdict']}", d["detail"]]
    if d["state"] == "never":
        return "\n".join(righe)
    parti = []
    for b in d["buckets"]:
        parti.append(f"{b['label']} {b['count']}" + (" " + tr("({n} gravi)", n=b["serious"]) if b["serious"] else ""))
    righe.append(" · ".join(parti))
    for i, x in enumerate(d["top"], 1):
        altri = " " + tr("(e altri {n} posti)", n=x["places"] - 1) if x.get("places", 1) > 2 else (
            " " + tr("(e un altro posto)") if x.get("places", 1) == 2 else "")
        righe.append(f"{i}. [{x['severity']}] {x['title']} — {x['where']}{altri} (id {x['id'][:8]})")
    if d["fixable"]:
        righe.append(tr("TCV ne sistema {n} da solo: tcv correzioni.list", n=d["fixable"]))
    return "\n".join(righe)
