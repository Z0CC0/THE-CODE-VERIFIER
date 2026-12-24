"""`tcv spiega <id>`: un risultato spiegato in italiano semplice, senza AI.

Il testo si costruisce dai dati del risultato (messaggio, codice attorno, percorso dei dati, note, verdetto) e dalla
pagina della sua regola (pagine.py): cosa succede, perche' e' un problema, come correggerlo, e il percorso dei dati
a parole («l'input arriva da qui, passa di qui, finisce li'»).
"""

from __future__ import annotations

from pathlib import Path

from tcv import pagine
from tcv.report import contesto

GRAVITA = {"critical": "critica", "high": "alta", "medium": "media", "low": "bassa", "info": "informativa"}
CATEGORIE = {
    "security": ("un possibile problema di sicurezza nel codice",
                 "chi controlla i dati che arrivano al programma potrebbe fargli fare cose non previste"),
    "secret": ("un segreto (password, chiave, token) scritto nei file",
               "chi legge il codice, o la sua storia in git, puo' usarlo: va revocato e spostato fuori dal codice"),
    "dependency": ("una libreria usata dal progetto con una vulnerabilita' nota",
                   "i difetti noti delle librerie sono i primi che chi attacca prova"),
    "supply-chain": ("un punto debole nella catena delle dipendenze o della CI",
                     "una dipendenza o un'azione che cambia senza che tu lo sappia puo' portare codice altrui nel "
                     "programma"),
    "bug": ("un probabile difetto", "il programma potrebbe fare una cosa diversa da quella che ti aspetti"),
    "quality": ("un punto difficile da mantenere", "rende piu' facile sbagliare quando si cambia il codice"),
}


def _righe_codice(f: dict, root: Path | None) -> list[tuple[int, str]]:
    if f.get("snippet"):
        return [(int(n), str(t)) for n, t in f["snippet"]]
    return contesto(root, f.get("path"), f.get("line"), attorno=3)


def percorso_a_parole(trace: list) -> list[str]:
    """Il percorso dei dati come frasi: da dove arriva l'input, dove passa, dove finisce."""
    if not trace:
        return []
    out = []
    n = len(trace)
    for i, (percorso, riga, testo) in enumerate(trace):
        dove = f"{percorso}:{riga}" if riga else str(percorso)
        testo = " ".join(str(testo).split())
        if i == 0:
            out.append(f"L'input arriva da qui: {dove}  {testo}")
        elif i == n - 1:
            out.append(f"e finisce li': {dove}  {testo}")
        else:
            out.append(f"passa di qui: {dove}  {testo}")
    return out


def _testa(f: dict, pagina: dict | None) -> tuple[str, list[str]]:
    """Titolo, riga della gravita' e «Cosa succede»."""
    gravita = str(f.get("severity") or "")
    cosa_cat = CATEGORIE.get(str(f.get("category") or "bug"), CATEGORIE["bug"])[0]
    dove = f"{f.get('path')}:{f['line']}" if f.get("line") else str(f.get("path") or "-")
    messaggio = " ".join(str(f.get("message") or "").split())
    titolo = pagina["titolo"] if pagina else messaggio[:100]
    righe = [titolo, f"gravita' {GRAVITA.get(gravita, gravita)}, {cosa_cat}; {f.get('tool')}/{f.get('rule_id')} in {dove}"]
    if f.get("status") == "suppressed":
        righe.append("(soppresso: non conta nel punteggio)")
    if f.get("in_test"):
        righe.append("(nel codice dei collaudi: non conta nel punteggio)")
    righe += ["", "Cosa succede", messaggio]
    if pagina and pagina["significa"] and pagina["nome"] != "*":
        righe += ["", pagina["significa"]]
    if f.get("package"):
        versione = f" {f['version']}" if f.get("version") else ""
        corretto = f", corretta in {f['fixed_in']}" if f.get("fixed_in") else ", senza una versione corretta nota"
        righe.append(f"Libreria: {f['package']}{versione}{corretto}.")
    return titolo, righe


def _codice(f: dict, root: Path | None) -> list[str]:
    codice = _righe_codice(f, root)
    if not codice:
        return []
    return ["", "Il codice"] + [f"{'>' if n == f.get('line') else ' '}{n:>5}  {t}" for n, t in codice]


def _correzione(f: dict, pagina: dict | None) -> list[str]:
    """«Perche' e' un problema», «Come correggerlo» e gli esempi."""
    perche_cat = CATEGORIE.get(str(f.get("category") or "bug"), CATEGORIE["bug"])[1]
    righe = ["", "Perche' e' un problema", pagina["perche"] if pagina else perche_cat.capitalize() + "."]
    correggi = [pagina["correggi"]] if pagina else [
        "Leggere il messaggio dello strumento e il codice qui sopra; se non e' un problema reale, salvare un "
        "verdetto con il motivo (tcv verdetti.aggiungi ... verdetto=false_positive)."]
    if f.get("fixed_in") and f.get("package"):
        correggi.append(f"Aggiornare {f['package']} almeno alla {f['fixed_in']}.")
    rv = f.get("review") or {}
    if rv.get("fix"):
        correggi.append(f"Correzione proposta nella revisione: {rv['fix']}")
    righe += ["", "Come correggerlo"] + correggi
    if pagina and pagina.get("sbagliato") and pagina.get("corretto"):
        righe += ["", "Esempio sbagliato"] + ["    " + r for r in pagina["sbagliato"].splitlines()]
        righe += ["Esempio corretto"] + ["    " + r for r in pagina["corretto"].splitlines()]
    return righe


def _da_sapere(f: dict) -> list[str]:
    rv = f.get("review") or {}
    altro = []
    if rv.get("verdict"):
        altro.append(f"Verdetto: {rv['verdict']}" + (f" ({rv['reason']})" if rv.get("reason") else ""))
    if f.get("also_reported_by"):
        altro.append("Lo segnalano anche: " + ", ".join(f["also_reported_by"]))
    if f.get("cwe"):
        altro.append("Classificazione: " + ", ".join(f["cwe"]))
    altro += [str(n) for n in f.get("notes") or []]
    return ["", "Da sapere"] + altro if altro else []


def spiegazione(f: dict, root: Path | None = None) -> dict:
    """La spiegazione di un risultato (un dict del report): testo per il terminale e parti per chi la usa."""
    pagina = pagine.trova(f.get("tool"), f.get("rule_id"))
    titolo, righe = _testa(f, pagina)
    righe += _codice(f, root)
    passi = percorso_a_parole(f.get("trace") or [])
    if passi:
        righe += ["", "Il percorso dei dati"] + passi
    righe += _correzione(f, pagina) + _da_sapere(f)
    if pagina:
        righe += ["", f"La pagina della regola: tcv regola {pagina['id']}"]
    return {"id": f.get("fingerprint"), "titolo": titolo, "testo": "\n".join(righe),
            "regola": pagina["id"] if pagina else None, "percorso": passi}
