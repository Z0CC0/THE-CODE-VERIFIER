"""`tcv spiega <id>`: un risultato spiegato in italiano semplice, senza AI.

Il testo si costruisce dai dati del risultato (messaggio, codice attorno, percorso dei dati, note, verdetto) e dalla
pagina della sua regola (pagine.py): cosa succede, perche' e' un problema, come correggerlo, e il percorso dei dati
a parole («l'input arriva da qui, passa di qui, finisce li'»).
"""

from __future__ import annotations

from pathlib import Path

from tcv import pagine
from tcv.lingua import N_, messaggio_di, note_di, percorso_di, riscrittura_di, tr
from tcv.report import contesto

GRAVITA = {"critical": N_("critica"), "high": N_("alta"), "medium": N_("media"), "low": N_("bassa"),
           "info": N_("informativa")}
CATEGORIE = {
    "security": (N_("un possibile problema di sicurezza nel codice"),
                 N_("chi controlla i dati che arrivano al programma potrebbe fargli fare cose non previste")),
    "secret": (N_("un segreto (password, chiave, token) scritto nei file"),
               N_("chi legge il codice, o la sua storia in git, puo' usarlo: va revocato e spostato fuori dal codice")),
    "dependency": (N_("una libreria usata dal progetto con una vulnerabilita' nota"),
                   N_("i difetti noti delle librerie sono i primi che chi attacca prova")),
    "supply-chain": (N_("un punto debole nella catena delle dipendenze o della CI"),
                     N_("una dipendenza o un'azione che cambia senza che tu lo sappia puo' portare codice altrui nel "
                        "programma")),
    "bug": (N_("un probabile difetto"), N_("il programma potrebbe fare una cosa diversa da quella che ti aspetti")),
    "quality": (N_("un punto difficile da mantenere"), N_("rende piu' facile sbagliare quando si cambia il codice")),
}


def _righe_codice(f: dict, root: Path | None, segrete: dict[str, set[int]] | None = None) -> list[tuple[int, str]]:
    from tcv.enrich import copri
    righe_del_file = (segrete or {}).get(str(f.get("path")))
    if f.get("snippet"):
        return copri([(int(n), str(t)) for n, t in f["snippet"]], righe_del_file)
    return contesto(root, f.get("path"), f.get("line"), attorno=3, segrete=righe_del_file)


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
            out.append(tr("L'input arriva da qui: {dove}  {testo}", dove=dove, testo=testo))
        elif i == n - 1:
            out.append(tr("e finisce li': {dove}  {testo}", dove=dove, testo=testo))
        else:
            out.append(tr("passa di qui: {dove}  {testo}", dove=dove, testo=testo))
    return out


def _testa(f: dict, pagina: dict | None) -> tuple[str, list[str]]:
    """Titolo, riga della gravita' e «Cosa succede»."""
    gravita = str(f.get("severity") or "")
    cosa_cat = tr(CATEGORIE.get(str(f.get("category") or "bug"), CATEGORIE["bug"])[0])
    dove = f"{f.get('path')}:{f['line']}" if f.get("line") else str(f.get("path") or "-")
    messaggio = " ".join(messaggio_di(f).split())
    titolo = pagina["titolo"] if pagina else messaggio[:100]
    righe = [titolo, tr("gravita' {gravita}, {cosa}; {regola} in {dove}",
                        gravita=tr(GRAVITA[gravita]) if gravita in GRAVITA else gravita, cosa=cosa_cat,
                        regola=f"{f.get('tool')}/{f.get('rule_id')}", dove=dove)]
    if f.get("status") == "suppressed":
        righe.append(tr("(soppresso: non conta nel punteggio)"))
    if f.get("in_test"):
        righe.append(tr("(nel codice dei collaudi: non conta nel punteggio)"))
    righe += ["", tr("Cosa succede"), messaggio]
    if pagina and pagina["significa"] and pagina["nome"] != "*":
        righe += ["", pagina["significa"]]
    if f.get("package"):
        versione = f" {f['version']}" if f.get("version") else ""
        corretto = tr(", corretta in {versione}", versione=f["fixed_in"]) if f.get("fixed_in") else \
            tr(", senza una versione corretta nota")
        righe.append(tr("Libreria: {pacchetto}{versione}{corretto}.", pacchetto=f["package"], versione=versione,
                        corretto=corretto))
    return titolo, righe


def _codice(f: dict, root: Path | None, segrete: dict[str, set[int]] | None = None) -> list[str]:
    codice = _righe_codice(f, root, segrete)
    if not codice:
        return []
    return ["", tr("Il codice")] + [f"{'>' if n == f.get('line') else ' '}{n:>5}  {t}" for n, t in codice]


def _correzione(f: dict, pagina: dict | None) -> list[str]:
    """«Perche' e' un problema», «Come correggerlo» e gli esempi."""
    perche_cat = tr(CATEGORIE.get(str(f.get("category") or "bug"), CATEGORIE["bug"])[1])
    righe = ["", tr("Perche' e' un problema"), pagina["perche"] if pagina else perche_cat.capitalize() + "."]
    correggi = [pagina["correggi"]] if pagina else [
        tr("Leggere il messaggio dello strumento e il codice qui sopra; se non e' un problema reale, salvare un "
           "verdetto con il motivo (tcv verdicts.add ... verdict=false_positive).")]
    if f.get("fixed_in") and f.get("package"):
        correggi.append(tr("Aggiornare {pacchetto} almeno alla {versione}.", pacchetto=f["package"],
                           versione=f["fixed_in"]))
    rv = f.get("review") or {}
    if rv.get("fix"):
        correggi.append(tr("Correzione proposta nella revisione: {correzione}", correzione=rv["fix"]))
    righe += ["", tr("Come correggerlo")] + correggi + _riscrittura(f)
    if pagina and pagina.get("sbagliato") and pagina.get("corretto"):
        righe += ["", tr("Esempio sbagliato")] + ["    " + r for r in pagina["sbagliato"].splitlines()]
        righe += [tr("Esempio corretto")] + ["    " + r for r in pagina["corretto"].splitlines()]
    return righe


def _riscrittura(f: dict) -> list[str]:
    """Per il codice che si puo' accorciare: il «dopo» di questo punto, dove sono le altre copie e cosa controllare."""
    r = riscrittura_di(f)
    if not r:
        return []
    righe = [tr("Righe in meno: {n}.", n=r.get("saved"))]
    if r.get("after"):
        righe += [tr("Qui diventa:") if r.get("level") != "idea" else tr("Qui, uno schema:")]
        righe += ["    " + x for x in str(r["after"]).split("\n")]
    if len(posti := r.get("places") or []) > 1:
        righe.append(tr("Tutti i posti: {posti}", posti=", ".join(f"{p[0]}:{p[1]}" for p in posti)))
    if r.get("risk"):
        righe.append(tr("Da controllare: {rischio}", rischio=r["risk"]))
    return righe


def _da_sapere(f: dict) -> list[str]:
    rv = f.get("review") or {}
    altro = []
    if rv.get("verdict"):
        altro.append(tr("Verdetto: {verdetto}", verdetto=rv["verdict"]) + (f" ({rv['reason']})" if rv.get("reason") else ""))
    if f.get("also_reported_by"):
        altro.append(tr("Lo segnalano anche: ") + ", ".join(f["also_reported_by"]))
    if f.get("cwe"):
        altro.append(tr("Classificazione: ") + ", ".join(f["cwe"]))
    altro += [str(n) for n in note_di(f)]
    return ["", tr("Da sapere")] + altro if altro else []


def spiegazione(f: dict, root: Path | None = None, segrete: dict[str, set[int]] | None = None) -> dict:
    """La spiegazione di un risultato (un dict del report): testo per il terminale e parti per chi la usa.
    `segrete`: le righe dei risultati di tipo segreto del report, per file (enrich.righe_segrete), coperte nel
    codice e nei passi del percorso dei dati."""
    from tcv.enrich import copri_voce
    f = copri_voce(f, segrete or {})
    pagina = pagine.trova(f.get("tool"), f.get("rule_id"))
    titolo, righe = _testa(f, pagina)
    righe += _codice(f, root, segrete)
    passi = percorso_a_parole(percorso_di(f))
    if passi:
        righe += ["", tr("Il percorso dei dati")] + passi
    righe += _correzione(f, pagina) + _da_sapere(f)
    if pagina:
        righe += ["", tr("La pagina della regola: tcv regola {id}", id=pagina["id"])]
    return {"id": f.get("fingerprint"), "titolo": titolo, "testo": "\n".join(righe),
            "regola": pagina["id"] if pagina else None, "percorso": passi, "significa": significato(f, pagina),
            "messaggio_strumento": " ".join(messaggio_di(f).split())}


def significato(f: dict, pagina: dict | None = None) -> str:
    """Cos'e' il problema con un testo di TCV nella lingua in uso (mai il messaggio inglese dello strumento): la
    pagina della regola, il messaggio dei controlli di TCV (scritto nelle due lingue), altrimenti la frase della
    sua categoria; per una libreria anche nome, versione e correzione."""
    if pagina and pagina.get("significa") and pagina.get("nome") != "*":
        testo = " ".join(str(pagina["significa"]).split())
    elif f.get("message_en"):  # un controllo di TCV: il messaggio c'e' nelle due lingue
        testo = " ".join(messaggio_di(f).split())
    else:
        cosa, perche = CATEGORIE.get(str(f.get("category") or "bug"), CATEGORIE["bug"])
        testo = tr("{cosa}: {perche}.", cosa=tr(cosa), perche=tr(perche))
        testo = testo[:1].upper() + testo[1:]
    if f.get("package"):
        versione = f" {f['version']}" if f.get("version") else ""
        corretto = tr(", corretta in {versione}", versione=f["fixed_in"]) if f.get("fixed_in") else \
            tr(", senza una versione corretta nota")
        testo += " " + tr("Libreria: {pacchetto}{versione}{corretto}.", pacchetto=f["package"], versione=versione,
                          corretto=corretto)
    return testo
