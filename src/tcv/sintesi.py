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
di livello info (indizi, usi da guardare, stile) restano nel report e in findings.list, ma non nei quattro numeri.
Il codice che si puo' riscrivere piu' corto (lo strumento semplifica) non e' un errore: ha un gruppo suo, `simplify`,
accanto ai quattro e fuori dai loro numeri, con quanti punti sono e quante righe si tolgono.
Lo stato (`state`) e la frase grande (`verdict`) dipendono dai problemi gravi e da quanto vale il voto di sicurezza
(tcv.voto): fix (ci sono problemi gravi), ok (nessuno, il voto di sicurezza vale per tutto il codice ed e' verde, quello
del codice non e' rosso), look (nessun problema grave, ma qualcosa da guardare: un voto basso, parziale o non valutabile),
never (mai controllato), unreadable (report rovinato).
Gravi = critical o high. Lo stesso conto lo fa `findings.list counted=true bucket=...`, cosi' i numeri della finestra
tornano. Gli altri risultati attivi sono in `not_counted`, ognuno con un motivo solo (perche_non_conta): la somma dei
quattro numeri e di not_counted.total fa all_active.
"""

from __future__ import annotations

import re
from datetime import datetime

from tcv import voto
from tcv.lingua import N_, inglese, messaggio_di, tr, tr_n
from tcv.models import SEMPLIFICA

SECCHI = ("security", "bugs", "deps", "complexity")
SEMPLIFICABILE = "simplify"  # il gruppo a parte: non e' uno dei quattro numeri
ETICHETTE = {"security": N_("Sicurezza"), "bugs": N_("Errori nel codice"), "deps": N_("Librerie vecchie"),
             "complexity": N_("Codice difficile"), SEMPLIFICABILE: N_("Si puo' semplificare")}
AIUTI = {
    "security": N_("Falle che qualcuno potrebbe sfruttare: dati che arrivano da fuori, segreti nel codice, permessi."),
    "bugs": N_("Punti dove il programma probabilmente sbaglia o si blocca."),
    "deps": N_("Librerie usate dal programma con difetti di sicurezza noti: vanno aggiornate."),
    "complexity": N_("Funzioni troppo lunghe o intricate, e codice copiato: difficili da capire e da correggere."),
    SEMPLIFICABILE: N_("Non sono errori: e' codice che si puo' scrivere molto piu' corto. Per ogni punto ci sono il "
                       "prima, il dopo e cosa controllare."),
}
GRAVI = ("critical", "high")
PRIMI = 3
_SICUREZZA = {"security", "secret", "supply-chain"}
_COMPLESSITA = re.compile(r"complex", re.IGNORECASE)
_REGOLE_COMPLESSITA = {"C901", "PLR0912", "PLR0915"}


def secchio(f: dict) -> str:
    """Il gruppo di un risultato: security, deps, complexity, bugs, o simplify (fuori dai quattro numeri)."""
    if f.get("tool") == SEMPLIFICA:
        return SEMPLIFICABILE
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
    """Attivo, conta nel punteggio, e' un problema (non codice da accorciare), non e' di livello info e non ha un verdetto «falso positivo» in vigore
    (`verdetto`: quello salvato adesso, se c'e'; altrimenti quello entrato nel report)."""
    from tcv.esporta import contano
    rv = verdetto if verdetto is not None else (f.get("review") or {})
    return (f.get("status") == "active" and f.get("severity") != "info" and contano(f) and f.get("tool") != SEMPLIFICA
            and rv.get("verdict") != "false_positive")


def righe_in_meno(f: dict) -> int:
    """Le righe che toglie una riscrittura piu' corta (Finding.rewrite saved); 0 per gli altri risultati."""
    riscrittura = f.get("rewrite")
    return int(riscrittura.get("saved") or 0) if isinstance(riscrittura, dict) else 0


def in_vigore(risultati: list[dict], verdetti: dict[str, dict], report: dict | None, dati) -> list[dict]:
    """I risultati di un report con i verdetti di adesso (impronta -> verdetto): un punto da semplificare messo da parte
    da un «falso positivo» che poi e' stato tolto torna attivo subito, senza aspettare un'altra scansione. Solo quelli:
    non sono problemi, e lo stato di prima si rimette sapendo com'era. In un progetto non fidato i verdetti vengono da
    un riferimento Git, non dal file: li' decide la scansione."""
    if ((report or {}).get("project") or {}).get("untrusted") or not any(_senza_piu_verdetto(f, verdetti) for f in risultati):
        return risultati
    tutti = {**_verdetti_del_codice(report, dati), **verdetti}
    return [_rimesso(f) if _senza_piu_verdetto(f, tutti) else f for f in risultati]


def _verdetti_del_codice(report: dict | None, dati) -> dict[str, dict]:
    """I verdetti nella cartella del codice, quando i report stanno in un'altra."""
    from pathlib import Path

    from tcv.review import load_reviews
    codice = str((report or {}).get("root") or "")
    try:
        return load_reviews(Path(codice)) if codice and Path(codice).resolve() != Path(dati).resolve() else {}
    except (OSError, ValueError):
        return {}


def _senza_piu_verdetto(f: dict, verdetti: dict[str, dict]) -> bool:
    if f.get("tool") != SEMPLIFICA or f.get("status") != "suppressed":
        return False
    impronta = str(f.get("fingerprint") or f.get("id"))
    return ((f.get("review") or {}).get("verdict") == "false_positive"
            and (verdetti.get(impronta) or {}).get("verdict") != "false_positive")


def _rimesso(f: dict) -> dict:
    motivo = str((f.get("review") or {}).get("reason") or "")
    resto = [n for n in f.get("notes") or [] if not (motivo and str(n).endswith(motivo))]
    return {**f, "status": "active", "review": None, "notes": resto}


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


_MESI_EN = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def ora_locale(iso, oggi: datetime | None = None) -> str:
    """Una data ISO nell'ora di questo computer: «24/12 11:28», con l'anno se non e' quello di adesso
    («14/03/2025 10:00»); in inglese col nome del mese («Dec 24 11:28», «Mar 14 2025 10:00»)."""
    try:
        d = datetime.fromisoformat(str(iso))
    except (TypeError, ValueError):
        return str(iso or "-")
    if d.tzinfo is not None:
        d = d.astimezone()
    stesso_anno = d.year == (oggi or datetime.now()).year
    if inglese():
        return f"{_MESI_EN[d.month - 1]} {d.day}" + ("" if stesso_anno else f" {d.year}") + d.strftime(" %H:%M")
    return d.strftime("%d/%m %H:%M" if stesso_anno else "%d/%m/%Y %H:%M")


VECCHIO_GIORNI = 30  # un controllo piu' vecchio di cosi' si segnala: le basi delle falle cambiano ogni giorno
NON_CONTATI = ("info", SEMPLIFICABILE, "tests", "examples", "unused", "false_positive")
_NON_CONTATI_PAROLE = {"info": (N_("{n} informativo"), N_("{n} informativi")),
                       SEMPLIFICABILE: (N_("{n} da semplificare"), N_("{n} da semplificare")),
                       "tests": (N_("{n} nei collaudi"), N_("{n} nei collaudi")),
                       "examples": (N_("{n} negli esempi"), N_("{n} negli esempi")),
                       "unused": (N_("{n} nel codice mai usato"), N_("{n} nel codice mai usato")),
                       "false_positive": (N_("{n} falso allarme"), N_("{n} falsi allarmi"))}


def perche_non_conta(f: dict, verdetto: dict | None = None) -> str | None:
    """Perche' un risultato attivo resta fuori dai quattro numeri (una chiave di NON_CONTATI), None se conta.
    Un motivo solo per risultato, in quest'ordine: falso allarme, da semplificare, collaudi, esempi, codice mai usato,
    informativo."""
    from tcv.esporta import contano
    if f.get("status") != "active":
        return None
    rv = verdetto if verdetto is not None else (f.get("review") or {})
    if rv.get("verdict") == "false_positive":
        return "false_positive"
    if f.get("tool") == SEMPLIFICA:
        return SEMPLIFICABILE
    if not contano(f):
        return "tests" if f.get("in_test") else "examples" if f.get("esempio") else "unused"
    return "info" if f.get("severity") == "info" else None


def dividi(fonte) -> tuple[list[dict], dict]:
    """(i risultati che contano nei quattro numeri, quanti degli altri attivi per motivo con il totale)."""
    contati, nc = [], {"total": 0, **{k: 0 for k in NON_CONTATI}}
    for f in fonte.findings:
        v = fonte.verdetto(f)
        if conta(f, v):
            contati.append(f)
        elif (motivo := perche_non_conta(f, v)) is not None:
            nc[motivo] += 1
            nc["total"] += 1
    return contati, nc


def da_semplificare(fonte) -> dict:
    """Il gruppo `simplify` di summary.read: quanti punti si possono accorciare e quante righe si tolgono in tutto,
    senza quelli messi da parte (anche con un verdetto salvato dopo la scansione)."""
    punti = [f for f in fonte.findings if perche_non_conta(f, fonte.verdetto(f)) == SEMPLIFICABILE]
    return {"key": SEMPLIFICABILE, "label": tr(ETICHETTE[SEMPLIFICABILE]), "hint": tr(AIUTI[SEMPLIFICABILE]),
            "count": len(punti), "lines": sum(righe_in_meno(f) for f in punti)}


def frase_non_contati(nc: dict) -> str:
    """«81 informativi, 11 nel codice mai usato»: i motivi con almeno un risultato, nell'ordine di NON_CONTATI."""
    return ", ".join(tr_n(*_NON_CONTATI_PAROLE[k], n=nc[k]) for k in NON_CONTATI if nc.get(k))


def _copertura(r: dict) -> dict:
    """Cosa il controllo non ha guardato: strumenti mancanti, non riusciti, spenti nel .tcv.toml del progetto e le
    altre lacune del report (file non letti, strumenti chiesti e non partiti)."""
    from tcv.lingua import tr_in
    spento = {"disattivato in .tcv.toml", tr_in("en", "disattivato in .tcv.toml")}
    strumenti = [t for t in r.get("tools") or [] if isinstance(t, dict)]
    per_stato = lambda s: sorted(str(t.get("name")) for t in strumenti if t.get("state") == s)
    mancanti, falliti = per_stato("missing"), per_stato("failed")
    spenti = sorted(str(t.get("name")) for t in strumenti if t.get("state") == "skipped"
                    and str(t.get("detail") or "") in spento)
    altre = [g for g in r.get("coverage_gaps") or [] if isinstance(g, str)
             and not any(g.startswith(f"{n}:") for n in mancanti + falliti)]
    return {"complete": not (mancanti or falliti or spenti or altre), "missing": mancanti, "failed": falliti,
            "disabled": spenti, "gaps": len(altre)}


def _eta(r: dict) -> int | None:
    """Quanti giorni ha il controllo (None se la data non si legge)."""
    from datetime import timezone
    try:
        d = datetime.fromisoformat(str(r.get("started")))
    except (TypeError, ValueError):
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return max(0, (datetime.now(timezone.utc) - d).days)


def versione_vecchia(versione) -> bool:
    """Fatto con una versione di TCV di una serie precedente (1.0.x quando c'e' la 1.1): i numeri di oggi possono
    essere diversi."""
    from tcv import __version__
    serie = lambda v: tuple(int(x) for x in re.findall(r"\d+", str(v))[:2])
    vecchia, adesso = serie(versione), serie(__version__)
    return len(vecchia) == 2 and len(adesso) == 2 and vecchia < adesso


def _avvisi(r: dict, nc: dict, copertura: dict, eta: int | None) -> list[str]:
    """Le frasi da leggere sotto il riassunto: controllo vecchio o fatto con una versione vecchia, controllo
    incompleto, risultati che non entrano nei numeri."""
    out = []
    for w in r.get("warnings") or []:  # questo controllo ha messo da parte un report.json rovinato
        if messo := re.search(r"report\.rotto-[0-9-]+\.json", str(w)):
            out.append(tr("Il report di prima era rovinato: è stato messo da parte come {nome} (non cancellato) e "
                          "il controllo è stato rifatto da capo, senza confronto con la volta prima.",
                          nome=messo.group(0)))
            break
    if eta is not None and eta > VECCHIO_GIORNI:
        out.append(tr("Il controllo ha {n} giorni: rifallo con CONTROLLA per avere numeri di oggi.", n=eta))
    if versione_vecchia(r.get("version")):
        out.append(tr("Fatto con TCV {versione}, una versione vecchia: rifallo con CONTROLLA, i numeri di oggi "
                      "possono essere diversi.", versione=r.get("version")))
    out += _avvisi_copertura(r.get("scores") or {}, copertura)
    # quelli da semplificare hanno gia' la loro riga (`simplify`): qui sarebbero detti due volte
    altri = {**nc, "total": nc["total"] - nc.get(SEMPLIFICABILE, 0), SEMPLIFICABILE: 0}
    if altri["total"]:
        out.append(tr("Altri {n} risultati non entrano nei numeri ({perche}).",
                      n=altri["total"], perche=frase_non_contati(altri)) if altri["total"] > 1 else
                   tr("Un altro risultato non entra nei numeri ({perche}).",
                      perche=frase_non_contati(altri)))
    return out


def _avvisi_copertura(punteggi: dict, copertura: dict) -> list[str]:
    """Cosa il controllo non ha guardato. Prima i motori di sicurezza, con i linguaggi rimasti senza (e' il perche'
    della parola «parziale» accanto al voto), poi gli altri strumenti; a parte i linguaggi che TCV non sa guardare."""
    motori = voto.motori_mancanti(punteggi, copertura)
    nominati = {nome for _, nomi, _ in motori for nome in nomi}
    parti = [voto.frase_motore(*m) for m in motori]
    gia = any(come == "not_installed" for come, _, _ in motori)
    for chiave, frase in (("missing", N_("mancano anche {elenco}") if gia else N_("mancano {elenco}")),
                          ("failed", N_("non sono riusciti {elenco}")),
                          ("disabled", N_("sono spenti nelle impostazioni del progetto {elenco}"))):
        if altri := [n for n in copertura[chiave] if n not in nominati]:
            parti.append(tr(frase, elenco=_elenco(altri)))
    if copertura["gaps"]:
        parti.append(tr("altre {n} cose non controllate (sono nel report)", n=copertura["gaps"]))
    out = [tr("Controllo incompleto: {parti}.", parti="; ".join(parti))] if parti else []
    return out + voto.senza_motore(punteggi)


def _elenco(nomi: list[str], massimo: int = 4) -> str:
    return ", ".join(nomi[:massimo]) + (f" (+{len(nomi) - massimo})" if len(nomi) > massimo else "")


def riassunto(fonte) -> dict:
    """Il riassunto di un progetto (una tcv.prompt.Fonte: report e verdetti in vigore)."""
    from tcv import esporta, progetti
    file = esporta.file_del_report(fonte.dati)
    base = {"project": fonte.nome, "id": (fonte.progetto or {}).get("id"), "path": str(fonte.codice),
            "data": str(fonte.dati), "report_pdf": file.get("pdf"), "report_txt": file.get("txt"),
            "report_folder": str(fonte.dati / "tcv-report"), SEMPLIFICABILE: da_semplificare(fonte)}
    r = fonte.report
    if r is None:
        illeggibile = bool(getattr(fonte, "illeggibile", False))
        vuoto = {"checked": None, "score": None, "security_state": None, "not_checked": [], "quality": None, "all_active": 0, "active": 0, "serious": 0,
                 "buckets": [_secchio_vuoto(k) for k in SECCHI], "top": [], "fixable": 0,
                 "not_counted": {"total": 0, **{k: 0 for k in NON_CONTATI}}, "coverage": None, "age_days": None,
                 "tcv_version": None, "notes": []}
        if illeggibile:
            return {**base, **vuoto, "state": "unreadable",
                    "verdict": tr("Report illeggibile: premi CONTROLLA per rifarlo"),
                    "detail": tr("Il file report.json dell'ultimo controllo è rovinato. Il prossimo controllo lo "
                                 "mette da parte (non lo cancella) e ne scrive uno nuovo.")}
        return {**base, **vuoto, "state": "never", "verdict": tr("Mai controllato: premi CONTROLLA"),
                "detail": tr("TCV non ha ancora guardato questo progetto.")}
    contati, nc = dividi(fonte)
    conti = {k: [0, 0] for k in SECCHI}
    for f in contati:
        c = conti[secchio(f)]
        c[0] += 1
        c[1] += f.get("severity") in GRAVI
    gravi = sum(c[1] for c in conti.values())
    s = r.get("scores") or {}
    stato, frase = _verdetto(gravi, len(contati), s)
    copertura, eta = _copertura(r), _eta(r)
    return {**base, "checked": r.get("started"), "score": voto.valore(s), "security_state": voto.stato(s),
            "not_checked": voto.campi(s)[2], "quality": s.get("quality"),
            "state": stato, "verdict": frase, "detail": _dettaglio(r, s, file, gravi),
            "active": len(contati), "serious": gravi,
            "buckets": [{**_secchio_vuoto(k), "count": conti[k][0], "serious": conti[k][1]} for k in SECCHI],
            "top": _peggiori(contati), "all_active": sum(1 for f in fonte.findings if f.get("status") == "active"),
            "fixable": sum(1 for f in contati if progetti._correggibile(f)), "not_counted": nc,
            "coverage": copertura, "age_days": eta, "tcv_version": r.get("version"),
            "notes": _avvisi(r, nc, copertura, eta)}


def _verdetto(gravi: int, da_guardare: int, s: dict) -> tuple[str, str]:
    """Lo stato e la frase grande. «Tutto a posto» solo se il voto di sicurezza vale per tutto il codice ed e' verde e
    quello del codice non e' rosso: altrimenti la frase contraddirebbe il numero scritto accanto. Nei report di prima
    lo stato del voto non c'e': contano solo i numeri."""
    if gravi:
        return "fix", (tr("Da sistemare: 1 problema grave") if gravi == 1
                       else tr("Da sistemare: {n} problemi gravi", n=gravi))
    if voto.non_valutabile(s):
        return "look", tr("Non valutabile: {perche}", perche=voto.motivo(s))
    sicurezza, codice = voto.valore(s), s.get("quality")
    buono = (sicurezza is None or sicurezza >= voto.VERDE) and (codice is None or codice >= voto.ROSSO)
    if buono and not voto.parziale(s):
        return "ok", tr("Tutto a posto: nessun problema grave")
    if da_guardare:
        return "look", tr("Nessun problema grave, ma {n} da guardare", n=da_guardare)
    if voto.parziale(s):
        return "look", tr("Nessun problema trovato, ma non tutto il codice è stato controllato")
    return "look", tr("Niente più da guardare: premi CONTROLLA per aggiornare i voti")  # messi tutti da parte dopo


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


def _dettaglio(r: dict, s: dict, file: dict, gravi: int) -> str:
    parti = []
    if voto.valore(s) is not None or (voto.non_valutabile(s) and gravi):  # senza gravi lo dice gia' la frase grande
        parti.append(tr("voto sicurezza {voto}", voto=voto.in_cento(s)))
    if s.get("quality") is not None:
        parti.append(tr("voto codice {n}/100", n=s["quality"]))
    parti.append(tr("controllato il {quando}", quando=ora_locale(r.get("started"))))
    if file.get("pdf") and file.get("txt"):
        parti.append(tr("report PDF e TXT salvati"))
    elif file.get("pdf") or file.get("txt"):
        parti.append(tr("report salvato"))
    return " · ".join(parti)


def frase_da_semplificare(punti: int, righe: int) -> str:
    """«Si puo' semplificare: 12 punti, 85 righe in meno»."""
    return tr("Si puo' semplificare: {punti}, {righe}", punti=tr_n(N_("{n} punto"), N_("{n} punti"), n=punti),
              righe=tr_n(N_("{n} riga in meno"), N_("{n} righe in meno"), n=righe))


def testo(d: dict) -> str:
    """Il riassunto da leggere nel terminale."""
    righe = [f"{d['project']}: {d['verdict']}", d["detail"]]
    if d["state"] in ("never", "unreadable"):
        return "\n".join(righe)
    parti = []
    for b in d["buckets"]:
        parti.append(f"{b['label']} {b['count']}" + (" " + tr("({n} gravi)", n=b["serious"]) if b["serious"] else ""))
    righe.append(" · ".join(parti))
    righe += d.get("notes") or []
    if (punti := d.get(SEMPLIFICABILE) or {"count": 0})["count"]:
        righe.append(frase_da_semplificare(punti["count"], punti["lines"]) + ": tcv findings.list bucket=simplify")
    for i, x in enumerate(d["top"], 1):
        altri = " " + tr("(e altri {n} posti)", n=x["places"] - 1) if x.get("places", 1) > 2 else (
            " " + tr("(e un altro posto)") if x.get("places", 1) == 2 else "")
        righe.append(f"{i}. [{x['severity']}] {x['title']} — {x['where']}{altri} (id {x['id'][:8]})")
    if d["fixable"]:
        righe.append(tr("TCV ne sistema {n} da solo: tcv fixes.list", n=d["fixable"]))
    return "\n".join(righe)
