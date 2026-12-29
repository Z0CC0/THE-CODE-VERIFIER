"""Il report in testo semplice e in PDF (`tcv-report/report.txt`, `tcv-report/report.pdf`) e il riepilogo di tutti
i progetti (`riepilogo.txt`, `riepilogo.pdf` nella cartella dei progetti di TCV).

Tutto in un file da leggere, stampare o mandare: intestazione, punteggi e conteggi, cosa fare per primo, strumenti
eseguiti, mancanti e falliti, poi OGNI risultato attivo per gravita' (regola, file:riga, messaggio, CWE, percorso dei
dati, verdetto, come si corregge) e i soppressi in breve.

Il contenuto si costruisce una volta come elenco di blocchi (`documento`) e si scrive in due forme: testo (`testo`) e
PDF (`pdf_da_blocchi`, con tcv.pdf). I segreti seguono le regole degli altri report: i messaggi e i passi del
percorso dei dati passano da `secrets.maschera`, il codice attorno non entra.
"""

from __future__ import annotations

import json
import re
import textwrap
from datetime import datetime, timezone
from pathlib import Path

from tcv import __version__
from tcv.lingua import N_, inglese, messaggio_di, note_di, percorso_di, tr, tr_n
from tcv.models import SEMPLIFICA
from tcv.voto import avviso, in_cento, valore

GRAVITA = ("critical", "high", "medium", "low", "info")
DOCUMENTI = ("txt", "pdf")
NOMI = {"txt": "report.txt", "pdf": "report.pdf"}
RIEPILOGO = {"txt": "riepilogo.txt", "pdf": "riepilogo.pdf"}
LARGO = 100                       # colonne del testo
PRIMI = 10                        # «cosa fare per primo»
MAX_RISOLTI = 500
_COLORI = {"critical": "#7f1d1d", "high": "#b91c1c", "medium": "#b45309", "low": "#4b5563", "info": "#6b7280"}
_SEMPRE = {"secret", "dependency", "supply-chain"}  # contano anche nei collaudi (come in scoring)
_NOVITA = {"new": N_("nuovo"), "tornato": N_("tornato")}
_FIDUCIA = {"alta": N_("alta"), "media": N_("media"), "bassa": N_("bassa")}
_NOTE_DELLA_REVISIONE = ("Revisione (", "Correzione proposta:", "Gravita' impostata in revisione")


def con_documenti(formati: list[str]) -> list[str]:
    """Con `json` (una scansione che scrive il suo report) anche `txt` e `pdf`: il report completo in un file
    da leggere esce sempre, non solo nella finestra."""
    formati = list(formati)
    if "json" in formati:
        formati += [f for f in DOCUMENTI if f not in formati]
    return formati


# ------------------------------------------------------------------ piccoli pezzi
def quando(iso) -> str:
    """Una data ISO da leggere: `2026-12-21 09:00 UTC`."""
    if not iso:
        return "-"
    try:
        d = datetime.fromisoformat(str(iso))
    except ValueError:
        return str(iso)
    if d.tzinfo is not None and d.utcoffset() is not None and d.utcoffset().total_seconds() == 0:
        return d.strftime("%Y-%m-%d %H:%M") + " UTC"
    return d.strftime("%Y-%m-%d %H:%M")


def pulito(testo, massimo: int | None = None) -> str:
    """Un testo su una riga, con i segreti coperti come negli altri report."""
    from tcv.tools.secrets import maschera
    t = maschera(" ".join(str(testo or "").split()))
    if massimo and len(t) > massimo:
        t = t[:massimo - 1].rstrip() + "…"
    return t


def dove(f: dict) -> str:
    return (f.get("path") or "-") + (f":{f['line']}" if f.get("line") else "")


def verdetto(f: dict, verdetti: dict | None = None) -> dict:
    """Il verdetto in vigore: quello salvato adesso (se dato) o quello entrato nel report."""
    if verdetti and f.get("fingerprint") in verdetti:
        return verdetti[f["fingerprint"]] or {}
    return f.get("review") or {}


def conta(findings: list[dict]) -> dict[str, int]:
    out = {g: 0 for g in GRAVITA}
    for f in findings:
        if f.get("severity") in out:
            out[f["severity"]] += 1
    return out


def riga_conteggi(conti: dict[str, int]) -> str:
    return " · ".join(f"{g} {conti.get(g, 0)}" for g in GRAVITA)


def contano(f: dict) -> bool:
    """Conta nel punteggio (non nei collaudi, negli esempi o nel codice morto, salvo segreti e dipendenze)."""
    fuori = f.get("in_test") or f.get("esempio") or f.get("codice_morto")
    return not fuori or f.get("category") in _SEMPRE


def rgb(esadecimale: str) -> tuple[float, float, float]:
    h = esadecimale.lstrip("#")
    return tuple(int(h[i:i + 2], 16) / 255 for i in (0, 2, 4))  # type: ignore[return-value]


def correzione(f: dict, pagina: dict | None = None) -> str:
    """Come si corregge: la pagina della regola, o l'aggiornamento della libreria."""
    if pagina is None:
        from tcv import pagine
        pagina = pagine.trova(f.get("tool"), f.get("rule_id"))
    parti = []
    if f.get("package") and f.get("fixed_in"):
        parti.append(tr("aggiornare {pacchetto} almeno alla {versione}.", pacchetto=f["package"],
                        versione=f["fixed_in"]))
    if pagina and pagina.get("correggi") and pagina.get("nome") != "*":
        parti.append(" ".join(str(pagina["correggi"]).split()))
    return " ".join(parti)


def nome_lingua() -> str:
    return "English" if inglese() else "italiano"


# ------------------------------------------------------------------ il documento di un report
def documento(result) -> list[tuple]:
    """I blocchi del report di una scansione (ScanResult), nella lingua in uso."""
    d = result.to_dict()
    findings = d.get("findings") or []
    attivi = [f for f in findings if f.get("status") == "active" and f.get("tool") != SEMPLIFICA]
    soppressi = [f for f in findings if f.get("status") != "active"]
    nome = Path(str(d.get("root") or result.root)).name or str(result.root)
    blocchi: list[tuple] = [("titolo", tr("THE CODE VERIFIER - report di {progetto}", progetto=nome))]
    blocchi += _intestazione(result, d, nome)
    blocchi += _punteggio(result, d, attivi, soppressi)
    blocchi += _avvisi(result, d)
    blocchi += _primi(result, attivi)
    blocchi += _strumenti(d)
    blocchi += _attivi(attivi)
    blocchi += _da_semplificare(result)
    blocchi += _soppressi(soppressi)
    blocchi += _risolti(d)
    limiti = [tr(str(x)) for x in d.get("limits") or []]  # frasi fisse: nella lingua in uso
    if limiti:
        blocchi += [("sezione", tr("Limiti"))] + [("voce", x) for x in limiti]
    return blocchi


def _intestazione(result, d: dict, nome: str) -> list[tuple]:
    progetto = d.get("project") or {}
    linguaggi = ", ".join(f"{k} ({v})" for k, v in sorted((progetto.get("languages") or {}).items(),
                                                           key=lambda kv: -kv[1])) or "-"
    coppie = [(tr("Progetto"), nome), (tr("Cartella"), str(d.get("root") or result.root)),
              (tr("Data della scansione"), quando(d.get("started"))),
              (tr("Versione di THE CODE VERIFIER"), str(d.get("version") or "-")),
              (tr("Lingua del report"), nome_lingua()), (tr("Sistema"), str(d.get("platform") or "-")),
              (tr("File analizzati"), str(progetto.get("files", "-"))), (tr("Linguaggi"), linguaggi)]
    if d.get("changed"):
        base = d["changed"].get("base")
        coppie.append((tr("Scansione parziale"),
                       tr("solo i file nell'area di stage ({n})", n=d["changed"].get("files"))
                       if base == "stage" else
                       tr("solo i file cambiati rispetto a {base} ({n})", base=base, n=d["changed"].get("files"))))
    if progetto.get("untrusted"):
        coppie.append((tr("Progetto non fidato"), tr("saltati gli strumenti che eseguono codice del progetto")))
    return [("coppie", coppie)]


def _punteggio(result, d: dict, attivi: list[dict], soppressi: list[dict]) -> list[tuple]:
    s = d.get("scores") or {}
    per_categoria: dict[str, int] = {}
    for f in attivi:
        per_categoria[f.get("category") or "-"] = per_categoria.get(f.get("category") or "-", 0) + 1
    da_rivedere = sum(1 for f in attivi if not (f.get("review") or {}).get("verdict"))
    blocchi: list[tuple] = [
        ("sezione", tr("Punteggio e conteggi")),
        ("forte", tr("Sicurezza: {s}    Probabili difetti: {q}/100", s=in_cento(s), q=s.get("quality", "-"))),
        *([("testo", avviso(s))] if avviso(s) else []),
        ("coppie", [(tr("Risultati attivi"), str(len(attivi))),
                    (tr("Per gravita'"), riga_conteggi(conta(attivi))),
                    (tr("Per categoria"), " · ".join(f"{k} {v}" for k, v in
                                                       sorted(per_categoria.items(), key=lambda kv: -kv[1])) or "-"),
                    (tr("Da rivedere (senza verdetto)"), str(da_rivedere)),
                    (tr("Soppressi con motivo"), str(len(soppressi))),
                    (tr("Nei collaudi, negli esempi o nel codice morto (non contano)"),
                     str(getattr(result.scores, "in_tests", 0)))]),
    ]
    b = d.get("baseline")
    if b:
        blocchi.append(("testo", tr("Rispetto alla scansione precedente: {nuovi} nuovi, {tornati} tornati, "
                                    "{gia} gia' presenti, {risolti} risolti.",
                                    nuovi=b.get("new", 0), tornati=b.get("returned", 0), gia=b.get("existing", 0),
                                    risolti=len(b.get("resolved_findings") or []))))
    if s.get("formula"):  # ricalcolata: quella salvata e' nella lingua della scansione
        from tcv.scoring import formula
        blocchi.append(("nota", tr("Come si calcola il punteggio: {formula}", formula=formula())))
    return blocchi


def _scadenze(result) -> list[str]:
    """Soppressioni e verdetti che scadono presto (tcv.scadenze)."""
    try:
        from tcv import scadenze
        return [scadenze.frase(v) for v in scadenze.ordina(list(getattr(result, "in_scadenza", None) or []))]
    except Exception:  # un formato vecchio delle scadenze non ferma il report
        return []


def _avvisi(result, d: dict) -> list[tuple]:
    # scritti nella lingua della scansione: tr() traduce quelli che sono frasi fisse del catalogo
    voci = [tr(str(g)) for g in d.get("coverage_gaps") or []]
    voci += [tr(str(w)) for w in d.get("warnings") or []]
    sla = d.get("sla") or {}
    if sla.get("fuori") or sla.get("entro_7_giorni"):
        voci.append(tr("Scadenze per gravita' (SLA): {fuori} problemi di sicurezza oltre la scadenza, {sette} "
                       "scadono entro 7 giorni.", fuori=sla.get("fuori", 0), sette=sla.get("entro_7_giorni", 0)))
    voci += _scadenze(result)
    if not voci:
        return []
    return [("sezione", tr("Avvisi e copertura incompleta"))] + [("voce", v) for v in voci]


def _primi(result, attivi: list[dict]) -> list[tuple]:
    blocchi: list[tuple] = [("sezione", tr("Cosa fare per primo"))]
    primi = [f for f in attivi if contano(f)][:PRIMI]
    if not primi:
        return blocchi + [("testo", tr("Nessun problema attivo che conta nel punteggio."))]
    blocchi.append(("testo", tr("I {n} problemi piu' urgenti (in ordine di priorita'):", n=len(primi))))
    for f in primi:
        blocchi.append(("voce", f"[{f.get('severity')}] {dove(f)}  {f.get('tool')}/{f.get('rule_id')} - "
                                f"{pulito(messaggio_di(f), 160)}  (id {str(f.get('fingerprint') or '')[:8]})"))
    gruppi = _gruppi_dipendenze(result)
    if gruppi:
        blocchi.append(("testo", tr("Dipendenze: un aggiornamento per pacchetto chiude piu' avvisi insieme:")))
        blocchi += [("voce", g) for g in gruppi]
    blocchi.append(("nota", tr("Prossimi passi: «tcv risultati.spiega risultato=<id>» spiega un risultato a parole "
                               "semplici; «tcv prompt.build activity=fix» prepara il testo da dare a Claude Code per "
                               "correggere i problemi gravi; «tcv prompt.list» elenca le altre attivita'.")))
    return blocchi


def frase_gruppo(g: dict) -> str:
    """Un pacchetto con piu' avvisi: quanti, la versione che li chiude, se cambia la versione principale."""
    from tcv.correzioni_dipendenze import ramo
    n, obiettivo, senza = g["avvisi"], g.get("obiettivo"), g.get("senza_correzione") or 0
    testa = f"{g['pacchetto']} {g['versione']} ({g.get('percorso') or '-'})"
    if obiettivo and not senza:
        frase = tr("{testa}: {n} avvisi, aggiornare a {obiettivo} li chiude tutti", testa=testa, n=n,
                   obiettivo=obiettivo)
    elif obiettivo:
        frase = tr("{testa}: {n} avvisi, aggiornare a {obiettivo} ne chiude {chiusi} ({senza} senza versione "
                   "corretta)", testa=testa, n=n, obiettivo=obiettivo, chiusi=n - senza, senza=senza)
    else:
        frase = tr("{testa}: {n} avvisi, nessuna versione corretta pubblicata", testa=testa, n=n)
    if obiettivo and ramo(obiettivo) != ramo(g["versione"]):
        frase += " " + tr("(cambia la versione principale: da provare)")
    return frase


def _gruppi_dipendenze(result) -> list[str]:
    try:
        from tcv.correzioni_dipendenze import gruppi
        return [frase_gruppo(g) for g in gruppi(result.findings) if g["avvisi"] > 1]
    except Exception:  # un avviso con una versione strana non ferma il report
        return []


def _strumenti(d: dict) -> list[tuple]:
    per_stato: dict[str, list[dict]] = {}
    for t in d.get("tools") or []:
        per_stato.setdefault(str(t.get("state")), []).append(t)
    blocchi: list[tuple] = [("sezione", tr("Strumenti"))]
    ok = per_stato.get("ok", [])
    blocchi.append(("testo", tr("Eseguiti ({n}):", n=len(ok)) + " " + (", ".join(
        f"{t.get('name')} ({t.get('findings', 0)}" + (f"; {t['version']}" if t.get("version") else "") + ")"
        for t in ok) or "-")))
    for stato, titolo in (("failed", N_("Falliti ({n}):")), ("missing", N_("Non installati ({n}):"))):
        voci = per_stato.get(stato, [])
        if voci:
            blocchi.append(("testo", tr(titolo, n=len(voci))))
            blocchi += [("voce", f"{t.get('name')}" + (f": {pulito(t.get('detail'), 220)}" if t.get("detail") else ""))
                        for t in voci]
    saltati = per_stato.get("skipped", [])
    if saltati:
        blocchi.append(("nota", tr("Saltati perche' non servono a questo progetto o spenti ({n}): {nomi}",
                                   n=len(saltati), nomi=", ".join(str(t.get("name")) for t in saltati))))
    return blocchi


def righe_risultato(f: dict, verdetti: dict | None = None, passi: bool = True) -> list[str]:
    """Le righe di dettaglio di un risultato (senza la testa), nella lingua in uso."""
    rv = verdetto(f, verdetti)
    righe = [pulito(messaggio_di(f)), " · ".join(_meta(f))]
    righe += _libreria(f)
    if f.get("also_reported_by"):
        righe.append(tr("Lo segnalano anche: {strumenti}", strumenti=", ".join(f["also_reported_by"])))
    if passi and f.get("category") != "secret":
        righe += _percorso(percorso_di(f))
    righe += _righe_verdetto(rv)
    come = correzione(f)
    if come:
        righe.append(tr("Come si corregge: {come}", come=come))
    # le note della revisione si riconoscono dal testo italiano; si mostrano nella lingua in uso
    note = [m for n, m in zip(note_di(f, "it"), note_di(f))
            if not (rv.get("verdict") and str(n).startswith(_NOTE_DELLA_REVISIONE))]
    return righe + [tr("Nota: {nota}", nota=pulito(n, 400)) for n in note]


def _meta(f: dict) -> list[str]:
    """Categoria, CWE, fiducia, novita', gravita' di prima, collaudi, prima vista, scadenza e id."""
    voci = [
        (True, str(f.get("category") or "-")),
        (f.get("cwe"), lambda: ", ".join(str(c) for c in f["cwe"])),
        (f.get("fiducia"), lambda: tr("fiducia {fiducia}", fiducia=tr(_FIDUCIA.get(f["fiducia"], f["fiducia"])))),
        (f.get("baseline") in _NOVITA, lambda: tr(_NOVITA[f["baseline"]])),
        (f.get("original_severity"), lambda: tr("era {gravita}", gravita=f["original_severity"])),
        (f.get("in_test") or f.get("esempio") or f.get("codice_morto"),
         lambda: tr("nei collaudi, negli esempi o nel codice morto")),
        (f.get("prima_vista"), lambda: tr("vista la prima volta il {giorno}", giorno=f["prima_vista"])),
        (f.get("scade_sla") and f.get("status") == "active",
         lambda: tr("da correggere entro il {giorno}", giorno=f["scade_sla"])),
    ]
    return [v() if callable(v) else v for c, v in voci if c] + [f"id {f.get('fingerprint') or '-'}"]


def _libreria(f: dict) -> list[str]:
    """La libreria di un avviso sulle dipendenze: versione corretta, CVE, KEV, EPSS, CVSS."""
    if not f.get("package"):
        return []
    lib = f"{f['package']} {f.get('version') or ''}".rstrip()
    righe = [tr("Libreria: {libreria}, corretta in {versione}", libreria=lib, versione=f["fixed_in"])
             if f.get("fixed_in") else tr("Libreria: {libreria}, senza una versione corretta nota", libreria=lib)]
    extra = [", ".join(str(a) for a in (f.get("aliases") or [])[:6])]
    if f.get("kev"):
        extra.append(tr("gia' sfruttata (CISA KEV dal {giorno})", giorno=f["kev"]))
    if f.get("epss") is not None:
        extra.append(tr("probabilita' di attacco nei 30 giorni (EPSS) {valore}", valore=f"{float(f['epss']) * 100:.1f}%"))
    extra.append(str(f.get("cvss") or ""))
    extra = [x for x in extra if x]
    return righe + ([" · ".join(extra)] if extra else [])


def _percorso(trace: list) -> list[str]:
    """Il percorso dei dati, un passo per riga."""
    passi = [p for p in trace if isinstance(p, (list, tuple)) and len(p) >= 2]
    if not passi:
        return []
    righe = [tr("Percorso dei dati:")]
    for i, passo in enumerate(passi, 1):
        testo = pulito(passo[2], 120) if len(passo) > 2 else ""
        righe.append(f"  {i}. {passo[0]}:{passo[1]}" + (f"  {testo}" if testo else ""))
    return righe


def _righe_verdetto(rv: dict) -> list[str]:
    if not rv.get("verdict"):
        return []
    righe = [tr("Verdetto: {verdetto}", verdetto=rv["verdict"])
             + (f" - {pulito(rv.get('reason'), 400)}" if rv.get("reason") else "")
             + (f" ({rv['reviewer']})" if rv.get("reviewer") else "")]
    if rv.get("fix"):
        righe.append(tr("Correzione proposta nella revisione: {correzione}", correzione=pulito(rv["fix"], 400)))
    return righe


def _attivi(attivi: list[dict]) -> list[tuple]:
    blocchi: list[tuple] = [("sezione", tr("Risultati attivi ({n})", n=len(attivi)))]
    if not attivi:
        return blocchi + [("testo", tr("Nessun risultato attivo."))]
    per = {g: [f for f in attivi if f.get("severity") == g] for g in GRAVITA}
    for g in GRAVITA:
        if not per[g]:
            continue
        blocchi.append(("gravita", g, f"{g.upper()} ({len(per[g])})"))
        for f in per[g]:
            blocchi.append(("risultato", g, f"{f.get('tool')}/{f.get('rule_id')}  {dove(f)}", righe_risultato(f)))
    return blocchi


PRIMI_DA_SEMPLIFICARE = 10


def semplificazione(f: dict) -> str:
    """Un punto da semplificare su una riga: dove, da quante a quante righe, che cosa, e se c'e' da controllare."""
    r = f.get("rewrite") or {}
    saved = int(r.get("saved") or 0)
    if len(r.get("places") or []) > 1:
        misura = tr("{n} righe in meno in {posti} posti", n=saved, posti=len(r["places"]))
    else:
        prima = int(r.get("end") or 0) - int(r.get("start") or 0) + 1
        misura = tr("righe: da {prima} a {dopo}", prima=prima, dopo=max(0, prima - saved))
    livello = {"safe": tr("stesso risultato"), "check": tr("da controllare"),
               "idea": tr("da valutare")}.get(str(r.get("level")), "")
    return f"{dove(f)} ({misura}; {livello}) {pulito(messaggio_di(f), 200)}"


def frase_semplificazioni(punti: list) -> str:
    """Quanti punti e quante righe in meno, con l'avviso che non sono errori."""
    from tcv.engine import righe_in_meno
    return tr("{punti} dove il codice si puo' scrivere piu' corto: in tutto {righe}. Non sono errori e non cambiano il "
              "voto.", punti=tr_n(N_("{n} punto"), N_("{n} punti"), n=len(punti)),
              righe=tr_n(N_("{n} riga in meno"), N_("{n} righe in meno"), n=sum(righe_in_meno(f) for f in punti)))


def _da_semplificare(result) -> list[tuple]:
    punti = result.semplificazioni
    if not punti:
        return []
    blocchi: list[tuple] = [("sezione", tr("Si puo' semplificare ({n})", n=len(punti))),
                            ("testo", frase_semplificazioni(punti))]
    blocchi += [("voce", semplificazione(f.to_dict())) for f in punti[:PRIMI_DA_SEMPLIFICARE]]
    if len(punti) > PRIMI_DA_SEMPLIFICARE:
        blocchi.append(("nota", tr("... e altri {n}: «tcv findings.list bucket=simplify» li elenca tutti.",
                                   n=len(punti) - PRIMI_DA_SEMPLIFICARE)))
    return blocchi


def _motivo_soppressione(f: dict) -> str:
    for n in note_di(f):  # nella lingua in uso quando la nota porta tutte e due le lingue
        for prima in ("Soppresso: ", "Suppressed: "):
            if str(n).startswith(prima):
                return str(n)[len(prima):]
    return ""


def _soppressi(soppressi: list[dict]) -> list[tuple]:
    if not soppressi:
        return []
    blocchi: list[tuple] = [("sezione", tr("Soppressi con motivo ({n})", n=len(soppressi))),
                            ("nota", tr("Non contano nel punteggio; il motivo resta qui."))]
    for f in soppressi:
        motivo = _motivo_soppressione(f)
        blocchi.append(("voce", f"[{f.get('severity')}] {f.get('tool')}/{f.get('rule_id')}  {dove(f)}"
                                + (f" - {pulito(motivo, 200)}" if motivo else "")))
    return blocchi


def _risolti(d: dict) -> list[tuple]:
    risolti = list((d.get("baseline") or {}).get("resolved_findings") or [])
    if not risolti:
        return []
    blocchi: list[tuple] = [("sezione", tr("Risolti rispetto alla scansione precedente ({n})", n=len(risolti)))]
    for r in risolti[:MAX_RISOLTI]:
        blocchi.append(("voce", f"[{r.get('severity')}] {r.get('tool')}/{r.get('rule_id')}  {dove(r)}"))
    if len(risolti) > MAX_RISOLTI:
        blocchi.append(("nota", tr("... e altri {n} (sono in report.json)", n=len(risolti) - MAX_RISOLTI)))
    return blocchi


# ------------------------------------------------------------------ forme: testo e PDF
def _a_capo(testo: str, rientro: int, rientro_dopo: int | None = None) -> list[str]:
    rientro_dopo = rientro if rientro_dopo is None else rientro_dopo
    out = []
    for parte in str(testo).split("\n"):
        out += textwrap.wrap(parte, LARGO, initial_indent=" " * rientro, subsequent_indent=" " * rientro_dopo,
                             break_long_words=True, break_on_hyphens=False) or [""]
    return out


def testo(blocchi: list[tuple]) -> str:
    """I blocchi come testo semplice (UTF-8), righe entro 100 colonne."""
    righe: list[str] = []
    prima = None
    for b in blocchi:
        tipo = b[0]
        if prima == "voce" and tipo != "voce":
            righe.append("")
        prima = tipo
        if tipo == "titolo":
            righe += [b[1], "=" * min(LARGO, len(b[1])), ""]
        elif tipo == "sezione":
            righe += ["", b[1].upper(), "-" * min(LARGO, len(b[1])), ""]
        elif tipo == "gravita":
            righe += ["", f"== {b[2]} ==", ""]
        elif tipo == "coppie":
            larghezza = min(30, max((len(k) for k, _ in b[1]), default=0))
            for k, v in b[1]:
                righe += _a_capo(f"{(k + ':').ljust(larghezza + 1)} {v}", 0, larghezza + 2)
            righe.append("")
        elif tipo in ("testo", "forte", "nota"):
            righe += _a_capo(b[1], 0) + [""]
        elif tipo == "voce":
            righe += _a_capo("- " + b[1], 0, 2)
        elif tipo == "risultato":
            righe += _a_capo(f"[{b[1].upper()}] {b[2]}", 0, 4)
            for r in b[3]:
                righe += _a_capo(r, 4, 6 if not r.startswith("  ") else 9)
            righe.append("")
        elif tipo == "progetto":
            righe += ["", b[1], "#" * min(LARGO, len(b[1])), ""]
    testo_ = re.sub(r"\n{3,}", "\n\n", "\n".join(r.rstrip() for r in righe))
    return testo_.strip("\n") + "\n"


def pdf_da_blocchi(blocchi: list[tuple], titolo: str, piede: str) -> bytes:
    """I blocchi come PDF A4."""
    from tcv.pdf import GRIGIO, Pdf
    doc = Pdf(titolo=titolo, piede=piede, pagina=tr("pagina {n} di {totale}"))
    for b in blocchi:
        tipo = b[0]
        if tipo == "titolo":
            doc.titolo(b[1])
        elif tipo == "sezione":
            doc.intestazione(b[1], 1)
        elif tipo == "progetto":
            doc.interruzione()
            doc.intestazione(b[1], 1)
        elif tipo == "gravita":
            doc.intestazione(b[2], 2, colore=rgb(_COLORI.get(b[1], "#000000")))
        elif tipo == "coppie":
            for k, v in b[1]:
                doc.coppia(k, v)
            doc.spazio(4)
        elif tipo == "forte":
            doc.testo(b[1], font="F2", corpo=11, dopo=4)
        elif tipo == "testo":
            doc.testo(b[1], dopo=3)
        elif tipo == "nota":
            doc.testo(b[1], corpo=8.5, colore=GRIGIO, dopo=3)
        elif tipo == "voce":
            doc.voce(b[1])
        elif tipo == "risultato":
            doc.tieni_insieme(48)
            doc.etichetta_e_testo(b[1].upper(), rgb(_COLORI.get(b[1], "#000000")), b[2], corpo=9.5)
            for r in b[3]:
                if r.startswith("  "):
                    doc.testo(r.strip(), font="F3", corpo=7.5, rientro=26, dopo=0.5)
                elif r.startswith("id ") or " · id " in r:
                    doc.testo(r, corpo=8, rientro=14, colore=GRIGIO, dopo=1)
                else:
                    doc.testo(r, corpo=9, rientro=14, dopo=1)
            doc.spazio(5)
    return doc.bytes()


def _scrivi_byte(path: Path, dati: bytes) -> Path:
    import os
    import tempfile
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(dati)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return path


def _piede(result) -> str:
    nome = Path(str(result.root)).name
    return f"THE CODE VERIFIER {__version__} - {nome} - {quando(result.started)}"


def write_txt(result, path: Path) -> Path:
    """`report.txt`: tutto il report in testo semplice (per write_outputs)."""
    return _scrivi_byte(Path(path), testo(documento(result)).encode("utf-8"))


def write_pdf(result, path: Path) -> Path:
    """`report.pdf`: tutto il report in PDF (per write_outputs)."""
    nome = Path(str(result.root)).name
    dati = pdf_da_blocchi(documento(result), tr("Report di {progetto}", progetto=nome), _piede(result))
    return _scrivi_byte(Path(path), dati)


# ------------------------------------------------------------------ dal report.json che c'e'
def file_del_report(cartella_dati: Path) -> dict:
    """Dove stanno i report di una cartella dei dati: percorso se il file c'e', None se no."""
    base = Path(cartella_dati) / "tcv-report"
    nomi = {"json": "report.json", "html": "report.html", "md": "report.md", "txt": "report.txt",
            "pdf": "report.pdf", "sarif": "report.sarif", "review": "review.md"}
    return {k: (str(base / v) if (base / v).is_file() else None) for k, v in nomi.items()}


def scrivi_da_json(cartella_dati: Path, formati: list[str], root: Path | None = None) -> list[Path]:
    """Riscrive txt e/o pdf dal `tcv-report/report.json` di una cartella, senza rifare la scansione."""
    from tcv.engine import ScanResult
    base = Path(cartella_dati) / "tcv-report"
    dati = json.loads((base / "report.json").read_text(encoding="utf-8"))
    result = ScanResult.from_report(dati, root=root or Path(str(dati.get("root") or cartella_dati)))
    scrittori = {"txt": write_txt, "pdf": write_pdf}
    return [scrittori[f](result, base / NOMI[f]) for f in formati]


# ------------------------------------------------------------------ riepilogo di tutti i progetti
def _report_di(p: dict) -> dict | None:
    from tcv import progetti
    try:
        dati = json.loads((progetti.dati(p) / "tcv-report" / "report.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return dati if isinstance(dati, dict) else None


def documento_riepilogo(elenco: list[dict], errori: dict[str, str] | None = None, primi: int = 5) -> list[tuple]:
    """I blocchi del riepilogo: per ogni progetto, dal piu' a rischio, punteggi, conteggi e i problemi principali."""
    errori = errori or {}
    righe = []
    for p in elenco:
        r = _report_di(p)
        attivi = [f for f in (r or {}).get("findings", [])
                  if f.get("status") == "active" and f.get("tool") != SEMPLIFICA]
        righe.append((p, r, attivi, (r or {}).get("scores") or {}))
    righe.sort(key=lambda x: (-1 if valore(x[3]) is None else valore(x[3]),
                              -sum(1 for f in x[2] if f.get("severity") in ("critical", "high")),
                              str(x[0].get("nome", "")).lower()))
    blocchi: list[tuple] = [("titolo", tr("THE CODE VERIFIER - riepilogo dei progetti")),
                            ("coppie", [(tr("Scritto il"), quando(datetime.now(timezone.utc).isoformat())),
                                        (tr("Versione di THE CODE VERIFIER"), __version__),
                                        (tr("Lingua del report"), nome_lingua()),
                                        (tr("Progetti"), str(len(elenco))),
                                        (tr("Verifiche non riuscite"), str(len(errori)))]),
                            ("sezione", tr("In breve, dal piu' a rischio"))]
    for p, r, attivi, s in righe:
        blocchi.append(("voce", tr("{nome}: mai verificato", nome=p.get("nome")) if r is None else
                        tr("{nome}: sicurezza {s}, difetti {q}/100, attivi {n} ({conti})",
                           nome=p.get("nome"), s=in_cento(s), q=s.get("quality", "-"),
                           n=len(attivi), conti=riga_conteggi(conta(attivi)))))
    for p, r, attivi, s in righe:
        blocchi += _progetto_riepilogo(p, r, attivi, s, errori.get(p.get("id")), primi)
    return blocchi


def _progetto_riepilogo(p: dict, r: dict | None, attivi: list[dict], s: dict, errore: str | None,
                        primi: int) -> list[tuple]:
    """Un progetto nel riepilogo: dove sta, l'ultima verifica, i numeri e i problemi principali."""
    from tcv import progetti
    cartella = progetti.dati(p)
    coppie = [(tr("Cartella"), str(p.get("percorso") or "-"))]
    if str(cartella) != str(p.get("percorso")):
        coppie.append((tr("Report e storico"), str(cartella)))
    if errore:
        coppie.append((tr("Ultima verifica non riuscita"), pulito(errore, 300)))
    testa = [("progetto", str(p.get("nome") or p.get("id")))]
    if r is None:
        return testa + [("coppie", coppie), ("testo", tr("Mai verificato: nessun report."))]
    coppie += [(tr("Ultima verifica"), quando(r.get("started"))),
               (tr("Punteggio"), tr("sicurezza {s}, probabili difetti {q}/100", s=in_cento(s), q=s.get("quality", "-"))),
               *([(tr("Copertura del voto"), avviso(s))] if avviso(s) else []),
               (tr("Risultati attivi"), f"{len(attivi)} ({riga_conteggi(conta(attivi))})"),
               (tr("Da rivedere (senza verdetto)"),
                str(sum(1 for f in attivi if not (f.get("review") or {}).get("verdict"))))]
    coppie += _coppie_verifica(r)
    pdf = cartella / "tcv-report" / "report.pdf"
    coppie.append((tr("Report completo"), str(pdf if pdf.is_file() else cartella / "tcv-report" / "report.html")))
    scelti = [f for f in attivi if contano(f)][:primi]
    if not scelti:
        return testa + [("coppie", coppie), ("testo", tr("Nessun problema attivo che conta nel punteggio."))]
    return testa + [("coppie", coppie), ("testo", tr("I problemi principali:"))] + [
        ("voce", f"[{f.get('severity')}] {dove(f)}  {f.get('tool')}/{f.get('rule_id')} - "
                 f"{pulito(messaggio_di(f), 160)}") for f in scelti]


def _coppie_verifica(r: dict) -> list[tuple[str, str]]:
    """Nuovi e risolti rispetto alla volta prima, strumenti mancanti e falliti."""
    coppie = []
    b = r.get("baseline") or {}
    if b:
        coppie.append((tr("Rispetto alla volta prima"), tr("{nuovi} nuovi, {risolti} risolti", nuovi=b.get("new", 0),
                                                            risolti=len(b.get("resolved_findings") or []))))
    strumenti = r.get("tools") or []
    mancanti = [str(t.get("name")) for t in strumenti if t.get("state") == "missing"]
    falliti = [str(t.get("name")) for t in strumenti if t.get("state") == "failed"]
    if mancanti:
        coppie.append((tr("Strumenti non installati"), ", ".join(mancanti)))
    if falliti:
        coppie.append((tr("Strumenti falliti"), ", ".join(falliti)))
    return coppie


def dati_riepilogo() -> dict[str, str]:
    """Dove stanno riepilogo.txt e riepilogo.pdf (chiavi `summary_txt`, `summary_pdf` dei comandi)."""
    from tcv import progetti
    return {f"summary_{k}": str(progetti.cartella() / v) for k, v in RIEPILOGO.items()}


def scrivi_riepilogo(elenco: list[dict], errori: dict[str, str] | None = None) -> dict[str, Path]:
    """`riepilogo.txt` e `riepilogo.pdf` nella cartella dei progetti (accanto al cruscotto)."""
    from tcv import progetti
    blocchi = documento_riepilogo(elenco, errori)
    cartella = progetti.cartella()
    piede = f"THE CODE VERIFIER {__version__} - " + tr("riepilogo dei progetti")
    return {"txt": _scrivi_byte(cartella / RIEPILOGO["txt"], testo(blocchi).encode("utf-8")),
            "pdf": _scrivi_byte(cartella / RIEPILOGO["pdf"],
                                pdf_da_blocchi(blocchi, tr("Riepilogo dei progetti"), piede))}
