"""I comandi del registro per report, cruscotto e automazione: pagine delle regole, spiegazione di un risultato,
confronto tra due versioni, famiglie dei progetti, giro di ogni notte, attivita' pianificata, rapporti e
notifiche. Stanno qui per non allungare comandi.py; si registrano quando comandi.py li importa."""

from __future__ import annotations

import os
from pathlib import Path

from tcv import nomi as _nomi
from tcv.comandi import (REPORT_DIR, CommandError, _cosa, _json, _lista, _ref, _scrivi, definisci, elenco)
from tcv.lingua import N_, tr, tr_n

CAMPI_REGOLE = ["id", "nome", "strumento", "titolo"]
# l'avanzamento del giro di ogni notte: muto per l'AI (lo stdout e' solo il risultato), stampato da
# `tcv progetti notte` (lo imposta cli.py) e quindi nel registro dell'attivita' pianificata
STAMPA = lambda testo: None  # noqa: E731
CAMPI_RAPPORTI = ["id", "nome", "chat", "scritto", "nuovi", "risolti", "file"]


# ---------------------------------------------------------------- regole
def _regole_elenco(ctx, p):
    cose = ctx.lista("regole")
    if p.get("strumento"):
        cose = [c for c in cose if c["strumento"].lower() == p["strumento"].lower()]
    if p.get("cerca"):
        parole = p["cerca"].lower().split()
        cose = [c for c in cose
                if all(w in f"{c['id']} {c['titolo']} {c['significa']} {' '.join(c['anche'])}".lower() for w in parole)]
    return _lista(cose, CAMPI_REGOLE)


def _regole_leggi(ctx, p):
    return _cosa(p["regola"])


# ---------------------------------------------------------------- spiegazione di un risultato
def radice_report(ctx) -> Path:
    """La cartella del codice del report: quella registrata nel report, se esiste ancora, altrimenti --data."""
    r = (ctx.report or {}).get("root")
    try:
        if r and Path(r).is_dir():
            return Path(r)
    except OSError:
        pass
    return ctx.dati


def _risultati_spiega(ctx, p):
    from tcv.enrich import righe_segrete
    from tcv.spiega import spiegazione
    voce = p["risultato"]
    f = {**{k: v for k, v in voce.items() if k not in ("id", "nome")}, "fingerprint": voce["id"]}
    s = spiegazione(f, radice_report(ctx), righe_segrete(ctx.lista("risultati")))
    return {"text": s["testo"], "ids": [voce["id"]], "data": s}


# ---------------------------------------------------------------- confronto tra due versioni
def _strumenti(cid: str, valore) -> list[str] | None:
    from tcv.tools import all_tools
    if not valore:
        return None
    nomi = [t.name for t in all_tools()]
    scelti = [x.strip().lower() for x in str(valore).split(",") if x.strip()]
    if any(n not in nomi for n in scelti):
        raise CommandError(tr("{cid}: tools: given {valore}, accepted: {nomi}", cid=cid, valore=_json(valore),
                               nomi=elenco(nomi)), "strumenti")
    return scelti


def _scansioni_confronta(ctx, p):
    from tcv import confronto
    from tcv.voto import numero
    strumenti = _strumenti("scans.compare", p.get("strumenti"))
    valori = {"prima": p["prima"], "dopo": p.get("dopo") or "HEAD"}
    for chi, valore in valori.items():
        try:
            confronto.versione(ctx.dati, valore)
        except confronto.ErroreVersione:
            raise CommandError(tr("scans.compare: {chi}: given {valore}, accepted: un tag, un commit o "
                                   "un ramo del progetto in --data, oppure una cartella che esiste", chi=chi,
                                   valore=_json(valore)), chi) from None
    try:
        c = confronto.confronta(ctx.dati, valori["prima"], valori["dopo"], strumenti, bool(p.get("fidato")))
    except confronto.ErroreVersione:
        raise CommandError(tr("scans.compare: git: not found, accepted: git installato (per confrontare tag o "
                               "commit; due cartelle si confrontano anche senza)"), "prima") from None
    except RuntimeError as exc:
        raise CommandError(tr("scans.compare: copia provvisoria non riuscita: {errore}", errore=exc)) from None
    r = confronto.riassunto(c)
    cartella = Path(p["cartella"]) if p.get("cartella") else ctx.dati / REPORT_DIR

    def scrivi(_c):
        import json
        out = []
        for nome, testo in (("confronto.html", confronto.html(c)), ("confronto.md", confronto.markdown(c)),
                            ("confronto.json", json.dumps({"schema": 1, **r, "nuovi_risultati": c.nuovi,
                                                           "risolti_risultati": c.risolti},
                                                          indent=2, ensure_ascii=False) + "\n")):
            _scrivi(cartella / nome, testo)
            out.append(cartella / nome)
        return out

    ctx.file_nuovi.append(scrivi)
    pr, do = r["prima"], r["dopo"]
    testo = tr("confrontate {prima} -> {dopo}: {esito}; sicurezza {s1} -> {s2}, difetti {d1} -> {d2}; new={nuovi} "
               "resolved={risolti} unchanged={uguali}", prima=pr['versione'], dopo=do['versione'],
               esito=confronto._esito(r['esito']), s1=numero(pr), s2=numero(do), d1=pr['difetti'],
               d2=do['difetti'], nuovi=r['nuovi'], risolti=r['risolti'], uguali=r['uguali'])
    righe = [testo] + [tr("  peggiorato: {riga}", riga=confronto._riga(f)) for f in c.nuovi[:10]]
    if len(c.nuovi) > 10:
        righe.append(tr_n(N_("  ... e un altro nuovo"), N_("  ... e altri {n} nuovi"), n=len(c.nuovi) - 10))
    righe += [tr("  migliorato: {riga}", riga=confronto._riga(f)) for f in c.risolti[:5]]
    righe.append(f"  report: {cartella / 'confronto.html'}")
    return {"text": "\n".join(righe), "data": {**r, "file": str(cartella / "confronto.html")}}


# ---------------------------------------------------------------- progetti: famiglie, giro, pianificazione
def _controlla(ctx, cid):
    from tcv.comandi import _controlla_progetti
    _controlla_progetti(ctx, cid)


def _progetti_cambia(ctx, p):
    _controlla(ctx, "projects.change")
    pr = next(x for x in ctx.stato["progetti"] if x["id"] == p["progetto"]["id"])
    cambi = []
    if "famiglia" in p:
        f = str(p["famiglia"]).strip()
        if f.lower() == "auto":
            pr.pop("famiglia", None)
        else:
            pr["famiglia"] = "" if f in ("", "-") else f
        cambi.append(f"family={f or '-'}")
    if "chat" in p:
        c = str(p["chat"]).strip()
        if c:
            pr["chat"] = c
        else:
            pr.pop("chat", None)
        cambi.append(f"chat={_json(c)}")
    if "nome" in p:
        n = str(p["nome"]).strip()
        if not n:
            raise CommandError(tr("projects.change: name: given {nome}, accepted: un nome non vuoto",
                                   nome=_json(p['nome'])), "nome")
        pr["nome"] = n
        cambi.append(f"name={_json(n)}")
    if not cambi:
        raise CommandError("projects.change: given nothing to change, accepted: family, chat or name", "famiglia")
    ctx.ultimo = pr["id"]
    return {"text": tr('cambiato {id} "{nome}" ', id=pr["id"][:8], nome=pr["nome"]) + " ".join(cambi),
            "ids": [pr["id"]], "data": pr}


def _progetti_famiglie(ctx, p):
    from tcv import progetti
    elenco_ = ctx.lista("progetti")
    fam = progetti.famiglie(elenco_)
    gruppi: dict[str, list[dict]] = {}
    for pr in elenco_:
        if fam.get(pr["id"]):
            r = progetti.riassunto(progetti.dati(pr), Path(pr["percorso"]))
            gruppi.setdefault(str(fam[pr["id"]]), []).append({"nome": pr["nome"], **r})
    voci = []
    for nome, membri in sorted(gruppi.items(), key=lambda kv: kv[0].lower()):
        i = progetti.insieme(membri)
        voci.append({"id": nome, "nome": nome, **i, "membri": sorted(m["nome"] for m in membri)})
    return _lista(voci, ["id", "sicurezza", "security_state", "peggiore", "peggiore_nome", "peggiore_stato", "gravi", "progetti",
                          "membri"])


def _progetti_notte(ctx, p):
    from tcv import automazione
    _controlla(ctx, "projects.nightly")
    elenco_ = ctx.lista("progetti")
    piano = automazione.piano_giro(elenco_, bool(p.get("tutto")))
    per_id = {x["id"]: x["nome"] for x in elenco_}
    esito: dict = {}

    def scrivi(c):
        stato = automazione.esegui_giro(c.stato["progetti"], piano, stampa=STAMPA)
        errori = {pid: e["errore"] for pid, e in stato["esiti"].items() if e.get("esito") == "errore"}
        esito.update(automazione.dopo_verifica(c.stato["progetti"], errori))
        return [automazione.file_giro(), Path(esito["istantanea"]), Path(esito["cruscotto"])] + \
            [Path(x["file"]) for x in esito["rapporti"]] + [Path(x) for x in esito["settimanale"]] + \
            [Path(x) for x in esito["riepilogo"].values()]

    if piano["gia_fatto"]:
        testo = tr("giro gia' fatto il {quando} UTC: niente da fare (all=true per rifarlo)",
                   quando=piano['gia_fatto'][:16].replace('T', ' '))
    else:
        ctx.file_nuovi.append(scrivi)
        da_fare = [per_id[i] for i in piano["da_fare"]]
        testo = ((tr("ripreso il giro del {quando} UTC: fatti {n}, ", quando=piano["iniziato"][:16].replace("T", " "),
                     n=len(piano['fatti']))
                  if piano["ripresa"] else tr("giro nuovo: "))
                 + tr("da verificare {n}", n=len(da_fare)) + (f" ({', '.join(da_fare[:12])}"
                                                    + (" ..." if len(da_fare) > 12 else "") + ")" if da_fare else ""))
    return {"text": testo, "ids": list(piano["da_fare"]),
            "data": {"ripresa": piano["ripresa"], "gia_fatto": piano["gia_fatto"], "da_fare": piano["da_fare"],
                     "fatti": piano["fatti"], "giro": str(automazione.file_giro()), "esito": esito}}


def _progetti_pianifica(ctx, p):
    from tcv import automazione
    if p.get("togli"):
        args = automazione.comando_togli()
        testo = automazione.testo_comando(args)
        if p.get("prova"):
            return {"text": tr("prova: lancerebbe {comando}", comando=testo), "data": {"comando": args, "prova": True}}
        if os.name != "nt":
            raise CommandError(tr("projects.schedule: remove: given true, accepted: solo su Windows (Utilita' di "
                                   "pianificazione); altrove show=true mostra il comando"), "togli")

        def togli(_c):
            codice, uscita = automazione.esegui_schtasks(args)
            if codice != 0 and "non esiste" not in uscita.lower() and "cannot find" not in uscita.lower():
                raise CommandError(tr("projects.schedule: schtasks: non riuscito ({codice}): {uscita}",
                                       codice=codice, uscita=uscita[:200]))
            return []

        if ctx.prova:  # l'Utilita' di pianificazione sta fuori da TCV: con --dry-run si dice cosa farebbe
            return {"text": tr("toglierebbe l'attivita' \"{nome}\" (--dry-run: niente tolto)",
                               nome=automazione.NOME_ATTIVITA), "data": {"comando": args}}
        ctx.file_nuovi.append(togli)
        return {"text": tr("tolta attivita' \"{nome}\"", nome=automazione.NOME_ATTIVITA), "data": {"comando": args}}
    ora = str(p.get("ora") or "03:00")
    if not automazione.ora_valida(ora):
        raise CommandError(tr("projects.schedule: time: given {ora}, accepted: HH:MM, es. 03:00", ora=_json(ora)), "ora")
    ora = automazione.normalizza_ora(ora)
    script, xml = automazione.file_script_notte(), automazione.file_attivita()
    utente = os.environ.get("USERNAME")
    dominio = os.environ.get("USERDOMAIN")
    chi = f"{dominio}\\{utente}" if utente and dominio else utente
    args = automazione.comando_crea(automazione.vera(xml.parent) / xml.name)
    dati = {"ora": ora, "comando": args, "script": str(script), "xml": str(xml), "registro":
            str(automazione.progetti.cartella() / "notte.log"), "prova": bool(p.get("prova"))}
    if p.get("prova"):
        return {"text": tr("prova: alle {ora} di ogni notte (e all'accesso, se il giro era rimasto a meta') "
                           "lancerebbe {comando}; scriverebbe {script} e {xml}", ora=ora,
                           comando=automazione.testo_comando(args), script=script, xml=xml),
                "data": dati}
    if os.name != "nt":
        raise CommandError(tr("projects.schedule: given a computer without Windows, accepted: solo su Windows "
                               "(Utilita' di pianificazione); altrove show=true mostra il comando"), "prova")

    def crea(_c):
        script.parent.mkdir(parents=True, exist_ok=True)
        _scrivi(script, automazione.script_notte())
        cartella = automazione.vera(script.parent)  # dopo averla creata: dove sta davvero
        xml.write_text(automazione.xml_attivita(ora, automazione.interprete_senza_finestra(), cartella / script.name,
                                                cartella, chi), encoding="utf-16")
        codice, uscita = automazione.esegui_schtasks(automazione.comando_crea(cartella / xml.name))
        if codice != 0:
            raise CommandError(tr("projects.schedule: schtasks: non riuscito ({codice}): {uscita}",
                                   codice=codice, uscita=uscita[:200]))
        return [script, xml]

    if ctx.prova:
        return {"text": tr("pianificherebbe l'attivita' \"{nome}\" alle {ora} di ogni notte (--dry-run: niente creato)",
                           nome=automazione.NOME_ATTIVITA, ora=ora), "data": dati}
    ctx.file_nuovi.append(crea)
    return {"text": tr("pianificata attivita' \"{nome}\" alle {ora} di ogni notte, all'accesso "
                       "se il giro era rimasto a meta'; uscita in {registro}", nome=automazione.NOME_ATTIVITA,
                       ora=ora, registro=dati['registro']), "data": dati}


def _progetti_settimanale(ctx, p):
    from tcv import automazione

    nome = automazione.settimana(automazione.giorno_locale())
    path = automazione.cartella_settimanali() / f"{nome}.md"

    def scrivi(c):
        righe = automazione.righe_cruscotto(c.stato["progetti"])
        return automazione.scrivi_settimanale(c.stato["progetti"], righe)

    ctx.file_nuovi.append(scrivi)
    return {"text": tr("creato rapporto settimanale {file} (e .html)", file=path), "data": {"file": str(path)}}


def _progetti_rapporti(ctx, p):
    from tcv import automazione
    return _lista(automazione.elenco_rapporti(ctx.lista("progetti")), CAMPI_RAPPORTI)


# ---------------------------------------------------------------- notifiche
_TELEGRAM = {"configured": N_("configurata"), "not configured": N_("non configurata")}


def _testo_notifiche(r: dict) -> str:
    """Il riassunto delle notifiche in righe «chiave: valore», con le chiavi dei dati e lo stato a parole."""
    def valore(k, v):
        if k == "telegram" and v in _TELEGRAM:
            return tr(_TELEGRAM[v])
        return "-" if v is None else str(v).lower() if isinstance(v, bool) else v
    return "\n".join(f"{_nomi.campo(k)}: {valore(k, v)}" for k, v in r.items())


def _notifiche_leggi(ctx, p):
    from tcv import automazione
    r = automazione.riassunto_notifiche(automazione.leggi_notifiche())
    return {"text": _testo_notifiche(r), "data": r}


def _telegram_nuovo(tg: dict, p: dict) -> dict:
    """La parte telegram della configurazione con token e chat nuovi, controllati (il token non si ripete mai)."""
    import re
    tg = dict(tg)
    if "token" in p:
        token = str(p["token"]).strip()
        if not re.fullmatch(r"\d{5,}:[A-Za-z0-9_-]{20,}", token):
            raise CommandError(tr("notifications.change: token: given a value of {n} characters (not shown), "
                                   "accepted: il token di un bot di Telegram (numero:lettere, da @BotFather)",
                                   n=len(token)), "token")
        tg["token"] = token
    if "chat" in p:
        chat = str(p["chat"]).strip()
        if not re.fullmatch(r"-?\d+|@[A-Za-z0-9_]{4,}", chat):
            raise CommandError(tr("notifications.change: chat: given {chat}, accepted: il numero della chat "
                                   "(es. 123456789 o -100...) o @nomecanale", chat=_json(chat)), "chat")
        tg["chat"] = chat
    return tg


def _notifiche_nuove(cfg: dict, p: dict) -> dict:
    nuovo = {k: v for k, v in cfg.items() if k != "schema"}
    tg = _telegram_nuovo(nuovo.get("telegram") or {}, p)
    if tg:
        nuovo["telegram"] = tg
    if "attive" in p:
        nuovo["attive"] = bool(p["attive"])
    return nuovo


def _notifiche_cambia(ctx, p):
    from tcv import automazione
    if not p.get("togli") and not any(k in p for k in ("token", "chat", "attive")):
        raise CommandError("notifications.change: given nothing to change, accepted: token, chat, enabled or remove",
                            "token")
    nuovo = {} if p.get("togli") else _notifiche_nuove(automazione.leggi_notifiche(), p)

    def scrivi(_c):
        if not nuovo:
            path = automazione.file_notifiche()
            path.unlink(missing_ok=True)
            return [path]
        return [automazione.scrivi_notifiche(nuovo)]

    ctx.file_nuovi.append(scrivi)
    r = automazione.riassunto_notifiche(nuovo)
    testo = (tr("tolte notifiche") if p.get("togli") else
             tr("cambiate notifiche telegram={telegram} chat={chat} enabled={attive}",
                telegram=tr(_TELEGRAM.get(r["telegram"], r["telegram"])),
                chat=r['chat'] or '-', attive=str(r['attive']).lower()))
    return {"text": testo, "data": r}


def _notifiche_prova(ctx, p):
    from tcv import automazione
    cfg = automazione.leggi_notifiche()
    if not automazione.configurata(cfg):
        motivo = (tr("spente (enabled=false)") if (cfg.get("telegram") or {}).get("token") else tr("non configurate"))
        return {"text": tr("inviato niente: notifiche {motivo}", motivo=motivo), "data": {"inviata": False}}

    def invia(_c):
        try:
            automazione.invia_telegram(cfg, tr("THE CODE VERIFIER: prova delle notifiche. Qui arrivano i problemi "
                                               "gravi nuovi dei progetti seguiti."))
        except RuntimeError as exc:
            raise CommandError(f"notifications.test: Telegram: {exc}") from None
        return []

    chat = (cfg.get("telegram") or {}).get("chat")
    if ctx.prova:  # un effetto fuori da TCV: con --dry-run si dice cosa farebbe, non che l'ha fatto
        return {"text": tr("manderebbe un messaggio di prova alla chat {chat} (--dry-run: niente inviato)", chat=chat),
                "data": {"inviata": False}}
    ctx.file_nuovi.append(invia)
    return {"text": tr("inviato messaggio di prova alla chat {chat}", chat=chat), "data": {"inviata": True}}


# ---------------------------------------------------------------- definizioni
definisci("rules.list", summary=N_("le pagine delle regole: cosa significa, perche' e' un problema, come si corregge"),
          params={"strumento": {"type": "string", "help": N_("solo quelle di uno strumento, es. bandit")},
                  "cerca": {"type": "string", "help": N_("parole da cercare nell'id, nel titolo e nel testo")}},
          example={"strumento": "bandit"}, run=_regole_elenco, read=True, fields=CAMPI_REGOLE,
          notes=N_("Le pagine sono di TCV (src/tcv/regole/<strumento>.pagine.toml), uguali per ogni progetto. id = "
               "strumento/regola; name = la regola; strumento/* = la pagina generica di uno strumento. Il report "
               "HTML e tcv spiega ci rimandano."))
definisci("rules.read", summary=N_("la pagina di una regola, con un esempio sbagliato e uno corretto"),
          params={"regola": _ref("regola", N_("id strumento/regola, nome della regola (es. B608) o inizio dell'id"))},
          example={"regola": "bandit/B608"}, run=_regole_leggi, read=True,
          notes=N_("campo see_also = le regole di altri strumenti che dicono la stessa cosa (es. ruff/S608 per "
               "bandit/B608); tcv regola S608 le trova anche cosi'."))
definisci("findings.explain", summary=N_("un risultato spiegato in italiano semplice: codice, perche', come correggerlo"),
          params={"risultato": _ref("risultato", N_("id, nome (strumento/regola percorso:riga) o inizio dell'id"))},
          example={"risultato": "9e6e6d85"}, run=_risultati_spiega, read=True,
          notes=N_("Senza AI: il testo viene dai dati del risultato (messaggio, codice attorno, percorso dei dati, "
               "verdetto) e dalla pagina della sua regola (rules.read). data.path = il percorso dei dati a "
               "parole, data.rule = l'id della pagina, data.meaning = cos'e' il problema con un testo di TCV nella "
               "lingua in uso, data.tool_message = il messaggio dello strumento com'e' (spesso in inglese)."))
definisci("scans.compare", summary=N_("verifica due versioni (tag, commit o cartelle) e dice cosa e' peggiorato e "
                                         "cosa migliorato"),
          params={"prima": {"type": "string", "required": True,
                            "help": N_("la versione di partenza: tag, commit o ramo del progetto, oppure una cartella")},
                  "dopo": {"type": "string", "help": N_("la versione da confrontare (default: HEAD, l'ultimo commit)")},
                  "strumenti": {"type": "string", "help": N_("solo questi, separati da virgola (default: tutti)")},
                  "fidato": {"type": "boolean", "help": N_("lascia girare anche gli strumenti che eseguono codice del "
                                                        "progetto (default: no)")},
                  "cartella": {"type": "string", "help": N_("dove scrivere il confronto (default: tcv-report/)")}},
          example={"prima": "v1", "dopo": "v2", "strumenti": "bandit,secrets"}, run=_scansioni_confronta,
          notes=N_("Ogni versione Git si verifica in un clone provvisorio (git clone --shared, poi checkout del "
               "commit) che poi si cancella: la cartella del progetto e le sue modifiche non salvate non cambiano. "
               "Una cartella relativa si cerca dalla cartella corrente. Scrive confronto.html, .md e .json; "
               "lancia gli strumenti due volte: puo' durare minuti."))
definisci("projects.change", summary=N_("cambia famiglia, chat dei rapporti o nome di un progetto"),
          params={"progetto": _ref("progetto", N_("id, nome o inizio dell'id")),
                  "famiglia": {"type": "string", "help": N_("nome della famiglia; - = nessuna; auto = dedotta dal nome")},
                  "chat": {"type": "string", "help": N_("la chat a cui inoltrare i suoi rapporti (default: il nome)")},
                  "nome": {"type": "string", "help": N_("nome da mostrare")}},
          example={"progetto": "my-app", "famiglia": "apps"}, run=_progetti_cambia,
          notes=N_("Senza famiglia impostata vale quella dedotta dal nome: l'inizio in comune con un altro progetto "
               "(shop-web e shop-app -> shop), mai solo un articolo (THE-SHOP e THE-BLOG no)."))
definisci("projects.families", summary=N_("le famiglie di progetti con il punteggio d'insieme"),
          params={}, example={}, run=_progetti_famiglie, read=True,
          fields=["id", "sicurezza", "security_state", "peggiore", "peggiore_nome", "peggiore_stato", "gravi", "progetti",
                          "membri"],
          notes=N_("security = media dei progetti verificati della famiglia; worst = il piu' debole."))
definisci("projects.nightly", summary=N_("il giro di ogni notte: verifica tutti i progetti, riprende quello rimasto a meta'"),
          params={"tutto": {"type": "boolean", "help": N_("rifa' anche un giro finito da poco e i progetti invariati")}},
          example={}, run=_progetti_notte,
          notes=N_("Report e storico di ogni progetto si scrivono appena e' verificato, lo stato del giro in "
               "progetti/giro.json dopo ogni progetto: se il computer si spegne, il giro dopo (entro 36 ore) "
               "riparte da dove era. Un giro finito da meno di 20 ore non si rifa'. Alla fine: stato del giorno "
               "(per «cosa e' cambiato da ieri»), cruscotto, rapporti per le chat, notifica dei problemi gravi "
               "nuovi (se configurata) e rapporto settimanale se e' cominciata una settimana. Con --dry-run dice "
               "solo cosa farebbe."))
definisci("projects.schedule", summary=N_("crea o toglie l'attivita' di Windows che lancia il giro di ogni notte"),
          params={"ora": {"type": "string", "help": N_("HH:MM (default: 03:00)")},
                  "togli": {"type": "boolean", "help": N_("toglie l'attivita'")},
                  "prova": {"type": "boolean", "help": N_("mostra il comando che lancerebbe e non cambia niente")}},
          example={"ora": "03:00", "prova": True}, run=_progetti_pianifica,
          notes=N_("Usa schtasks con un file XML: ogni notte all'ora data, appena possibile se a quell'ora il computer "
               "era spento, e 10 minuti dopo l'accesso (un giro rimasto a meta' riparte; uno gia' fatto non si "
               "rifa'). Senza permessi di amministratore e senza finestra (pythonw); l'uscita va in "
               "progetti/notte.log. Solo su Windows."))
definisci("projects.weekly", summary=N_("scrive adesso il rapporto della settimana (Markdown e HTML)"),
          params={}, example={}, run=_progetti_settimanale,
          notes=N_("In progetti/settimanali/AAAA-Www.md e .html: cosa e' cambiato in 7 giorni, progetto per progetto, "
               "dagli stati salvati a ogni verifica. Il giro di ogni notte lo scrive da solo all'inizio di ogni "
               "settimana."))
definisci("projects.reports", summary=N_("i rapporti pronti da inoltrare alle chat dei progetti, dal piu' recente"),
          params={}, example={}, run=_progetti_rapporti, read=True, fields=CAMPI_RAPPORTI,
          notes=N_("Dopo ogni verifica TCV scrive progetti/rapporti/<progetto>.md per ogni progetto con novita' "
               "(problemi nuovi o risolti, punteggi cambiati), con solo cio' che riguarda quel progetto. "
               "chat = a chi inoltrarlo (projects.change chat=...)."))
definisci("notifications.read", summary=N_("se la notifica su Telegram dei problemi gravi nuovi e' configurata"),
          params={}, example={}, run=_notifiche_leggi, read=True,
          notes=N_("Il token non si mostra mai. Il file e' notifiche.json nella cartella di TCV, fuori dai progetti."))
definisci("notifications.change", summary=N_("configura la notifica su Telegram dei problemi gravi nuovi"),
          params={"token": {"type": "string", "help": N_("token del bot (da @BotFather); non si mostra mai")},
                  "chat": {"type": "string", "help": N_("numero della chat o @canale")},
                  "attive": {"type": "boolean", "help": N_("accese o spente")},
                  "togli": {"type": "boolean", "help": N_("cancella la configurazione")}},
          example={"attive": False}, run=_notifiche_cambia,
          notes=N_("Scrive notifiche.json nella cartella di TCV (mai nei progetti, nei report o nei log). Dopo ogni "
               "verifica dei progetti parte un messaggio solo se compare un problema di sicurezza critical o high "
               "nuovo; la prima volta registra quelli che ci sono senza mandare niente."))
definisci("notifications.test", summary=N_("manda un messaggio di prova alla chat di Telegram configurata"),
          params={}, example={}, run=_notifiche_prova,
          notes=N_("Contatta Telegram (api.telegram.org); un messaggio mandato non si ritira. Senza configurazione "
               "non manda niente. Con --dry-run non manda niente."))
