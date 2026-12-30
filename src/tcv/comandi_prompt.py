"""I comandi del registro per i prompt da dare a Claude Code (prompt.*), il report da leggere o stampare
(report.*: report.txt e report.pdf) e le preferenze della persona (preferences.*: la lingua). Stanno qui per non
allungare comandi.py; si registrano quando comandi.py li importa.

I nomi fissi di questi comandi (parametri e chiavi dei dati) sono in inglese, come vuole THE COMMAND dalla
versione 8 per i nomi nuovi."""

from __future__ import annotations

import json
import re
from pathlib import Path

from tcv.comandi import CommandError, _json, definisci, testo_lista
from tcv.lingua import N_, tr

CAMPI_PROMPT = ["id", "title", "description"]
DOCUMENTI = ("txt", "pdf")


# ---------------------------------------------------------------- prompt
def _prompt_elenco(ctx, p):
    from tcv import prompt
    voci = prompt.elenco_attivita()
    return {"text": testo_lista([{k: v[k] for k in CAMPI_PROMPT} for v in voci], CAMPI_PROMPT),
            "data": voci, "ids": [v["id"] for v in voci]}


def _fonte(ctx, p):
    from tcv import prompt
    return prompt.fonte_da_progetto(p["project"]) if p.get("project") else prompt.fonte_da_contesto(ctx)


def _prompt_costruisci(ctx, p):
    from tcv import prompt
    fonte = _fonte(ctx, p)
    try:
        out = prompt.costruisci(fonte, p["activity"], risultati=p.get("findings"), massimo=p.get("max_findings"),
                                gravita=p.get("severity"), domanda=p.get("question"), ambito=p.get("scope"),
                                quanti=p.get("count"), modo=p.get("mode"), dopo=p.get("after"),
                                note=p.get("notes"))
    except prompt.ErrorePrompt as exc:
        dato = "nothing" if exc.dato is None else _json(exc.dato)
        raise CommandError(f"prompt.build: {exc.parametro}: given {dato}, {exc.coda}", exc.parametro) from None
    return {"text": out["prompt"].rstrip("\n"), "data": out, "ids": out["findings"]}


# ---------------------------------------------------------------- report.txt e report.pdf
def _cartella_dati(ctx, p) -> tuple[str, Path, Path]:
    """(nome, cartella dei dati, cartella del codice) del progetto scelto o di --data."""
    if p.get("project"):
        from tcv import progetti
        pr = p["project"]
        return str(pr.get("nome") or pr["id"]), progetti.dati(pr), Path(pr["percorso"])
    return ctx.dati.name, ctx.dati, ctx.dati


def _quando_report(cartella: Path) -> str | None:
    try:
        dati = json.loads((cartella / "tcv-report" / "report.json").read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None
    return dati.get("started") if isinstance(dati, dict) else None


def _report_leggi(ctx, p):
    from tcv import esporta
    nome, dati, codice = _cartella_dati(ctx, p)
    file = {k: (str(v) if v else None) for k, v in esporta.file_del_report(dati).items()}
    out = {"project": nome, "path": str(codice), "data": str(dati), "folder": str(dati / "tcv-report"),
           "scanned": _quando_report(dati), **file}
    if file.get("json") is None:
        testo = tr("{progetto}: nessun report ancora (prima una verifica: scans.verify o projects.verify)",
                   progetto=nome)
    else:
        testo = "\n".join(f"{k}: {v if v is not None else '-'}" for k, v in out.items())
    return {"text": testo, "data": out}


def _formati(valore) -> list[str]:
    """txt, pdf o tutti e due (predefinito), nell'ordine fisso."""
    formati = [x.strip().lower() for x in str(valore or ",".join(DOCUMENTI)).split(",") if x.strip()]
    if not formati or any(x not in DOCUMENTI for x in formati):
        raise CommandError(tr("report.write: formats: given {valore}, accepted: txt, pdf o txt,pdf (separati da virgola)",
                              valore=_json(valore)), "formats")
    return [x for x in DOCUMENTI if x in formati]


def _report_scrivi(ctx, p):
    from tcv import esporta
    nome, dati, codice = _cartella_dati(ctx, p)
    formati = _formati(p.get("formats"))
    sorgente = dati / "tcv-report" / "report.json"
    vuoti = {k: None for k in DOCUMENTI}
    if not sorgente.is_file():
        return {"text": tr("scritto niente: {progetto} non ha ancora un report.json (prima una verifica)",
                           progetto=nome),
                "data": {"project": nome, "files": [], **vuoti}}
    try:
        json.loads(sorgente.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        raise CommandError(f"report.write: {sorgente}: given a report.json that does not parse, accepted: a report "
                            "written by tcv (run the verification again)", "project") from None
    radice = codice if codice.is_dir() else None

    def scrivi(_c):
        return esporta.scrivi_da_json(dati, formati, root=radice)

    ctx.file_nuovi.append(scrivi)
    percorsi = {k: str(dati / "tcv-report" / esporta.NOMI[k]) if k in formati else None for k in DOCUMENTI}
    elenco_ = [v for v in percorsi.values() if v]
    return {"text": tr("scritti {file}", file=", ".join(elenco_)),
            "data": {"project": nome, "files": elenco_, **percorsi}}


# ---------------------------------------------------------------- preferenze della persona
def esperta() -> bool:
    """La vista esperta della finestra (preferences.json, chiave expert): spenta se manca."""
    from tcv import lingua
    return lingua.leggi_preferenze()[0].get("expert") is True


FINESTRA_INTERI = ("x", "y", "width", "height")
FINESTRA_CHIAVI = (*FINESTRA_INTERI, "maximized")
# pixel dello schermo: abbastanza per molti schermi affiancati, e una finestra non piu' piccola di cosi'
FINESTRA_LIMITE = 100_000
FINESTRA_MINIMA = 100


def _finestra_valida(v) -> str | None:
    """Il motivo per cui `window` non va bene (None se va bene): un oggetto con x, y, width, height interi in pixel
    dello schermo (width e height almeno 100) e maximized vero o falso."""
    if not isinstance(v, dict):
        return "not an object"
    altre = sorted(set(v) - set(FINESTRA_CHIAVI))
    if altre:
        return f"unknown keys {', '.join(altre)}"
    mancanti = [k for k in FINESTRA_INTERI if k not in v]
    if mancanti:
        return f"missing {', '.join(mancanti)}"
    for k in FINESTRA_INTERI:
        n = v[k]
        if isinstance(n, bool) or not isinstance(n, int) or abs(n) > FINESTRA_LIMITE:
            return f"{k} is {json.dumps(n)}"
        if k in ("width", "height") and n < FINESTRA_MINIMA:
            return f"{k} is {n}"
    if "maximized" in v and not isinstance(v["maximized"], bool):
        return f"maximized is {json.dumps(v['maximized'])}"
    return None


def _finestra_da_terminale(v):
    """Dal terminale (`window.x=160 window.maximized=false`) i valori arrivano come testo: i numeri interi e i
    vero/falso tornano numeri e booleani; dal JSON restano come sono."""
    from tcv.comandi import _BOOL
    if not isinstance(v, dict):
        return v
    out = {}
    for k, x in v.items():
        if isinstance(x, str) and k in FINESTRA_INTERI and re.fullmatch(r"[+-]?[0-9]{1,7}", x.strip()):
            x = int(x)
        elif isinstance(x, str) and k == "maximized" and x.strip().lower() in _BOOL:
            x = _BOOL[x.strip().lower()]
        out[k] = x
    return out


def finestra() -> dict | None:
    """La misura e la posizione della finestra ricordate (preferences.json, chiave window), o None."""
    from tcv import lingua
    v = lingua.leggi_preferenze()[0].get("window")
    if _finestra_valida(v) is not None:
        return None
    return {**{k: v[k] for k in FINESTRA_INTERI}, "maximized": v.get("maximized") is True}


def _riassunto_preferenze() -> dict:
    from tcv import lingua
    return {"language": lingua.preferenza(), "in_use": lingua.lingua(), "source": lingua.fonte(),
            "system": lingua.lingua_di_sistema(), "expert": esperta(), "window": finestra(),
            "file": str(lingua.file_preferenze())}


# Da dove viene la lingua in uso, a parole (in data.source resta il nome fisso inglese).
_FONTI = {"option": N_("l'opzione --lang"), "env": N_("la variabile TCV_LANG"),
          "config": N_("[generale] lingua del .tcv.toml"), "preference": N_("la preferenza salvata"),
          "default": N_("nessuna scelta")}


def _preferenze_leggi(ctx, p):
    r = _riassunto_preferenze()
    fonte = _FONTI.get(r["source"])
    testo = tr("lingua scelta: {scelta}; in uso: {uso} (da {fonte}); lingua del sistema: {sistema}",
               scelta=r["language"], uso=r["in_use"], fonte=tr(fonte) if fonte else r["source"], sistema=r["system"])
    testo += "; " + (tr("vista esperta: si'") if r["expert"] else tr("vista esperta: no"))
    return {"text": testo, "data": r}


def _preferenze_cambia(ctx, p):
    from tcv import lingua
    if not any(k in p for k in ("language", "expert", "window")):
        raise CommandError("preferences.change: given nothing to change, accepted: language, expert, window",
                           "language")
    if "window" in p:
        p = {**p, "window": _finestra_da_terminale(p["window"])}
        motivo = _finestra_valida(p["window"])
        if motivo is not None:
            raise CommandError(f"preferences.change: window: given {json.dumps(p['window'])} ({motivo}), accepted: "
                               "an object with x, y, width, height (integers, pixels of the screen; width and "
                               f"height at least {FINESTRA_MINIMA}) and maximized (true or false), e.g. "
                               '{"x": 160, "y": 31, "width": 1600, "height": 970, "maximized": false}', "window")
    attuali, piu_nuovo = lingua.leggi_preferenze()
    if piu_nuovo:
        raise CommandError(f"preferences.change: {lingua.file_preferenze()} was written by a newer version of tcv; "
                            "update tcv to change it")
    cambiate = {k: p[k] for k in ("language", "expert", "window") if k in p}
    if "window" in cambiate:
        cambiate["window"] = {**{k: cambiate["window"][k] for k in FINESTRA_INTERI},
                              "maximized": cambiate["window"].get("maximized") is True}
    if lingua.mai_usato():  # la prima cosa che TCV scrive: si segna anche la lingua di partenza
        attuali = {"language": lingua.PREDEFINITA, **attuali}
    nuove = {**attuali, "schema": lingua.SCHEMA_PREFERENZE, **cambiate}

    def scrivi(_c):
        from tcv.comandi import _scrivi
        path = lingua.file_preferenze()
        _scrivi(path, json.dumps(nuove, ensure_ascii=False, indent=2) + "\n")
        if "language" in cambiate:
            lingua.imposta_preferenza(cambiate["language"])
        return [path]

    ctx.file_nuovi.append(scrivi)

    def valore(v) -> str:
        if isinstance(v, bool):
            return str(v).lower()
        return json.dumps(v, separators=(",", ":")) if isinstance(v, dict) else str(v)

    scritte = " ".join(f"{k}={valore(v)}" for k, v in cambiate.items())
    return {"text": tr("cambiate preferenze {valori}", valori=scritte),
            "data": {**cambiate, "file": str(lingua.file_preferenze())}}


# ---------------------------------------------------------------- il riassunto di un progetto
def _riassunto_leggi(ctx, p):
    from tcv import sintesi
    d = sintesi.riassunto(_fonte(ctx, p))
    return {"text": sintesi.testo(d), "data": d, "ids": [x["id"] for x in d["top"]]}


# ---------------------------------------------------------------- registro
def _registra() -> None:
    from tcv import prompt
    attivita = list(prompt.IDS)
    definisci("prompt.list", summary=N_("le richieste per cui TCV prepara un prompt da dare a Claude Code"),
              params={}, example={}, run=_prompt_elenco, read=True, fields=CAMPI_PROMPT,
              notes=N_("In ordine di gruppo: understand (Capire), check (Controllare), fix (Correggere), improve "
                       "(Migliorare). Con --json ogni richiesta ha anche group, group_label, kind (main: le tre del "
                       "gruppo; extra; finding: su un risultato scelto), changes_code, findings (none, optional, "
                       "required), fields (i campi da scegliere nella finestra: name, label, type choice, text, long "
                       "o findings, options con id e label, default, required, quick, placeholder, show_if, help) e "
                       "params (i parametri di prompt.build che usa). I testi sono nella lingua in uso."))
    definisci("prompt.build", summary=N_("il prompt pronto da dare a Claude Code per un'attivita' su un progetto"),
              params={"activity": {"type": "string", "required": True, "values": attivita,
                                   "help": N_("l'attivita' (prompt.list)")},
                      "project": {"type": "progetto",
                                  "help": N_("un progetto di projects.list (predefinito: la cartella di --data)")},
                      "findings": {"type": "string",
                                   "help": N_("id dei risultati separati da virgola (interi o almeno 4 caratteri); "
                                              "obbligatorio per fix_one ed explain")},
                      "scope": {"type": "string", "values": list(prompt.SCOPE),
                                "help": N_("su cosa: all o un gruppo di summary.read (security, bugs, deps, "
                                           "complexity)")},
                      "count": {"type": "string", "values": list(prompt.COUNT),
                                "help": N_("quanti problemi: 5, 10 o all (i piu' gravi)")},
                      "max_findings": {"type": "integer",
                                       "help": N_("quanti risultati al massimo, da 1 a 50 (come count, per "
                                                  "numero)")},
                      "mode": {"type": "string", "values": list(prompt.MODE),
                               "help": N_("come: ask_first (prima il piano, poi il mio ok), proceed (da solo), "
                                          "list_only (solo un elenco, nessun file cambiato)")},
                      "after": {"type": "string", "values": list(prompt.AFTER),
                                "help": N_("alla fine: recheck (ricontrolla con tcv), commit (un commit senza "
                                           "push), nothing")},
                      "notes": {"type": "string", "help": N_("note brevi della persona, in cima al prompt")},
                      "severity": {"type": "string", "values": list(prompt.GRAVITA),
                                   "help": N_("gravita' minima dei risultati (fix, review, release)")},
                      "question": {"type": "string", "help": N_("la domanda, per l'attivita' question")}},
              example={"activity": "fix", "count": "5", "mode": "ask_first"}, run=_prompt_costruisci, read=True,
              notes=N_("Non scrive file. Il testo e' il prompt, nella lingua in uso: comincia con la richiesta in "
                       "maiuscolo e il progetto, poi una riga «campo: valore» per campo. scope, count, mode e after "
                       "valgono solo per le richieste che li hanno in prompt.list (fields); senza, il predefinito. "
                       "Con --json i dati hanno anche activity, group, title, project, path, data, language, choices, "
                       "notes, findings_included, findings_matching, findings (gli id), characters e prompt. Dei "
                       "segreti il prompt da' solo file, riga e regola."))
    definisci("report.read", summary=N_("dove sono i report dell'ultima verifica (json, html, md, txt, pdf...)"),
              params={"project": {"type": "progetto",
                                  "help": N_("un progetto di projects.list (predefinito: la cartella di --data)")}},
              example={}, run=_report_leggi, read=True,
              notes=N_("Un percorso e' null se quel file non c'e'. scanned e' l'ora della verifica (UTC)."))
    definisci("report.write", summary=N_("riscrive report.txt e report.pdf dal report.json dell'ultima verifica"),
              params={"project": {"type": "progetto",
                                  "help": N_("un progetto di projects.list (predefinito: la cartella di --data)")},
                      "formats": {"type": "string", "help": N_("txt, pdf o txt,pdf (predefinito: tutti e due)")}},
              example={}, run=_report_scrivi,
              notes=N_("Ogni verifica li scrive gia' da sola: serve per un report di una versione vecchia o dopo "
                       "aver cambiato lingua. Senza report.json non scrive niente."))
    definisci("preferences.read", summary=N_("le preferenze della persona: la lingua scelta e quella in uso"),
              params={}, example={}, run=_preferenze_leggi, read=True,
              notes=N_("source: option (--lang), env (TCV_LANG), config (.tcv.toml), preference (questa) o "
                       "default (auto: la lingua del sistema)."))
    definisci("preferences.change",
              summary=N_("cambia le preferenze della persona (la lingua di TCV, la vista esperta della finestra)"),
              params={"language": {"type": "string", "values": list(_lingue()),
                                   "help": N_("it, en o auto (la lingua del sistema)")},
                      "expert": {"type": "boolean",
                                 "help": N_("la vista esperta della finestra: colonne, filtri, verdetti, tabella dei "
                                            "progetti e scelte del progetto in piu'")},
                      "window": {"type": "object",
                                 "help": N_("misura e posizione della finestra per la prossima apertura: x, y, width, "
                                            "height (interi, pixel dello schermo) e maximized; la scrive la finestra "
                                            "quando si chiude, preferences.read la rilegge (null se non c'e')")}},
              example={"language": "auto"}, run=_preferenze_cambia,
              notes=N_("Vale per tutti i progetti di questo utente; per la lingua --lang, TCV_LANG e [generale] "
                       "lingua del .tcv.toml contano di piu'."))
    definisci("summary.read", summary=N_("il riassunto di un progetto in parole semplici, per la finestra"),
              params={"project": {"type": "progetto",
                                  "help": N_("un progetto di projects.list (predefinito: la cartella di --data)")}},
              example={}, run=_riassunto_leggi, read=True,
              notes=N_("Dati: project, id, path, data, checked (UTC), score (voto di sicurezza; null se nessun "
                       "motore ha guardato il codice), security_state (full; partial = una parte del codice non e' "
                       "stata guardata; none = non valutabile), not_checked (i linguaggi non guardati: language, "
                       "files, state, missing, reason), quality, state (never; unreadable = report.json rovinato; "
                       "fix = problemi gravi; look = nessun problema grave, ma un voto basso, parziale o non "
                       "valutabile; ok), verdict (una frase), detail, active, serious, buckets (key "
                       "security, bugs, deps, complexity con label, hint, count, serious), top (i 3 peggiori, uno per "
                       "titolo: id, title, where, severity, bucket, places = in quanti posti), all_active (tutti gli "
                       "attivi, anche quelli che non contano), not_counted (quelli che non contano, per motivo: info, "
                       "tests, examples, unused, false_positive, e total), coverage (complete, missing, failed, "
                       "disabled, gaps), age_days, tcv_version, notes (frasi da mostrare: controllo vecchio, versione "
                       "vecchia, controllo incompleto, risultati che non contano), fixable, report_pdf, report_txt, "
                       "report_folder. Si contano i risultati attivi che contano nel punteggio, senza un verdetto "
                       "false_positive; serious = critical o high. I testi sono nella lingua in uso."))


def _lingue():
    from tcv.lingua import SCELTE
    return SCELTE


_registra()
