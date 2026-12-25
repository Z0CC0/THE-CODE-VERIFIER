"""I comandi del registro per i prompt da dare a Claude Code (prompt.*), il report da leggere o stampare
(report.*: report.txt e report.pdf) e le preferenze della persona (preferences.*: la lingua). Stanno qui per non
allungare comandi.py; si registrano quando comandi.py li importa.

I nomi fissi di questi comandi (parametri e chiavi dei dati) sono in inglese, come vuole THE COMMAND dalla
versione 8 per i nomi nuovi."""

from __future__ import annotations

import json
from pathlib import Path

from tcv.comandi import ErroreComando, _json, definisci, testo_lista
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
                                gravita=p.get("severity"), domanda=p.get("question"))
    except prompt.ErrorePrompt as exc:
        dato = "nothing" if exc.dato is None else _json(exc.dato)
        raise ErroreComando(f"prompt.build: {exc.parametro}: given {dato}, {exc.coda}", exc.parametro) from None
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
        testo = tr("{progetto}: nessun report ancora (prima una verifica: scansioni.verifica o progetti.verifica)",
                   progetto=nome)
    else:
        testo = "\n".join(f"{k}: {v if v is not None else '-'}" for k, v in out.items())
    return {"text": testo, "data": out}


def _formati(valore) -> list[str]:
    """txt, pdf o tutti e due (predefinito), nell'ordine fisso."""
    formati = [x.strip().lower() for x in str(valore or ",".join(DOCUMENTI)).split(",") if x.strip()]
    if not formati or any(x not in DOCUMENTI for x in formati):
        raise ErroreComando(f"report.write: formats: given {_json(valore)}, accepted: txt, pdf or txt,pdf "
                            "(separated by commas)", "formats")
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
        raise ErroreComando(f"report.write: {sorgente}: given a report.json that does not parse, accepted: a report "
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
def _riassunto_preferenze() -> dict:
    from tcv import lingua
    return {"language": lingua.preferenza(), "in_use": lingua.lingua(), "source": lingua.fonte(),
            "system": lingua.lingua_di_sistema(), "file": str(lingua.file_preferenze())}


def _preferenze_leggi(ctx, p):
    r = _riassunto_preferenze()
    testo = tr("lingua scelta: {scelta}; in uso: {uso} (da {fonte}); lingua del sistema: {sistema}",
               scelta=r["language"], uso=r["in_use"], fonte=r["source"], sistema=r["system"])
    return {"text": testo, "data": r}


def _preferenze_cambia(ctx, p):
    from tcv import lingua
    if "language" not in p:
        raise ErroreComando("preferences.change: given nothing to change, accepted: language", "language")
    attuali, piu_nuovo = lingua.leggi_preferenze()
    if piu_nuovo:
        raise ErroreComando(f"preferences.change: {lingua.file_preferenze()} was written by a newer version of tcv; "
                            "update tcv to change it")
    valore = p["language"]
    nuove = {**attuali, "schema": lingua.SCHEMA_PREFERENZE, "language": valore}

    def scrivi(_c):
        from tcv.comandi import _scrivi
        path = lingua.file_preferenze()
        _scrivi(path, json.dumps(nuove, ensure_ascii=False, indent=2) + "\n")
        lingua.imposta_preferenza(valore)
        return [path]

    ctx.file_nuovi.append(scrivi)
    return {"text": tr("cambiate preferenze language={valore}", valore=valore),
            "data": {"language": valore, "file": str(lingua.file_preferenze())}}


# ---------------------------------------------------------------- registro
def _registra() -> None:
    from tcv import prompt
    attivita = list(prompt.IDS)
    definisci("prompt.list", summary=N_("le attivita' per cui TCV prepara un prompt da dare a Claude Code"),
              params={}, example={}, run=_prompt_elenco, read=True, fields=CAMPI_PROMPT,
              notes=N_("Con --json ogni attivita' ha anche params: i parametri di prompt.build che usa (name, "
                       "type, values, default, required, help) e findings (none, optional, required). Titoli e "
                       "descrizioni sono nella lingua in uso."))
    definisci("prompt.build", summary=N_("il prompt pronto da dare a Claude Code per un'attivita' su un progetto"),
              params={"activity": {"type": "string", "required": True, "values": attivita,
                                   "help": N_("l'attivita' (prompt.list)")},
                      "project": {"type": "progetto",
                                  "help": N_("un progetto di progetti.list (predefinito: la cartella di --data)")},
                      "findings": {"type": "string",
                                   "help": N_("id dei risultati separati da virgola (interi o almeno 4 caratteri); "
                                              "obbligatorio per fix_one ed explain")},
                      "max_findings": {"type": "integer",
                                       "help": N_("quanti risultati al massimo, da 1 a 50 (predefinito 10)")},
                      "severity": {"type": "string", "values": list(prompt.GRAVITA),
                                   "help": N_("gravita' minima dei risultati (fix, review, release)")},
                      "question": {"type": "string", "help": N_("la domanda, per l'attivita' question")}},
              example={"activity": "fix"}, run=_prompt_costruisci, read=True,
              notes=N_("Non scrive file. Il testo e' il prompt, nella lingua in uso; con --json i dati hanno "
                       "anche activity, title, project, path, data, language, findings_included, "
                       "findings_matching, findings (gli id), characters e prompt. Dei segreti il prompt da' solo "
                       "file, riga e regola."))
    definisci("report.read", summary=N_("dove sono i report dell'ultima verifica (json, html, md, txt, pdf...)"),
              params={"project": {"type": "progetto",
                                  "help": N_("un progetto di progetti.list (predefinito: la cartella di --data)")}},
              example={}, run=_report_leggi, read=True,
              notes=N_("Un percorso e' null se quel file non c'e'. scanned e' l'ora della verifica (UTC)."))
    definisci("report.write", summary=N_("riscrive report.txt e report.pdf dal report.json dell'ultima verifica"),
              params={"project": {"type": "progetto",
                                  "help": N_("un progetto di progetti.list (predefinito: la cartella di --data)")},
                      "formats": {"type": "string", "help": N_("txt, pdf o txt,pdf (predefinito: tutti e due)")}},
              example={}, run=_report_scrivi,
              notes=N_("Ogni verifica li scrive gia' da sola: serve per un report di una versione vecchia o dopo "
                       "aver cambiato lingua. Senza report.json non scrive niente."))
    definisci("preferences.read", summary=N_("le preferenze della persona: la lingua scelta e quella in uso"),
              params={}, example={}, run=_preferenze_leggi, read=True,
              notes=N_("source: option (--lang), env (TCV_LANG), config (.tcv.toml), preference (questa) o "
                       "default (auto: la lingua del sistema)."))
    definisci("preferences.change", summary=N_("cambia le preferenze della persona (la lingua di TCV)"),
              params={"language": {"type": "string", "values": list(_lingue()),
                                   "help": N_("it, en o auto (la lingua del sistema)")}},
              example={"language": "auto"}, run=_preferenze_cambia,
              notes=N_("Vale per tutti i progetti di questo utente; --lang, TCV_LANG e [generale] lingua del "
                       ".tcv.toml contano di piu'."))


def _lingue():
    from tcv.lingua import SCELTE
    return SCELTE


_registra()
