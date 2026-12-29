"""Il registro dei comandi di THE CODE VERIFIER (sistema dei comandi, vedi AGENTS.md).

Il registro non conosce la riga di comando: `comandi_cli.py` lo usa per i
verbi, `leggi.py` per le domande sui dati, e i sottocomandi classici
(`tcv init`, `tcv hook`, `tcv review apply`) chiamano gli stessi comandi.

La cartella dei dati e' quella del progetto analizzato. Lo stato sta nei file
che THE CODE VERIFIER usa gia':
- `tcv-report/report.json`  -> area `findings` (si scrive solo con una scansione)
- `.tcv-reviews.json`       -> area `verdicts`
- `.tcv-history.jsonl`      -> area `scans`
- `.tcv.toml`               -> `settings` (sotto-cose: `suppressions`)
- gli strumenti installati  -> area `tools` (sola lettura)

I nomi che si stampano sono in inglese; il codice qui dentro usa ancora quelli italiani (aree nello stato,
parametri nelle definizioni, chiavi dei dati): la traduzione e' in `nomi.py`.
- `events.jsonl`            -> il registro degli eventi (in un repository Git finisce in `.git/info/exclude`)

I comandi lavorano sullo stato in memoria e segnano cosa scrivere; solo
`commit` tocca il disco.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from tcv import __version__
from tcv import models
from tcv import nomi as _nomi
from tcv.lingua import N_, tr, tr_n
from tcv.voto import NONE, PARTIAL, numero
from tcv import correzioni_semplifica as _correzioni_semplifica
from tcv import correzioni_sicurezza as _correzioni_sicurezza
from tcv import correzioni_strumenti as _correzioni_strumenti

PROGRAMMA = "tcv"
SCHEMA_VERDETTI = 1
SCHEMA_REPORT = 1
REPORT_DIR = "tcv-report"
EVENTI = "events.jsonl"
EVENTI_V7 = "eventi.jsonl"   # il nome della guida v7: si legge e si converte alla prima scrittura
MAX_EVENTI = 1000
LIMITE = 20

TIPI_BASE = ("string", "integer", "number", "boolean", "object", "list")
RIFERIMENTI = {"finding": "findings", "verdict": "verdicts", "scan": "scans", "tool": "tools", "project": "projects",
               "rule": "rules"}
AREE = ("findings", "verdicts", "scans", "tools", "projects", "rules")
_AREA_INTERNA = {v: k for k, v in _nomi.AREE.items()}  # findings -> risultati (il nome nello stato)
NOT_COMMANDS = [
    (N_("installare gli strumenti di sistema"), N_("tcv setup installa quelli che servono ai progetti seguiti (pip, npm, "
                                                 "winget, brew o scaricati da GitHub): dice quanto pesano e chiede una "
                                                 "volta sola")),
    (N_("guardare il report"), N_("tcv-report/report.html si apre nel browser")),
    (N_("usare la finestra"), N_("tcv finestra la apre per una persona; i suoi bottoni lanciano questi stessi comandi")),
    (N_("riverificare i file mentre cambiano"), N_("tcv scan --watch resta acceso finche' non lo si ferma con Ctrl+C")),
]


class CommandError(Exception):
    """Errore di chi chiama (parametro sbagliato, riferimento non trovato...)."""

    def __init__(self, messaggio: str, parametro: str | None = None):
        super().__init__(messaggio)
        self.parametro = parametro


# I nomi della guida v7 restano per chi li importa ancora (collaudi, script).
ErroreComando = CommandError
NON_COMANDI = NOT_COMMANDS


# ------------------------------------------------------------------- testi
def valore_testo(v) -> str:
    """Un valore in un testo su una riga (regola 59)."""
    if isinstance(v, str):
        if v == "":
            return "-"
        if "\n" in v or "\r" in v:
            return json.dumps(v, ensure_ascii=False)
        return v
    return json.dumps(v, ensure_ascii=False)


def elenco(voci) -> str:
    """Le liste nei messaggi (regola 9)."""
    voci = [str(v) for v in voci]
    if not voci:
        return "nothing"
    return ", ".join(voci[:20]) + (", …" if len(voci) > 20 else "")


def _json(v) -> str:
    return json.dumps(v, ensure_ascii=False, separators=(",", ":"))


INTERO_MIN, INTERO_MAX = -2 ** 63, 2 ** 63 - 1   # regola 110: gli interi stanno in 64 bit
PROFONDITA_MAX = 100                             # regola 111
_SURROGATO = re.compile("[\ud800-\udfff]")


class NonJSON(ValueError):
    """Un testo che la regola 99 (e 110-112) non considera JSON."""


def _intero_json(testo: str) -> int:
    v = int(testo)
    if not INTERO_MIN <= v <= INTERO_MAX:
        raise NonJSON(testo)
    return v


def _decimale_json(testo: str):
    v = float(testo)
    if v != v or v in (float("inf"), float("-inf")):
        raise NonJSON(testo)   # troppo grande per un numero a 64 bit
    if v.is_integer():         # giudicato dopo la conversione: 9223372036854775807.0 arriva a 2^63
        if not INTERO_MIN <= v < 2 ** 63:
            raise NonJSON(testo)
        return int(v)          # un numero intero torna con le sue cifre esatte (3.0 -> 3)
    return v


def _costante_json(nome: str):
    raise NonJSON(nome)        # NaN, Infinity, -Infinity


def json_rigoroso(testo: str):
    """Il JSON dato al programma (--params, --params-file, righe di run, valori object e list dal terminale), come lo
    vuole THE COMMAND: niente NaN e Infinity, interi solo in 64 bit, numeri che stanno in un double, al massimo 100
    livelli, niente meta' di una coppia surrogata. Altrimenti NonJSON (un ValueError)."""
    try:
        v = json.loads(testo, parse_int=_intero_json, parse_float=_decimale_json, parse_constant=_costante_json)
    except RecursionError:
        raise NonJSON("troppi livelli") from None
    except json.JSONDecodeError as exc:
        raise NonJSON(str(exc)) from None
    da_vedere = [(v, 1)]
    while da_vedere:
        x, livello = da_vedere.pop()
        if isinstance(x, (dict, list)):
            if livello > PROFONDITA_MAX:
                raise NonJSON("troppi livelli")
            for k, figlio in (x.items() if isinstance(x, dict) else enumerate(x)):
                if isinstance(k, str) and _SURROGATO.search(k):
                    raise NonJSON("surrogato")
                da_vedere.append((figlio, livello + 1))
        elif isinstance(x, str) and _SURROGATO.search(x):
            raise NonJSON("surrogato")
    return v


def proietta(voce: dict, campi: list[str]) -> dict:
    return {c: voce.get(c) for c in campi}


def riga_voce(voce: dict, campi: list[str]) -> str:
    """Una voce di una lista: i campi separati da due spazi, l'id corto."""
    parti = []
    for c in campi:
        v = voce.get(c)
        parti.append(v[:8] if c == "id" and isinstance(v, str) else valore_testo(v))
    return "  ".join(parti)


def testo_lista(voci: list[dict], campi: list[str]) -> str:
    return "\n".join(riga_voce(v, campi) for v in voci) if voci else "nothing"


def testo_cosa(cosa: dict) -> str:
    """Una cosa sola: una riga `campo: valore` per campo, l'id intero; i campi con i nomi inglesi (nomi.py)."""
    righe = [f"{k}: {valore_testo(v)}" for k, v in _nomi.in_inglese(cosa).items()
             if k != "schema" and not k.startswith("_")]
    return "\n".join(righe) if righe else "nothing"


def testo_locale(v) -> str:
    """Un testo del registro (sommario, note, aiuto di un parametro) nella lingua in uso. Una tupla di pezzi si
    unisce, ognuno tradotto a parte (i pezzi che non sono nel catalogo restano come sono)."""
    if isinstance(v, tuple):
        return "".join(tr(x) for x in v)
    return tr(v) if v else ""


# ------------------------------------------------------------------ registro
@dataclass
class Comando:
    id: str
    summary: str
    params: dict
    example: dict
    run: Callable
    read: bool = False
    irreversible: bool = False
    notes: str | tuple = ""   # una tupla di testi si unisce (ognuno tradotto a parte)
    fields: list[str] | None = None
    interni: dict = field(default_factory=dict)   # nome del parametro -> nome con cui lo legge `run` (nomi.py)

    @property
    def sinonimi(self) -> dict:
        """I nomi italiani di prima dei parametri -> quelli di adesso."""
        return {i: n for n, i in self.interni.items() if i != n}

    def sommario(self) -> str:
        """Il sommario nella lingua in uso."""
        return testo_locale(self.summary)

    def note(self) -> str:
        """Le note nella lingua in uso."""
        return testo_locale(self.notes)

    def descrizione(self) -> dict:
        parametri = {}
        for nome, spec in self.params.items():
            d = {"type": spec["type"], "required": bool(spec.get("required"))}
            if "values" in spec:
                d["values"] = list(spec["values"])
            if "help" in spec:
                d["help"] = testo_locale(spec["help"])
            parametri[nome] = d
        return {"id": self.id, "summary": self.sommario(), "params": parametri,
                "example": self.example, "read": self.read,
                "irreversible": self.irreversible, "notes": self.note(), "fields": self.fields}

    @property
    def chiave(self) -> str:
        """La chiave che identifica una voce (regola 15)."""
        return "id" if not self.fields or "id" in self.fields else self.fields[0]


REGISTRO: dict[str, Comando] = {}
# I nomi italiani restano come sinonimi sulla riga di comando, mai in cio' che si stampa: quelli fino alla 1.1.5
# (risultati.list, settings.cambia...) e quelli della guida v7 (risultati.elenco, impostazioni.leggi...).
ALIAS: dict[str, str] = {}
_ID_DI_PRIMA = {nuovo: vecchio for vecchio, nuovo in _nomi.COMANDI.items()}


def id_comando(cid: str) -> str:
    """L'id del comando, anche se scritto con un nome di prima."""
    return ALIAS.get(cid, cid)


def definisci(id: str, *, summary: str, params: dict, example: dict, run: Callable,
              read: bool = False, irreversible: bool = False, notes: str | tuple = "",
              fields: list[str] | None = None) -> None:
    """`params` ed `example` si possono scrivere con i nomi italiani: nel registro entrano quelli di nomi.py, e
    `run` riceve i parametri con i nomi scritti qui."""
    pubblici, interni = {}, {}
    for nome, spec in params.items():
        n = _nomi.parametro(nome)
        if n in pubblici:
            raise ValueError(f"{id}: {nome} e {interni[n]} hanno lo stesso nome inglese {n}")
        pubblici[n] = {**spec, "type": _nomi.tipo(spec["type"])}
        interni[n] = nome
    if {i for n, i in interni.items() if i != n} & set(pubblici):
        raise ValueError(f"{id}: un nome di prima e' anche il nome di un altro parametro")
    esempio = {_nomi.parametro(k): v for k, v in example.items()}
    campi = [_nomi.campo(c, id) for c in fields] if fields else fields
    REGISTRO[id] = Comando(id, summary, pubblici, esempio, run, read, irreversible, notes, campi, interni)
    vecchio = _ID_DI_PRIMA.get(id, id)
    area, azione = vecchio.split(".", 1)
    v7 = f"{'impostazioni' if area == 'settings' else area}.{ {'list': 'elenco', 'read': 'leggi'}.get(azione, azione)}"
    for sinonimo in {vecchio, v7} - {id}:
        ALIAS[sinonimo] = id
    if id == "ci.show":  # nella 0.4.9 si chiamava ci.leggi / ci.read, fino alla 1.1.5 ci.mostra
        ALIAS.update({"ci.leggi": id, "ci.read": id})


# ------------------------------------------------------------------ contesto
@dataclass
class Contesto:
    dati: Path
    stato: dict
    originali: dict = field(default_factory=dict)        # dati come letti, per sapere se cambiano
    file_nuovi: list = field(default_factory=list)       # funzioni scrivi(ctx) -> [percorsi]
    cancella: list = field(default_factory=list)         # (tipo, percorso)
    eventi: list = field(default_factory=list)
    ultimo: str | None = None
    saltati: list[str] = field(default_factory=list)     # file scritti da una versione piu' nuova
    rotti: dict[str, str] = field(default_factory=dict)  # file che non si leggono -> errore
    report: dict | None = None                           # report.json come letto
    forza_toml: bool = False
    ultima_scansione: object = None                       # ScanResult dell'ultima scansione di questo contesto
    scarti: list = field(default_factory=list)            # cartelle provvisorie da buttare se non c'e' commit
    prova: bool = False                                   # --dry-run: niente chiamate a pagamento (Claude)
    _strumenti: list | None = None

    def lista(self, area: str) -> list[dict]:
        area = _AREA_INTERNA.get(area, area)
        if area == "risultati":
            from tcv.sintesi import in_vigore
            return in_vigore(self.stato[area], {v["id"]: v for v in self.stato.get("verdetti") or []}, self.report,
                             self.dati)
        if area == "regole":  # le pagine delle regole: dati di TCV, uguali per ogni progetto (sola lettura)
            from tcv import pagine
            return list(pagine.tutte().values())
        if area == "strumenti":
            if self._strumenti is None:
                from tcv.cli import tool_rows
                self._strumenti = [{"id": r["name"], "nome": r["name"],
                                    **{k: v for k, v in r.items() if k != "name"}} for r in tool_rows()]
            return self._strumenti
        return self.stato[area]

    def radice(self) -> dict:
        return {**{a: self.lista(a) for a in AREE}, "settings": self.stato["impostazioni"]}


def _leggi(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError):
        return None


def _schema_nuovo(data, conosciuto: int) -> bool:
    """Regola 47: senza schema vale 1; uno schema non numerico e' una versione piu' nuova."""
    s = data.get("schema", 1) if isinstance(data, dict) else 1
    if isinstance(s, bool) or not isinstance(s, (int, float)):
        return True
    return s > conosciuto


class ErroreDati(Exception):
    """La cartella dei dati non c'e'."""


def carica(dati: Path) -> Contesto:
    """Legge lo stato dalla cartella dei dati (il progetto)."""
    dati = Path(dati).resolve()
    if not dati.is_dir():
        raise ErroreDati(str(dati))
    ctx = Contesto(dati, {})
    ctx.stato["risultati"] = _carica_risultati(ctx)
    ctx.stato["verdetti"] = _carica_verdetti(ctx)
    ctx.stato["scansioni"] = _carica_scansioni(ctx)
    from tcv import progetti
    elenco_progetti, saltato = progetti.carica()  # globale: nella cartella di TCV, non nel progetto
    ctx.stato["progetti"] = elenco_progetti
    ctx.originali["progetti"] = copy.deepcopy(elenco_progetti)
    if saltato:
        ctx.saltati.append(str(progetti.file_elenco()))
    testo = _leggi(dati / ".tcv.toml")
    ctx.originali[".tcv.toml"] = testo
    ctx.stato["toml"] = testo or ""
    try:
        ctx.stato["impostazioni"] = _impostazioni(ctx, ctx.stato["toml"])
    except ValueError as exc:
        ctx.rotti[".tcv.toml"] = str(exc)
        ctx.stato["impostazioni"] = _impostazioni(ctx, "")
        ctx.stato["impostazioni"]["avvisi"].insert(0, tr(".tcv.toml non si legge: {exc}", exc=exc))
    return ctx


def _etichetta(f: dict) -> str:
    loc = f"{f.get('path') or '-'}" + (f":{f['line']}" if f.get("line") else "")
    return f"{f.get('tool')}/{f.get('rule_id')} {loc}"


_TRADUZIONI = ("message_en", "trace_en", "notes_en", "notes_it", "rewrite")


def voce_risultato(f: dict) -> dict:
    """Un risultato del report come voce del registro: messaggio, note, percorso dei dati e riscrittura piu' corta nella
    lingua in uso (lingua.messaggio_di, note_di, percorso_di, riscrittura_di); le traduzioni salvate a parte non restano
    nella voce."""
    voce = {"id": f["fingerprint"], "nome": _etichetta(f),
            **{k: v for k, v in f.items() if k != "fingerprint" and k not in _TRADUZIONI}}
    if any(f.get(k) for k in _TRADUZIONI):
        from tcv.lingua import messaggio_di, note_di, percorso_di, riscrittura_di
        voce.update(message=messaggio_di(f), notes=note_di(f), trace=percorso_di(f))
        if f.get("rewrite"):
            voce["rewrite"] = riscrittura_di(f)
    return voce


def _carica_risultati(ctx: Contesto) -> list[dict]:
    text = _leggi(ctx.dati / REPORT_DIR / "report.json")
    try:
        data = json.loads(text) if text else None
    except json.JSONDecodeError:
        data = None  # un file che non si legge vale come assente
    if not isinstance(data, dict):
        return []
    if _schema_nuovo(data, SCHEMA_REPORT):
        ctx.saltati.append(f"{REPORT_DIR}/report.json")
        return []
    ctx.report = data
    return [voce_risultato(f) for f in data.get("findings", []) if f.get("fingerprint")]


_CAMPI_VERDETTO = ("verdict", "reason", "severity", "fix", "reviewer", "date", "scade")


def _carica_verdetti(ctx: Contesto) -> list[dict]:
    text = _leggi(ctx.dati / ".tcv-reviews.json")
    try:
        data = json.loads(text) if text else None
    except json.JSONDecodeError:
        data = None
    ctx.originali[".tcv-reviews.json"] = None
    if not isinstance(data, dict):
        return []
    if _schema_nuovo(data, SCHEMA_VERDETTI):
        ctx.saltati.append(".tcv-reviews.json")
        return []
    out = []
    for r in data.get("reviews", []):
        if isinstance(r, dict) and r.get("fingerprint"):
            voce = {"id": r["fingerprint"], "nome": r.get("label") or r["fingerprint"]}
            voce.update({k: r.get(k) for k in _CAMPI_VERDETTO})
            out.append(voce)
    ctx.originali[".tcv-reviews.json"] = copy.deepcopy(out)
    return out


def _id_scansione(entry: dict) -> str:
    return hashlib.sha1(json.dumps([entry.get("date"), entry.get("commit")]).encode(),
                        usedforsecurity=False).hexdigest()[:12]


def _carica_scansioni(ctx: Contesto) -> list[dict]:
    text = _leggi(ctx.dati / ".tcv-history.jsonl")
    out = []
    for line in (text or "").splitlines():
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(e, dict) and e.get("date"):
            out.append({"id": _id_scansione(e), "nome": e["date"], **e})
    ctx.originali[".tcv-history.jsonl"] = copy.deepcopy(out) if text is not None else None
    return out


# Impostazioni modificabili: nome del parametro -> (sezione, chiave, specifica)
IMPOSTAZIONI = {
    "soglia": ("gate", "fail_on", {"type": "string", "values": ["critical", "high", "medium", "low", "info", "none"],
                                   "help": N_("gravita' che fa fallire tcv scan; none = mai")}),
    "solo_nuovi": ("gate", "only_new", {"type": "boolean", "help": N_("con un confronto, la soglia guarda solo i nuovi")}),
    "errore_strumenti": ("gate", "fail_on_tool_error",
                         {"type": "boolean", "help": N_("tcv scan esce con 3 se uno strumento fallisce")}),
    "escludi": ("scan", "exclude", {"type": "list", "help": N_("cartelle (con / finale) o glob da non analizzare")}),
    "disattiva": ("scan", "disable", {"type": "list", "help": N_("strumenti da non eseguire")}),
    "timeout": ("scan", "timeout", {"type": "integer", "help": N_("secondi massimi per strumento (10-86400)")}),
    "regole_semgrep": ("semgrep", "config", {"type": "list", "help": N_("regole Opengrep/Semgrep, es. p/python")}),
    "regole_incluse": ("semgrep", "bundled_rules", {"type": "boolean", "help": N_("usa anche le regole incluse")}),
    "soglia_complessita": ("complexity", "threshold", {"type": "integer", "help": N_("complessita' massima (1-1000)")}),
    "tipi_completi": ("types", "check_untyped", {"type": "boolean", "help": N_("mypy anche sulle funzioni senza tipi")}),
    "pyright": ("types", "pyright", {"type": "boolean", "help": N_("pyright anche se il progetto non lo configura")}),
    "dipendenze_online": ("dependencies", "online", {"type": "boolean", "help": N_("interroga PyPI e npm")}),
    "cache": ("cache", "enabled", {"type": "boolean", "help": N_("riusa i risultati se nessun file e' cambiato")}),
    "test": ("tests", "enabled", {"type": "boolean",
                                  "help": N_("esegue i test del progetto (eseguono codice: solo se sicuri)")}),
    "mutazioni": ("mutation", "enabled", {"type": "boolean",
                                          "help": N_("mutation testing con mutmut o Stryker: esegue i test molte volte "
                                                     "(lento; eseguono codice: solo se sicuri)")}),
    "link_online": ("links", "online", {"type": "boolean", "help": N_("lychee controlla anche i link verso internet")}),
    "todo_giorni": ("todo", "days", {"type": "integer",
                                     "help": N_("eta' in giorni oltre la quale un TODO o FIXME si segnala (1-36500)")}),
}
STATO_IMPOSTAZIONI = ("soglia", "solo_nuovi", "escludi", "disattiva", "cache", "timeout")


def _config(toml_text: str):
    from tcv.config import _from_dict
    from tcv.toml_edit import parse

    try:
        return _from_dict(parse(toml_text) if toml_text else {})
    except ValueError:
        raise
    except Exception as exc:  # tomllib.TOMLDecodeError e' un ValueError; altro = valore sbagliato
        raise ValueError(str(exc)) from None


def _impostazioni(ctx: Contesto, toml_text: str) -> dict:
    from tcv import claude_hook
    from tcv.hooks import MARKER

    eff = _config(toml_text).effective()
    valori = {}
    for nome, (sez, chiave, _spec) in IMPOSTAZIONI.items():
        v = eff[sez][chiave]
        valori[nome] = "none" if nome == "soglia" and v is None else v
    hook = ctx.dati / ".git" / "hooks" / "pre-commit"
    testo = _leggi(hook) or ""
    m = re.search(r"--fail-on (\w+)", testo)
    return {
        "file": bool(toml_text),
        **valori,
        "soppressioni": [{"posizione": i, "regola": s["rule"], "percorso": s["path"], "strumento": s["tool"],
                          "motivo": s["reason"], "fino_alla_correzione": bool(s.get("fino_alla_correzione"))}
                         for i, s in enumerate(eff["suppress"])],
        "avvisi": list(eff["warnings"]),
        "hook": {"git": (ctx.dati / ".git").is_dir(), "installato": MARKER in testo,
                 "soglia": m.group(1) if MARKER in testo and m else None,
                 "altro_hook": bool(testo) and MARKER not in testo},
        "claude_hook": {ambito: voce["installed"] for ambito, voce in claude_hook.stato(ctx.dati).items()},
    }


# ------------------------------------------------------------ parametri
def _va_bene(spec: dict) -> str:
    """Cosa va bene per un parametro: l'elenco dei valori o il nome del tipo (regola 10)."""
    return ", ".join(spec["values"]) if spec.get("values") else spec["type"]


_BOOL = {"true": True, "false": False, "on": True, "off": False, "yes": True, "no": False,
         "si": True, "sì": True, "1": True, "0": False}


def _converti(cid: str, nome: str, spec: dict, valore, da_terminale: bool):
    """Passo 4 di 2.4: dal testo del terminale o dal tipo JSON al tipo dichiarato."""
    tipo = spec["type"]

    def errore():
        return CommandError(f"{cid}: {nome}: given {_json(valore)}, accepted: {tipo}", nome)

    if da_terminale and tipo == "object" and isinstance(valore, dict):
        return valore  # costruito con nome.chiave=valore
    if da_terminale:
        s = str(valore)
        if tipo == "string" or tipo in RIFERIMENTI:
            return s
        if tipo in ("integer", "number") and re.fullmatch(r"[+-]?[0-9]+", s):  # solo 0-9: \d prende altri alfabeti
            if not INTERO_MIN <= int(s) <= INTERO_MAX:
                raise errore()  # regola 110: oltre i 64 bit
            return int(s)
        if tipo == "number":
            if not re.fullmatch(r"[+-]?[0-9]+\.[0-9]+", s) or not abs(float(s)) < 2 ** 63:
                raise errore()
            return float(s)
        if tipo == "integer":
            raise errore()
        if tipo == "boolean":
            if s.lower() not in _BOOL:
                raise errore()
            return _BOOL[s.lower()]
        try:
            out = json_rigoroso(s)
        except NonJSON:
            raise errore() from None
        if not isinstance(out, dict if tipo == "object" else list):
            raise errore()
        return out
    if tipo == "string" or tipo in RIFERIMENTI:
        if not isinstance(valore, str):
            raise errore()
        return valore
    if tipo == "integer":
        if isinstance(valore, bool) or not isinstance(valore, (int, float)) or valore != int(valore):
            raise errore()
        return int(valore)
    if tipo == "number":
        if isinstance(valore, bool) or not isinstance(valore, (int, float)):
            raise errore()
        return valore
    if tipo == "boolean":
        if not isinstance(valore, bool):
            raise errore()
        return valore
    if not isinstance(valore, dict if tipo == "object" else list):
        raise errore()
    return valore


def controlla(cid: str, params: dict, da_terminale: bool | set = False) -> dict:
    """Il controllo comune di 2.4, nell'ordine della regola 31: E1, tutti gli E2,
    tutti gli E3, le conversioni, i `valori`. Si riporta il primo errore.

    `da_terminale`: True (tutti), False (nessuno) o l'insieme dei nomi scritti come nome=valore.
    """
    cmd = REGISTRO.get(ALIAS.get(cid, cid))
    if cmd is None:
        raise CommandError(f'{cid}: unknown command; see "commands"')
    cid = cmd.id
    params, da_terminale = _nomi_di_adesso(cmd, params, da_terminale)
    term = (lambda n: n in da_terminale) if isinstance(da_terminale, set) else (lambda n: bool(da_terminale))
    for nome in params:
        if nome not in cmd.params:
            raise CommandError(f"{cid}: {nome}: unknown parameter; accepted: {elenco(cmd.params)}", nome)
    presenti = {n: v for n, v in params.items() if not (v is None and not term(n))}  # null = mancante
    for nome, spec in cmd.params.items():
        if spec.get("required") and nome not in presenti:
            raise CommandError(f"{cid}: {nome}: given nothing, accepted: {_va_bene(spec)}", nome)
    valori = {}
    for nome, spec in cmd.params.items():
        if nome in presenti:
            valori[nome] = _converti(cid, nome, spec, presenti[nome], term(nome))
    for nome, spec in cmd.params.items():
        if nome in valori and spec.get("values"):
            for v in spec["values"]:
                if str(valori[nome]).lower() == v.lower():
                    valori[nome] = v
                    break
            else:
                if _nomi.VALORI.get(str(valori[nome]).lower()) in spec["values"]:  # un valore italiano di prima
                    valori[nome] = _nomi.VALORI[str(valori[nome]).lower()]
                    continue
                raise CommandError(f"{cid}: {nome}: given {_json(presenti[nome])}, accepted: {elenco(spec['values'])}",
                                    nome)
    return valori


def _nomi_di_adesso(cmd: Comando, params: dict, da_terminale: bool | set) -> tuple[dict, bool | set]:
    """I parametri scritti con i nomi italiani di prima (nomi.py), con quelli di adesso."""
    sinonimi = cmd.sinonimi
    if not any(n in sinonimi and n not in cmd.params for n in params):
        return params, da_terminale
    adesso = (lambda n: n if n in cmd.params else sinonimi.get(n, n))
    out = {}
    for nome, v in params.items():
        if adesso(nome) in out:
            raise CommandError(f"{cmd.id}: {adesso(nome)}: given twice (the old name of {adesso(nome)} is "
                               f"{cmd.interni[adesso(nome)]})", adesso(nome))
        out[adesso(nome)] = v
    if isinstance(da_terminale, set):
        da_terminale = {adesso(n) for n in da_terminale}
    return out, da_terminale


def _corti(cose: list[dict]) -> str:
    return elenco(f'{c["id"][:8]} "{c.get("nome", "")}"' for c in cose)


def risolvi(ctx: Contesto, cid: str, nome: str, tipo: str, valore: str) -> dict:
    """Riferimento (2.5): $last, id intero, nome, inizio dell'id (almeno 4 caratteri)."""
    cose = ctx.lista(RIFERIMENTI[tipo])
    v = str(valore)
    if v == "$last":
        trovate = [c for c in cose if ctx.ultimo is not None and c["id"] == ctx.ultimo]
    else:
        trovate = [c for c in cose if c["id"] == v]
        if not trovate:
            trovate = [c for c in cose if str(c.get("nome", "")).lower() == v.lower()]
        if not trovate and len(v) >= 4:
            trovate = [c for c in cose if c["id"].lower().startswith(v.lower())]
    if len(trovate) == 1:
        return trovate[0]
    if len(trovate) > 1:
        raise CommandError(f"{cid}: {nome}: given {_json(valore)}, matches {len(trovate)}: "
                            f"{_corti(trovate)}; use the id", nome)
    raise CommandError(f"{cid}: {nome}: given {_json(valore)}, accepted: one of these: {_corti(cose)}", nome)


def _nome_pubblico(cmd: Comando, cid: str, exc: CommandError) -> None:
    """Un errore scritto dentro un comando nomina il parametro col nome interno (italiano): fuori va col nome
    pubblico, sia in «param» sia in testa al messaggio («<cid>: <parametro>: given ...»)."""
    pubblico = {i: n for n, i in cmd.interni.items() if i != n}
    if exc.parametro in pubblico:
        exc.parametro = pubblico[exc.parametro]
    testo = str(exc)
    testa, _, resto = testo.partition(": ")
    nome, sep, coda = resto.partition(": ")
    if testa == cid and sep and nome in pubblico:
        exc.args = (f"{cid}: {pubblico[nome]}: {coda}",) + exc.args[1:]


def esegui(ctx: Contesto, cid: str, params: dict, da_terminale: bool | set = False) -> dict:
    """Controlla i parametri, risolve i riferimenti ed esegue. Restituisce
    {"text", "ids", "data"}. Per i comandi non di lettura segna l'evento."""
    valori = controlla(cid, params, da_terminale)
    cid = id_comando(cid)
    cmd = REGISTRO[cid]
    for nome, spec in cmd.params.items():
        if spec["type"] in RIFERIMENTI and nome in valori:
            valori[nome] = risolvi(ctx, cid, nome, spec["type"], valori[nome])
    try:
        res = cmd.run(ctx, {cmd.interni.get(n, n): v for n, v in valori.items()})
    except CommandError as exc:
        _nome_pubblico(cmd, cid, exc)
        raise
    res.setdefault("ids", [])
    res.setdefault("data", None)
    if cmd.irreversible and not res["text"].endswith(", cannot be undone"):
        res["text"] += ", cannot be undone"
    if not cmd.read:
        ctx.eventi.append({"command": cid, "ids": list(res["ids"]), "text": res["text"]})
    return res


# ------------------------------------------------------------------ commit
def _scrivi(path: Path, testo: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(testo)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _verdetti_su_disco(ctx: Contesto) -> str:
    reviews = []
    for r in ctx.stato["verdetti"]:
        voce = {"fingerprint": r["id"], **{k: r.get(k) for k in _CAMPI_VERDETTO
                                           if k != "scade" or r.get("scade")}}
        if r.get("nome") and r["nome"] != r["id"]:
            voce["label"] = r["nome"]
        reviews.append(voce)
    return json.dumps({"schema": SCHEMA_VERDETTI, "version": 1, "reviews": reviews},
                      indent=2, ensure_ascii=False) + "\n"


def _storico_su_disco(ctx: Contesto) -> str:
    return "".join(json.dumps({k: v for k, v in e.items() if k not in ("id", "nome")}, ensure_ascii=False) + "\n"
                   for e in ctx.stato["scansioni"])


def _toml_cambiato(ctx: Contesto) -> bool:
    nuovo, prima = ctx.stato["toml"], ctx.originali[".tcv.toml"]
    if prima is not None:
        return nuovo != prima
    if not nuovo:
        return False
    if ctx.forza_toml:
        return True
    # un file che manca vale come impostazioni di partenza: si crea solo se diverse (regola 23)
    return _config(nuovo).effective() | {"file": None} != _config("").effective()


def commit(ctx: Contesto) -> list[str]:
    """Scrive su disco, in quest'ordine: file nuovi, stato (solo se cambia),
    cancellazioni, eventi. Restituisce i file scritti."""
    scritti: list[str] = []
    # 1. file nuovi (report, grafico, hook): calcolati adesso, dallo stato finale
    for scrivi in ctx.file_nuovi:
        scritti += [str(p) for p in (scrivi(ctx) or [])]
    # 2. lo stato: solo i file i cui dati cambiano
    verdetti = [dict(r) for r in ctx.stato["verdetti"]]
    if ".tcv-reviews.json" not in ctx.saltati and verdetti != (ctx.originali[".tcv-reviews.json"] or []):
        _scrivi(ctx.dati / ".tcv-reviews.json", _verdetti_su_disco(ctx))
        ctx.originali[".tcv-reviews.json"] = copy.deepcopy(verdetti)
        scritti.append(str(ctx.dati / ".tcv-reviews.json"))
    if ctx.stato["scansioni"] != (ctx.originali[".tcv-history.jsonl"] or []):
        _scrivi(ctx.dati / ".tcv-history.jsonl", _storico_su_disco(ctx))
        ctx.originali[".tcv-history.jsonl"] = copy.deepcopy(ctx.stato["scansioni"])
        scritti.append(str(ctx.dati / ".tcv-history.jsonl"))
    if _toml_cambiato(ctx):
        _scrivi(ctx.dati / ".tcv.toml", ctx.stato["toml"])
        ctx.originali[".tcv.toml"] = ctx.stato["toml"]
        scritti.append(str(ctx.dati / ".tcv.toml"))
    if ctx.stato["progetti"] != ctx.originali["progetti"]:
        from tcv import progetti
        scritti.append(str(progetti.scrivi_elenco(ctx.stato["progetti"])))
        ctx.originali["progetti"] = copy.deepcopy(ctx.stato["progetti"])
    # 3. le cancellazioni, se lo stato finale non usa piu' la cosa
    for tipo, rel in ctx.cancella:
        if tipo == "hook" and not ctx.stato["impostazioni"]["hook"]["installato"]:
            from tcv.hooks import MARKER
            path = ctx.dati / rel
            if MARKER in (_leggi(path) or ""):
                path.unlink()
                scritti.append(str(path))
    # 4. gli eventi, con lo stesso momento per tutti (regola 48)
    if ctx.eventi:
        path = ctx.dati / EVENTI
        righe = _righe_eventi(ctx.dati)
        n = _ultimo_evento(righe)
        quando = datetime.now(timezone.utc).isoformat(timespec="seconds")
        for e in ctx.eventi:
            n += 1
            righe.append(_json({"n": n, "when": quando, "command": e["command"], "ids": e["ids"], "text": e["text"]}))
        _scrivi(path, "\n".join(righe[-MAX_EVENTI:]) + "\n")
        from tcv.hooks import escludi_da_git
        escluso = escludi_da_git(ctx.dati, [EVENTI])  # in un repository: in .git/info/exclude, non nel .gitignore
        if escluso:
            scritti.append(str(escluso))
        vecchio = ctx.dati / EVENTI_V7
        if vecchio.is_file() and path.is_file():
            vecchio.unlink()  # convertito in events.jsonl
            scritti.append(str(vecchio))
    ctx.file_nuovi, ctx.cancella, ctx.eventi, ctx.forza_toml = [], [], [], False
    abbandona(ctx)  # cartelle provvisorie gia' spostate: resta solo cio' che non e' servito
    return scritti


def abbandona(ctx: Contesto) -> None:
    """Senza commit (errore, --dry-run): butta cio' che era stato preparato fuori dallo stato."""
    from tcv.download import discard
    for cartella in ctx.scarti:
        discard(cartella)
    ctx.scarti = []


def _ultimo_evento(righe: list[str]) -> int:
    for riga in reversed(righe):
        try:
            return int(json.loads(riga)["n"])
        except (ValueError, KeyError, TypeError):
            continue
    return 0


_V7 = {"quando": "when", "comando": "command", "testo": "text"}


def _righe_eventi(dati: Path) -> list[str]:
    """Le righe di events.jsonl; se c'e' solo eventi.jsonl (guida v7), le sue righe con i nomi nuovi."""
    testo = _leggi(Path(dati) / EVENTI)
    if testo is not None:
        return testo.splitlines()
    out = []
    for riga in (_leggi(Path(dati) / EVENTI_V7) or "").splitlines():
        try:
            e = json.loads(riga)
        except json.JSONDecodeError:
            out.append(riga)
            continue
        out.append(_json({_V7.get(k, k): v for k, v in e.items()}) if isinstance(e, dict) else riga)
    return out


def leggi_eventi(dati: Path) -> list[dict]:
    out = []
    for riga in _righe_eventi(dati):
        try:
            e = json.loads(riga)
        except json.JSONDecodeError:
            continue
        if isinstance(e, dict) and isinstance(e.get("n"), int):
            out.append(e)
    return out


# ------------------------------------------------------------- letture
_SEV = ["critical", "high", "medium", "low", "info"]
_RANK = {s: 4 - i for i, s in enumerate(_SEV)}
CAMPI_RISULTATI = ["id", "nome", "severity", "category", "status", "baseline", "message"]
CAMPI_VERDETTI = ["id", "nome", "verdict", "reviewer", "reason"]
CAMPI_SCANSIONI = ["id", "nome", "security", "security_state", "quality", "active", "suppressed", "new", "resolved"]
CAMPI_STRUMENTI = ["id", "nome", "state", "description"]
CAMPI_PROGETTI = ["id", "nome", "sicurezza", "security_state", "gravi", "copertura", "verificato"]


def _con_riassunto(pr: dict) -> dict:
    from tcv import progetti
    r = progetti.per_progetto(pr, progetti.riassunto(progetti.dati(pr), Path(pr["percorso"])))
    # dati: la cartella da dare a --data per i suoi risultati, verdetti e scansioni (la finestra la usa)
    return {**pr, **r, "copertura": progetti.copertura(r), "dati": str(progetti.dati(pr))}


def _progetti_elenco(ctx, p):
    from tcv import progetti
    righe = sorted((_con_riassunto(pr) for pr in ctx.lista("progetti")),
                   key=lambda r: (*progetti.ordine(r), r["nome"].lower()))
    out = _lista(righe, CAMPI_PROGETTI)
    for voce, r in zip(out["data"], righe):  # gli strumenti che mancano e tcv setup installa da solo
        voce["installabili"] = list(r.get("installabili") or [])
        voce["installa"] = "tcv setup --progetti" if voce["installabili"] else None
    return out


CAMPI_CONDIVISI = ["chiave", "strumento", "regola", "progetto", "file", "motivo", "data"]


def _verdetti_condivisi(ctx, p):
    from tcv.precisione import leggi_condivisi
    righe = sorted(leggi_condivisi().values(), key=lambda v: (v.get("data") or "", v["chiave"]), reverse=True)
    return _lista([{k: v.get(k) for k in CAMPI_CONDIVISI} for v in righe], CAMPI_CONDIVISI)


def _progetti_leggi(ctx, p):
    return _cosa(_con_riassunto(p["progetto"]))


def _controlla_progetti(ctx, cid):
    from tcv import progetti
    if str(progetti.file_elenco()) in ctx.saltati:
        raise CommandError(f"{cid}: {progetti.file_elenco().name}: written by a newer version; left untouched")


def _progetti_aggiungi(ctx, p):
    from tcv import progetti

    _controlla_progetti(ctx, "projects.add")
    try:
        nuovo = progetti.nuovo(p["sorgente"], p.get("nome"), bool(p.get("non_fidato")), bool(p.get("report_dentro")))
    except ValueError:
        raise CommandError(tr("projects.add: source: given {sorgente}, accepted: una cartella che esiste o "
                               "github:proprietario/nome",
                               sorgente=_json(p['sorgente'])), "sorgente") from None
    if any(x["id"] == nuovo["id"] for x in ctx.stato["progetti"]):
        raise CommandError(tr("projects.add: source: given {sorgente}, accepted: un progetto non ancora nell'elenco",
                               sorgente=_json(p['sorgente'])), "sorgente")
    ctx.stato["progetti"].append(nuovo)
    ctx.ultimo = nuovo["id"]
    return {"text": tr('aggiunto {id} "{nome}" {sorgente}',
                       id=nuovo["id"][:8], nome=nuovo["nome"], sorgente=nuovo["sorgente"]), "ids": [nuovo["id"]],
            "data": nuovo}


def _progetti_togli(ctx, p):
    _controlla_progetti(ctx, "projects.remove")
    pr = p["progetto"]
    ctx.stato["progetti"] = [x for x in ctx.stato["progetti"] if x["id"] != pr["id"]]
    if ctx.ultimo == pr["id"]:
        ctx.ultimo = None
    return {"text": tr('tolto {id} "{nome}" (i suoi file restano)',
                       id=pr["id"][:8], nome=pr["nome"]), "ids": [pr["id"]],
            "data": {"id": pr["id"]}}


def _progetti_verifica(ctx, p):
    from tcv import automazione, esporta, progetti

    scelti = [p["progetto"]] if p.get("progetto") else list(ctx.lista("progetti"))
    fatti: list[tuple[dict, Any, str | None]] = []  # Any: uno ScanResult, None se non e' riuscita
    saltati: list[str] = []
    for pr in scelti:  # analisi ora (i cloni GitHub si aggiornano qui), report scritti da commit
        result, errore, motivo = progetti.analizza(pr, bool(p.get("tutto")))
        if motivo:
            saltati.append(pr["nome"])
        else:
            fatti.append((pr, result, errore))

    def scrivi(c):
        out: list[Path] = []
        errori: dict[str, str] = {}
        for pr, result, errore in fatti:
            if result is None:
                errori[pr["id"]] = errore or tr("verifica non riuscita")
                continue
            out += progetti.scrivi_risultato(pr, result)
        dopo = automazione.dopo_verifica(c.stato["progetti"], errori)
        out += [Path(dopo["istantanea"]), Path(dopo["cruscotto"])] + [Path(x["file"]) for x in dopo["rapporti"]]
        return out + [Path(x) for x in dopo["settimanale"]] + [Path(x) for x in dopo["riepilogo"].values()]

    ctx.file_nuovi.append(scrivi)
    parti = [f"{pr['nome']}=" + (numero(r.scores) if r is not None else tr("errore")) for pr, r, _ in fatti]
    errori = [f"{pr['nome']}: {e}" for pr, _, e in fatti if e]
    installabili = _installabili_verificati([r for _, r, _ in fatti if r is not None])
    testo = tr("verificati {v} progetti ",
               v=sum(1 for _, r, _ in fatti if r is not None)) + (" ".join(parti) or tr("niente"))
    if saltati:
        testo += f" unchanged={','.join(saltati)}"
    if installabili:
        testo += f" missing={','.join(installabili)} (tcv setup --progetti)"
    return {"text": testo + (f" errors={len(errori)}" if errori else ""), "ids": [pr["id"] for pr, _, _ in fatti],
            "data": {"progetti": [{"id": pr["id"], "nome": pr["nome"],
                                   "sicurezza": r.scores.security if r is not None else None,
                                   "security_state": r.scores.security_state if r is not None else None,
                                   "not_checked": r.scores.not_checked if r is not None else [],
                                   "difetti": r.scores.quality if r is not None else None, "errore": e}
                                  for pr, r, e in fatti],
                     "invariati": saltati,
                     "installabili": installabili,
                     "installa": "tcv setup --progetti" if installabili else None,
                     "cruscotto": str(progetti.cartella() / "cruscotto.html"),
                     **esporta.dati_riepilogo()}}


def _installabili_verificati(risultati: list) -> list[str]:
    """Gli strumenti mancanti nelle verifiche appena fatte che tcv setup installa da solo su questo computer."""
    from tcv import setup
    from tcv.models import ToolState
    mancanti: list[str] = []
    for r in risultati:
        mancanti += [t.name for t in r.runs if t.state is ToolState.MISSING and t.name not in mancanti]
    return setup.come_installare(mancanti)[0] if mancanti else []


def _progetti_cruscotto(ctx, p):
    from tcv import esporta, progetti

    def scrivi(c):
        righe = {x["id"]: progetti.riassunto(progetti.dati(x), Path(x["percorso"])) for x in c.stato["progetti"]}
        return [progetti.scrivi_cruscotto(c.stato["progetti"], righe),
                *esporta.scrivi_riepilogo(c.stato["progetti"]).values()]

    ctx.file_nuovi.append(scrivi)
    path = progetti.cartella() / "cruscotto.html"
    return {"text": tr("creato cruscotto {path} projects={progetti}",
                       path=path, progetti=len(ctx.stato['progetti'])),
            "data": {"file": str(path), **esporta.dati_riepilogo()}}
CAMPI_SOPPRESSIONI = ["posizione", "regola", "percorso", "strumento", "motivo"]


def _lista(voci: list[dict], campi: list[str]) -> dict:
    dati = [proietta(v, campi) for v in voci]
    return {"text": testo_lista(dati, campi), "data": dati}


def _cosa(cosa: dict) -> dict:
    return {"text": testo_cosa(cosa), "data": cosa, "ids": [cosa["id"]]}


# i filtri di findings.list, nell'ordine: parametro -> tiene(risultato, valore)
_FILTRI_RISULTATI = (
    ("gravita", lambda f, v: _RANK.get(f.get("severity"), 0) >= _RANK[v]),
    ("strumento", lambda f, v: str(f.get("tool", "")).lower() == v.lower()),
    ("categoria", lambda f, v: str(f.get("category", "")).lower() == v.lower()),
    ("percorso", lambda f, v: str(f.get("path") or "").startswith(v.replace("\\", "/"))),
    ("nuovi", lambda f, v: f.get("baseline") in ("new", "tornato")),
    ("da_rivedere", lambda f, v: f.get("status") == "active" and not f.get("review")),
)


def _risultati_elenco(ctx, p):
    cose = ctx.lista("risultati")
    stato = p.get("stato", "active")
    if stato != "all":
        cose = [f for f in cose if (f.get("status") == "active") == (stato == "active")]
    for chiave, tiene in _FILTRI_RISULTATI:
        if p.get(chiave):
            cose = [f for f in cose if tiene(f, p[chiave])]
    if p.get("da_rivedere") and p.get("bucket") != "simplify":  # il codice da accorciare non aspetta un verdetto
        cose = [f for f in cose if f.get("tool") != models.SEMPLIFICA]
    if p.get("counted") or p.get("bucket"):
        cose = _del_gruppo(ctx, cose, p.get("bucket"), bool(p.get("counted")))
    if p.get("raggruppa"):
        cose = _per_pacchetto(cose)
    return _lista_risultati(cose)


def _del_gruppo(ctx, cose: list[dict], gruppo: str | None, contati: bool) -> list[dict]:
    """I risultati di un gruppo di summary.read, con `contati` solo quelli che entrano nel suo numero. Quelli da
    semplificare (simplify) vanno dal risparmio piu' grande."""
    from tcv import sintesi
    verdetti = {v["id"]: v for v in ctx.stato["verdetti"]}
    if gruppo == sintesi.SEMPLIFICABILE:
        cose = sorted((f for f in cose if sintesi.secchio(f) == gruppo), key=lambda f: -sintesi.righe_in_meno(f))
        return [f for f in cose if not contati or sintesi.perche_non_conta(f, verdetti.get(f["id"])) == gruppo]
    return [f for f in cose if (not contati or sintesi.conta(f, verdetti.get(f["id"])))
            and (not gruppo or sintesi.secchio(f) == gruppo)]


def _lista_risultati(cose: list[dict]) -> dict:
    """La lista dei risultati: il testo con i campi di sempre, nei dati anche title (il problema in parole semplici,
    dalla pagina della regola), bucket (security, bugs, deps, complexity: i gruppi di summary.read; simplify: il codice
    che si puo' accorciare), where (file:riga) e saved (le righe in meno, 0 per i problemi)."""
    from tcv import sintesi
    dati = [{**proietta(v, CAMPI_RISULTATI), "title": sintesi.titolo(v), "bucket": sintesi.secchio(v),
             "where": sintesi.dove(v), "saved": sintesi.righe_in_meno(v)} for v in cose]
    return {"text": testo_lista(dati, CAMPI_RISULTATI), "data": dati}


def _dipendenze_controlla(ctx, p):
    from tcv import controllo
    try:
        r = controllo.controlla(p["pacchetto"])
    except controllo.PacchettoNonValido as e:
        raise CommandError(tr("dependencies.check: package: given {pacchetto}, accepted: ecosistema:nome@versione (es. "
                               "npm:lodash@4.17.21): {e}",
                               pacchetto=_json(p['pacchetto']), e=e), "pacchetto") from None
    return {"text": controllo.testo(r), "data": r}


def _per_pacchetto(cose: list[dict]) -> list[dict]:
    """Gli avvisi della stessa versione di un pacchetto in una voce sola, al posto del primo: id e gravita' del piu'
    grave, nel messaggio quanti sono e la versione che li chiude tutti."""
    from tcv.correzioni_dipendenze import gruppi
    from tcv.models import Finding

    oggetti = []
    for c in cose:
        if c.get("category") == "dependency" and c.get("package") and c.get("version"):
            f = Finding.from_dict(c)
            f.fingerprint = c["id"]
            oggetti.append(f)
    voce_di: dict[str, dict | None] = {}
    for g in gruppi(oggetti, solo_attivi=False):
        if g["avvisi"] < 2:
            continue
        primo = next(c for c in cose if c["id"] == g["peggiore"].fingerprint)
        voce = {**primo, "message": g["frase"], "avvisi": g["avvisi"], "obiettivo": g["obiettivo"],
                "nome": f"{g['pacchetto']} {g['versione']} {g['percorso']}"}
        for m in g["membri"]:
            voce_di[m.fingerprint or ""] = None
        voce_di[primo["id"]] = voce
    out = []
    for c in cose:
        if c["id"] not in voce_di:
            out.append(c)
        elif (scelta := voce_di[c["id"]]) is not None:
            out.append(scelta)
    return out


def _risultati_leggi(ctx, p):
    from tcv.enrich import copri_voce, righe_segrete
    # le righe dei segreti trovati da qualunque strumento, coperte nell'estratto e nei passi
    voce = copri_voce(p["risultato"], righe_segrete(ctx.lista("risultati")))
    return _cosa({**voce, "rewrite": voce.get("rewrite")})  # sempre presente: null se non e' da semplificare


def _risultati_attestato(ctx, p):
    from tcv import attestato
    try:
        testo = attestato.crea(ctx.dati / REPORT_DIR, p.get("nome"))
    except ValueError:
        return {"text": tr("attestato non scritto: nessuna scansione (prima «scans.run» o tcv verifica)"),
                "data": {"file": None}}
    path = ctx.dati / REPORT_DIR / "attestato.html"

    def scrivi(c):
        _scrivi(path, testo)
        return [path]
    ctx.file_nuovi.append(scrivi)
    return {"text": tr("scritto attestato {report_dir}/attestato.html",
                       report_dir=REPORT_DIR), "data": {"file": f"{REPORT_DIR}/attestato.html"}}


def _risultati_chiedi(ctx, p):
    from tcv import autoreview, chiedi

    modello = p.get("modello") or chiedi.MODELLO
    sforzo = p.get("sforzo") or chiedi.SFORZO
    if ctx.report is None:
        return {"text": tr("risposto niente: nessuna scansione (prima «scans.run»)"), "data": {"risposta": None}}
    if p.get("stima") or ctx.prova:
        s = chiedi.stima(p["domanda"], modello, sforzo)
        perche = tr("niente inviato") if p.get("stima") else tr("niente inviato (--dry-run)")
        return {"text": tr("stimata domanda a {modello}: di solito {richieste_tipiche} richieste, "
                           "costo_stimato={costo_stimato_usd}: {perche}",
                           modello=modello, richieste_tipiche=s['richieste_tipiche'], costo_stimato_usd=autoreview.dollari(s['costo_stimato_usd']), perche=perche), "data": s}
    try:  # chi ha scelto il modello sul PC non vuole che i dati escano: le domande sanno farle solo con Claude
        locale = autoreview.fornitore_locale(ctx.dati) is not None
    except autoreview.ErroreRevisione as exc:
        raise CommandError(tr("findings.ask: {exc}", exc=exc)) from None
    if locale:
        raise CommandError(tr("findings.ask: con [ai] fornitore = \"locale\" (o TCV_AI_FORNITORE=locale) le domande "
                               "non si fanno: usano gli strumenti di Claude e manderebbero i dati ad Anthropic"))
    try:
        r = chiedi.chiedi(chiedi.Dati(ctx), p["domanda"], modello, sforzo, client=_CLIENT_AI)
    except chiedi.ErroreDomanda as exc:
        raise CommandError(tr("findings.ask: {exc}", exc=exc)) from None
    costo = r.uso.costo(modello)
    coda = (tr("(Claude {modello}: requests={giri} tools={strumenti} {token_testo} cost={costo})",
               modello=modello, giri=r.giri, strumenti=len(r.strumenti), token_testo=r.uso.token_testo(), costo=autoreview.dollari(costo)))
    return {"text": f"{r.testo or tr('(nessuna risposta)')}\n{coda}",
            "data": {"risposta": r.testo, "richieste": r.giri, "strumenti": r.strumenti,
                     "costo_usd": round(costo, 4) if costo is not None else None}}


def _risultati_esporta(ctx, p):
    from tcv.cli import FORMATS, _formats

    ammessi = [f for f in FORMATS if f != "sbom"]
    try:
        formati = _formats(p.get("formati"), ["html", "md"])
    except ValueError:
        formati = None
    if formati is None or "sbom" in formati:
        raise CommandError(tr("findings.export: formats: given {v}, accepted: {ammessi}",
                               v=_json(p.get('formati')), ammessi=elenco(ammessi)), "formati")
    if ctx.report is None:
        return {"text": tr("esportato niente: nessuna scansione (prima «scans.run»)"),
                "data": {"file": []}}

    cartella = f"{REPORT_DIR}/condividi" if p.get("senza_percorsi") else REPORT_DIR

    def scrivi(c):
        from tcv.cli import write_outputs
        from tcv.engine import ScanResult
        result = ScanResult.from_report(c.report, root=c.dati)
        result.senza_percorsi = bool(p.get("senza_percorsi"))
        return write_outputs(result, c.dati / cartella, formati)

    ctx.file_nuovi.append(scrivi)
    file = [f"{cartella}/{_NOMI_FILE[f]}" for f in formati]
    return {"text": tr("esportati risultati {formati} in {cartella}/",
                       formati=', '.join(formati), cartella=cartella), "data": {"file": file}}


_NOMI_FILE = {"json": "report.json", "html": "report.html", "sarif": "report.sarif", "md": "report.md", "pr": "report-pr.md",
              "review": "review.md", "sbom": "sbom.cdx.json", "dashboard": "dashboard.html", "vex": "report.openvex.json",
              "txt": "report.txt", "pdf": "report.pdf"}


def _scansioni_esegui(ctx, p):
    from tcv.cli import FORMATS, _formats
    from tcv.engine import scan
    from tcv.history import entry_for
    from tcv.tools import all_tools

    try:
        formati = _formats(",".join(["json", p.get("formati") or "html"]), ["json"])
    except ValueError:
        raise CommandError(tr("scans.run: formats: given {v}, accepted: {formats}",
                               v=_json(p.get('formati')), formats=elenco(FORMATS)), "formati") from None
    formati = list(dict.fromkeys(formati))
    nomi = [t.name for t in all_tools()]
    split = lambda v: [x.strip().lower() for x in v.split(",") if x.strip()] if v else None
    for chiave in ("strumenti", "salta"):
        sconosciuti = [n for n in split(p.get(chiave)) or [] if n not in nomi]
        if sconosciuti:
            raise CommandError(tr("scans.run: {chiave}: given {p}, accepted: {nomi}",
                                   chiave=_nomi.parametro(chiave), p=_json(p[chiave]), nomi=elenco(nomi)),
                                chiave)
    base = ctx.dati / REPORT_DIR / "report.json" if p.get("confronta") and ctx.report is not None else None
    try:
        result = scan(ctx.dati, only=split(p.get("strumenti")), skip=split(p.get("salta")),
                      baseline_path=base, untrusted=bool(p.get("non_fidato")), cache=p.get("cache"),
                      changed=p.get("cambiati"), staged=bool(p.get("in_stage")),
                      verifica_segreti=bool(p.get("verifica_segreti")),
                      immagini=[x.strip() for x in (p.get("immagini") or "").split(",") if x.strip()] or None)
    except ValueError as exc:
        if "--immagini" in str(exc):
            raise CommandError(tr("scans.run: images: given {immagini}, accepted: nomi di immagini Docker separati da "
                                   "virgola, es. mia-app:latest",
                                   immagini=_json(p['immagini'])), "immagini") from None
        if p.get("cambiati") or p.get("in_stage"):
            chi = "cambiati" if p.get("cambiati") else "in_stage"
            raise CommandError(tr("scans.run: {chi}: given {p}, accepted: {exc}",
                                   chi=chi, p=_json(p[chi]), exc=exc), chi) from None
        raise CommandError(tr("scans.run: --data: given {dati}, accepted: un progetto con un .tcv.toml valido ({exc})",
                               dati=_json(str(ctx.dati)), exc=exc), "--data") from None
    from tcv.baseline import metti_da_parte, nome_da_parte, rotto
    vecchio = ctx.dati / REPORT_DIR / "report.json"
    if ctx.report is None and vecchio.is_file() and rotto(vecchio):  # si mette da parte scrivendo, non si perde
        from tcv.lingua import M_
        result.warnings.append(M_("Il report di prima (report.json) era rovinato: messo da parte come {nome} "
                                  "e rifatto il controllo senza confronto con la volta prima.",
                                  nome=nome_da_parte(vecchio)))
    voce = entry_for(result, __version__)
    voce = {"id": _id_scansione(voce), "nome": voce["date"], **voce}
    if p.get("storico", True) and result.changed is None:  # una scansione parziale non entra nello storico
        ctx.stato["scansioni"].append(voce)
    data = result.to_dict()
    ctx.report = data
    ctx.stato["risultati"] = [voce_risultato(f) for f in data["findings"] if f.get("fingerprint")]

    def scrivi(c):
        from tcv.cli import write_outputs
        _applica_verdetti(c, result)  # anche quelli dati dopo, nello stesso script
        metti_da_parte(c.dati / REPORT_DIR / "report.json")  # un report rovinato si rinomina, non si sovrascrive
        return write_outputs(result, c.dati / REPORT_DIR, formati)

    ctx.file_nuovi.append(scrivi)
    ctx.ultimo = voce["id"]
    ctx.ultima_scansione = result
    return {"text": tr('eseguita {id} "{nome}" ', id=voce["id"][:8], nome=voce["nome"]) + _punteggi(result),
            "ids": [voce["id"]],
            "data": voce}


def _punteggi(result) -> str:
    s = result.scores
    # le chiavi come in data (security, quality, active, suppressed), nelle due lingue
    testo = (f"security={'null' if s.security is None else s.security}"
             + (f" security_state={s.security_state}" if s.security_state in (PARTIAL, NONE) else "")
             + f" quality={s.quality} active={len(result.active)} suppressed={len(result.suppressed)}")
    if result.baseline:
        testo += tr(" new={new} resolved={resolved}", new=result.baseline.new, resolved=len(result.baseline.resolved))
    if result.coverage_gaps():
        testo += f" coverage_gaps={len(result.coverage_gaps())}"
    return testo


def _applica_verdetti(ctx, result) -> None:
    """I verdetti salvati nello stato entrano nei risultati non ancora giudicati di una scansione."""
    _applica_verdetti_da(result, {v["id"]: v for v in ctx.stato["verdetti"]})


def _applica_verdetti_di(cartella: Path, result) -> None:
    """Per un progetto con i report fuori dalla sua cartella: i verdetti salvati accanto ai report (dove li
    scrivono `verdicts.add --data <dati>` e la finestra) valgono alla verifica successiva."""
    from tcv.review import load_reviews
    try:
        _applica_verdetti_da(result, load_reviews(cartella))
    except ValueError:
        pass  # un .tcv-reviews.json rotto vale come assente, come nelle letture


def _applica_verdetti_da(result, verdetti: dict) -> None:
    from tcv.review import apply_reviews
    from tcv.scoring import by_priority, compute

    nuovi = apply_reviews([f for f in result.findings if not f.review], verdetti)
    if nuovi:
        result.reviews_applied += nuovi
        result.findings = by_priority(result.findings)
        result.scores = compute(result.findings, result.scores)


def _scansioni_verifica(ctx, p):
    from tcv import verifica

    res = _scansioni_esegui(ctx, {"confronta": True, "formati": "html,md,review",
                                  "non_fidato": bool(p.get("non_fidato"))})
    result = ctx.ultima_scansione
    parti = [tr('verificato {id} "{nome}"', id=res["ids"][0][:8], nome=res["data"]["nome"])]
    if p.get("claude"):
        rv = _verdetti_automatici(ctx, {"limite": p.get("limite_claude", 30)})
        _applica_verdetti(ctx, result)
        parti.append(_punteggi(result) + f" claude: {rv['testo']}")
    else:
        parti.append(_punteggi(result))
    mancanti = verifica.utili_mancanti(ctx.dati)
    if mancanti:
        parti.append(tr("mancano: {mancanti}", mancanti=','.join(mancanti)))
    from tcv.scoring import by_priority
    top = [voce_risultato(f.to_dict()) for f in by_priority(result.active)[:10] if f.fingerprint]
    parti.append("to_look_at: " + (", ".join(f'{f["id"][:8]} "{f["nome"]}"' for f in top[:3]) or tr("niente")))
    return {"text": " ".join(parti), "ids": res["ids"],
            "data": {"scansione": res["data"], "mancanti": mancanti,
                     "da_guardare": [proietta(f, CAMPI_RISULTATI) for f in top]}}


def _dinamica_nel_report(ctx, cid: str, run_, findings, caso, testo: str) -> dict:
    """I risultati di una prova sul programma in funzione entrano nel report al posto di quelli dello stesso
    strumento della volta prima; il report si riscrive solo con commit (niente con --dry-run)."""
    from tcv import dinamica

    data = dinamica.unisci(ctx.dati, ctx.report, run_, findings)
    ctx.report = data
    ctx.stato["risultati"] = [voce_risultato(f) for f in data["findings"] if f.get("fingerprint")]

    def scrivi(c):
        from tcv.cli import write_outputs
        from tcv.engine import ScanResult
        out = write_outputs(ScanResult.from_report(c.report, root=c.dati), c.dati / REPORT_DIR, ["json", "html"])
        if caso:
            path = c.dati / REPORT_DIR / "fuzz" / Path(caso[0]).name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(caso[1])
            out.append(path)
        return out

    ctx.file_nuovi.append(scrivi)
    voci = [voce_risultato(f.to_dict()) for f in findings if f.fingerprint]
    if voci:
        ctx.ultimo = voci[-1]["id"]
    conta = {s: sum(1 for f in findings if f.severity.value == s) for s in _SEV}
    return {"text": tr("{testo} findings={findings}",
                       testo=testo, findings=len(findings)) + "".join(f" {s}={n}" for s, n in conta.items() if n),
            "ids": [v["id"] for v in voci],
            "data": {"strumento": run_.name, "dettaglio": run_.detail,
                     "risultati": [proietta(v, CAMPI_RISULTATI) for v in voci],
                     "caso": f"{REPORT_DIR}/fuzz/{Path(caso[0]).name}" if caso else None}}


def _scansioni_dast(ctx, p):
    from tcv import dinamica

    try:
        indirizzo = dinamica.controlla_indirizzo(p["indirizzo"])
    except dinamica.ErroreDinamica:
        raise CommandError(tr("scans.dast: url: given {indirizzo}, accepted: un indirizzo http:// o https:// completo",
                               indirizzo=_json(p['indirizzo'])), "indirizzo") from None
    minuti = p.get("minuti", 1)
    if not 1 <= minuti <= 60:
        raise CommandError(tr("scans.dast: minutes: given {minuti}, accepted: da 1 a 60", minuti=minuti), "minuti")
    if p.get("mostra"):
        cmd = dinamica.comando_zap("docker", indirizzo, Path(tr("<cartella provvisoria>")), minuti)
        return {"text": tr("mostrato comando {comando}: niente lanciato",
                           comando=" ".join(cmd)), "data": {"comando": cmd}}
    try:
        run_, findings = dinamica.zap(indirizzo, minuti)
    except dinamica.ErroreDinamica as exc:
        raise CommandError(tr("scans.dast: {exc}", exc=exc)) from None
    return _dinamica_nel_report(ctx, "scans.dast", run_, findings, None, tr("eseguita scansione dinamica {indirizzo}",
                                                                                indirizzo=indirizzo))


def _scansioni_fuzz(ctx, p):
    from tcv import dinamica
    from tcv.tools.tests_runner import project_python

    secondi, ingresso = p.get("secondi", 60), {"text": "testo"}.get(p.get("ingresso", "text"), "bytes")
    attese = [x.strip() for x in (p.get("eccezioni_attese") or "ValueError").split(",") if x.strip()]
    if not dinamica._BERSAGLIO.fullmatch(p["funzione"]):
        raise CommandError(tr("scans.fuzz: function: given {funzione}, accepted: modulo:funzione, es. mioprogetto.lettore:leggi",
                               funzione=_json(p['funzione'])), "funzione")
    if not 1 <= secondi <= dinamica.SECONDI_MAX:
        raise CommandError(tr("scans.fuzz: seconds: given {secondi}, accepted: da 1 a {secondi_max}",
                               secondi=secondi, secondi_max=dinamica.SECONDI_MAX),
                            "secondi")
    if not attese or any(not dinamica._ECCEZIONE.fullmatch(n) for n in attese):
        raise CommandError(tr("scans.fuzz: expected_exceptions: given {v}, accepted: nomi di eccezioni separati da virgola, es. "
                               "ValueError,json.JSONDecodeError",
                               v=_json(p.get('eccezioni_attese'))),
                            "eccezioni_attese")
    if p.get("mostra"):
        cartella = Path(tr("<cartella provvisoria>"))
        cmd = dinamica.comando_fuzz(project_python(ctx.dati), cartella / "tcv_prova_fuzz.py", cartella, secondi)
        return {"text": tr("mostrato comando {comando} function={funzione}: niente lanciato",
                           comando=" ".join(cmd), funzione=p['funzione']),
                "data": {"comando": cmd, "funzione": p["funzione"], "ingresso": ingresso, "eccezioni_attese": attese}}
    try:
        run_, findings, caso = dinamica.fuzz(ctx.dati, p["funzione"], secondi, ingresso, attese)
    except dinamica.ErroreDinamica as exc:
        raise CommandError(tr("scans.fuzz: {exc}", exc=exc)) from None
    return _dinamica_nel_report(ctx, "scans.fuzz", run_, findings, caso,
                                tr("eseguito fuzzing {funzione} seconds={secondi}",
                                   funzione=p['funzione'], secondi=secondi))


def _scansioni_api(ctx, p):
    from tcv import dinamica

    esempi, minuti = p.get("esempi", 50), p.get("minuti", 5)
    if not 1 <= esempi <= dinamica.ESEMPI_MAX:
        raise CommandError(tr("scans.api: examples: given {esempi}, accepted: da 1 a {esempi_max}",
                               esempi=esempi, esempi_max=dinamica.ESEMPI_MAX), "esempi")
    if not 1 <= minuti <= 60:
        raise CommandError(tr("scans.api: minutes: given {minuti}, accepted: da 1 a 60", minuti=minuti), "minuti")
    if p.get("indirizzo"):
        try:
            dinamica.controlla_indirizzo(p["indirizzo"])
        except dinamica.ErroreDinamica:
            raise CommandError(tr("scans.api: url: given {indirizzo}, accepted: un indirizzo http:// o https:// completo",
                                   indirizzo=_json(p['indirizzo'])), "indirizzo") from None
    try:
        schema = dinamica.controlla_api(p["schema"], p.get("indirizzo"), esempi, minuti, bool(p.get("remoto")),
                                        ctx.dati)
    except dinamica.ErroreDinamica as exc:
        parametro = exc.parametro or "schema"  # il parametro lo dice l'errore: il testo e' gia' tradotto
        valore = p.get(parametro)
        raise CommandError(tr("scans.api: {parametro}: given {parametro2}, accepted: {exc}",
                               parametro=_nomi.parametro(parametro),
                               parametro2="nothing" if valore is None else _json(valore), exc=exc),
                            parametro) from None
    if p.get("mostra"):
        cmd = dinamica.comando_api("schemathesis", schema, p.get("indirizzo"), esempi, Path(tr("<cartella provvisoria>")),
                                   bool(p.get("solo_lettura")))
        return {"text": tr("mostrato comando {comando}: niente lanciato",
                           comando=" ".join(cmd)), "data": {"comando": cmd}}
    try:
        run_, findings = dinamica.api(ctx.dati, p["schema"], p.get("indirizzo"), esempi, minuti,
                                      bool(p.get("remoto")), solo_lettura=bool(p.get("solo_lettura")))
    except dinamica.ErroreDinamica as exc:
        raise CommandError(tr("scans.api: {exc}", exc=exc)) from None
    return _dinamica_nel_report(ctx, "scans.api", run_, findings, None,
                                tr("eseguita prova delle API {v}", v=p.get('indirizzo') or p['schema']))


def _scansioni_elenco(ctx, p):
    return _lista(ctx.lista("scansioni"), CAMPI_SCANSIONI)


def _scansioni_leggi(ctx, p):
    return _cosa(p["scansione"])


def _scansioni_grafico(ctx, p):
    def scrivi(c):
        from tcv.history import render_dashboard
        path = c.dati / REPORT_DIR / "dashboard.html"
        entries = [{k: v for k, v in e.items() if k not in ("id", "nome")} for e in c.stato["scansioni"]]
        _scrivi(path, render_dashboard(c.dati.name, entries))
        return [path]

    ctx.file_nuovi.append(scrivi)
    return {"text": tr("creato grafico {report_dir}/dashboard.html scansioni={scansioni}",
                       report_dir=REPORT_DIR, scansioni=len(ctx.stato['scansioni'])),
            "data": {"file": f"{REPORT_DIR}/dashboard.html"}}


def _verdetti_elenco(ctx, p):
    cose = ctx.lista("verdetti")
    if p.get("verdetto"):
        cose = [r for r in cose if r.get("verdict") == p["verdetto"]]
    return _lista(cose, CAMPI_VERDETTI)


def _verdetti_leggi(ctx, p):
    return _cosa(p["verdetto"])


def _controlla_verdetti(ctx, cid):
    if ".tcv-reviews.json" in ctx.saltati:
        raise CommandError(f"{cid}: .tcv-reviews.json: written by a newer version; left untouched")


def _salva_verdetto(ctx, v: dict, etichetta: str | None) -> tuple[dict, bool]:
    """Aggiunge o sostituisce. Restituisce la voce e True se era nuova."""
    voce = {"id": v["fingerprint"], "nome": etichetta or v["fingerprint"]}
    voce.update({k: v.get(k) for k in _CAMPI_VERDETTO})
    voce["date"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    lista = ctx.stato["verdetti"]
    for i, r in enumerate(lista):
        if r["id"] == voce["id"]:
            if not etichetta:
                voce["nome"] = r["nome"]
            lista[i] = voce
            return voce, False
    lista.append(voce)
    return voce, True


def _verdetti_aggiungi(ctx, p):
    _controlla_verdetti(ctx, "verdicts.add")
    f = p["risultato"]
    motivo = p["motivo"].strip()
    if not motivo:
        raise CommandError(tr("verdicts.add: reason: given {motivo}, accepted: un motivo non vuoto",
                               motivo=_json(p['motivo'])),
                            "motivo")
    scade = (p.get("scade") or "").strip() or None
    if scade is not None:
        from tcv.review import valida_scadenza
        if not valida_scadenza(scade):
            raise CommandError(tr("verdicts.add: expires: given {scade}, accepted: una data AAAA-MM-GG o una versione del progetto "
                                   "(es. 2.0)",
                                   scade=_json(p['scade'])), "scade")
    voce, nuovo = _salva_verdetto(ctx, {"fingerprint": f["id"], "verdict": p["verdetto"], "reason": motivo,
                                        "severity": p.get("gravita"), "fix": p.get("correzione"),
                                        "reviewer": p.get("revisore"), "scade": scade}, f["nome"])
    ctx.ultimo = f["id"]
    fatto = tr("aggiunto") if nuovo else tr("cambiato")
    return {"text": f'{fatto} {f["id"][:8]} "{f["nome"]}" {p["verdetto"]}', "ids": [f["id"]], "data": voce}


def _verdetti_importa(ctx, p):
    from tcv.review import validate_verdicts

    _controlla_verdetti(ctx, "verdicts.import")
    path = Path(p["file"])
    if not path.is_absolute():
        path = Path.cwd() / path
    try:
        verdicts = validate_verdicts(json.loads(path.read_text(encoding="utf-8-sig")))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        raise CommandError(tr("verdicts.import: file: given {file}, accepted: un file JSON di verdetti (formato di review.md)",
                               file=_json(p['file'])), "file") from None
    nomi = {f["id"]: f["nome"] for f in ctx.lista("risultati")}
    voci, nuovi = [], 0
    for v in verdicts:
        voce, nuovo = _salva_verdetto(ctx, v, nomi.get(v["fingerprint"]))
        voci.append(voce)
        nuovi += nuovo
    if voci:
        ctx.ultimo = voci[-1]["id"]
    return {"text": tr("importati verdetti {file} new={nuovi} changed={v}",
                       file=p['file'], nuovi=nuovi, v=len(voci) - nuovi),
            "ids": [v["id"] for v in voci], "data": voci}


def _stato_batch(ctx) -> dict | None:
    from tcv import autoreview
    testo = _leggi(ctx.dati / REPORT_DIR / autoreview.STATO_BATCH)
    try:
        stato = json.loads(testo) if testo else None
    except json.JSONDecodeError:
        return None
    return stato if isinstance(stato, dict) and stato.get("id") and isinstance(stato.get("lotti"), dict) else None


def _salva_esito(ctx, esito, modello: str) -> list[dict]:
    nomi = {f["id"]: f["nome"] for f in ctx.lista("risultati")}
    voci = []
    from tcv.autoreview import PREFISSO_LOCALE
    revisore = modello if modello.startswith(PREFISSO_LOCALE) else f"claude:{modello}"
    for v in esito.verdetti:
        voce, _ = _salva_verdetto(ctx, {**v, "reviewer": revisore}, nomi.get(v["fingerprint"]))
        voci.append(voce)
    if voci:
        ctx.ultimo = voci[-1]["id"]
    return voci


def _conta_verdetti(voci: list[dict]) -> str:
    return " ".join(f"{k}={sum(1 for v in voci if v['verdict'] == k)}"
                    for k in ("false_positive", "confirmed", "uncertain"))


@dataclass
class _GiroAI:
    """Cio' che si accumula in un giro di verdicts.auto: righe del testo, verdetti, errori, costo."""
    cid: str
    modello: str
    parti: list = field(default_factory=list)
    voci: list = field(default_factory=list)
    errori: list = field(default_factory=list)
    costo: float = 0.0
    batch: dict = field(default_factory=dict)

    def aggiungi(self, ctx, esito, modello: str, come: str) -> None:
        from tcv import autoreview
        voci = _salva_esito(ctx, esito, modello)
        self.voci += voci
        self.errori += esito.errori
        costo = esito.costo(modello)
        self.costo += costo or 0.0
        self.parti.append(tr_n(N_("{come} {n} risultato {voci2} requests={lotti} {token_testo}"),
                               N_("{come} {n} risultati {voci2} requests={lotti} {token_testo}"), n=len(voci),
                               come=come, voci2=_conta_verdetti(voci), lotti=esito.lotti,
                               token_testo=esito.token_testo())
                          + (f" cost={autoreview.dollari(costo)}" if costo is not None else "")
                          + (f" errors={len(esito.errori)}" if esito.errori else ""))

    def risultato(self) -> dict:
        return {"text": "; ".join(self.parti), "ids": [v["id"] for v in self.voci],
                "data": {"verdetti": self.voci, "errori": self.errori,
                         "costo_usd": round(self.costo, 4) if self.voci or self.costo else None,
                         "batch": self.batch or None}}


def _fornitore_ai(ctx, cid: str, p, predefinito: str) -> tuple[str, object, bool]:
    """(modello, client, locale): il modello locale se scelto in .tcv.toml o nell'ambiente ([ai] fornitore,
    TCV_AI_FORNITORE), altrimenti Claude. `model=` cambia il modello dell'uno o dell'altro. Un progetto non
    fidato (untrusted=true, o l'ultima scansione fatta cosi') non sceglie un server fuori da questo PC."""
    from tcv import autoreview
    non_fidato = bool(p.get("non_fidato")) or bool(((ctx.report or {}).get("project") or {}).get("untrusted"))
    try:
        loc = autoreview.fornitore_locale(ctx.dati, non_fidato)
    except autoreview.ErroreRevisione as exc:
        raise CommandError(f"{cid}: {exc}") from None
    if loc is None:
        return p.get("modello") or predefinito, _CLIENT_AI, False
    if p.get("modello"):
        loc = autoreview.Locale(loc.indirizzo, p["modello"].removeprefix(autoreview.PREFISSO_LOCALE))
    return loc.nome, _CLIENT_AI or loc.client(), True


def _ritira_lotto(ctx, giro: _GiroAI, pendente: dict, attendi: int) -> set[str]:
    """Ritira il lotto della Batch API in sospeso, se e' finito. Restituisce i risultati ancora in attesa."""
    from tcv import autoreview
    try:
        come, esito, conteggi = autoreview.aspetta_batch(pendente, attendi, _CLIENT_AI)
    except autoreview.ErroreRevisione as exc:
        raise CommandError(f"{giro.cid}: {exc}") from None
    giro.batch = {"id": pendente["id"], "stato": come, "conteggi": conteggi}
    if come == "in_corso":
        fatte = sum(v for k, v in conteggi.items() if k != "processing")
        giro.parti.append(tr("lotto {id} ancora in corso ({fatte} di {v} richieste fatte): rilanciare piu' tardi per ritirare i "
                             "verdetti",
                             id=pendente['id'], fatte=fatte, v=fatte + conteggi.get('processing', 0)))
        return {r["id"] for lt in pendente["lotti"].values() for r in lt.get("risultati", [])}
    stato_file = ctx.dati / REPORT_DIR / autoreview.STATO_BATCH
    ctx.file_nuovi.append(lambda c: [stato_file] if _togli(stato_file) else [])
    if come == "perso":
        giro.parti.append(tr("lotto {id} non piu' disponibile (risultati tenuti 29 giorni): i suoi risultati tornano da rivedere",
                             id=pendente['id']))
    elif esito is not None:
        giro.aggiungi(ctx, esito, pendente.get("modello") or giro.modello, tr("ritirati dal lotto {id}",
                                                                              id=pendente['id']))
    return set()


def _stima_ai(lotti, modello: str, sforzo: str, batch: bool, prova: bool, senza_confronto: bool,
              pendente: dict | None) -> dict:
    from tcv import autoreview
    s = autoreview.stima(lotti, modello, sforzo, batch)
    costo = tr(" costo_stimato={stimato} (subito {subito}, Batch API {batch})",
               stimato=autoreview.dollari(s['costo_stimato_usd']), subito=autoreview.dollari(s['costo_subito_usd']),
               batch=autoreview.dollari(s['costo_batch_usd'])) if s["costo_stimato_usd"] is not None else ""
    testo = (tr("stimato invio di {risultati} risultati in {richieste} richieste a {modello}{v}{costo}",
                risultati=s['risultati'], richieste=s['richieste'], modello=modello, v=tr(' con la Batch API') if batch else '', costo=costo)
             + (tr(" (nessun confronto: contano tutti come nuovi)") if senza_confronto else "")
             + (tr(": niente inviato (--dry-run)") if prova else tr(": niente inviato")))
    if pendente:
        testo += tr("; lotto {id} in sospeso, non controllato", id=pendente['id'])
    return {"text": testo, "data": {**s, "lotto_in_sospeso": pendente["id"] if pendente else None}}


def _manda_lotto(ctx, giro: _GiroAI, lotti, n_risultati: int, sforzo: str, attendi: int) -> None:
    """Manda i lotti alla Batch API; con `attendi` aspetta e ritira, altrimenti ricorda il lotto su disco."""
    from tcv import autoreview
    try:
        nuovo = autoreview.invia_batch(lotti, giro.modello, sforzo, _CLIENT_AI)
    except autoreview.ErroreRevisione as exc:
        raise CommandError(f"{giro.cid}: {exc}") from None
    come, esito = "in_corso", None
    conteggi: dict = {}
    if attendi:
        try:
            come, esito, conteggi = autoreview.aspetta_batch(nuovo, attendi, _CLIENT_AI)
        except autoreview.ErroreRevisione as exc:
            giro.errori.append(str(exc))
    giro.batch = {"id": nuovo["id"], "stato": "ritirato" if come == "finito" else "inviato",
                  "richieste": len(lotti), "conteggi": conteggi}
    if come == "finito" and esito is not None:
        giro.aggiungi(ctx, esito, giro.modello, tr("giudicati con la Batch API"))
        return
    stato_file = ctx.dati / REPORT_DIR / autoreview.STATO_BATCH
    testo_stato = json.dumps(nuovo, ensure_ascii=False, indent=2) + "\n"

    def scrivi(c):
        _scrivi(stato_file, testo_stato)
        return [stato_file]
    ctx.file_nuovi.append(scrivi)
    costo = autoreview.stima(lotti, giro.modello, sforzo, True)["costo_batch_usd"]
    giro.parti.append(tr("inviati a Claude con la Batch API (meta' prezzo) {n_risultati} risultati in {lotti} richieste: "
                         "lotto {id}, costo_stimato={costo}; le risposte arrivano di solito entro un'ora (al massimo 24): "
                         "rilanciare lo stesso comando per ritirare i verdetti",
                         n_risultati=n_risultati, lotti=len(lotti), id=nuovo['id'], costo=autoreview.dollari(costo)))


def _verdetti_automatici(ctx, p, cid: str = "verdicts.auto", nuovi: bool = False, batch: bool = False):
    from tcv import autoreview

    _controlla_verdetti(ctx, cid)
    if ctx.report is None:
        return {"text": tr("giudicati niente: nessuna scansione (prima «scans.run»)"), "data": {"verdetti": []}}
    _controlla_intervalli(cid, p, (("limite", 0, 500), ("paralleli", 1, 16), ("attendi", 0, 1440)))
    modello, client, locale = _fornitore_ai(ctx, cid, p, autoreview.MODELLO)
    giro = _GiroAI(cid, modello)
    sforzo = p.get("sforzo", autoreview.SFORZO)
    batch, nuovi = p.get("batch", batch), p.get("nuovi", nuovi)
    if locale and batch:  # il modello sul PC non ha la Batch API: risponde subito
        batch = False
        giro.parti.append(tr("modello locale: niente Batch API, chiesto subito"))
    solo_stima = bool(p.get("stima") or ctx.prova)
    pendente = _stato_batch(ctx)
    in_attesa = _ritira_pendente(ctx, giro, pendente, p, solo_stima, batch)
    if in_attesa and batch:  # un lotto alla volta
        return giro.risultato()
    risultati = ctx.lista("risultati")
    scelti = autoreview.da_rivedere(risultati, ctx.lista("verdetti"), p.get("gravita", autoreview.GRAVITA_MINIMA),
                                    p.get("strumento"), p.get("percorso"), p.get("limite", 30), nuovi=nuovi,
                                    escludi=in_attesa)
    from tcv.precisione import leggi_condivisi
    from tcv.enrich import righe_segrete
    lotti = autoreview.lotti(ctx.dati, scelti, autoreview.storia_regole(ctx.lista("verdetti"), leggi_condivisi()),
                             righe_segrete(risultati))
    senza_confronto = nuovi and not any(f.get("baseline") for f in risultati)
    if solo_stima:
        return _stima_ai(lotti, giro.modello, sforzo, batch, not p.get("stima"), senza_confronto, pendente)
    _chiedi_verdetti(ctx, p, giro, lotti, len(scelti), sforzo, batch, nuovi, locale, client)
    if senza_confronto and scelti:
        giro.parti.append(tr("nessun confronto con la scansione prima: contano tutti come nuovi"))
    return giro.risultato()


def _controlla_intervalli(cid: str, p, intervalli) -> None:
    """I parametri numerici dentro i loro limiti: (nome, minimo, massimo), nell'ordine."""
    for nome, lo, hi in intervalli:
        if nome in p and not lo <= p[nome] <= hi:
            raise CommandError(tr("{cid}: {nome}: given {p}, accepted: da {lo} a {hi}",
                                   cid=cid, nome=_nomi.parametro(nome), p=p[nome], lo=lo, hi=hi), nome)


def _ritira_pendente(ctx, giro: _GiroAI, pendente: dict | None, p, solo_stima: bool, batch: bool) -> set[str]:
    """Prima si ritira cio' che e' gia' stato pagato (non con una stima): gli id ancora in attesa."""
    if not pendente or solo_stima:
        return set()
    return _ritira_lotto(ctx, giro, pendente, p.get("attendi", 0) if batch else 0)


def _chiedi_verdetti(ctx, p, giro: _GiroAI, lotti, n_scelti: int, sforzo: str, batch: bool, nuovi: bool,
                     locale: bool, client) -> None:
    """I lotti con la Batch API, o subito; niente da mandare: una riga che lo dice."""
    from tcv import autoreview
    if batch and lotti:
        _manda_lotto(ctx, giro, lotti, n_scelti, sforzo, p.get("attendi", 0))
    elif not batch:
        try:  # il server locale serve una richiesta alla volta: in parallelo scadrebbero i tempi
            esito = autoreview.esegui(lotti, giro.modello, sforzo, p.get("paralleli", 1 if locale else 4),
                                      client=client)
        except autoreview.ErroreRevisione as exc:
            raise CommandError(f"{giro.cid}: {exc}") from None
        giro.aggiungi(ctx, esito, giro.modello, tr("giudicati"))
    elif not giro.parti:
        giro.parti.append(tr("inviato niente: nessun risultato da rivedere") + (tr(" tra i nuovi") if nuovi else ""))


def _togli(path: Path) -> bool:
    try:
        path.unlink()
        return True
    except FileNotFoundError:
        return False


def _verdetti_triage(ctx, p):
    return _verdetti_automatici(ctx, p, "verdicts.triage", nuovi=True, batch=True)


_CLIENT_AI = None  # i collaudi mettono qui un client finto


def _verdetti_elimina(ctx, p):
    _controlla_verdetti(ctx, "verdicts.delete")
    r = p["verdetto"]
    ctx.stato["verdetti"] = [x for x in ctx.stato["verdetti"] if x["id"] != r["id"]]
    if ctx.ultimo == r["id"]:
        ctx.ultimo = None
    return {"text": tr('eliminato {id} "{nome}"', id=r["id"][:8], nome=r["nome"]), "ids": [r["id"]],
            "data": {"id": r["id"]}}


def _strumenti_elenco(ctx, p):
    cose = ctx.lista("strumenti")
    if p.get("stato"):
        cose = [t for t in cose if t["state"] == p["stato"]]
    return _lista(cose, CAMPI_STRUMENTI)


def _strumenti_leggi(ctx, p):
    return _cosa(p["strumento"])


def _strumenti_scarica(ctx, p):
    from tcv import download

    nomi = list(dict.fromkeys(x.strip().lower() for x in p["strumenti"].split(",") if x.strip()))
    ammessi = sorted(n for n in download.CATALOG if download.available(n))
    if not nomi or any(n not in ammessi for n in nomi):
        raise CommandError(tr("tools.download: tools: given {strumenti}, accepted: {ammessi}",
                               strumenti=_json(p['strumenti']), ammessi=elenco(ammessi)),
                            "strumenti")
    pronti, errori = [], []
    for n in nomi:  # scaricati e controllati ora, installati da commit
        try:
            info, staging = download.fetch(n)
        except download.DownloadError as exc:
            errori.append(str(exc))
            continue
        pronti.append((n, info, staging))

    def scrivi(c):
        out = []
        for n, info, staging in pronti:
            out.append(Path(download.place(n, info, staging)["percorso"]))
        c._strumenti = None
        return out

    ctx.file_nuovi.append(scrivi)
    ctx.scarti += [s for _, _, s in pronti]
    fatti = " ".join(f"{n}={i['versione']}" for n, i, _ in pronti) or tr("niente")
    testo = tr("scaricati strumenti {fatti}", fatti=fatti) + (f" errors={len(errori)}" if errori else "")
    return {"text": testo,
            "ids": [n for n, _, _ in pronti],
            "data": {"scaricati": [{"strumento": n, "versione": i["versione"], "file": i["file"],
                                    "impronta": i["impronta"]} for n, i, _ in pronti], "errori": errori}}


REGOLE_CORREGGIBILI = ["unpinned-action", "checkout-token", "mql-esito-ignorato", "installazione-senza-versione",
                       "template-injection", "permessi-workflow", "timeout-mancante", "yaml-load", "shell-fisso",
                       "usedforsecurity", "file-sensibili", "unpinned-requirement", "unpinned-base-image", "unpinned-compose-image",
                        "vulnerable-dependency", "dipendenze-senza-attesa", *_correzioni_sicurezza.REGOLE,
                        *(r for r in _correzioni_sicurezza.REGOLE_JS if r not in _correzioni_sicurezza.REGOLE),
                        *_correzioni_strumenti.REGOLE, *_correzioni_semplifica.REGOLE]
CAMPI_CORREZIONI = ["id", "file", "riga", "regola", "sicura", "prima", "dopo"]


def _proposte(ctx, cid: str, p) -> tuple[list, list[str]]:
    from tcv import correzioni

    regole = [x.strip() for x in (p.get("regole") or "").split(",") if x.strip()]
    if any(r not in REGOLE_CORREGGIBILI for r in regole):
        raise CommandError(f"{cid}: rules: given {_json(p['regole'])}, accepted: {elenco(REGOLE_CORREGGIBILI)}", "regole")
    return correzioni.proponi(ctx.dati, getattr(ctx, "risolutori", None), set(regole) or None,
                              untrusted=bool(p.get("non_fidato")))


def _ci_leggi(ctx, p):
    from tcv import ci
    s = ci.stato(ctx.dati)
    if not s["installato"]:
        testo = f"{s['file']}: " + (tr("c'e' ma non e' di TCV") if (ctx.dati / s["file"]).is_file() else tr("non c'e'"))
    else:
        testo = f"{s['file']}: TCV {s['versione']}" + ("" if s["aggiornato"] else tr(" (questa e' la {version}: ci.install per aggiornarlo)",
                                                                                     version=__version__))
    return {"text": testo, "data": s}


def _ci_installa(ctx, p):
    from tcv import ci, correzioni
    soglia = p.get("fail_on") or ""
    try:
        ci.controlla(ctx.dati, soglia)
    except FileExistsError as exc:
        raise CommandError(f"ci.install: {exc}") from None
    ris = getattr(ctx, "risolutori", None) or correzioni.Risolutori(ctx.dati)
    sha = ris.sha_del_tag(ci.REPO, f"v{__version__}")
    runner = (p.get("runner") or "github").strip()
    try:
        contenuto = ci.testo_riutilizzabile(sha, soglia, runner) if p.get("riutilizzabile") else \
            ci.testo(sha, soglia, runner)
    except ValueError as exc:
        raise CommandError(tr("ci.install: runner: given {runner}, accepted: github, self-hosted o etichette separate da virgola",
                               runner=_json(runner)), "runner") from exc
    ctx.file_nuovi.append(lambda c: [ci.scrivi(c.dati, contenuto)])
    nota = "" if sha else tr(" (tag v{version} non trovato con git: azione indicata per tag)", version=__version__)
    return {"text": tr("scritto {percorso} con {sha}{nota}", percorso=ci.PERCORSO, sha=ci.riferimento(sha), nota=nota)
                    + (tr(" (workflow riutilizzabile)") if p.get("riutilizzabile") else "")
                    + (f", runner {runner}" if runner != "github" else ""),
            "data": {"file": ci.PERCORSO, "azione": ci.riferimento(sha), "fail_on": soglia, "runner": runner,
                     "riutilizzabile": bool(p.get("riutilizzabile"))}}


def _ci_dependabot(ctx, p):
    from tcv import ci
    from tcv.context import build_context
    path = ctx.dati / ci.DEPENDABOT
    if path.is_file() and not ci.segno_in(path.read_text(encoding="utf-8", errors="replace"), ci.SEGNO_DEPENDABOT):
        raise CommandError(tr("ci.dependabot: {dependabot} esiste e non e' di THE CODE VERIFIER: non lo tocco",
                               dependabot=ci.DEPENDABOT))
    voci = ci.ecosistemi(build_context(ctx.dati).files)
    if not voci:
        return {"text": tr("dependabot non scritto: nessun file di dipendenze riconosciuto"), "data": {"ecosistemi": []}}
    testo = ci.testo_dependabot(voci)

    def scrivi(c):
        path.parent.mkdir(parents=True, exist_ok=True)
        _scrivi(path, testo)
        return [path]
    ctx.file_nuovi.append(scrivi)
    return {"text": tr("scritto {dependabot}: {v}", dependabot=ci.DEPENDABOT, v=', '.join(f'{e} {d}' for e, d in voci)),
            "data": {"file": ci.DEPENDABOT, "ecosistemi": [{"ecosistema": e, "cartella": d} for e, d in voci]}}


def _correzioni_elenco(ctx, p):
    proposte, note = _proposte(ctx, "fixes.list", p)
    out = _lista([c.to_dict() for c in proposte], CAMPI_CORREZIONI)
    if note:
        out["text"] += "\n" + "\n".join(tr("non corretto: {n}", n=n) for n in note)
    return out


def _correzioni_applica(ctx, p):
    from tcv import correzioni

    proposte, note = _proposte(ctx, "fixes.apply", p)
    regole = {x.strip() for x in (p.get("regole") or "").split(",")}
    proposte, da_scegliere, piu_corte = _correzioni_scelte(proposte, p.get("correzioni", "all").strip(), regole)
    proposte = _correzioni_semplifica.provate(ctx.dati, proposte, note)
    nuovi = correzioni.testi_nuovi(ctx.dati, proposte)

    def scrivi(c):
        return [c.dati / f for f in correzioni.applica(c.dati, proposte)]

    if nuovi:
        ctx.file_nuovi.append(scrivi)
    comandi = [{"command": c.comando, "cartella": c.cartella} for c in proposte if c.comando]
    testo = _testo_applicate(proposte, nuovi, note, comandi, da_scegliere)
    if piu_corte:
        testo += tr_n(N_("\n{n} riscrittura piu' corta non applicata: chiederla per id, o con rules=semplifica/<regola>"),
                      N_("\n{n} riscritture piu' corte non applicate: chiederle per id, o con rules=semplifica/<regola>"),
                      n=piu_corte)
    return {"text": testo, "ids": [c.id for c in proposte],
            "data": {"correzioni": [c.to_dict() for c in proposte], "file": sorted(nuovi), "non_corretti": note,
                     "comandi": comandi, "da_scegliere": [c.to_dict() for c in da_scegliere]}}


def _correzioni_scelte(proposte: list, scelte: str, regole: set[str]) -> tuple[list, list, int]:
    """(da applicare, da scegliere una per una, quante riscritture piu' corte lasciate stare): con «tutte» solo le
    sicure, le altre si applicano solo per id. Il codice da accorciare non e' un problema: con «tutte» si tocca solo se
    la sua regola e' chiesta per nome."""
    if scelte in ("all", "tutte"):  # quelle che cambiano cio' che il codice fa in qualche caso solo scelte una per una
        chieste = _correzioni_semplifica.senza_non_chieste(proposte, regole)
        return ([c for c in chieste if c.sicura], [c for c in chieste if not c.sicura], len(proposte) - len(chieste))
    ids = [x.strip() for x in scelte.split(",") if x.strip()]
    trovate = {c.id: c for c in proposte}
    mancanti = [i for i in ids if i not in trovate]
    if mancanti or not ids:
        raise CommandError(tr("fixes.apply: fixes: given {scelte}, accepted: all, {trovate}",
                               scelte=_json(scelte), trovate=elenco(trovate)), "correzioni")
    return [trovate[i] for i in ids], [], 0


def _testo_applicate(proposte: list, nuovi, note: list[str], comandi: list[dict], da_scegliere: list) -> str:
    testo = (tr_n(N_("applicata {n} correzione"), N_("applicate {n} correzioni"), n=len(proposte) - len(comandi))
             + tr_n(N_(" in un file"), N_(" in {n} file"), n=len(nuovi)))
    if note:
        testo += f" not_fixed={len(note)}"
    if da_scegliere:
        testo += f" to_choose={len(da_scegliere)}"
    for c in comandi:
        testo += tr("\nda lanciare") + (f" in {c['cartella']}" if c["cartella"] else "") + ": " + " ".join(c["command"])
    if da_scegliere:
        testo += (tr("\nda scegliere una per una (cambiano cio' che il codice fa in qualche caso), con fixes=<id>: ")
                  + ", ".join(f"{c.id} ({c.regola} {c.file}:{c.riga})" for c in da_scegliere[:10])
                  + (f" e altre {len(da_scegliere) - 10}" if len(da_scegliere) > 10 else ""))
    return testo


CAMPI_CORREZIONI_AI = ["id", "file", "corregge", "collaudi", "spiegazione"]


def _correzioni_ai_salvate(ctx) -> list[dict]:
    from tcv import correzioni_ai
    testo = _leggi(ctx.dati / REPORT_DIR / correzioni_ai.STATO)
    try:
        dati = json.loads(testo) if testo else {}
    except json.JSONDecodeError:
        return []
    voci = dati.get("proposte") if isinstance(dati, dict) else None
    return [v for v in voci or [] if isinstance(v, dict) and v.get("id") and v.get("file")]


def _voce_ai(v: dict) -> dict:
    corretti = [r for r in v.get("risultati") or [] if r.get("corretto")]
    return {**v, "corregge": ", ".join(f"{r.get('regola')} riga {r.get('riga')}" for r in corretti),
            "collaudi": (v.get("verifica") or {}).get("collaudi")}


def _correzioni_proponi_ai(ctx, p):
    from tcv import correzioni_ai

    if ctx.report is None:
        return {"text": tr("proposto niente: nessuna scansione (prima «scans.run»)"), "data": {"proposte": []}}
    _controlla_intervalli("fixes.propose_ai", p, (("limite", 0, 50), ("tentativi", 1, correzioni_ai.TENTATIVI)))
    tentativi = p.get("tentativi", correzioni_ai.TENTATIVI)
    ids = _ids_da_correggere(p)
    modello, client, locale = _fornitore_ai(ctx, "fixes.propose_ai", p, correzioni_ai.MODELLO)
    sforzo = p.get("sforzo", correzioni_ai.SFORZO)
    risultati = ctx.lista("risultati")
    scelti = correzioni_ai.da_correggere(risultati, ctx.lista("verdetti"), p.get("limite", correzioni_ai.LIMITE),
                                         p.get("percorso"), p.get("strumento"), ids)
    if ids and not scelti:
        raise CommandError(tr("fixes.propose_ai: findings: given {risultati}, accepted: id di risultati attivi con file e "
                               "riga, non segreti ne' dipendenze (findings.list)",
                               risultati=_json(p['risultati'])),
                            "risultati")
    if p.get("stima") or ctx.prova:
        return _stima_correzioni_ai(ctx, p, scelti, modello, sforzo, tentativi)
    if not scelti:
        return {"text": tr("proposto niente: nessun problema confermato o grave da correggere (prima "
                           "verdicts.auto, oppure findings=<id>)"), "data": {"proposte": [], "scartate": []}}
    try:
        esito = correzioni_ai.proponi(ctx.dati, scelti, risultati, modello, sforzo,
                                      untrusted=bool(p.get("non_fidato")), collaudi=bool(p.get("collaudi")),
                                      client=client, paralleli=1 if locale else 4, tentativi=tentativi)
    except correzioni_ai.ErroreCorrezione as exc:
        raise CommandError(tr("fixes.propose_ai: {exc}", exc=exc)) from None
    _salva_proposte_ai(ctx, esito, risultati)
    costo = esito.uso.costo(modello)
    return {"text": _testo_proposte_ai(esito, costo), "ids": [v["id"] for v in esito.proposte],
            "data": {"proposte": esito.proposte, "scartate": esito.scartate, "note": esito.note,
                     "costo_usd": round(costo, 4) if costo is not None else None}}


def _ids_da_correggere(p) -> list[str] | None:
    """findings=<id>,<id>: gli id scelti (almeno 4 caratteri), None se non dati."""
    ids = [x.strip().lower() for x in (p.get("risultati") or "").split(",") if x.strip()] or None
    if ids and any(len(i) < 4 for i in ids):
        raise CommandError(tr("fixes.propose_ai: findings: given {risultati}, accepted: id dei "
                               "risultati (almeno 4 caratteri), separati da virgola",
                               risultati=_json(p["risultati"])), "risultati")
    return ids


def _stima_correzioni_ai(ctx, p, scelti, modello: str, sforzo: str, tentativi: int) -> dict:
    from tcv import autoreview, correzioni_ai
    from tcv.enrich import righe_segrete
    s = correzioni_ai.stima(correzioni_ai.richieste(ctx.dati, scelti, righe_segrete(ctx.lista("risultati"))),
                            modello, sforzo, tentativi)
    perche = tr("niente inviato") if p.get("stima") else tr("niente inviato (--dry-run)")
    massimo = (tr(" (fino a {costo_massimo_usd} se ogni correzione va riprovata {v} volte)",
                  costo_massimo_usd=autoreview.dollari(s['costo_massimo_usd']), v=tentativi - 1)) if tentativi > 1 and s.get("costo_massimo_usd") else ""
    return {"text": tr("stimato invio di {risultati} risultati in {richieste} richieste a {modello} "
                       "costo_stimato={costo_stimato_usd}{massimo}: {perche}",
                       risultati=s['risultati'], richieste=s['richieste'], modello=modello, costo_stimato_usd=autoreview.dollari(s['costo_stimato_usd']), massimo=massimo, perche=perche), "data": s}


def _salva_proposte_ai(ctx, esito, risultati: list[dict]) -> None:
    """I nomi dei risultati nelle proposte; il file delle proposte scritto (o tolto se non ce ne sono) al commit."""
    from tcv import correzioni_ai
    stato_file = ctx.dati / REPORT_DIR / correzioni_ai.STATO
    nomi = {f["id"]: f.get("nome") for f in risultati}
    for prop in esito.proposte:
        for r in prop["risultati"]:
            r["nome"] = r.get("nome") or nomi.get(r["id"])
    testo_stato = json.dumps({"proposte": esito.proposte}, ensure_ascii=False, indent=2) + "\n"

    def scrivi(c, testo_stato=testo_stato):
        if esito.proposte:
            _scrivi(stato_file, testo_stato)
            return [stato_file]
        return [stato_file] if _togli(stato_file) else []
    ctx.file_nuovi.append(scrivi)


def _testo_proposte_ai(esito, costo) -> str:
    from tcv import autoreview
    righe = [tr("proposte {proposte} correzioni provate, scartate {scartate} requests={lotti} {token_testo} "
                "cost={costo}",
                proposte=len(esito.proposte), scartate=len(esito.scartate), lotti=esito.uso.lotti, token_testo=esito.uso.token_testo(), costo=autoreview.dollari(costo))]
    righe += [tr("proposta {id} {file}: corregge {corregge} (collaudi: {collaudi})", id=v["id"], file=v["file"],
                 corregge=_voce_ai(v)["corregge"], collaudi=v["verifica"]["collaudi"])
              + (tr(" al tentativo {tentativi}", tentativi=v['tentativi']) if v.get("tentativi", 1) > 1 else "")
              for v in esito.proposte]
    righe += [tr("scartata {file}: {motivo}", file=v["file"], motivo=v["motivo"]) for v in esito.scartate]
    righe += esito.note
    if esito.proposte:
        righe.append(tr("applicarle con fixes.apply_ai (o tcv fix --ai), dopo aver letto il diff"))
    return "\n".join(righe)


def _correzioni_elenco_ai(ctx, p):
    return _lista([_voce_ai(v) for v in _correzioni_ai_salvate(ctx)], CAMPI_CORREZIONI_AI)


def _correzioni_applica_ai(ctx, p):
    from tcv import correzioni, correzioni_ai

    proposte = _proposte_ai_scelte(_correzioni_ai_salvate(ctx), (p.get("correzioni") or "all").strip())
    nuovi, note = correzioni_ai.testi_nuovi(ctx.dati, proposte)
    fatte = [v for v in proposte if v["file"] in nuovi]
    if nuovi:
        def scrivi(c, nuovi=nuovi):
            scelte_c = []
            for file, testo in nuovi.items():
                path = correzioni._nel_progetto(c.dati, file)
                attuale = path.read_bytes().decode("utf-8") if path and path.is_file() else ""
                scelte_c.append(correzioni.Correzione(file, 0, attuale, testo, "claude", tr("correzione provata")))
            scritti = [c.dati / f for f in correzioni.applica(c.dati, scelte_c)]
            rimaste = [v for v in _correzioni_ai_salvate(c) if v["id"] not in {x["id"] for x in fatte}]
            stato_file = c.dati / REPORT_DIR / correzioni_ai.STATO
            if rimaste:
                _scrivi(stato_file, json.dumps({"proposte": rimaste}, ensure_ascii=False, indent=2) + "\n")
            else:
                _togli(stato_file)
            return [*scritti, stato_file]
        ctx.file_nuovi.append(scrivi)
    return {"text": _testo_applicate_ai(fatte, nuovi, note), "ids": [v["id"] for v in fatte],
            "data": {"correzioni": [_voce_ai(v) for v in fatte], "file": sorted(nuovi), "saltate": note}}


def _proposte_ai_scelte(proposte: list[dict], scelte: str) -> list[dict]:
    """Le proposte salvate da applicare: tutte, o quelle con gli id dati (errore se un id non c'e')."""
    if scelte in ("all", "tutte"):
        return proposte
    ids = [x.strip() for x in scelte.split(",") if x.strip()]
    trovate = {v["id"]: v for v in proposte}
    if not ids or any(i not in trovate for i in ids):
        raise CommandError(tr("fixes.apply_ai: fixes: given {scelte}, accepted: all, {v}",
                               scelte=_json(scelte), v=elenco(trovate) if trovate else tr('nessuna proposta (prima fixes.propose_ai)')),
                            "correzioni")
    return [trovate[i] for i in ids]


def _testo_applicate_ai(fatte: list[dict], nuovi, note: list[str]) -> str:
    autori = sorted({tr("del modello locale") if str(v.get("modello") or "").startswith("locale:") else tr("di Claude")
                     for v in fatte}) or [tr("di Claude")]
    testo = (tr_n(N_("applicata {n} correzione {autori}"), N_("applicate {n} correzioni {autori}"), n=len(fatte),
                  autori=tr(" e ").join(autori))
             + tr_n(N_(" in un file"), N_(" in {n} file"), n=len(nuovi)))
    if note:
        testo += "\n" + "\n".join(tr("saltata: {nota}", nota=n) for n in note)
    if fatte:
        testo += tr("\nrilanciare scans.run per vedere i risultati aggiornati")
    return testo


def _impostazioni_leggi(ctx, p):
    imp = ctx.stato["impostazioni"]
    return {"text": testo_cosa(imp), "data": imp}


def _controlla_toml(ctx, cid):
    if ".tcv.toml" in ctx.rotti:
        raise CommandError(tr("{cid}: .tcv.toml: non si legge ({tcv_toml}); va corretto a mano",
                               cid=cid, tcv_toml=ctx.rotti['.tcv.toml']))


def _rileggi_toml(ctx, cid: str, testo: str) -> None:
    try:
        nuove = _impostazioni(ctx, testo)
    except ValueError as exc:
        raise CommandError(tr("{cid}: .tcv.toml non valido dopo la modifica: {exc}", cid=cid, exc=exc)) from None
    for chiave in ("hook", "claude_hook"):  # non vengono da .tcv.toml: resta lo stato in memoria, anche da scrivere
        if chiave in ctx.stato.get("impostazioni", {}):
            nuove[chiave] = ctx.stato["impostazioni"][chiave]
    ctx.stato["impostazioni"] = nuove
    ctx.stato["toml"] = testo


def _impostazioni_crea(ctx, p):
    from tcv.config import TEMPLATE

    if ctx.stato["toml"] and not p.get("sovrascrivi"):
        raise CommandError(tr("settings.create: overwrite: given nothing, accepted: true (.tcv.toml esiste già)"),
                            "sovrascrivi")
    _rileggi_toml(ctx, "settings.create", TEMPLATE)
    ctx.rotti.pop(".tcv.toml", None)
    ctx.forza_toml = True
    return {"text": tr("creato .tcv.toml con i valori predefiniti commentati"), "data": ctx.stato["impostazioni"]}


def _impostazioni_cambia(ctx, p):
    from tcv.config import TEMPLATE
    from tcv.toml_edit import set_value, unset_value
    from tcv.tools import all_tools

    _controlla_toml(ctx, "settings.change")
    testo = ctx.stato["toml"] or TEMPLATE
    nomi_strumenti = [t.name for t in all_tools()]
    for nome, valore in p.items():
        sez, chiave, spec = IMPOSTAZIONI[nome]
        if spec["type"] == "list" and not all(isinstance(v, str) for v in valore):
            raise CommandError(tr("settings.change: {nome}: given {valore}, accepted: una lista di testi",
                                   nome=_nomi.parametro(nome), valore=_json(valore)),
                                nome)
        if nome == "disattiva":
            sconosciuti = [v for v in valore if v.lower() not in nomi_strumenti]
            if sconosciuti:
                raise CommandError(f"settings.change: disable: given {_json(valore)}, accepted: "
                                    f"{elenco(nomi_strumenti)}", nome)
            valore = [v.lower() for v in valore]
        if nome == "timeout" and not 10 <= valore <= 86400:
            raise CommandError(tr("settings.change: timeout: given {valore}, accepted: da 10 a 86400",
                                   valore=valore), nome)
        if nome == "soglia_complessita" and not 1 <= valore <= 1000:
            raise CommandError(tr("settings.change: complexity_threshold: given {valore}, accepted: da 1 a 1000",
                                   valore=valore),
                                nome)
        if nome == "todo_giorni" and not 1 <= valore <= 36500:
            raise CommandError(tr("settings.change: todo_days: given {valore}, accepted: da 1 a 36500",
                                   valore=valore), nome)
        testo = unset_value(testo, sez, chiave) if nome == "soglia" and valore == "none" \
            else set_value(testo, sez, chiave, valore)
    if p:
        _rileggi_toml(ctx, "settings.change", testo)
    dettagli = " ".join(f"{_nomi.parametro(k)}={valore_testo(v)}" for k, v in p.items())
    return {"text": tr("cambiate impostazioni {dettagli}",
                       dettagli=dettagli).rstrip(), "data": ctx.stato["impostazioni"]}


def _soppressioni_elenco(ctx, p):
    return _lista(ctx.stato["impostazioni"]["soppressioni"], CAMPI_SOPPRESSIONI)


def _soppressioni_aggiungi(ctx, p):
    from tcv.config import TEMPLATE
    from tcv.toml_edit import append_table

    _controlla_toml(ctx, "suppressions.add")
    for nome in ("regola", "motivo"):
        if not p[nome].strip():
            raise CommandError(tr("suppressions.add: {nome}: given {p}, accepted: un testo non vuoto",
                                   nome=_nomi.parametro(nome), p=_json(p[nome])),
                                nome)
    testo = append_table(ctx.stato["toml"] or TEMPLATE, "suppress",
                         {"rule": p["regola"].strip(), "path": p.get("percorso"), "tool": p.get("strumento"),
                          "reason": p["motivo"].strip(),
                          "fino_alla_correzione": True if p.get("fino_alla_correzione") else None})
    _rileggi_toml(ctx, "suppressions.add", testo)
    pos = len(ctx.stato["impostazioni"]["soppressioni"]) - 1
    dove = f" path={p['percorso']}" if p.get("percorso") else ""
    return {"text": tr("aggiunta soppressione {pos} {strip}{dove}",
                       pos=pos, strip=p['regola'].strip(), dove=dove), "data": ctx.stato["impostazioni"]}


def _soppressioni_elimina(ctx, p):
    from tcv.toml_edit import remove_table

    _controlla_toml(ctx, "suppressions.delete")
    cose = ctx.stato["impostazioni"]["soppressioni"]
    pos = p["posizione"]
    if not 0 <= pos < len(cose):
        va = f"0 to {len(cose) - 1}" if cose else "nothing"
        raise CommandError(tr("suppressions.delete: position: given {pos}, accepted: {va}",
                               pos=pos, va=va), "posizione")
    regola = cose[pos]["regola"]
    _rileggi_toml(ctx, "suppressions.delete", remove_table(ctx.stato["toml"], "suppress", pos))
    return {"text": tr("eliminata soppressione {pos} {regola}",
                       pos=pos, regola=regola), "data": ctx.stato["impostazioni"]}


def _hook_installa(ctx, p):
    from tcv.hooks import FAST_TOOLS, escludi_da_git, hook_script, prova_avvio

    h = ctx.stato["impostazioni"]["hook"]
    if not h["git"]:
        raise CommandError(tr("settings.install_hook: --data: given {dati}, accepted: un repository Git",
                               dati=_json(str(ctx.dati))), "--data")
    if h["altro_hook"] and not p.get("forza"):
        raise CommandError(tr("settings.install_hook: force: given nothing, accepted: true (esiste già un hook "
                               "pre-commit non creato da THE CODE VERIFIER)"), "forza")
    errore = prova_avvio(ctx.dati)  # l'hook userebbe questo Python: se TCV non parte, ogni commit sarebbe bloccato
    if errore:
        raise CommandError(tr("settings.install_hook: python: given {python}, accepted: un Python che avvia TCV "
                               "(python -P -m tcv --version: {errore})", python=_json(sys.executable),
                               errore=errore), "python")
    soglia = p.get("soglia", "high")
    if h["installato"]:
        testo = tr("aggiornato hook pre-commit fail_on={soglia}", soglia=soglia)
    elif h["altro_hook"]:
        testo = tr("installato hook pre-commit fail_on={soglia} al posto di quello che c'era", soglia=soglia)
    else:
        testo = tr("installato hook pre-commit fail_on={soglia}", soglia=soglia)
    h.update(installato=True, soglia=soglia, altro_hook=False)

    def scrivi(c):
        if not c.stato["impostazioni"]["hook"]["installato"]:
            return []
        path = c.dati / ".git" / "hooks" / "pre-commit"
        _scrivi(path, hook_script(c.stato["impostazioni"]["hook"]["soglia"], FAST_TOOLS))
        if os.name != "nt":
            path.chmod(path.stat().st_mode | 0o111)
        # i file di stato che l'hook e il suo report di confronto lasciano nel progetto: fuori da `git status`
        escluso = escludi_da_git(c.dati, [EVENTI, REPORT_DIR + "/"])
        return [path] + ([escluso] if escluso else [])

    ctx.file_nuovi.append(scrivi)
    return {"text": testo, "data": ctx.stato["impostazioni"]}


def _hook_rimuovi(ctx, p):
    h = ctx.stato["impostazioni"]["hook"]
    if h["installato"]:
        h.update(installato=False, soglia=None)
        ctx.cancella.append(("hook", ".git/hooks/pre-commit"))
        return {"text": tr("rimosso hook pre-commit"), "data": ctx.stato["impostazioni"]}
    if not h["git"]:
        testo = tr("rimosso niente: {cartella} non e' un repository Git", cartella=_json(str(ctx.dati)))
    elif h["altro_hook"]:
        testo = tr("rimosso niente: l'hook pre-commit che c'e' non e' di THE CODE VERIFIER e resta com'e'")
    else:
        testo = tr("rimosso niente: nessun hook pre-commit")
    return {"text": testo, "data": ctx.stato["impostazioni"]}


def _impostazioni_di_claude(cid: str, ambito: str, path: Path, secondi: int | None = None) -> dict:
    """Le impostazioni di Claude Code in `path` (con `secondi`: prova anche ad aggiungerci gli hook), o l'errore per
    l'AI se il file non va (allora non si tocca)."""
    from tcv import claude_hook
    try:
        dati = claude_hook.leggi_impostazioni(path)
        if secondi is not None:
            claude_hook.con_hook(dati, secondi)
    except ValueError as exc:
        raise CommandError(tr("{cid}: scope: given {ambito}, accepted: un ambito con un file di impostazioni di "
                               "Claude Code leggibile ({file}: {errore}; va corretto a mano)", cid=cid,
                               ambito=_json(ambito), file=path, errore=exc), "scope") from None
    return dati


def _claude_hook_installa(ctx, p):
    from tcv import claude_hook

    ambito = p.get("scope", "project")
    secondi = p.get("seconds", claude_hook.SECONDI)
    if not 1 <= secondi <= 120:
        raise CommandError(f"settings.install_claude_hook: seconds: given {_json(secondi)}, accepted: "
                            + tr("un intero da 1 a 120"), "seconds")
    path = claude_hook.file_impostazioni(ambito, ctx.dati)
    _impostazioni_di_claude("settings.install_claude_hook", ambito, path, secondi)
    stato = ctx.stato["impostazioni"]["claude_hook"]
    gia = stato[ambito]
    stato[ambito] = True

    def scrivi(c):
        if not c.stato["impostazioni"]["claude_hook"][ambito]:
            return []  # tolto di nuovo nello stesso script
        _scrivi(path, claude_hook.testo_impostazioni(claude_hook.con_hook(claude_hook.leggi_impostazioni(path),
                                                                          secondi)))
        scritti = [path]
        if ambito == "project":  # come fa Claude Code: settings.local.json non va nel repository
            from tcv.hooks import escludi_da_git
            escluso = escludi_da_git(c.dati, [".claude/settings.local.json"])
            scritti += [escluso] if escluso else []
        return scritti

    ctx.file_nuovi.append(scrivi)
    modello = (N_("aggiornato hook di Claude Code scope={scope} seconds={secondi} file={file}") if gia else
               N_("installato hook di Claude Code scope={scope} seconds={secondi} file={file}"))
    return {"text": tr(modello, scope=ambito, secondi=secondi, file=path), "data": ctx.stato["impostazioni"]}


def _claude_hook_togli(ctx, p):
    from tcv import claude_hook

    ambito = p.get("scope", "project")
    path = claude_hook.file_impostazioni(ambito, ctx.dati)
    _impostazioni_di_claude("settings.remove_claude_hook", ambito, path)
    stato = ctx.stato["impostazioni"]["claude_hook"]
    if not stato[ambito]:
        return {"text": tr("rimosso niente: nessun hook di THE CODE VERIFIER in {file}", file=path),
                "data": ctx.stato["impostazioni"]}
    stato[ambito] = False

    def scrivi(c):
        if c.stato["impostazioni"]["claude_hook"][ambito]:
            return []  # rimesso nello stesso script
        nuovo, tolti = claude_hook.senza_hook(claude_hook.leggi_impostazioni(path))
        if not tolti:
            return []
        if not nuovo:  # restava solo cio' che aveva scritto TCV: il file se ne va
            path.unlink()
        else:
            _scrivi(path, claude_hook.testo_impostazioni(nuovo))
        return [path]

    ctx.file_nuovi.append(scrivi)
    return {"text": tr("rimosso hook di Claude Code scope={scope} file={file}", scope=ambito, file=path),
            "data": ctx.stato["impostazioni"]}


# ----------------------------------------------------------- definizioni
def _ref(tipo: str, aiuto: str) -> dict:
    return {"type": tipo, "required": True, "help": aiuto}


definisci("findings.list", summary=N_("i risultati dell'ultima scansione, dal piu' urgente"),
          params={
              "stato": {"type": "string", "values": ["active", "suppressed", "all"], "help": "default: active"},
              "gravita": {"type": "string", "values": _SEV, "help": N_("gravita' minima")},
              "strumento": {"type": "string", "help": N_("es. bandit")},
              "categoria": {"type": "string",
                            "values": ["security", "dependency", "secret", "supply-chain", "bug", "quality"]},
              "percorso": {"type": "string", "help": N_("inizio del percorso, es. src/")},
              "nuovi": {"type": "boolean", "help": N_("solo i nuovi rispetto al confronto")},
              "da_rivedere": {"type": "boolean", "help": N_("solo gli attivi senza verdetto")},
              "raggruppa": {"type": "boolean", "help": N_("un risultato per versione di un pacchetto: gli avvisi della "
                                                          "stessa dipendenza insieme, con la versione che li chiude")},
              "bucket": {"type": "string", "values": ["security", "bugs", "deps", "complexity", "simplify"],
                         "help": N_("solo un gruppo di summary.read: sicurezza, errori nel codice, librerie, codice "
                                    "difficile, codice che si puo' accorciare (dal risparmio piu' grande)")},
              "counted": {"type": "boolean",
                          "help": N_("solo quelli che contano nel punteggio, non di livello info e senza un "
                                     "verdetto falso positivo (i numeri di summary.read)")},
          },
          example={"gravita": "medium"}, run=_risultati_elenco, read=True, fields=CAMPI_RISULTATI,
          notes=N_("name = strumento/regola percorso:riga. Con --json ogni voce ha anche title (il problema in parole "
                   "semplici), bucket, where (file:riga) e saved (righe in meno, 0 per i problemi). Per tutti i campi, "
                   "compresi prima e dopo di un punto da semplificare: findings.read; per le domande: tcv py"))
definisci("findings.read", summary=N_("un risultato con codice attorno, note e percorso dei dati"),
          params={"risultato": _ref("risultato", N_("id, nome (strumento/regola percorso:riga) o inizio dell'id"))},
          example={"risultato": "9e6e6d85"}, run=_risultati_leggi, read=True)
definisci("findings.certificate", summary=N_("attestato di verifica da stampare per chi riceve il programma"),
          params={"nome": {"type": "string", "help": N_("nome del programma da mostrare (default: la cartella)")}},
          example={"nome": "My App"}, run=_risultati_attestato,
          notes=N_("scrive tcv-report/attestato.html dall'ultima scansione: punteggi, problemi per gravita', strumenti "
                   "con le versioni, impronte SHA-256 di report.json e sbom.cdx.json; si stampa o si salva in PDF"))
definisci("findings.export", summary=N_("riscrive il report dell'ultima scansione in altri formati"),
          params={"formati": {"type": "string", "help": N_("separati da virgola: html, md, sarif, review, json, "
                                                               "dashboard, vex (default: html,md)")},
                  "senza_percorsi": {"type": "boolean",
                                     "help": N_("da dare ad altri: senza i percorsi assoluti delle cartelle, in "
                                                "tcv-report/condividi/")}},
          example={"formati": "md,sarif"}, run=_risultati_esporta,
          notes=N_("scrive in tcv-report/; non rifà la scansione. I segreti negli estratti di codice e nei messaggi "
                   "sono gia' coperti in ogni report."))
definisci("findings.ask", summary=N_("una domanda in italiano sui risultati, con la risposta di Claude"),
          params={"domanda": {"type": "string", "required": True,
                              "help": N_("es. quali problemi gravi ci sono nei file di rete?")},
                  "modello": {"type": "string", "help": N_("default claude-opus-5-6")},
                  "sforzo": {"type": "string", "values": ["low", "medium", "high", "xhigh", "max"],
                             "help": N_("quanto ragiona il modello (default medium)")},
                  "stima": {"type": "boolean", "help": N_("dice quanto costerebbe, senza inviare niente")}},
          example={"domanda": "quali problemi gravi ci sono nei file di rete?", "stima": True}, run=_risultati_chiedi,
          read=True,
          notes=N_("Claude non riceve il report intero: cerca cio' che gli serve con funzioni che girano qui (cerca e "
                  "conta i risultati con dei filtri, legge un risultato, il riassunto, SQL in sola lettura). Ad "
                  "Anthropic vanno la domanda, i messaggi, i percorsi e poche righe di codice attorno ai risultati "
                  "(mai quelle dei segreti, righe con chiavi oscurate). Costa: provare prima con estimate=true; con "
                  "--dry-run non chiama l'API. Serve il pacchetto anthropic e ANTHROPIC_API_KEY."))
definisci("scans.run", summary=N_("analizza il progetto e salva report, risultati e storico"),
          params={
              "strumenti": {"type": "string", "help": N_("solo questi, separati da virgola (default: tutti)")},
              "salta": {"type": "string", "help": N_("strumenti da saltare, separati da virgola")},
              "formati": {"type": "string", "help": N_("oltre a json: html, md, sarif, review, sbom, dashboard "
                                                        "(default: html)")},
              "confronta": {"type": "boolean", "help": N_("confronta con il report precedente: segna nuovi e risolti")},
              "non_fidato": {"type": "boolean", "help": N_("salta gli strumenti che eseguono codice del progetto")},
              "cache": {"type": "boolean", "help": N_("riusa i risultati se nessun file e' cambiato")},
              "storico": {"type": "boolean", "help": N_("registra in .tcv-history.jsonl (default: true)")},
              "cambiati": {"type": "string", "help": N_("solo i file cambiati rispetto a questo riferimento Git "
                                                         "(HEAD = modifiche non committate, origin/main = il ramo)")},
              "in_stage": {"type": "boolean", "help": N_("solo i file nell'area di stage (il prossimo commit)")},
              "verifica_segreti": {"type": "boolean", "help": N_("trufflehog chiede ai servizi se i segreti trovati "
                                                                 "funzionano ancora (manda loro i segreti)")},
              "immagini": {"type": "string", "help": N_("immagini Docker gia' costruite da analizzare con trivy "
                                                        "image, separate da virgola (serve Docker)")},
          },
          example={"strumenti": "supplychain,secrets", "confronta": True}, run=_scansioni_esegui,
          notes=N_("Lancia gli strumenti installati: può durare minuti. Con --dry-run analizza e non scrive niente. "
                  "Nello stesso script $last è la scansione nuova. Con changed o staged la scansione è "
                  "parziale: i risultati sostituiscono quelli salvati e non entra nello storico. verify_secrets "
                  "manda i segreti trovati ai servizi per sapere se funzionano ancora: chiedere prima alla persona; "
                  "con untrusted non si fa. images senza Docker: lo strumento trivy-immagini dice che manca."))
definisci("scans.verify", summary=N_("analizza confrontando con la volta prima e dice cosa guardare e cosa manca"),
          params={
              "claude": {"type": "boolean", "help": N_("fa giudicare a Claude i risultati da rivedere (costa)")},
              "limite_claude": {"type": "integer", "help": N_("con claude: risultati al massimo (default 30)")},
              "non_fidato": {"type": "boolean", "help": N_("salta gli strumenti che eseguono codice del progetto")},
          },
          example={}, run=_scansioni_verifica,
          notes=N_("Come scans.run con compare=true e i formati html, md e review, piu' gli strumenti utili "
                  "che mancano (si scaricano con tools.download) e i 10 risultati piu' urgenti in data.to_look_at."))
definisci("scans.dast", summary=N_("prova dal vivo un sito o un'app web con ZAP baseline (passiva) e mette gli avvisi nel report"),
          params={
              "indirizzo": {"type": "string", "required": True,
                            "help": N_("l'indirizzo da provare, es. http://localhost:3000 (solo siti propri)")},
              "minuti": {"type": "integer", "help": N_("minuti di visita delle pagine (default 1, da 1 a 60)")},
              "mostra": {"type": "boolean", "help": N_("mostra il comando docker che lancerebbe, senza lanciarlo")},
          },
          example={"indirizzo": "http://localhost:3000", "mostra": True}, run=_scansioni_dast,
          notes=N_("Serve Docker: ZAP gira nell'immagine ufficiale ghcr.io/zaproxy/zaproxy:stable (scaricata da "
               "Docker la prima volta); senza Docker il comando lo dice e non fa niente. Visita l'indirizzo e "
               "guarda le risposte senza attaccare; localhost diventa host.docker.internal. Gli avvisi entrano nel "
               "report (tcv-report/report.json) al posto di quelli di ZAP della volta prima, come strumento zap; "
               "non entra nello storico. Con --dry-run la scansione si fa ma il report non cambia."))
definisci("scans.fuzz", summary=N_("prova una funzione Python di lettura dati con atheris per N secondi"),
          params={
              "funzione": {"type": "string", "required": True,
                           "help": N_("modulo:funzione, es. mioprogetto.lettore:leggi (riceve un testo o dei byte)")},
              "secondi": {"type": "integer", "help": N_("quanto dura la prova (default 60, da 1 a 3600)")},
              "ingresso": {"type": "string", "values": ["text", "bytes"],
                           "help": N_("cosa riceve la funzione (default testo)")},
              "eccezioni_attese": {"type": "string",
                                   "help": N_("errori previsti per un dato sbagliato, separati da virgola "
                                              "(default ValueError)")},
              "mostra": {"type": "boolean", "help": N_("mostra il comando che lancerebbe, senza lanciarlo")},
          },
          example={"funzione": "mioprogetto.lettore:leggi", "secondi": 30, "mostra": True}, run=_scansioni_fuzz,
          notes=N_("ESEGUE il codice del progetto in un processo separato: mai per un progetto non fidato ([scan] "
               "untrusted o TCV_UNTRUSTED). atheris non gira su Windows (va lanciato da WSL, Linux o macOS) e va "
               "installato nell'ambiente del progetto (pip install atheris). Un'eccezione non prevista, un dato che "
               "blocca la funzione oltre 10 secondi o le fa usare piu' di 2 GB diventano risultati dello strumento "
               "fuzz nel report; il dato che lo riproduce va in tcv-report/fuzz/. Non entra nello storico."))
definisci("scans.api", summary=N_("prova un'API in funzione dal suo schema OpenAPI con Schemathesis"),
          params={
              "schema": {"type": "string", "required": True,
                         "help": N_("indirizzo dello schema (es. http://127.0.0.1:8000/openapi.json) o file nel progetto")},
              "indirizzo": {"type": "string", "help": N_("indirizzo dell'API; serve se lo schema e' un file")},
              "esempi": {"type": "integer", "help": N_("richieste costruite per operazione (default 50, da 1 a 1000)")},
              "minuti": {"type": "integer", "help": N_("tempo massimo (default 5, da 1 a 60)")},
              "remoto": {"type": "boolean", "help": N_("permette un indirizzo che non e' questo computer")},
              "solo_lettura": {"type": "boolean",
                               "help": N_("solo richieste GET: nessuna prova puo' creare, cambiare o cancellare dati")},
              "mostra": {"type": "boolean", "help": N_("mostra il comando che lancerebbe, senza lanciarlo")},
          },
          example={"schema": "http://127.0.0.1:8000/openapi.json", "mostra": True}, run=_scansioni_api,
          notes=N_("L'API deve essere gia' avviata (TCV non la avvia). Le richieste di prova, anche sbagliate apposta, "
                  "possono scrivere o cancellare dati: solo un'app propria in prova; un indirizzo che non e' "
                  "localhost vuole remote=true. Mai per un progetto non fidato. Serve Schemathesis (pip install "
                  "schemathesis in un ambiente a parte; TCV lo cerca anche in <strumenti>/schemathesis/venv). Errori "
                  "500, risposte fuori schema, stati non documentati e autenticazione ignorata entrano nel report come "
                  "strumento api, al posto di quelli della volta prima. Non entra nello storico."))
definisci("scans.list", summary=N_("le scansioni registrate, dalla piu' vecchia"),
          params={}, example={}, run=_scansioni_elenco, read=True, fields=CAMPI_SCANSIONI,
          notes=N_("name = data della scansione (UTC); security_state = quanto vale il voto di sicurezza: full, "
                   "partial o none (security = null, nessun motore ha guardato il codice)"))
definisci("scans.read", summary=N_("una scansione registrata: punteggi e conteggi"),
          params={"scansione": _ref("scansione", N_("id, data (nome) o inizio dell'id"))},
          example={"scansione": "2026-12-21T09:00:00+00:00"}, run=_scansioni_leggi, read=True)
definisci("scans.chart", summary=N_("crea il grafico dell'andamento delle scansioni"),
          params={}, example={}, run=_scansioni_grafico, notes=N_("scrive tcv-report/dashboard.html"))
definisci("verdicts.list", summary=N_("i verdetti della revisione salvati nel progetto"),
          params={"verdetto": {"type": "string", "values": ["false_positive", "confirmed", "uncertain"]}},
          example={}, run=_verdetti_elenco, read=True, fields=CAMPI_VERDETTI,
          notes=N_("l'id di un verdetto e' l'id del risultato giudicato"))
definisci("verdicts.read", summary=N_("un verdetto con motivo e correzione"),
          params={"verdetto": _ref("verdetto", N_("id (quello del risultato), nome o inizio dell'id"))},
          example={"verdetto": "9e6e6d85"}, run=_verdetti_leggi, read=True)
definisci("verdicts.add", summary=N_("decide se un risultato e' un problema reale; vale finche' il codice non cambia"),
          params={
              "risultato": _ref("risultato", N_("il risultato da giudicare")),
              "verdetto": {"type": "string", "required": True,
                           "values": ["false_positive", "confirmed", "uncertain"]},
              "motivo": {"type": "string", "required": True, "help": N_("perché (obbligatorio)")},
              "gravita": {"type": "string", "values": _SEV, "help": N_("gravità corretta, se diversa")},
              "correzione": {"type": "string", "help": N_("correzione proposta")},
              "revisore": {"type": "string", "help": N_("chi ha deciso")},
              "scade": {"type": "string", "help": N_("fino a quando vale: una data AAAA-MM-GG o una versione del "
                                                     "progetto; poi il risultato torna da rivedere")},
          },
          example={"risultato": "9e6e6d85", "verdetto": "false_positive",
                   "motivo": "la colonna viene da un elenco fisso"},
          run=_verdetti_aggiungi,
          notes=N_("Un verdetto già presente per lo stesso risultato viene sostituito. Si vede nel report dalla "
                  "scansione successiva."))
definisci("verdicts.import", summary=N_("salva i verdetti di un file JSON (formato di review.md)"),
          params={"file": {"type": "string", "required": True,
                              "help": N_("percorso del file, relativo alla cartella da cui si lancia")}},
          example={"file": "verdetti.json"}, run=_verdetti_importa,
          notes=N_('Formato: {"reviews": [{"fingerprint", "verdict", "reason", "severity"?, "fix"?}]}'))
_PARAMETRI_AI = {
    "limite": {"type": "integer", "help": N_("risultati al massimo, dai piu' urgenti (default 30, 0 = tutti)")},
    "gravita": {"type": "string", "values": _SEV, "help": N_("gravita' minima (default medium)")},
    "strumento": {"type": "string", "help": N_("solo i risultati di questo strumento")},
    "percorso": {"type": "string", "help": N_("solo i file che cominciano cosi', es. src/")},
    "nuovi": {"type": "boolean", "help": N_("solo i risultati nuovi rispetto alla scansione prima")},
    "batch": {"type": "boolean", "help": N_("con la Batch API: meta' prezzo, risposte entro 24 ore (si ritirano "
                                            "rilanciando il comando)")},
    "attendi": {"type": "integer", "help": N_("con batch: minuti massimi da aspettare le risposte (default 0)")},
    "modello": {"type": "string", "help": N_("default claude-opus-5-6 (con [ai] fornitore = \"locale\" quello di [ai] "
                                             "modello)")},
    "sforzo": {"type": "string", "values": ["low", "medium", "high", "xhigh", "max"],
               "help": N_("quanto ragiona il modello (default high)")},
    "paralleli": {"type": "integer", "help": N_("richieste contemporanee senza batch (default 4, 1 col modello locale)")},
    "stima": {"type": "boolean", "help": N_("dice cosa manderebbe e quanto costerebbe, senza inviare niente")},
}
_NOTE_AI = (N_("Manda a Anthropic il codice dei file con risultati da rivedere (righe con segreti oscurate, risultati "
               "sui segreti esclusi) e costa: provare prima con estimate=true. Serve il pacchetto anthropic (pip install "
               "\"the-code-verifier[ai]\") e ANTHROPIC_API_KEY. Con --dry-run non chiama l'API: dice solo cosa "
               "manderebbe. Un lotto della Batch API in sospeso (tcv-report/claude-batch.json) si ritira per primo; "
               "finche' e' in corso non se ne manda un altro. Il verdetto false_positive vale solo se il modello e' "
               "certo (domanda a parte, falso_positivo=certo); gli altri diventano uncertain. Con [ai] fornitore = "
               "\"locale\" in .tcv.toml (o TCV_AI_FORNITORE=locale) risponde un modello sul PC (llama-server, "
               "[ai] indirizzo e modello): niente esce dal computer, costo zero, niente Batch API."))
definisci("verdicts.auto", summary=N_("chiede a Claude un verdetto per i risultati ancora da rivedere"),
          params=_PARAMETRI_AI, example={"limite": 10, "stima": True}, run=_verdetti_automatici, notes=_NOTE_AI)
definisci("verdicts.triage", summary=N_("fa giudicare a Claude, nel modo piu' economico, i risultati nuovi "
                                        "dell'ultima scansione"),
          params={k: v for k, v in _PARAMETRI_AI.items() if k not in ("nuovi", "paralleli")},
          example={"stima": True}, run=_verdetti_triage,
          notes=(N_("Per la verifica pianificata, dopo scans.run compare=true: come verdicts.auto con "
                  "new=true e batch=true (default; batch=false per la risposta subito), gravita' minima medium. "
                  "Senza un confronto con la scansione prima contano tutti come nuovi. Da Python: "
                  "tcv.autoreview.triage(cartella). "), _NOTE_AI))
definisci("verdicts.delete", summary=N_("toglie un verdetto: il risultato torna da rivedere"),
          params={"verdetto": _ref("verdetto", N_("il verdetto da togliere"))},
          example={"verdetto": "9e6e6d85"}, run=_verdetti_elimina, irreversible=True)
definisci("tools.list", summary=N_("gli strumenti di analisi e se sono installati"),
          params={"stato": {"type": "string", "values": ["ok", "missing", "skipped"]}},
          example={"stato": "missing"}, run=_strumenti_elenco, read=True, fields=CAMPI_STRUMENTI)
definisci("tools.read", summary=N_("uno strumento: stato, programma, come installarlo"),
          params={"strumento": _ref("strumento", N_("nome, es. bandit"))},
          example={"strumento": "supplychain"}, run=_strumenti_leggi, read=True)
definisci("tools.download", summary=N_("scarica da GitHub gli strumenti ufficiali e li installa nella cartella di TCV"),
          params={"strumenti": {"type": "string", "required": True,
                                   "help": N_("nomi separati da virgola, es. gitleaks,trivy")}},
          example={"strumenti": "gitleaks"}, run=_strumenti_scarica,
          notes=N_("Scarica programmi che poi THE CODE VERIFIER esegue: chiedere prima alla persona. Solo dai "
                  "repository ufficiali, con l'impronta SHA-256 di GitHub controllata; senza permessi di "
                  "amministratore. Con --dry-run scarica e controlla ma non installa."))
definisci("dependencies.check", summary=N_("controlla un pacchetto prima di installarlo: vulnerabilita' e malware "
                                            "(OSV), eta' della versione, Scorecard, nomi simili (deps.dev)"),
          params={"pacchetto": {"type": "string", "required": True,
                                "help": N_("ecosistema:nome@versione, es. npm:lodash@4.17.21 o pypi:requests@2.32.3 "
                                           "(ecosistemi: npm, pypi, cargo, golang, nuget, maven; senza @versione "
                                           "quella che si installa oggi)")}},
          example={"pacchetto": "npm:lodash@4.17.21"}, run=_dipendenze_controlla, read=True,
          notes=N_("Chiede a OSV e a deps.dev, mandando solo il nome del pacchetto e la versione (mai codice o nomi "
                  "del progetto). data.verdict = no (malevolo, in quarantena) | attenzione | ok, data.reasons = il "
                  "perche'. Le risposte di deps.dev restano nella cache di TCV; OSV si chiede ogni volta. Il controllo "
                  "dei lockfile ritoccati gira invece senza rete nell'hook di commit (strumento supplychain)."))
definisci("ci.show", summary=N_("se il progetto ha il controllo di TCV nella CI di GitHub, e di che versione"),
          params={}, example={}, run=_ci_leggi, read=True)
definisci("ci.install", summary=N_("mette TCV nella CI di GitHub del progetto (.github/workflows/tcv.yml)"),
          params={"fail_on": {"type": "string", "values": ["critical", "high", "medium", "low"],
                                 "help": N_("gravita' di sicurezza che fa fallire il job (default: mai)")},
                  "runner": {"type": "string", "help": N_("github (default, minuti di GitHub), self-hosted (un PC "
                                                          "registrato come runner) o etichette separate da virgola")},
                  "riutilizzabile": {"type": "boolean", "help": N_("un tcv.yml corto che chiama il workflow "
                                                                   "riutilizzabile di TCV invece dei passi")}},
          example={}, run=_ci_installa,
          notes=N_("A ogni push e pull request controlla i file cambiati, ogni lunedi' tutto il progetto. L'azione e' "
                  "bloccata allo SHA della versione di TCV (serve git con accesso al repository di TCV, che e' "
                  "privato: funziona solo nei repository privati dello stesso proprietario). Il file poi va messo "
                  "nel repository con un commit. Sostituisce solo un tcv.yml scritto da TCV."))
definisci("ci.dependabot", summary=N_("scrive .github/dependabot.yml per gli ecosistemi del progetto"),
          params={}, example={}, run=_ci_dependabot,
          notes=N_("Ogni settimana Dependabot apre pull request con le versioni nuove (minori e correzioni raggruppate). "
                  "Sostituisce solo un dependabot.yml scritto da TCV; poi il file va messo nel repository con un commit."))
definisci("fixes.list", summary=N_("le correzioni automatiche possibili: azioni GitHub, requisiti, immagini Docker, "
                                            "dipendenze vulnerabili, codice, e quelle degli strumenti (ruff, zizmor...)"),
          params={"regole": {"type": "string", "help": (N_("solo queste, separate da virgola: "),
                                                         ", ".join(REGOLE_CORREGGIBILI))},
                  "non_fidato": {"type": "boolean", "help": N_("progetto non fidato: niente correzioni che eseguono "
                                                               "codice del progetto (clippy, eslint)")}},
          example={}, run=_correzioni_elenco, read=True, fields=CAMPI_CORREZIONI,
          notes=N_("Interroga GitHub (git ls-remote) e Docker Hub: serve la rete. Le righe che non si possono "
                  "correggere sono elencate dopo la lista come «non corretto». safe=false: cambia cio' che il codice "
                  "fa in qualche caso, si applica solo per id. Le correzioni degli strumenti (ruff, zizmor, eslint, "
                  "shellcheck, psscriptanalyzer) sono provate in una copia; opengrep e clippy solo chiesti in regole, "
                  "clippy mai con untrusted."))
definisci("fixes.apply", summary=N_("applica le correzioni automatiche ai file del progetto"),
          params={"correzioni": {"type": "string", "help": N_("tutte (default) o gli id di fixes.list, "
                                                                  "separati da virgola")},
                     "regole": {"type": "string", "help": N_("solo queste regole")},
                     "non_fidato": {"type": "boolean", "help": N_("progetto non fidato: niente correzioni che eseguono "
                                                                  "codice del progetto (clippy, eslint)")}},
          example={"correzioni": "all"}, run=_correzioni_applica,
          notes=N_("Modifica i file del progetto (azioni bloccate a uno SHA, versioni fissate, digest delle immagini, "
                  "overrides delle dipendenze vulnerabili): provare prima con --dry-run o fixes.list. Una riga "
                  "cambiata nel frattempo viene saltata. I comandi che aggiornano i lockfile (pnpm, npm, cargo) non "
                  "si lanciano da qui: sono in data.commands e nel testo («da lanciare»); tcv fix --yes li lancia."))
definisci("fixes.propose_ai", summary=N_("fa scrivere a Claude le correzioni dei problemi confermati o gravi e "
                                                "propone solo quelle che passano la prova"),
          params={"risultati": {"type": "string", "help": N_("solo questi risultati: id o inizio dell'id, separati da "
                                                              "virgola (default: confermati, poi critical e high)")},
                  "limite": {"type": "integer", "help": N_("problemi al massimo, dai piu' urgenti (default 5)")},
                  "percorso": {"type": "string", "help": N_("solo i file che cominciano cosi', es. src/")},
                  "strumento": {"type": "string", "help": N_("solo i risultati di questo strumento")},
                  "collaudi": {"type": "boolean", "help": N_("lancia i collaudi del progetto nella copia, prima e dopo "
                                                             "(mai con untrusted)")},
                  "non_fidato": {"type": "boolean", "help": N_("nella prova non esegue codice del progetto")},
                  "modello": {"type": "string", "help": N_("default claude-opus-5-6")},
                  "sforzo": {"type": "string", "values": ["low", "medium", "high", "xhigh", "max"],
                             "help": N_("quanto ragiona il modello (default high)")},
                  "stima": {"type": "boolean", "help": N_("dice cosa manderebbe e quanto costerebbe, senza inviare")},
                  "tentativi": {"type": "integer", "help": N_("richieste al massimo per file: se la prova scarta una "
                                                              "correzione il motivo torna al modello e si riprova "
                                                              "(default 3, 1 = nessun nuovo tentativo)")}},
          example={"limite": 3, "stima": True}, run=_correzioni_proponi_ai,
          notes=N_("Manda a Anthropic il codice dei file da correggere (righe con segreti oscurate) e costa: provare "
                  "prima con estimate=true; con --dry-run non chiama l'API. Ogni correzione si prova in una copia "
                  "provvisoria del progetto (la cartella vera non si tocca): il file si riverifica con gli strumenti "
                  "che avevano segnalato il problema e con quelli di base; passa solo se il problema sparisce, non ne "
                  "compaiono altri e, con tests=true o [tests] enabled = true, i collaudi passano. Le proposte "
                  "stanno in tcv-report/correzioni-ai.json e si applicano con fixes.apply_ai. Segreti e "
                  "dipendenze non si mandano (hanno le loro correzioni). Una correzione che cancella codice (troppe "
                  "righe, funzioni o return tolti) o importa un pacchetto che il progetto non ha si scarta; ogni scarto "
                  "torna al modello col motivo per un nuovo tentativo. Con [ai] fornitore = \"locale\" scrive le "
                  "correzioni un modello sul PC (niente esce dal computer)."))
definisci("fixes.list_ai", summary=N_("le correzioni di Claude provate e in attesa di conferma"),
          params={}, example={}, run=_correzioni_elenco_ai, read=True, fields=CAMPI_CORREZIONI_AI,
          notes=N_("Il diff di ognuna e' in data[].diff (o in tcv-report/correzioni-ai.json)."))
definisci("fixes.apply_ai", summary=N_("applica ai file del progetto le correzioni di Claude gia' provate"),
          params={"correzioni": {"type": "string", "help": N_("tutte (default) o gli id di fixes.list_ai, "
                                                              "separati da virgola")}},
          example={"correzioni": "all"}, run=_correzioni_applica_ai,
          notes=N_("Una correzione si applica solo se il file e' identico a quando e' stata provata; altrimenti si "
                  "salta (rilanciare fixes.propose_ai). Provare prima con --dry-run."))
definisci("verdicts.shared", summary=N_("i falsi positivi imparati da tutti i progetti (stesso strumento, regola e "
                                                 "riga di codice)"),
          params={}, example={}, run=_verdetti_condivisi, read=True, fields=CAMPI_CONDIVISI,
          notes=N_("Un verdetto false_positive di qualunque progetto insegna lo schema: lo stesso codice negli altri file "
                  "e progetti diventa \"probabile falso positivo\" (un gradino in meno, mai nascosto). I segreti e le "
                  "dipendenze non si imparano. L'elenco sta in verdetti-condivisi.json nella cartella di TCV; per "
                  "dimenticare uno schema si toglie da li'."))
definisci("projects.list", summary=N_("i progetti seguiti da TCV, dal piu' a rischio, con l'ultima verifica"),
          params={}, example={}, run=_progetti_elenco, read=True, fields=CAMPI_PROGETTI,
          notes=N_("L'elenco e' di TCV, non del progetto in --data: e' lo stesso da qualunque cartella. "
                  "serious = problemi critical o high che contano nei numeri (come summary.read). "
                  "security_state = quanto vale security: full, partial (una parte del codice non e' stata "
                  "guardata) o none (security = null). "
                  "installable = gli strumenti che mancano al progetto e che tcv setup installa da solo; "
                  "install = il comando (tcv setup "
                  "--progetti: quelli di tutti i progetti, con i MB e una domanda sola; chiedere prima alla "
                  "persona)."))
definisci("projects.read", summary=N_("un progetto: dove sta e i numeri della sua ultima verifica"),
          params={"progetto": _ref("progetto", N_("id, nome o inizio dell'id"))},
          example={"progetto": "my-app"}, run=_progetti_leggi, read=True,
          notes=N_("data_folder = la cartella da dare a --data per i suoi risultati, verdetti e scansioni (per una cartella "
                  "con i report fuori e' nella cartella di TCV; impostazioni e correzioni vogliono invece path)."))
definisci("projects.add", summary=N_("aggiunge un progetto: una cartella o un repository GitHub"),
          params={"sorgente": {"type": "string", "required": True,
                                  "help": N_("percorso di una cartella oppure github:proprietario/nome")},
                     "nome": {"type": "string", "help": N_("nome da mostrare (default: quello della cartella)")},
                     "non_fidato": {"type": "boolean", "help": N_("verificato senza eseguire il suo codice")},
                     "report_dentro": {"type": "boolean",
                                       "help": N_("per una cartella: report e storico nel progetto (default: fuori)")}},
          example={"sorgente": "github:owner/name"}, run=_progetti_aggiungi,
          notes=N_("Un repository GitHub viene clonato nella cartella di TCV alla prima verifica, con il git del "
                  "computer e le sue credenziali (partendo da un tuo clone, se c'e'). Per una cartella TCV non scrive "
                  "niente nel progetto: report e storico stanno nella sua cartella (report_in_project=true per il "
                  "contrario). Va bene anche una cartella in rete, come quella del Mac."))
definisci("projects.remove", summary=N_("toglie un progetto dall'elenco (i suoi file e i report restano)"),
          params={"progetto": _ref("progetto", N_("il progetto da togliere"))},
          example={"progetto": "my-app"}, run=_progetti_togli)
definisci("projects.verify", summary=N_("verifica tutti i progetti (o uno) e aggiorna il cruscotto"),
          params={"progetto": {"type": "progetto", "help": N_("solo questo (default: tutti)")},
                  "tutto": {"type": "boolean", "help": N_("riverifica anche i progetti invariati")}},
          example={}, run=_progetti_verifica,
          notes=N_("Salta i progetti invariati (stesso commit senza modifiche, stessa versione di TCV, verificati da "
                  "meno di 20 ore): all=true per rifarli. "
                  "Per ogni progetto: aggiorna il clone se e' su GitHub, analizza confrontando con la volta prima, "
                  "scrive il suo tcv-report/ e lo storico, poi il cruscotto. Lancia gli strumenti: puo' durare "
                  "minuti per progetto. Il cruscotto: data.dashboard. data.installable = gli strumenti mancanti "
                  "che tcv setup installa da solo, data.install il comando (chiedere prima alla persona)."))
definisci("projects.dashboard", summary=N_("riscrive il cruscotto HTML dei progetti dai report che ci sono, senza analizzare"),
          params={}, example={}, run=_progetti_cruscotto)
definisci("settings.read", summary=N_("le impostazioni del progetto (.tcv.toml) e lo stato dell'hook Git"),
          params={}, example={}, run=_impostazioni_leggi, read=True)
definisci("settings.create", summary=N_("crea .tcv.toml con tutti i valori predefiniti commentati"),
          params={"sovrascrivi": {"type": "boolean", "help": N_("sostituisce un .tcv.toml esistente")}},
          example={"sovrascrivi": True}, run=_impostazioni_crea)
definisci("settings.change", summary=N_("cambia una o piu' impostazioni di .tcv.toml (i commenti restano)"),
          params={nome: spec for nome, (_s, _k, spec) in IMPOSTAZIONI.items()},
          example={"soglia": "high", "escludi": ["vendor/"]}, run=_impostazioni_cambia,
          notes=N_("Crea .tcv.toml se manca e i valori sono diversi da quelli predefiniti."))
definisci("settings.install_hook", summary=N_("hook Git che blocca i commit con nuovi problemi di sicurezza"),
          params={"soglia": {"type": "string", "values": _SEV, "help": N_("default: high")},
                     "forza": {"type": "boolean", "help": N_("sostituisce un hook pre-commit di altri")}},
          example={"soglia": "high"}, run=_hook_installa,
          notes=N_("Scrive .git/hooks/pre-commit. Saltarlo una volta: git commit --no-verify"))
definisci("settings.remove_hook", summary=N_("toglie l'hook Git di THE CODE VERIFIER"),
          params={}, example={}, run=_hook_rimuovi)
_AMBITO = {"type": "string", "values": ["project", "user"],
           "help": N_("project: <progetto>/.claude/settings.local.json (default); user: ~/.claude/settings.json, "
                      "tutti i progetti")}
definisci("settings.install_claude_hook",
          summary=N_("hook di Claude Code: TCV controlla ogni file che Claude modifica e gli rimanda le falle nuove"),
          params={"scope": _AMBITO,
                  "seconds": {"type": "integer", "help": N_("tetto di tempo di un controllo, da 1 a 120 (default 15; "
                                                            "Stop quattro volte tanto)")}},
          example={"scope": "project"}, run=_claude_hook_installa,
          notes=N_("Solo se la persona lo chiede. Aggiunge tre gestori (PreToolUse e PostToolUse su "
                   "Edit|Write|MultiEdit|NotebookEdit, Stop) senza toccare gli altri hook ne' le altre impostazioni; "
                   "rilanciato li aggiorna. Dopo ogni modifica Claude riceve le falle nuove del file (strumenti "
                   "veloci), a fine lavoro quelle gravi rimaste, una volta. Stato: settings.read campo claude_hook."))
definisci("settings.remove_claude_hook", summary=N_("toglie gli hook di THE CODE VERIFIER dalle impostazioni di Claude Code"),
          params={"scope": _AMBITO}, example={"scope": "project"}, run=_claude_hook_togli,
          notes=N_("Toglie solo i gestori scritti da TCV; un file rimasto vuoto se ne va."))
definisci("suppressions.list", summary=N_("le soppressioni [[suppress]] di .tcv.toml, con la posizione"),
          params={}, example={}, run=_soppressioni_elenco, read=True, fields=CAMPI_SOPPRESSIONI)
definisci("suppressions.add", summary=N_("nasconde una regola (in un percorso) con il motivo, che resta nel report"),
          params={
              "regola": {"type": "string", "required": True, "help": N_("id della regola, es. B608")},
              "motivo": {"type": "string", "required": True, "help": N_("perché non è un problema")},
              "percorso": {"type": "string", "help": N_("glob relativo al progetto, es. src/db.py")},
              "strumento": {"type": "string", "help": N_("solo per questo strumento")},
              "fino_alla_correzione": {"type": "boolean", "help": N_("dipendenze: la soppressione decade da sola "
                                                                    "quando esce una versione corretta")},
          },
          example={"regola": "B608", "percorso": "src/db.py", "motivo": "colonne da un elenco fisso"},
          run=_soppressioni_aggiungi)
definisci("suppressions.delete", summary=N_("toglie una soppressione da .tcv.toml"),
          params={"posizione": {"type": "integer", "required": True, "help": N_("da suppressions.list")}},
          example={"posizione": 0}, run=_soppressioni_elimina, irreversible=True)


from tcv import comandi_rapporti  # noqa: E402,F401  i comandi di report, cruscotto e automazione
from tcv import comandi_prompt  # noqa: E402,F401  prompt per Claude, report.txt/pdf, preferenze della persona


# ----------------------------------------------------------------- stato
def riassunto(ctx: Contesto) -> dict:
    imp = ctx.stato["impostazioni"]
    return {
        "program": PROGRAMMA,
        "version": __version__,
        "areas": {a: len(ctx.lista(a)) for a in AREE},
        "settings": {_nomi.campo(k): imp[k] for k in STATO_IMPOSTAZIONI},
        "skipped": list(ctx.saltati),
        "engine": None,
        "last_event": _ultimo_evento(_righe_eventi(ctx.dati)),
    }


def in_scadenza(ctx: Contesto) -> list[dict]:
    """Soppressioni, verdetti e commenti tcv: ignore che scadono entro 10 giorni: dai file di adesso (soppressioni
    e verdetti) e dall'ultimo report (commenti nel codice, che servirebbe rileggere tutto il progetto)."""
    import tomllib

    from tcv import scadenze
    from tcv.eta import oggi_locale
    oggi = oggi_locale()
    voci = []
    if ".tcv.toml" not in ctx.rotti and ctx.stato["toml"]:
        from tcv.config import _from_dict
        try:
            voci += scadenze.soppressioni_vicine(_from_dict(tomllib.loads(ctx.stato["toml"])), oggi)
        except (ValueError, tomllib.TOMLDecodeError):
            pass
    voci += scadenze.verdetti_vicini({v["id"]: v for v in ctx.stato["verdetti"]}, oggi)
    for v in (ctx.report or {}).get("in_scadenza") or []:
        if isinstance(v, dict) and v.get("cosa") == "commento" and scadenze.entro(v.get("scade"), oggi):
            voci.append(v)
    return scadenze.ordina(voci, oggi)


def righe_stato(ctx: Contesto) -> list[str]:
    r = riassunto(ctx)
    righe = [f"{r['program']} {r['version'] or '-'}"]
    righe += [f"{a}: {n}" for a, n in r["areas"].items()]
    righe.append("settings: " + " ".join(f"{k}={valore_testo(v)}" for k, v in r["settings"].items()))
    if r["skipped"]:
        righe.append(f"skipped, written by a newer version: {', '.join(r['skipped'])}")
    righe.append(f"last event: {r['last_event']}")
    return righe
