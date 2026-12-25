"""Il registro dei comandi di THE CODE VERIFIER (sistema dei comandi, vedi AGENTS.md).

Il registro non conosce la riga di comando: `comandi_cli.py` lo usa per i
verbi, `leggi.py` per le domande sui dati, e i sottocomandi classici
(`tcv init`, `tcv hook`, `tcv review apply`) chiamano gli stessi comandi.

La cartella dei dati e' quella del progetto analizzato. Lo stato sta nei file
che THE CODE VERIFIER usa gia':
- `tcv-report/report.json`  -> area `risultati` (si scrive solo con una scansione)
- `.tcv-reviews.json`       -> area `verdetti`
- `.tcv-history.jsonl`      -> area `scansioni`
- `.tcv.toml`               -> `impostazioni` (sotto-cose: `soppressioni`)
- gli strumenti installati  -> area `strumenti` (sola lettura)
- `eventi.jsonl`            -> il registro degli eventi

I comandi lavorano sullo stato in memoria e segnano cosa scrivere; solo
`commit` tocca il disco.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from tcv import __version__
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
RIFERIMENTI = {"risultato": "risultati", "verdetto": "verdetti", "scansione": "scansioni",
               "strumento": "strumenti", "progetto": "progetti", "regola": "regole"}
AREE = ("risultati", "verdetti", "scansioni", "strumenti", "progetti", "regole")
NON_COMANDI = [
    ("installare gli strumenti di sistema", "tcv setup usa winget, brew o pip e chiede conferma per ognuno"),
    ("guardare il report", "tcv-report/report.html si apre nel browser"),
    ("usare la finestra", "tcv finestra la apre per una persona; i suoi bottoni lanciano questi stessi comandi"),
    ("riverificare i file mentre cambiano", "tcv scan --watch resta acceso finche' non lo si ferma con Ctrl+C"),
]


class ErroreComando(Exception):
    """Errore di chi chiama (parametro sbagliato, riferimento non trovato...)."""

    def __init__(self, messaggio: str, parametro: str | None = None):
        super().__init__(messaggio)
        self.parametro = parametro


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
    """Una cosa sola: una riga `campo: valore` per campo, l'id intero."""
    righe = [f"{k}: {valore_testo(v)}" for k, v in cosa.items() if k != "schema" and not k.startswith("_")]
    return "\n".join(righe) if righe else "nothing"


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
    notes: str = ""
    fields: list[str] | None = None

    def descrizione(self) -> dict:
        parametri = {}
        for nome, spec in self.params.items():
            d = {"type": spec["type"], "required": bool(spec.get("required"))}
            if "values" in spec:
                d["values"] = list(spec["values"])
            if "help" in spec:
                d["help"] = spec["help"]
            parametri[nome] = d
        return {"id": self.id, "summary": self.summary, "params": parametri,
                "example": self.example, "read": self.read,
                "irreversible": self.irreversible, "notes": self.notes, "fields": self.fields}

    @property
    def chiave(self) -> str:
        """La chiave che identifica una voce (regola 15)."""
        return "id" if not self.fields or "id" in self.fields else self.fields[0]


REGISTRO: dict[str, Comando] = {}
# I nomi della guida v7 (italiani) restano come sinonimi sulla riga di comando, mai in cio' che si stampa:
# <area>.elenco -> <area>.list, <area>.leggi -> <area>.read, impostazioni.* -> settings.*
ALIAS: dict[str, str] = {}


def id_comando(cid: str) -> str:
    """L'id del comando, anche se scritto con il nome della guida v7."""
    return ALIAS.get(cid, cid)


def definisci(id: str, *, summary: str, params: dict, example: dict, run: Callable,
              read: bool = False, irreversible: bool = False, notes: str = "",
              fields: list[str] | None = None) -> None:
    REGISTRO[id] = Comando(id, summary, params, example, run, read, irreversible, notes, fields)
    area, azione = id.split(".", 1)
    vecchio = {"list": "elenco", "read": "leggi"}.get(azione, azione)
    vecchio_id = f"{'impostazioni' if area == 'settings' else area}.{vecchio}"
    if vecchio_id != id:
        ALIAS[vecchio_id] = id
    if id == "ci.mostra":  # nella 0.4.9 si chiamava ci.leggi / ci.read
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
        ctx.stato["impostazioni"]["avvisi"].insert(0, f".tcv.toml non si legge: {exc}")
    return ctx


def _etichetta(f: dict) -> str:
    loc = f"{f.get('path') or '-'}" + (f":{f['line']}" if f.get("line") else "")
    return f"{f.get('tool')}/{f.get('rule_id')} {loc}"


def voce_risultato(f: dict) -> dict:
    return {"id": f["fingerprint"], "nome": _etichetta(f),
            **{k: v for k, v in f.items() if k != "fingerprint"}}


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
                                   "help": "gravita' che fa fallire tcv scan; none = mai"}),
    "solo_nuovi": ("gate", "only_new", {"type": "boolean", "help": "con un confronto, la soglia guarda solo i nuovi"}),
    "errore_strumenti": ("gate", "fail_on_tool_error",
                         {"type": "boolean", "help": "tcv scan esce con 3 se uno strumento fallisce"}),
    "escludi": ("scan", "exclude", {"type": "list", "help": "cartelle (con / finale) o glob da non analizzare"}),
    "disattiva": ("scan", "disable", {"type": "list", "help": "strumenti da non eseguire"}),
    "timeout": ("scan", "timeout", {"type": "integer", "help": "secondi massimi per strumento (10-86400)"}),
    "regole_semgrep": ("semgrep", "config", {"type": "list", "help": "regole Opengrep/Semgrep, es. p/python"}),
    "regole_incluse": ("semgrep", "bundled_rules", {"type": "boolean", "help": "usa anche le regole incluse"}),
    "soglia_complessita": ("complexity", "threshold", {"type": "integer", "help": "complessita' massima (1-1000)"}),
    "tipi_completi": ("types", "check_untyped", {"type": "boolean", "help": "mypy anche sulle funzioni senza tipi"}),
    "pyright": ("types", "pyright", {"type": "boolean", "help": "pyright anche se il progetto non lo configura"}),
    "dipendenze_online": ("dependencies", "online", {"type": "boolean", "help": "interroga PyPI e npm"}),
    "cache": ("cache", "enabled", {"type": "boolean", "help": "riusa i risultati se nessun file e' cambiato"}),
    "test": ("tests", "enabled", {"type": "boolean",
                                  "help": "esegue i test del progetto (eseguono codice: solo se sicuri)"}),
    "mutazioni": ("mutation", "enabled", {"type": "boolean",
                                          "help": "mutation testing con mutmut o Stryker: esegue i test molte volte "
                                                  "(lento; eseguono codice: solo se sicuri)"}),
    "link_online": ("links", "online", {"type": "boolean", "help": "lychee controlla anche i link verso internet"}),
    "todo_giorni": ("todo", "days", {"type": "integer",
                                     "help": "eta' in giorni oltre la quale un TODO o FIXME si segnala (1-36500)"}),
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
        return ErroreComando(f"{cid}: {nome}: given {_json(valore)}, accepted: {tipo}", nome)

    if da_terminale and tipo == "object" and isinstance(valore, dict):
        return valore  # costruito con nome.chiave=valore
    if da_terminale:
        s = str(valore)
        if tipo == "string" or tipo in RIFERIMENTI:
            return s
        if tipo == "integer":
            if not re.fullmatch(r"[+-]?\d+", s):
                raise errore()
            return int(s)
        if tipo == "number":
            if re.fullmatch(r"[+-]?\d+", s):
                return int(s)
            if not re.fullmatch(r"[+-]?\d+\.\d+", s):
                raise errore()
            return float(s)
        if tipo == "boolean":
            if s.lower() not in _BOOL:
                raise errore()
            return _BOOL[s.lower()]
        try:
            out = json.loads(s)
        except json.JSONDecodeError:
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
        raise ErroreComando(f'{cid}: unknown command; see "commands"')
    cid = cmd.id
    term = (lambda n: n in da_terminale) if isinstance(da_terminale, set) else (lambda n: bool(da_terminale))
    for nome in params:
        if nome not in cmd.params:
            raise ErroreComando(f"{cid}: {nome}: unknown parameter; accepted: {elenco(cmd.params)}", nome)
    presenti = {n: v for n, v in params.items() if not (v is None and not term(n))}  # null = mancante
    for nome, spec in cmd.params.items():
        if spec.get("required") and nome not in presenti:
            raise ErroreComando(f"{cid}: {nome}: given nothing, accepted: {_va_bene(spec)}", nome)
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
                raise ErroreComando(f"{cid}: {nome}: given {_json(presenti[nome])}, accepted: {elenco(spec['values'])}",
                                    nome)
    return valori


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
        raise ErroreComando(f"{cid}: {nome}: given {_json(valore)}, matches {len(trovate)}: "
                            f"{_corti(trovate)}; use the id", nome)
    raise ErroreComando(f"{cid}: {nome}: given {_json(valore)}, accepted: one of these: {_corti(cose)}", nome)


def esegui(ctx: Contesto, cid: str, params: dict, da_terminale: bool | set = False) -> dict:
    """Controlla i parametri, risolve i riferimenti ed esegue. Restituisce
    {"text", "ids", "data"}. Per i comandi non di lettura segna l'evento."""
    valori = controlla(cid, params, da_terminale)
    cid = id_comando(cid)
    cmd = REGISTRO[cid]
    for nome, spec in cmd.params.items():
        if spec["type"] in RIFERIMENTI and nome in valori:
            valori[nome] = risolvi(ctx, cid, nome, spec["type"], valori[nome])
    res = cmd.run(ctx, valori)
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
CAMPI_SCANSIONI = ["id", "nome", "security", "quality", "active", "suppressed", "new", "resolved"]
CAMPI_STRUMENTI = ["id", "nome", "state", "description"]
CAMPI_PROGETTI = ["id", "nome", "sicurezza", "gravi", "copertura", "verificato"]


def _con_riassunto(pr: dict) -> dict:
    from tcv import progetti
    r = progetti.per_progetto(pr, progetti.riassunto(progetti.dati(pr), Path(pr["percorso"])))
    # dati: la cartella da dare a --data per i suoi risultati, verdetti e scansioni (la finestra la usa)
    return {**pr, **r, "copertura": progetti.copertura(r), "dati": str(progetti.dati(pr))}


def _progetti_elenco(ctx, p):
    from tcv import progetti
    righe = sorted((_con_riassunto(pr) for pr in ctx.lista("progetti")),
                   key=lambda r: (*progetti.ordine(r), r["nome"].lower()))
    return _lista(righe, CAMPI_PROGETTI)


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
        raise ErroreComando(f"{cid}: {progetti.file_elenco().name}: written by a newer version; left untouched")


def _progetti_aggiungi(ctx, p):
    from tcv import progetti

    _controlla_progetti(ctx, "progetti.aggiungi")
    try:
        nuovo = progetti.nuovo(p["sorgente"], p.get("nome"), bool(p.get("non_fidato")), bool(p.get("report_dentro")))
    except ValueError:
        raise ErroreComando(f"progetti.aggiungi: sorgente: given {_json(p['sorgente'])}, accepted: una cartella che "
                            "esiste o github:proprietario/nome", "sorgente") from None
    if any(x["id"] == nuovo["id"] for x in ctx.stato["progetti"]):
        raise ErroreComando(f"progetti.aggiungi: sorgente: given {_json(p['sorgente'])}, accepted: un progetto non "
                            "ancora nell'elenco", "sorgente")
    ctx.stato["progetti"].append(nuovo)
    ctx.ultimo = nuovo["id"]
    return {"text": f'aggiunto {nuovo["id"][:8]} "{nuovo["nome"]}" {nuovo["sorgente"]}', "ids": [nuovo["id"]],
            "data": nuovo}


def _progetti_togli(ctx, p):
    _controlla_progetti(ctx, "progetti.togli")
    pr = p["progetto"]
    ctx.stato["progetti"] = [x for x in ctx.stato["progetti"] if x["id"] != pr["id"]]
    if ctx.ultimo == pr["id"]:
        ctx.ultimo = None
    return {"text": f'tolto {pr["id"][:8]} "{pr["nome"]}" (i suoi file restano)', "ids": [pr["id"]],
            "data": {"id": pr["id"]}}


def _progetti_verifica(ctx, p):
    from tcv import automazione, esporta, progetti

    scelti = [p["progetto"]] if p.get("progetto") else list(ctx.lista("progetti"))
    fatti: list[tuple[dict, object, str | None]] = []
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
                errori[pr["id"]] = errore or "verifica non riuscita"
                continue
            out += progetti.scrivi_risultato(pr, result)
        dopo = automazione.dopo_verifica(c.stato["progetti"], errori)
        out += [Path(dopo["istantanea"]), Path(dopo["cruscotto"])] + [Path(x["file"]) for x in dopo["rapporti"]]
        return out + [Path(x) for x in dopo["settimanale"]] + [Path(x) for x in dopo["riepilogo"].values()]

    ctx.file_nuovi.append(scrivi)
    parti = [f"{pr['nome']}=" + (f"{r.scores.security}" if r is not None else "errore") for pr, r, _ in fatti]
    errori = [f"{pr['nome']}: {e}" for pr, _, e in fatti if e]
    testo = f"verificati {sum(1 for _, r, _ in fatti if r is not None)} progetti " + (" ".join(parti) or "niente")
    if saltati:
        testo += f" invariati={','.join(saltati)}"
    return {"text": testo + (f" errori={len(errori)}" if errori else ""), "ids": [pr["id"] for pr, _, _ in fatti],
            "data": {"progetti": [{"id": pr["id"], "nome": pr["nome"],
                                   "sicurezza": r.scores.security if r is not None else None,
                                   "difetti": r.scores.quality if r is not None else None, "errore": e}
                                  for pr, r, e in fatti],
                     "invariati": saltati,
                     "cruscotto": str(progetti.cartella() / "cruscotto.html"),
                     **esporta.dati_riepilogo()}}


def _progetti_cruscotto(ctx, p):
    from tcv import esporta, progetti

    def scrivi(c):
        righe = {x["id"]: progetti.riassunto(progetti.dati(x), Path(x["percorso"])) for x in c.stato["progetti"]}
        return [progetti.scrivi_cruscotto(c.stato["progetti"], righe),
                *esporta.scrivi_riepilogo(c.stato["progetti"]).values()]

    ctx.file_nuovi.append(scrivi)
    path = progetti.cartella() / "cruscotto.html"
    return {"text": f"creato cruscotto {path} progetti={len(ctx.stato['progetti'])}",
            "data": {"file": str(path), **esporta.dati_riepilogo()}}
CAMPI_SOPPRESSIONI = ["posizione", "regola", "percorso", "strumento", "motivo"]


def _lista(voci: list[dict], campi: list[str]) -> dict:
    dati = [proietta(v, campi) for v in voci]
    return {"text": testo_lista(dati, campi), "data": dati}


def _cosa(cosa: dict) -> dict:
    return {"text": testo_cosa(cosa), "data": cosa, "ids": [cosa["id"]]}


# i filtri di risultati.list, nell'ordine: parametro -> tiene(risultato, valore)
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
    stato = p.get("stato", "attivi")
    if stato != "tutti":
        cose = [f for f in cose if (f.get("status") == "active") == (stato == "attivi")]
    for chiave, tiene in _FILTRI_RISULTATI:
        if p.get(chiave):
            cose = [f for f in cose if tiene(f, p[chiave])]
    if p.get("raggruppa"):
        cose = _per_pacchetto(cose)
    return _lista(cose, CAMPI_RISULTATI)


def _dipendenze_controlla(ctx, p):
    from tcv import controllo
    try:
        r = controllo.controlla(p["pacchetto"])
    except controllo.PacchettoNonValido as e:
        raise ErroreComando(f"dipendenze.controlla: pacchetto: given {_json(p['pacchetto'])}, expected "
                            f"ecosistema:nome@versione (es. npm:lodash@4.17.21): {e}", "pacchetto") from None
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
    return _cosa(p["risultato"])


def _risultati_attestato(ctx, p):
    from tcv import attestato
    try:
        testo = attestato.crea(ctx.dati / REPORT_DIR, p.get("nome"))
    except ValueError:
        return {"text": "attestato non scritto: nessuna scansione (prima «scansioni.esegui» o tcv verifica)",
                "data": {"file": None}}
    path = ctx.dati / REPORT_DIR / "attestato.html"

    def scrivi(c):
        _scrivi(path, testo)
        return [path]
    ctx.file_nuovi.append(scrivi)
    return {"text": f"scritto attestato {REPORT_DIR}/attestato.html", "data": {"file": f"{REPORT_DIR}/attestato.html"}}


def _risultati_chiedi(ctx, p):
    from tcv import autoreview, chiedi

    modello = p.get("modello") or chiedi.MODELLO
    sforzo = p.get("sforzo") or chiedi.SFORZO
    if ctx.report is None:
        return {"text": "risposto niente: nessuna scansione (prima «scansioni.esegui»)", "data": {"risposta": None}}
    if p.get("stima") or ctx.prova:
        s = chiedi.stima(p["domanda"], modello, sforzo)
        perche = "niente inviato" if p.get("stima") else "niente inviato (--dry-run)"
        return {"text": f"stimata domanda a {modello}: di solito {s['richieste_tipiche']} richieste, "
                        f"costo_stimato={autoreview.dollari(s['costo_stimato_usd'])}: {perche}", "data": s}
    try:  # chi ha scelto il modello sul PC non vuole che i dati escano: le domande sanno farle solo con Claude
        locale = autoreview.fornitore_locale(ctx.dati) is not None
    except autoreview.ErroreRevisione as exc:
        raise ErroreComando(f"risultati.chiedi: {exc}") from None
    if locale:
        raise ErroreComando("risultati.chiedi: con [ai] fornitore = \"locale\" (o TCV_AI_FORNITORE=locale) le domande "
                            "non si fanno: usano gli strumenti di Claude e manderebbero i dati ad Anthropic")
    try:
        r = chiedi.chiedi(chiedi.Dati(ctx), p["domanda"], modello, sforzo, client=_CLIENT_AI)
    except chiedi.ErroreDomanda as exc:
        raise ErroreComando(f"risultati.chiedi: {exc}") from None
    costo = r.uso.costo(modello)
    coda = (f"(Claude {modello}: richieste={r.giri} strumenti={len(r.strumenti)} {r.uso.token_testo()} "
            f"costo={autoreview.dollari(costo)})")
    return {"text": f"{r.testo or '(nessuna risposta)'}\n{coda}",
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
        raise ErroreComando(f"risultati.esporta: formati: given {_json(p.get('formati'))}, accepted: "
                            f"{elenco(ammessi)}", "formati")
    if ctx.report is None:
        return {"text": "esportato niente: nessuna scansione (prima «scansioni.esegui»)",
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
    return {"text": f"esportati risultati {', '.join(formati)} in {cartella}/", "data": {"file": file}}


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
        raise ErroreComando(f"scansioni.esegui: formati: given {_json(p.get('formati'))}, accepted: "
                            f"{elenco(FORMATS)}", "formati") from None
    formati = list(dict.fromkeys(formati))
    nomi = [t.name for t in all_tools()]
    split = lambda v: [x.strip().lower() for x in v.split(",") if x.strip()] if v else None
    for chiave in ("strumenti", "salta"):
        sconosciuti = [n for n in split(p.get(chiave)) or [] if n not in nomi]
        if sconosciuti:
            raise ErroreComando(f"scansioni.esegui: {chiave}: given {_json(p[chiave])}, accepted: {elenco(nomi)}",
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
            raise ErroreComando(f"scansioni.esegui: immagini: given {_json(p['immagini'])}, accepted: nomi di immagini "
                                "Docker separati da virgola, es. mia-app:latest", "immagini") from None
        if p.get("cambiati") or p.get("in_stage"):
            chi = "cambiati" if p.get("cambiati") else "in_stage"
            raise ErroreComando(f"scansioni.esegui: {chi}: given {_json(p[chi])}, accepted: {exc}", chi) from None
        raise ErroreComando(f"scansioni.esegui: --data: given {_json(str(ctx.dati))}, accepted: "
                            f"un progetto con un .tcv.toml valido ({exc})", "--data") from None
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
        return write_outputs(result, c.dati / REPORT_DIR, formati)

    ctx.file_nuovi.append(scrivi)
    ctx.ultimo = voce["id"]
    ctx.ultima_scansione = result
    return {"text": f'eseguita {voce["id"][:8]} "{voce["nome"]}" ' + _punteggi(result), "ids": [voce["id"]],
            "data": voce}


def _punteggi(result) -> str:
    s = result.scores
    testo = f"sicurezza={s.security} difetti={s.quality} attivi={len(result.active)} soppressi={len(result.suppressed)}"
    if result.baseline:
        testo += f" nuovi={result.baseline.new} risolti={len(result.baseline.resolved)}"
    if result.coverage_gaps():
        testo += f" strumenti_mancanti_o_falliti={len(result.coverage_gaps())}"
    return testo


def _applica_verdetti(ctx, result) -> None:
    """I verdetti salvati nello stato entrano nei risultati non ancora giudicati di una scansione."""
    _applica_verdetti_da(result, {v["id"]: v for v in ctx.stato["verdetti"]})


def _applica_verdetti_di(cartella: Path, result) -> None:
    """Per un progetto con i report fuori dalla sua cartella: i verdetti salvati accanto ai report (dove li
    scrivono `verdetti.aggiungi --data <dati>` e la finestra) valgono alla verifica successiva."""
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
        result.scores = compute(result.findings)


def _scansioni_verifica(ctx, p):
    from tcv import verifica

    res = _scansioni_esegui(ctx, {"confronta": True, "formati": "html,md,review",
                                  "non_fidato": bool(p.get("non_fidato"))})
    result = ctx.ultima_scansione
    parti = [f'verificato {res["ids"][0][:8]} "{res["data"]["nome"]}"']
    if p.get("claude"):
        rv = _verdetti_automatici(ctx, {"limite": p.get("limite_claude", 30)})
        _applica_verdetti(ctx, result)
        parti.append(_punteggi(result) + f" claude: {rv['testo']}")
    else:
        parti.append(_punteggi(result))
    mancanti = verifica.utili_mancanti(ctx.dati)
    if mancanti:
        parti.append(f"mancano: {','.join(mancanti)}")
    from tcv.scoring import by_priority
    top = [voce_risultato(f.to_dict()) for f in by_priority(result.active)[:10] if f.fingerprint]
    parti.append("da_guardare: " + (", ".join(f'{f["id"][:8]} "{f["nome"]}"' for f in top[:3]) or "niente"))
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
    return {"text": f"{testo} risultati={len(findings)}" + "".join(f" {s}={n}" for s, n in conta.items() if n),
            "ids": [v["id"] for v in voci],
            "data": {"strumento": run_.name, "dettaglio": run_.detail,
                     "risultati": [proietta(v, CAMPI_RISULTATI) for v in voci],
                     "caso": f"{REPORT_DIR}/fuzz/{Path(caso[0]).name}" if caso else None}}


def _scansioni_dast(ctx, p):
    from tcv import dinamica

    try:
        indirizzo = dinamica.controlla_indirizzo(p["indirizzo"])
    except dinamica.ErroreDinamica:
        raise ErroreComando(f"scansioni.dast: indirizzo: given {_json(p['indirizzo'])}, accepted: un indirizzo "
                            "http:// o https:// completo", "indirizzo") from None
    minuti = p.get("minuti", 1)
    if not 1 <= minuti <= 60:
        raise ErroreComando(f"scansioni.dast: minuti: given {minuti}, accepted: da 1 a 60", "minuti")
    if p.get("mostra"):
        cmd = dinamica.comando_zap("docker", indirizzo, Path("<cartella provvisoria>"), minuti)
        return {"text": "mostrato comando " + " ".join(cmd) + ": niente lanciato", "data": {"comando": cmd}}
    try:
        run_, findings = dinamica.zap(indirizzo, minuti)
    except dinamica.ErroreDinamica as exc:
        raise ErroreComando(f"scansioni.dast: {exc}") from None
    return _dinamica_nel_report(ctx, "scansioni.dast", run_, findings, None, f"eseguita scansione dinamica {indirizzo}")


def _scansioni_fuzz(ctx, p):
    from tcv import dinamica
    from tcv.tools.tests_runner import project_python

    secondi, ingresso = p.get("secondi", 60), p.get("ingresso", "testo")
    attese = [x.strip() for x in (p.get("eccezioni_attese") or "ValueError").split(",") if x.strip()]
    if not dinamica._BERSAGLIO.fullmatch(p["funzione"]):
        raise ErroreComando(f"scansioni.fuzz: funzione: given {_json(p['funzione'])}, accepted: modulo:funzione, "
                            "es. mioprogetto.lettore:leggi", "funzione")
    if not 1 <= secondi <= dinamica.SECONDI_MAX:
        raise ErroreComando(f"scansioni.fuzz: secondi: given {secondi}, accepted: da 1 a {dinamica.SECONDI_MAX}",
                            "secondi")
    if not attese or any(not dinamica._ECCEZIONE.fullmatch(n) for n in attese):
        raise ErroreComando(f"scansioni.fuzz: eccezioni_attese: given {_json(p.get('eccezioni_attese'))}, accepted: "
                            "nomi di eccezioni separati da virgola, es. ValueError,json.JSONDecodeError",
                            "eccezioni_attese")
    if p.get("mostra"):
        cartella = Path("<cartella provvisoria>")
        cmd = dinamica.comando_fuzz(project_python(ctx.dati), cartella / "tcv_prova_fuzz.py", cartella, secondi)
        return {"text": "mostrato comando " + " ".join(cmd) + f" funzione={p['funzione']}: niente lanciato",
                "data": {"comando": cmd, "funzione": p["funzione"], "ingresso": ingresso, "eccezioni_attese": attese}}
    try:
        run_, findings, caso = dinamica.fuzz(ctx.dati, p["funzione"], secondi, ingresso, attese)
    except dinamica.ErroreDinamica as exc:
        raise ErroreComando(f"scansioni.fuzz: {exc}") from None
    return _dinamica_nel_report(ctx, "scansioni.fuzz", run_, findings, caso,
                                f"eseguito fuzzing {p['funzione']} secondi={secondi}")


def _scansioni_api(ctx, p):
    from tcv import dinamica

    esempi, minuti = p.get("esempi", 50), p.get("minuti", 5)
    if not 1 <= esempi <= dinamica.ESEMPI_MAX:
        raise ErroreComando(f"scansioni.api: esempi: given {esempi}, accepted: da 1 a {dinamica.ESEMPI_MAX}", "esempi")
    if not 1 <= minuti <= 60:
        raise ErroreComando(f"scansioni.api: minuti: given {minuti}, accepted: da 1 a 60", "minuti")
    if p.get("indirizzo"):
        try:
            dinamica.controlla_indirizzo(p["indirizzo"])
        except dinamica.ErroreDinamica:
            raise ErroreComando(f"scansioni.api: indirizzo: given {_json(p['indirizzo'])}, accepted: un indirizzo "
                                "http:// o https:// completo", "indirizzo") from None
    try:
        schema = dinamica.controlla_api(p["schema"], p.get("indirizzo"), esempi, minuti, bool(p.get("remoto")),
                                        ctx.dati)
    except dinamica.ErroreDinamica as exc:
        parametro = ("remoto" if "remoto" in str(exc) else "indirizzo" if "serve l'indirizzo" in str(exc)
                     else "schema")
        raise ErroreComando(f"scansioni.api: {parametro}: given {_json(p.get(parametro))}, accepted: {exc}",
                            parametro) from None
    if p.get("mostra"):
        cmd = dinamica.comando_api("schemathesis", schema, p.get("indirizzo"), esempi, Path("<cartella provvisoria>"),
                                   bool(p.get("solo_lettura")))
        return {"text": "mostrato comando " + " ".join(cmd) + ": niente lanciato", "data": {"comando": cmd}}
    try:
        run_, findings = dinamica.api(ctx.dati, p["schema"], p.get("indirizzo"), esempi, minuti,
                                      bool(p.get("remoto")), solo_lettura=bool(p.get("solo_lettura")))
    except dinamica.ErroreDinamica as exc:
        raise ErroreComando(f"scansioni.api: {exc}") from None
    return _dinamica_nel_report(ctx, "scansioni.api", run_, findings, None,
                                f"eseguita prova delle API {p.get('indirizzo') or p['schema']}")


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
    return {"text": f"creato grafico {REPORT_DIR}/dashboard.html scansioni={len(ctx.stato['scansioni'])}",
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
        raise ErroreComando(f"{cid}: .tcv-reviews.json: written by a newer version; left untouched")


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
    _controlla_verdetti(ctx, "verdetti.aggiungi")
    f = p["risultato"]
    motivo = p["motivo"].strip()
    if not motivo:
        raise ErroreComando(f"verdetti.aggiungi: motivo: given {_json(p['motivo'])}, accepted: un motivo non vuoto",
                            "motivo")
    scade = (p.get("scade") or "").strip() or None
    if scade is not None:
        from tcv.review import valida_scadenza
        if not valida_scadenza(scade):
            raise ErroreComando(f"verdetti.aggiungi: scade: given {_json(p['scade'])}, accepted: una data AAAA-MM-GG "
                                "o una versione del progetto (es. 2.0)", "scade")
    voce, nuovo = _salva_verdetto(ctx, {"fingerprint": f["id"], "verdict": p["verdetto"], "reason": motivo,
                                        "severity": p.get("gravita"), "fix": p.get("correzione"),
                                        "reviewer": p.get("revisore"), "scade": scade}, f["nome"])
    ctx.ultimo = f["id"]
    fatto = "aggiunto" if nuovo else "cambiato"
    return {"text": f'{fatto} {f["id"][:8]} "{f["nome"]}" {p["verdetto"]}', "ids": [f["id"]], "data": voce}


def _verdetti_importa(ctx, p):
    from tcv.review import validate_verdicts

    _controlla_verdetti(ctx, "verdetti.importa")
    path = Path(p["file"])
    if not path.is_absolute():
        path = Path.cwd() / path
    try:
        verdicts = validate_verdicts(json.loads(path.read_text(encoding="utf-8-sig")))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        raise ErroreComando(f"verdetti.importa: file: given {_json(p['file'])}, accepted: un file JSON di verdetti "
                            "(formato di review.md)", "file") from None
    nomi = {f["id"]: f["nome"] for f in ctx.lista("risultati")}
    voci, nuovi = [], 0
    for v in verdicts:
        voce, nuovo = _salva_verdetto(ctx, v, nomi.get(v["fingerprint"]))
        voci.append(voce)
        nuovi += nuovo
    if voci:
        ctx.ultimo = voci[-1]["id"]
    return {"text": f"importati verdetti {p['file']} nuovi={nuovi} cambiati={len(voci) - nuovi}",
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
    """Cio' che si accumula in un giro di verdetti.automatici: righe del testo, verdetti, errori, costo."""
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
        self.parti.append(f"{come} {len(voci)} risultati {_conta_verdetti(voci)} richieste={esito.lotti} "
                          f"{esito.token_testo()}" + (f" costo={autoreview.dollari(costo)}" if costo is not None else "")
                          + (f" errori={len(esito.errori)}" if esito.errori else ""))

    def risultato(self) -> dict:
        return {"text": "; ".join(self.parti), "ids": [v["id"] for v in self.voci],
                "data": {"verdetti": self.voci, "errori": self.errori,
                         "costo_usd": round(self.costo, 4) if self.voci or self.costo else None,
                         "batch": self.batch or None}}


def _fornitore_ai(ctx, cid: str, p, predefinito: str) -> tuple[str, object, bool]:
    """(modello, client, locale): il modello locale se scelto in .tcv.toml o nell'ambiente ([ai] fornitore,
    TCV_AI_FORNITORE), altrimenti Claude. `modello=` cambia il modello dell'uno o dell'altro. Un progetto non
    fidato (non_fidato=true, o l'ultima scansione fatta cosi') non sceglie un server fuori da questo PC."""
    from tcv import autoreview
    non_fidato = bool(p.get("non_fidato")) or bool(((ctx.report or {}).get("project") or {}).get("untrusted"))
    try:
        loc = autoreview.fornitore_locale(ctx.dati, non_fidato)
    except autoreview.ErroreRevisione as exc:
        raise ErroreComando(f"{cid}: {exc}") from None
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
        raise ErroreComando(f"{giro.cid}: {exc}") from None
    giro.batch = {"id": pendente["id"], "stato": come, "conteggi": conteggi}
    if come == "in_corso":
        fatte = sum(v for k, v in conteggi.items() if k != "processing")
        giro.parti.append(f"lotto {pendente['id']} ancora in corso ({fatte} di {fatte + conteggi.get('processing', 0)} "
                          "richieste fatte): rilanciare piu' tardi per ritirare i verdetti")
        return {r["id"] for lt in pendente["lotti"].values() for r in lt.get("risultati", [])}
    stato_file = ctx.dati / REPORT_DIR / autoreview.STATO_BATCH
    ctx.file_nuovi.append(lambda c: [stato_file] if _togli(stato_file) else [])
    if come == "perso":
        giro.parti.append(f"lotto {pendente['id']} non piu' disponibile (risultati tenuti 29 giorni): "
                          "i suoi risultati tornano da rivedere")
    elif esito is not None:
        giro.aggiungi(ctx, esito, pendente.get("modello") or giro.modello, f"ritirati dal lotto {pendente['id']}")
    return set()


def _stima_ai(lotti, modello: str, sforzo: str, batch: bool, prova: bool, senza_confronto: bool,
              pendente: dict | None) -> dict:
    from tcv import autoreview
    s = autoreview.stima(lotti, modello, sforzo, batch)
    costo = (f" costo_stimato={autoreview.dollari(s['costo_stimato_usd'])}"
             f" (subito {autoreview.dollari(s['costo_subito_usd'])}, Batch API "
             f"{autoreview.dollari(s['costo_batch_usd'])})") if s["costo_stimato_usd"] is not None else ""
    testo = (f"stimato invio di {s['risultati']} risultati in {s['richieste']} richieste a {modello}"
             f"{' con la Batch API' if batch else ''}{costo}"
             + (" (nessun confronto: contano tutti come nuovi)" if senza_confronto else "")
             + (": niente inviato (--dry-run)" if prova else ": niente inviato"))
    if pendente:
        testo += f"; lotto {pendente['id']} in sospeso, non controllato"
    return {"text": testo, "data": {**s, "lotto_in_sospeso": pendente["id"] if pendente else None}}


def _manda_lotto(ctx, giro: _GiroAI, lotti, n_risultati: int, sforzo: str, attendi: int) -> None:
    """Manda i lotti alla Batch API; con `attendi` aspetta e ritira, altrimenti ricorda il lotto su disco."""
    from tcv import autoreview
    try:
        nuovo = autoreview.invia_batch(lotti, giro.modello, sforzo, _CLIENT_AI)
    except autoreview.ErroreRevisione as exc:
        raise ErroreComando(f"{giro.cid}: {exc}") from None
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
        giro.aggiungi(ctx, esito, giro.modello, "giudicati con la Batch API")
        return
    stato_file = ctx.dati / REPORT_DIR / autoreview.STATO_BATCH
    testo_stato = json.dumps(nuovo, ensure_ascii=False, indent=2) + "\n"

    def scrivi(c):
        _scrivi(stato_file, testo_stato)
        return [stato_file]
    ctx.file_nuovi.append(scrivi)
    costo = autoreview.stima(lotti, giro.modello, sforzo, True)["costo_batch_usd"]
    giro.parti.append(f"inviati a Claude con la Batch API (meta' prezzo) {n_risultati} risultati in {len(lotti)} "
                      f"richieste: lotto {nuovo['id']}, costo_stimato={autoreview.dollari(costo)}; le risposte "
                      "arrivano di solito entro un'ora (al massimo 24): rilanciare lo stesso comando per ritirare "
                      "i verdetti")


def _verdetti_automatici(ctx, p, cid: str = "verdetti.automatici", nuovi: bool = False, batch: bool = False):
    from tcv import autoreview

    _controlla_verdetti(ctx, cid)
    if ctx.report is None:
        return {"text": "giudicati niente: nessuna scansione (prima «scansioni.esegui»)", "data": {"verdetti": []}}
    _controlla_intervalli(cid, p, (("limite", 0, 500), ("paralleli", 1, 16), ("attendi", 0, 1440)))
    modello, client, locale = _fornitore_ai(ctx, cid, p, autoreview.MODELLO)
    giro = _GiroAI(cid, modello)
    sforzo = p.get("sforzo", autoreview.SFORZO)
    batch, nuovi = p.get("batch", batch), p.get("nuovi", nuovi)
    if locale and batch:  # il modello sul PC non ha la Batch API: risponde subito
        batch = False
        giro.parti.append("modello locale: niente Batch API, chiesto subito")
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
    lotti = autoreview.lotti(ctx.dati, scelti, autoreview.storia_regole(ctx.lista("verdetti"), leggi_condivisi()))
    senza_confronto = nuovi and not any(f.get("baseline") for f in risultati)
    if solo_stima:
        return _stima_ai(lotti, giro.modello, sforzo, batch, not p.get("stima"), senza_confronto, pendente)
    _chiedi_verdetti(ctx, p, giro, lotti, len(scelti), sforzo, batch, nuovi, locale, client)
    if senza_confronto and scelti:
        giro.parti.append("nessun confronto con la scansione prima: contano tutti come nuovi")
    return giro.risultato()


def _controlla_intervalli(cid: str, p, intervalli) -> None:
    """I parametri numerici dentro i loro limiti: (nome, minimo, massimo), nell'ordine."""
    for nome, lo, hi in intervalli:
        if nome in p and not lo <= p[nome] <= hi:
            raise ErroreComando(f"{cid}: {nome}: given {p[nome]}, accepted: da {lo} a {hi}", nome)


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
            raise ErroreComando(f"{giro.cid}: {exc}") from None
        giro.aggiungi(ctx, esito, giro.modello, "giudicati")
    elif not giro.parti:
        giro.parti.append("inviato niente: nessun risultato da rivedere" + (" tra i nuovi" if nuovi else ""))


def _togli(path: Path) -> bool:
    try:
        path.unlink()
        return True
    except FileNotFoundError:
        return False


def _verdetti_triage(ctx, p):
    return _verdetti_automatici(ctx, p, "verdetti.triage", nuovi=True, batch=True)


_CLIENT_AI = None  # i collaudi mettono qui un client finto


def _verdetti_elimina(ctx, p):
    _controlla_verdetti(ctx, "verdetti.elimina")
    r = p["verdetto"]
    ctx.stato["verdetti"] = [x for x in ctx.stato["verdetti"] if x["id"] != r["id"]]
    if ctx.ultimo == r["id"]:
        ctx.ultimo = None
    return {"text": f'eliminato {r["id"][:8]} "{r["nome"]}"', "ids": [r["id"]], "data": {"id": r["id"]}}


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
        raise ErroreComando(f"strumenti.scarica: strumenti: given {_json(p['strumenti'])}, accepted: {elenco(ammessi)}",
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
    fatti = " ".join(f"{n}={i['versione']}" for n, i, _ in pronti) or "niente"
    testo = f"scaricati strumenti {fatti}" + (f" errori={len(errori)}" if errori else "")
    return {"text": testo,
            "ids": [n for n, _, _ in pronti],
            "data": {"scaricati": [{"strumento": n, "versione": i["versione"], "file": i["file"],
                                    "impronta": i["impronta"]} for n, i, _ in pronti], "errori": errori}}


REGOLE_CORREGGIBILI = ["unpinned-action", "checkout-token", "mql-esito-ignorato", "installazione-senza-versione",
                       "template-injection", "permessi-workflow", "timeout-mancante", "yaml-load", "shell-fisso",
                       "usedforsecurity", "file-sensibili", "unpinned-requirement", "unpinned-base-image", "unpinned-compose-image",
                        "vulnerable-dependency", "dipendenze-senza-attesa", *_correzioni_sicurezza.REGOLE,
                        *(r for r in _correzioni_sicurezza.REGOLE_JS if r not in _correzioni_sicurezza.REGOLE),
                        *_correzioni_strumenti.REGOLE]
CAMPI_CORREZIONI = ["id", "file", "riga", "regola", "sicura", "prima", "dopo"]


def _proposte(ctx, cid: str, p) -> tuple[list, list[str]]:
    from tcv import correzioni

    regole = [x.strip() for x in (p.get("regole") or "").split(",") if x.strip()]
    if any(r not in REGOLE_CORREGGIBILI for r in regole):
        raise ErroreComando(f"{cid}: regole: given {_json(p['regole'])}, accepted: {elenco(REGOLE_CORREGGIBILI)}", "regole")
    return correzioni.proponi(ctx.dati, getattr(ctx, "risolutori", None), set(regole) or None,
                              untrusted=bool(p.get("non_fidato")))


def _ci_leggi(ctx, p):
    from tcv import ci
    s = ci.stato(ctx.dati)
    if not s["installato"]:
        testo = f"{s['file']}: " + ("c'e' ma non e' di TCV" if (ctx.dati / s["file"]).is_file() else "non c'e'")
    else:
        testo = f"{s['file']}: TCV {s['versione']}" + ("" if s["aggiornato"] else f" (questa e' la {__version__}: "
                                                                                     "ci.installa per aggiornarlo)")
    return {"text": testo, "data": s}


def _ci_installa(ctx, p):
    from tcv import ci, correzioni
    soglia = p.get("fail_on") or ""
    try:
        ci.controlla(ctx.dati, soglia)
    except FileExistsError as exc:
        raise ErroreComando(f"ci.installa: {exc}") from None
    ris = getattr(ctx, "risolutori", None) or correzioni.Risolutori(ctx.dati)
    sha = ris.sha_del_tag(ci.REPO, f"v{__version__}")
    runner = (p.get("runner") or "github").strip()
    try:
        contenuto = ci.testo_riutilizzabile(sha, soglia, runner) if p.get("riutilizzabile") else \
            ci.testo(sha, soglia, runner)
    except ValueError as exc:
        raise ErroreComando(f"ci.installa: runner: given {_json(runner)}, accepted: github, self-hosted o etichette "
                            "separate da virgola", "runner") from exc
    ctx.file_nuovi.append(lambda c: [ci.scrivi(c.dati, contenuto)])
    nota = "" if sha else f" (tag v{__version__} non trovato con git: azione indicata per tag)"
    return {"text": f"scritto {ci.PERCORSO} con {ci.riferimento(sha)}{nota}"
                    + (" (workflow riutilizzabile)" if p.get("riutilizzabile") else "")
                    + (f", runner {runner}" if runner != "github" else ""),
            "data": {"file": ci.PERCORSO, "azione": ci.riferimento(sha), "fail_on": soglia, "runner": runner,
                     "riutilizzabile": bool(p.get("riutilizzabile"))}}


def _ci_dependabot(ctx, p):
    from tcv import ci
    from tcv.context import build_context
    path = ctx.dati / ci.DEPENDABOT
    if path.is_file() and ci.SEGNO_DEPENDABOT not in path.read_text(encoding="utf-8", errors="replace"):
        raise ErroreComando(f"ci.dependabot: {ci.DEPENDABOT} esiste e non e' di THE CODE VERIFIER: non lo tocco")
    voci = ci.ecosistemi(build_context(ctx.dati).files)
    if not voci:
        return {"text": "dependabot non scritto: nessun file di dipendenze riconosciuto", "data": {"ecosistemi": []}}
    testo = ci.testo_dependabot(voci)

    def scrivi(c):
        path.parent.mkdir(parents=True, exist_ok=True)
        _scrivi(path, testo)
        return [path]
    ctx.file_nuovi.append(scrivi)
    return {"text": f"scritto {ci.DEPENDABOT}: {', '.join(f'{e} {d}' for e, d in voci)}",
            "data": {"file": ci.DEPENDABOT, "ecosistemi": [{"ecosistema": e, "cartella": d} for e, d in voci]}}


def _correzioni_elenco(ctx, p):
    proposte, note = _proposte(ctx, "correzioni.list", p)
    out = _lista([c.to_dict() for c in proposte], CAMPI_CORREZIONI)
    if note:
        out["text"] += "\n" + "\n".join(f"non corretto: {n}" for n in note)
    return out


def _correzioni_applica(ctx, p):
    from tcv import correzioni

    proposte, note = _proposte(ctx, "correzioni.applica", p)
    proposte, da_scegliere = _correzioni_scelte(proposte, p.get("correzioni", "tutte").strip())
    nuovi = correzioni.testi_nuovi(ctx.dati, proposte)

    def scrivi(c):
        return [c.dati / f for f in correzioni.applica(c.dati, proposte)]

    if nuovi:
        ctx.file_nuovi.append(scrivi)
    comandi = [{"command": c.comando, "cartella": c.cartella} for c in proposte if c.comando]
    return {"text": _testo_applicate(proposte, nuovi, note, comandi, da_scegliere), "ids": [c.id for c in proposte],
            "data": {"correzioni": [c.to_dict() for c in proposte], "file": sorted(nuovi), "non_corretti": note,
                     "comandi": comandi, "da_scegliere": [c.to_dict() for c in da_scegliere]}}


def _correzioni_scelte(proposte: list, scelte: str) -> tuple[list, list]:
    """(da applicare, da scegliere una per una): con «tutte» solo le sicure, le altre si applicano solo per id."""
    if scelte == "tutte":  # quelle che cambiano cio' che il codice fa in qualche caso solo scelte una per una
        return [c for c in proposte if c.sicura], [c for c in proposte if not c.sicura]
    ids = [x.strip() for x in scelte.split(",") if x.strip()]
    trovate = {c.id: c for c in proposte}
    mancanti = [i for i in ids if i not in trovate]
    if mancanti or not ids:
        raise ErroreComando(f"correzioni.applica: correzioni: given {_json(scelte)}, accepted: tutte, "
                            f"{elenco(trovate)}", "correzioni")
    return [trovate[i] for i in ids], []


def _testo_applicate(proposte: list, nuovi, note: list[str], comandi: list[dict], da_scegliere: list) -> str:
    testo = f"applicate {len(proposte) - len(comandi)} correzioni in {len(nuovi)} file"
    if note:
        testo += f" non_corretti={len(note)}"
    if da_scegliere:
        testo += f" da_scegliere={len(da_scegliere)}"
    for c in comandi:
        testo += "\nda lanciare" + (f" in {c['cartella']}" if c["cartella"] else "") + ": " + " ".join(c["command"])
    if da_scegliere:
        testo += ("\nda scegliere una per una (cambiano cio' che il codice fa in qualche caso), con correzioni=<id>: "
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
        return {"text": "proposto niente: nessuna scansione (prima «scansioni.esegui»)", "data": {"proposte": []}}
    _controlla_intervalli("correzioni.proponi_ai", p, (("limite", 0, 50), ("tentativi", 1, correzioni_ai.TENTATIVI)))
    tentativi = p.get("tentativi", correzioni_ai.TENTATIVI)
    ids = _ids_da_correggere(p)
    modello, client, locale = _fornitore_ai(ctx, "correzioni.proponi_ai", p, correzioni_ai.MODELLO)
    sforzo = p.get("sforzo", correzioni_ai.SFORZO)
    risultati = ctx.lista("risultati")
    scelti = correzioni_ai.da_correggere(risultati, ctx.lista("verdetti"), p.get("limite", correzioni_ai.LIMITE),
                                         p.get("percorso"), p.get("strumento"), ids)
    if ids and not scelti:
        raise ErroreComando(f"correzioni.proponi_ai: risultati: given {_json(p['risultati'])}, accepted: id di "
                            "risultati attivi con file e riga, non segreti ne' dipendenze (risultati.list)",
                            "risultati")
    if p.get("stima") or ctx.prova:
        return _stima_correzioni_ai(ctx, p, scelti, modello, sforzo, tentativi)
    if not scelti:
        return {"text": "proposto niente: nessun problema confermato o grave da correggere (prima "
                        "verdetti.automatici, oppure risultati=<id>)", "data": {"proposte": [], "scartate": []}}
    try:
        esito = correzioni_ai.proponi(ctx.dati, scelti, risultati, modello, sforzo,
                                      untrusted=bool(p.get("non_fidato")), collaudi=bool(p.get("collaudi")),
                                      client=client, paralleli=1 if locale else 4, tentativi=tentativi)
    except correzioni_ai.ErroreCorrezione as exc:
        raise ErroreComando(f"correzioni.proponi_ai: {exc}") from None
    _salva_proposte_ai(ctx, esito, risultati)
    costo = esito.uso.costo(modello)
    return {"text": _testo_proposte_ai(esito, costo), "ids": [v["id"] for v in esito.proposte],
            "data": {"proposte": esito.proposte, "scartate": esito.scartate, "note": esito.note,
                     "costo_usd": round(costo, 4) if costo is not None else None}}


def _ids_da_correggere(p) -> list[str] | None:
    """risultati=<id>,<id>: gli id scelti (almeno 4 caratteri), None se non dati."""
    ids = [x.strip().lower() for x in (p.get("risultati") or "").split(",") if x.strip()] or None
    if ids and any(len(i) < 4 for i in ids):
        raise ErroreComando("correzioni.proponi_ai: risultati: given " + _json(p["risultati"]) + ", accepted: id dei "
                            "risultati (almeno 4 caratteri), separati da virgola", "risultati")
    return ids


def _stima_correzioni_ai(ctx, p, scelti, modello: str, sforzo: str, tentativi: int) -> dict:
    from tcv import autoreview, correzioni_ai
    s = correzioni_ai.stima(correzioni_ai.richieste(ctx.dati, scelti), modello, sforzo, tentativi)
    perche = "niente inviato" if p.get("stima") else "niente inviato (--dry-run)"
    massimo = (f" (fino a {autoreview.dollari(s['costo_massimo_usd'])} se ogni correzione va riprovata "
               f"{tentativi - 1} volte)") if tentativi > 1 and s.get("costo_massimo_usd") else ""
    return {"text": f"stimato invio di {s['risultati']} risultati in {s['richieste']} richieste a {modello} "
                    f"costo_stimato={autoreview.dollari(s['costo_stimato_usd'])}{massimo}: {perche}", "data": s}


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
    righe = [f"proposte {len(esito.proposte)} correzioni provate, scartate {len(esito.scartate)} "
             f"richieste={esito.uso.lotti} {esito.uso.token_testo()} costo={autoreview.dollari(costo)}"]
    righe += [f"proposta {v['id']} {v['file']}: corregge {_voce_ai(v)['corregge']} (collaudi: "
              f"{v['verifica']['collaudi']})" + (f" al tentativo {v['tentativi']}" if v.get("tentativi", 1) > 1
                                                 else "") for v in esito.proposte]
    righe += [f"scartata {v['file']}: {v['motivo']}" for v in esito.scartate]
    righe += esito.note
    if esito.proposte:
        righe.append("applicarle con correzioni.applica_ai (o tcv fix --ai), dopo aver letto il diff")
    return "\n".join(righe)


def _correzioni_elenco_ai(ctx, p):
    return _lista([_voce_ai(v) for v in _correzioni_ai_salvate(ctx)], CAMPI_CORREZIONI_AI)


def _correzioni_applica_ai(ctx, p):
    from tcv import correzioni, correzioni_ai

    proposte = _proposte_ai_scelte(_correzioni_ai_salvate(ctx), (p.get("correzioni") or "tutte").strip())
    nuovi, note = correzioni_ai.testi_nuovi(ctx.dati, proposte)
    fatte = [v for v in proposte if v["file"] in nuovi]
    if nuovi:
        def scrivi(c, nuovi=nuovi):
            scelte_c = []
            for file, testo in nuovi.items():
                path = correzioni._nel_progetto(c.dati, file)
                attuale = path.read_bytes().decode("utf-8") if path and path.is_file() else ""
                scelte_c.append(correzioni.Correzione(file, 0, attuale, testo, "claude", "correzione provata"))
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
    if scelte == "tutte":
        return proposte
    ids = [x.strip() for x in scelte.split(",") if x.strip()]
    trovate = {v["id"]: v for v in proposte}
    if not ids or any(i not in trovate for i in ids):
        raise ErroreComando(f"correzioni.applica_ai: correzioni: given {_json(scelte)}, accepted: tutte, "
                            f"{elenco(trovate) if trovate else 'nessuna proposta (prima correzioni.proponi_ai)'}",
                            "correzioni")
    return [trovate[i] for i in ids]


def _testo_applicate_ai(fatte: list[dict], nuovi, note: list[str]) -> str:
    autori = sorted({"del modello locale" if str(v.get("modello") or "").startswith("locale:") else "di Claude"
                     for v in fatte}) or ["di Claude"]
    testo = f"applicate {len(fatte)} correzioni {' e '.join(autori)} in {len(nuovi)} file"
    if note:
        testo += "\n" + "\n".join(f"saltata: {n}" for n in note)
    if fatte:
        testo += "\nrilanciare scansioni.esegui per vedere i risultati aggiornati"
    return testo


def _impostazioni_leggi(ctx, p):
    imp = ctx.stato["impostazioni"]
    return {"text": testo_cosa(imp), "data": imp}


def _controlla_toml(ctx, cid):
    if ".tcv.toml" in ctx.rotti:
        raise ErroreComando(f"{cid}: .tcv.toml: non si legge ({ctx.rotti['.tcv.toml']}); va corretto a mano")


def _rileggi_toml(ctx, cid: str, testo: str) -> None:
    try:
        ctx.stato["impostazioni"] = _impostazioni(ctx, testo)
    except ValueError as exc:
        raise ErroreComando(f"{cid}: .tcv.toml non valido dopo la modifica: {exc}") from None
    ctx.stato["toml"] = testo


def _impostazioni_crea(ctx, p):
    from tcv.config import TEMPLATE

    if ctx.stato["toml"] and not p.get("sovrascrivi"):
        raise ErroreComando("settings.crea: sovrascrivi: given nothing, accepted: true (.tcv.toml esiste già)",
                            "sovrascrivi")
    _rileggi_toml(ctx, "settings.crea", TEMPLATE)
    ctx.rotti.pop(".tcv.toml", None)
    ctx.forza_toml = True
    return {"text": "creato .tcv.toml con i valori predefiniti commentati", "data": ctx.stato["impostazioni"]}


def _impostazioni_cambia(ctx, p):
    from tcv.config import TEMPLATE
    from tcv.toml_edit import set_value, unset_value
    from tcv.tools import all_tools

    _controlla_toml(ctx, "settings.cambia")
    testo = ctx.stato["toml"] or TEMPLATE
    nomi_strumenti = [t.name for t in all_tools()]
    for nome, valore in p.items():
        sez, chiave, spec = IMPOSTAZIONI[nome]
        if spec["type"] == "list" and not all(isinstance(v, str) for v in valore):
            raise ErroreComando(f"settings.cambia: {nome}: given {_json(valore)}, accepted: una lista di testi",
                                nome)
        if nome == "disattiva":
            sconosciuti = [v for v in valore if v.lower() not in nomi_strumenti]
            if sconosciuti:
                raise ErroreComando(f"settings.cambia: disattiva: given {_json(valore)}, accepted: "
                                    f"{elenco(nomi_strumenti)}", nome)
            valore = [v.lower() for v in valore]
        if nome == "timeout" and not 10 <= valore <= 86400:
            raise ErroreComando(f"settings.cambia: timeout: given {valore}, accepted: da 10 a 86400", nome)
        if nome == "soglia_complessita" and not 1 <= valore <= 1000:
            raise ErroreComando(f"settings.cambia: soglia_complessita: given {valore}, accepted: da 1 a 1000",
                                nome)
        if nome == "todo_giorni" and not 1 <= valore <= 36500:
            raise ErroreComando(f"settings.cambia: todo_giorni: given {valore}, accepted: da 1 a 36500", nome)
        testo = unset_value(testo, sez, chiave) if nome == "soglia" and valore == "none" \
            else set_value(testo, sez, chiave, valore)
    if p:
        _rileggi_toml(ctx, "settings.cambia", testo)
    dettagli = " ".join(f"{k}={valore_testo(v)}" for k, v in p.items())
    return {"text": f"cambiate impostazioni {dettagli}".rstrip(), "data": ctx.stato["impostazioni"]}


def _soppressioni_elenco(ctx, p):
    return _lista(ctx.stato["impostazioni"]["soppressioni"], CAMPI_SOPPRESSIONI)


def _soppressioni_aggiungi(ctx, p):
    from tcv.config import TEMPLATE
    from tcv.toml_edit import append_table

    _controlla_toml(ctx, "soppressioni.aggiungi")
    for nome in ("regola", "motivo"):
        if not p[nome].strip():
            raise ErroreComando(f"soppressioni.aggiungi: {nome}: given {_json(p[nome])}, accepted: un testo non vuoto",
                                nome)
    testo = append_table(ctx.stato["toml"] or TEMPLATE, "suppress",
                         {"rule": p["regola"].strip(), "path": p.get("percorso"), "tool": p.get("strumento"),
                          "reason": p["motivo"].strip(),
                          "fino_alla_correzione": True if p.get("fino_alla_correzione") else None})
    _rileggi_toml(ctx, "soppressioni.aggiungi", testo)
    pos = len(ctx.stato["impostazioni"]["soppressioni"]) - 1
    dove = f" percorso={p['percorso']}" if p.get("percorso") else ""
    return {"text": f"aggiunta soppressione {pos} {p['regola'].strip()}{dove}", "data": ctx.stato["impostazioni"]}


def _soppressioni_elimina(ctx, p):
    from tcv.toml_edit import remove_table

    _controlla_toml(ctx, "soppressioni.elimina")
    cose = ctx.stato["impostazioni"]["soppressioni"]
    pos = p["posizione"]
    if not 0 <= pos < len(cose):
        va = f"0 to {len(cose) - 1}" if cose else "nothing"
        raise ErroreComando(f"soppressioni.elimina: posizione: given {pos}, accepted: {va}", "posizione")
    regola = cose[pos]["regola"]
    _rileggi_toml(ctx, "soppressioni.elimina", remove_table(ctx.stato["toml"], "suppress", pos))
    return {"text": f"eliminata soppressione {pos} {regola}", "data": ctx.stato["impostazioni"]}


def _hook_installa(ctx, p):
    from tcv.hooks import FAST_TOOLS, hook_script

    h = ctx.stato["impostazioni"]["hook"]
    if not h["git"]:
        raise ErroreComando(f"settings.installa_hook: --data: given {_json(str(ctx.dati))}, accepted: "
                            "un repository Git", "--data")
    if h["altro_hook"] and not p.get("forza"):
        raise ErroreComando("settings.installa_hook: forza: given nothing, accepted: true (esiste già un hook "
                            "pre-commit non creato da THE CODE VERIFIER)", "forza")
    soglia = p.get("soglia", "high")
    h.update(installato=True, soglia=soglia, altro_hook=False)

    def scrivi(c):
        if not c.stato["impostazioni"]["hook"]["installato"]:
            return []
        path = c.dati / ".git" / "hooks" / "pre-commit"
        _scrivi(path, hook_script(c.stato["impostazioni"]["hook"]["soglia"], FAST_TOOLS))
        if os.name != "nt":
            path.chmod(path.stat().st_mode | 0o111)
        return [path]

    ctx.file_nuovi.append(scrivi)
    return {"text": f"installato hook pre-commit soglia={soglia}", "data": ctx.stato["impostazioni"]}


def _hook_rimuovi(ctx, p):
    h = ctx.stato["impostazioni"]["hook"]
    if h["installato"]:
        h.update(installato=False, soglia=None)
        ctx.cancella.append(("hook", ".git/hooks/pre-commit"))
        return {"text": "rimosso hook pre-commit", "data": ctx.stato["impostazioni"]}
    return {"text": "rimosso hook pre-commit: niente da rimuovere", "data": ctx.stato["impostazioni"]}


# ----------------------------------------------------------- definizioni
def _ref(tipo: str, aiuto: str) -> dict:
    return {"type": tipo, "required": True, "help": aiuto}


definisci("risultati.list", summary="i risultati dell'ultima scansione, dal piu' urgente",
          params={
              "stato": {"type": "string", "values": ["attivi", "soppressi", "tutti"], "help": "default: attivi"},
              "gravita": {"type": "string", "values": _SEV, "help": "gravita' minima"},
              "strumento": {"type": "string", "help": "es. bandit"},
              "categoria": {"type": "string",
                            "values": ["security", "dependency", "secret", "supply-chain", "bug", "quality"]},
              "percorso": {"type": "string", "help": "inizio del percorso, es. src/"},
              "nuovi": {"type": "boolean", "help": "solo i nuovi rispetto al confronto"},
              "da_rivedere": {"type": "boolean", "help": "solo gli attivi senza verdetto"},
              "raggruppa": {"type": "boolean", "help": "un risultato per versione di un pacchetto: gli avvisi della "
                                                       "stessa dipendenza insieme, con la versione che li chiude"},
          },
          example={"gravita": "medium"}, run=_risultati_elenco, read=True, fields=CAMPI_RISULTATI,
          notes="nome = strumento/regola percorso:riga. Per tutti i campi: risultati.read; per le domande: tcv py")
definisci("risultati.read", summary="un risultato con codice attorno, note e percorso dei dati",
          params={"risultato": _ref("risultato", "id, nome (strumento/regola percorso:riga) o inizio dell'id")},
          example={"risultato": "9e6e6d85"}, run=_risultati_leggi, read=True)
definisci("risultati.attestato", summary="attestato di verifica da stampare per chi riceve il programma",
          params={"nome": {"type": "string", "help": "nome del programma da mostrare (default: la cartella)"}},
          example={"nome": "THE QUANT"}, run=_risultati_attestato,
          notes=f"scrive {REPORT_DIR}/attestato.html dall'ultima scansione: punteggi, problemi per gravita', strumenti "
               "con le versioni, impronte SHA-256 di report.json e sbom.cdx.json; si stampa o si salva in PDF")
definisci("risultati.esporta", summary="riscrive il report dell'ultima scansione in altri formati",
          params={"formati": {"type": "string", "help": "separati da virgola: html, md, sarif, review, json, "
                                                            "dashboard, vex (default: html,md)"},
                  "senza_percorsi": {"type": "boolean",
                                     "help": "da dare ad altri: senza i percorsi assoluti delle cartelle, in "
                                             f"{REPORT_DIR}/condividi/"}},
          example={"formati": "md,sarif"}, run=_risultati_esporta,
          notes=f"scrive in {REPORT_DIR}/; non rifà la scansione. I segreti negli estratti di codice e nei messaggi "
                "sono gia' coperti in ogni report.")
definisci("risultati.chiedi", summary="una domanda in italiano sui risultati, con la risposta di Claude",
          params={"domanda": {"type": "string", "required": True,
                              "help": "es. quali problemi gravi ci sono nei file di rete?"},
                  "modello": {"type": "string", "help": "default claude-opus-5-6"},
                  "sforzo": {"type": "string", "values": ["low", "medium", "high", "xhigh", "max"],
                             "help": "quanto ragiona il modello (default medium)"},
                  "stima": {"type": "boolean", "help": "dice quanto costerebbe, senza inviare niente"}},
          example={"domanda": "quali problemi gravi ci sono nei file di rete?", "stima": True}, run=_risultati_chiedi,
          read=True,
          notes="Claude non riceve il report intero: cerca cio' che gli serve con funzioni che girano qui (cerca e "
               "conta i risultati con dei filtri, legge un risultato, il riassunto, SQL in sola lettura). Ad "
               "Anthropic vanno la domanda, i messaggi, i percorsi e poche righe di codice attorno ai risultati "
               "(mai quelle dei segreti, righe con chiavi oscurate). Costa: provare prima con stima=true; con "
               "--dry-run non chiama l'API. Serve il pacchetto anthropic e ANTHROPIC_API_KEY.")
definisci("scansioni.esegui", summary="analizza il progetto e salva report, risultati e storico",
          params={
              "strumenti": {"type": "string", "help": "solo questi, separati da virgola (default: tutti)"},
              "salta": {"type": "string", "help": "strumenti da saltare, separati da virgola"},
              "formati": {"type": "string", "help": "oltre a json: html, md, sarif, review, sbom, dashboard "
                                                     "(default: html)"},
              "confronta": {"type": "boolean", "help": "confronta con il report precedente: segna nuovi e risolti"},
              "non_fidato": {"type": "boolean", "help": "salta gli strumenti che eseguono codice del progetto"},
              "cache": {"type": "boolean", "help": "riusa i risultati se nessun file e' cambiato"},
              "storico": {"type": "boolean", "help": "registra in .tcv-history.jsonl (default: true)"},
              "cambiati": {"type": "string", "help": "solo i file cambiati rispetto a questo riferimento Git "
                                                      "(HEAD = modifiche non committate, origin/main = il ramo)"},
              "in_stage": {"type": "boolean", "help": "solo i file nell'area di stage (il prossimo commit)"},
              "verifica_segreti": {"type": "boolean", "help": "trufflehog chiede ai servizi se i segreti trovati "
                                                              "funzionano ancora (manda loro i segreti)"},
              "immagini": {"type": "string", "help": "immagini Docker gia' costruite da analizzare con trivy "
                                                     "image, separate da virgola (serve Docker)"},
          },
          example={"strumenti": "supplychain,secrets", "confronta": True}, run=_scansioni_esegui,
          notes="Lancia gli strumenti installati: può durare minuti. Con --dry-run analizza e non scrive niente. "
               "Nello stesso script $last è la scansione nuova. Con cambiati o in_stage la scansione è "
               "parziale: i risultati sostituiscono quelli salvati e non entra nello storico. verifica_segreti "
               "manda i segreti trovati ai servizi per sapere se funzionano ancora: chiedere prima alla persona; "
               "con non_fidato non si fa. immagini senza Docker: lo strumento trivy-immagini dice che manca.")
definisci("scansioni.verifica", summary="analizza confrontando con la volta prima e dice cosa guardare e cosa manca",
          params={
              "claude": {"type": "boolean", "help": "fa giudicare a Claude i risultati da rivedere (costa)"},
              "limite_claude": {"type": "integer", "help": "con claude: risultati al massimo (default 30)"},
              "non_fidato": {"type": "boolean", "help": "salta gli strumenti che eseguono codice del progetto"},
          },
          example={}, run=_scansioni_verifica,
          notes="Come scansioni.esegui con confronta=true e i formati html, md e review, piu' gli strumenti utili "
               "che mancano (si scaricano con strumenti.scarica) e i 10 risultati piu' urgenti in dati.da_guardare.")
definisci("scansioni.dast", summary="prova dal vivo un sito o un'app web con ZAP baseline (passiva) e mette gli avvisi nel report",
          params={
              "indirizzo": {"type": "string", "required": True,
                            "help": "l'indirizzo da provare, es. http://localhost:3000 (solo siti propri)"},
              "minuti": {"type": "integer", "help": "minuti di visita delle pagine (default 1, da 1 a 60)"},
              "mostra": {"type": "boolean", "help": "mostra il comando docker che lancerebbe, senza lanciarlo"},
          },
          example={"indirizzo": "http://localhost:3000", "mostra": True}, run=_scansioni_dast,
          notes="Serve Docker: ZAP gira nell'immagine ufficiale ghcr.io/zaproxy/zaproxy:stable (scaricata da "
               "Docker la prima volta); senza Docker il comando lo dice e non fa niente. Visita l'indirizzo e "
               "guarda le risposte senza attaccare; localhost diventa host.docker.internal. Gli avvisi entrano nel "
               f"report ({REPORT_DIR}/report.json) al posto di quelli di ZAP della volta prima, come strumento zap; "
               "non entra nello storico. Con --dry-run la scansione si fa ma il report non cambia.")
definisci("scansioni.fuzz", summary="prova una funzione Python di lettura dati con atheris per N secondi",
          params={
              "funzione": {"type": "string", "required": True,
                           "help": "modulo:funzione, es. mioprogetto.lettore:leggi (riceve un testo o dei byte)"},
              "secondi": {"type": "integer", "help": "quanto dura la prova (default 60, da 1 a 3600)"},
              "ingresso": {"type": "string", "values": ["testo", "bytes"],
                           "help": "cosa riceve la funzione (default testo)"},
              "eccezioni_attese": {"type": "string",
                                   "help": "errori previsti per un dato sbagliato, separati da virgola "
                                           "(default ValueError)"},
              "mostra": {"type": "boolean", "help": "mostra il comando che lancerebbe, senza lanciarlo"},
          },
          example={"funzione": "mioprogetto.lettore:leggi", "secondi": 30, "mostra": True}, run=_scansioni_fuzz,
          notes="ESEGUE il codice del progetto in un processo separato: mai per un progetto non fidato ([scan] "
               "untrusted o TCV_UNTRUSTED). atheris non gira su Windows (va lanciato da WSL, Linux o macOS) e va "
               "installato nell'ambiente del progetto (pip install atheris). Un'eccezione non prevista, un dato che "
               "blocca la funzione oltre 10 secondi o le fa usare piu' di 2 GB diventano risultati dello strumento "
               f"fuzz nel report; il dato che lo riproduce va in {REPORT_DIR}/fuzz/. Non entra nello storico.")
definisci("scansioni.api", summary="prova un'API in funzione dal suo schema OpenAPI con Schemathesis",
          params={
              "schema": {"type": "string", "required": True,
                         "help": "indirizzo dello schema (es. http://127.0.0.1:8000/openapi.json) o file nel progetto"},
              "indirizzo": {"type": "string", "help": "indirizzo dell'API; serve se lo schema e' un file"},
              "esempi": {"type": "integer", "help": "richieste costruite per operazione (default 50, da 1 a 1000)"},
              "minuti": {"type": "integer", "help": "tempo massimo (default 5, da 1 a 60)"},
              "remoto": {"type": "boolean", "help": "permette un indirizzo che non e' questo computer"},
              "solo_lettura": {"type": "boolean",
                               "help": "solo richieste GET: nessuna prova puo' creare, cambiare o cancellare dati"},
              "mostra": {"type": "boolean", "help": "mostra il comando che lancerebbe, senza lanciarlo"},
          },
          example={"schema": "http://127.0.0.1:8000/openapi.json", "mostra": True}, run=_scansioni_api,
          notes="L'API deve essere gia' avviata (TCV non la avvia). Le richieste di prova, anche sbagliate apposta, "
               "possono scrivere o cancellare dati: solo un'app propria in prova; un indirizzo che non e' "
               "localhost vuole remoto=true. Mai per un progetto non fidato. Serve Schemathesis (pip install "
               "schemathesis in un ambiente a parte; TCV lo cerca anche in <strumenti>/schemathesis/venv). Errori "
               "500, risposte fuori schema, stati non documentati e autenticazione ignorata entrano nel report come "
               "strumento api, al posto di quelli della volta prima. Non entra nello storico.")
definisci("scansioni.list", summary="le scansioni registrate, dalla piu' vecchia",
          params={}, example={}, run=_scansioni_elenco, read=True, fields=CAMPI_SCANSIONI,
          notes="nome = data della scansione (UTC)")
definisci("scansioni.read", summary="una scansione registrata: punteggi e conteggi",
          params={"scansione": _ref("scansione", "id, data (nome) o inizio dell'id")},
          example={"scansione": "2026-12-21T09:00:00+00:00"}, run=_scansioni_leggi, read=True)
definisci("scansioni.grafico", summary="crea il grafico dell'andamento delle scansioni",
          params={}, example={}, run=_scansioni_grafico, notes=f"scrive {REPORT_DIR}/dashboard.html")
definisci("verdetti.list", summary="i verdetti della revisione salvati nel progetto",
          params={"verdetto": {"type": "string", "values": ["false_positive", "confirmed", "uncertain"]}},
          example={}, run=_verdetti_elenco, read=True, fields=CAMPI_VERDETTI,
          notes="l'id di un verdetto e' l'id del risultato giudicato")
definisci("verdetti.read", summary="un verdetto con motivo e correzione",
          params={"verdetto": _ref("verdetto", "id (quello del risultato), nome o inizio dell'id")},
          example={"verdetto": "9e6e6d85"}, run=_verdetti_leggi, read=True)
definisci("verdetti.aggiungi", summary="decide se un risultato e' un problema reale; vale finche' il codice non cambia",
          params={
              "risultato": _ref("risultato", "il risultato da giudicare"),
              "verdetto": {"type": "string", "required": True,
                           "values": ["false_positive", "confirmed", "uncertain"]},
              "motivo": {"type": "string", "required": True, "help": "perché (obbligatorio)"},
              "gravita": {"type": "string", "values": _SEV, "help": "gravità corretta, se diversa"},
              "correzione": {"type": "string", "help": "correzione proposta"},
              "revisore": {"type": "string", "help": "chi ha deciso"},
              "scade": {"type": "string", "help": "fino a quando vale: una data AAAA-MM-GG o una versione del "
                                                  "progetto; poi il risultato torna da rivedere"},
          },
          example={"risultato": "9e6e6d85", "verdetto": "false_positive",
                   "motivo": "la colonna viene da un elenco fisso"},
          run=_verdetti_aggiungi,
          notes="Un verdetto già presente per lo stesso risultato viene sostituito. Si vede nel report dalla "
               "scansione successiva.")
definisci("verdetti.importa", summary="salva i verdetti di un file JSON (formato di review.md)",
          params={"file": {"type": "string", "required": True,
                              "help": "percorso del file, relativo alla cartella da cui si lancia"}},
          example={"file": "verdetti.json"}, run=_verdetti_importa,
          notes='Formato: {"reviews": [{"fingerprint", "verdict", "reason", "severity"?, "fix"?}]}')
_PARAMETRI_AI = {
    "limite": {"type": "integer", "help": "risultati al massimo, dai piu' urgenti (default 30, 0 = tutti)"},
    "gravita": {"type": "string", "values": _SEV, "help": "gravita' minima (default medium)"},
    "strumento": {"type": "string", "help": "solo i risultati di questo strumento"},
    "percorso": {"type": "string", "help": "solo i file che cominciano cosi', es. src/"},
    "nuovi": {"type": "boolean", "help": "solo i risultati nuovi rispetto alla scansione prima"},
    "batch": {"type": "boolean", "help": "con la Batch API: meta' prezzo, risposte entro 24 ore (si ritirano "
                                         "rilanciando il comando)"},
    "attendi": {"type": "integer", "help": "con batch: minuti massimi da aspettare le risposte (default 0)"},
    "modello": {"type": "string", "help": "default claude-opus-5-6 (con [ai] fornitore = \"locale\" quello di [ai] "
                                          "modello)"},
    "sforzo": {"type": "string", "values": ["low", "medium", "high", "xhigh", "max"],
               "help": "quanto ragiona il modello (default high)"},
    "paralleli": {"type": "integer", "help": "richieste contemporanee senza batch (default 4, 1 col modello locale)"},
    "stima": {"type": "boolean", "help": "dice cosa manderebbe e quanto costerebbe, senza inviare niente"},
}
_NOTE_AI = ("Manda a Anthropic il codice dei file con risultati da rivedere (righe con segreti oscurate, risultati "
            "sui segreti esclusi) e costa: provare prima con stima=true. Serve il pacchetto anthropic (pip install "
            "\"the-code-verifier[ai]\") e ANTHROPIC_API_KEY. Con --dry-run non chiama l'API: dice solo cosa "
            "manderebbe. Un lotto della Batch API in sospeso (tcv-report/claude-batch.json) si ritira per primo; "
            "finche' e' in corso non se ne manda un altro. Il verdetto false_positive vale solo se il modello e' "
            "certo (domanda a parte, falso_positivo=certo); gli altri diventano uncertain. Con [ai] fornitore = "
            "\"locale\" in .tcv.toml (o TCV_AI_FORNITORE=locale) risponde un modello sul PC (llama-server, "
            "[ai] indirizzo e modello): niente esce dal computer, costo zero, niente Batch API.")
definisci("verdetti.automatici", summary="chiede a Claude un verdetto per i risultati ancora da rivedere",
          params=_PARAMETRI_AI, example={"limite": 10, "stima": True}, run=_verdetti_automatici, notes=_NOTE_AI)
definisci("verdetti.triage", summary="fa giudicare a Claude, nel modo piu' economico, i risultati nuovi "
                                     "dell'ultima scansione",
          params={k: v for k, v in _PARAMETRI_AI.items() if k not in ("nuovi", "paralleli")},
          example={"stima": True}, run=_verdetti_triage,
          notes="Per la verifica pianificata, dopo scansioni.esegui confronta=true: come verdetti.automatici con "
               "nuovi=true e batch=true (default; batch=false per la risposta subito), gravita' minima medium. "
               "Senza un confronto con la scansione prima contano tutti come nuovi. Da Python: "
               "tcv.autoreview.triage(cartella). " + _NOTE_AI)
definisci("verdetti.elimina", summary="toglie un verdetto: il risultato torna da rivedere",
          params={"verdetto": _ref("verdetto", "il verdetto da togliere")},
          example={"verdetto": "9e6e6d85"}, run=_verdetti_elimina, irreversible=True)
definisci("strumenti.list", summary="gli strumenti di analisi e se sono installati",
          params={"stato": {"type": "string", "values": ["ok", "missing", "skipped"]}},
          example={"stato": "missing"}, run=_strumenti_elenco, read=True, fields=CAMPI_STRUMENTI)
definisci("strumenti.read", summary="uno strumento: stato, programma, come installarlo",
          params={"strumento": _ref("strumento", "nome, es. bandit")},
          example={"strumento": "supplychain"}, run=_strumenti_leggi, read=True)
definisci("strumenti.scarica", summary="scarica da GitHub gli strumenti ufficiali e li installa nella cartella di TCV",
          params={"strumenti": {"type": "string", "required": True,
                                   "help": "nomi separati da virgola, es. gitleaks,trivy"}},
          example={"strumenti": "gitleaks"}, run=_strumenti_scarica,
          notes="Scarica programmi che poi THE CODE VERIFIER esegue: chiedere prima alla persona. Solo dai "
               "repository ufficiali, con l'impronta SHA-256 di GitHub controllata; senza permessi di "
               "amministratore. Con --dry-run scarica e controlla ma non installa.")
definisci("dipendenze.controlla", summary="controlla un pacchetto prima di installarlo: vulnerabilita' e malware "
                                         "(OSV), eta' della versione, Scorecard, nomi simili (deps.dev)",
          params={"pacchetto": {"type": "string", "required": True,
                                "help": "ecosistema:nome@versione, es. npm:lodash@4.17.21 o pypi:requests@2.32.3 "
                                        "(ecosistemi: npm, pypi, cargo, golang, nuget, maven; senza @versione "
                                        "quella che si installa oggi)"}},
          example={"pacchetto": "npm:lodash@4.17.21"}, run=_dipendenze_controlla, read=True,
          notes="Chiede a OSV e a deps.dev, mandando solo il nome del pacchetto e la versione (mai codice o nomi "
               "del progetto). data.verdetto = no (malevolo, in quarantena) | attenzione | ok, data.motivi = il "
               "perche'. Le risposte di deps.dev restano nella cache di TCV; OSV si chiede ogni volta. Il controllo "
               "dei lockfile ritoccati gira invece senza rete nell'hook di commit (strumento supplychain).")
definisci("ci.mostra", summary="se il progetto ha il controllo di TCV nella CI di GitHub, e di che versione",
          params={}, example={}, run=_ci_leggi, read=True)
definisci("ci.installa", summary="mette TCV nella CI di GitHub del progetto (.github/workflows/tcv.yml)",
          params={"fail_on": {"type": "string", "values": ["critical", "high", "medium", "low"],
                                 "help": "gravita' di sicurezza che fa fallire il job (default: mai)"},
                  "runner": {"type": "string", "help": "github (default, minuti di GitHub), self-hosted (un PC "
                                                       "registrato come runner) o etichette separate da virgola"},
                  "riutilizzabile": {"type": "boolean", "help": "un tcv.yml corto che chiama il workflow "
                                                                "riutilizzabile di TCV invece dei passi"}},
          example={}, run=_ci_installa,
          notes="A ogni push e pull request controlla i file cambiati, ogni lunedi' tutto il progetto. L'azione e' "
               "bloccata allo SHA della versione di TCV (serve git con accesso al repository di TCV, che e' "
               "privato: funziona solo nei repository privati dello stesso proprietario). Il file poi va messo "
               "nel repository con un commit. Sostituisce solo un tcv.yml scritto da TCV.")
definisci("ci.dependabot", summary="scrive .github/dependabot.yml per gli ecosistemi del progetto",
          params={}, example={}, run=_ci_dependabot,
          notes="Ogni settimana Dependabot apre pull request con le versioni nuove (minori e correzioni raggruppate). "
               "Sostituisce solo un dependabot.yml scritto da TCV; poi il file va messo nel repository con un commit.")
definisci("correzioni.list", summary="le correzioni automatiche possibili: azioni GitHub, requisiti, immagini Docker, "
                                         "dipendenze vulnerabili, codice, e quelle degli strumenti (ruff, zizmor...)",
          params={"regole": {"type": "string", "help": "solo queste, separate da virgola: "
                                                          + ", ".join(REGOLE_CORREGGIBILI)},
                  "non_fidato": {"type": "boolean", "help": "progetto non fidato: niente correzioni che eseguono "
                                                            "codice del progetto (clippy, eslint)"}},
          example={}, run=_correzioni_elenco, read=True, fields=CAMPI_CORREZIONI,
          notes="Interroga GitHub (git ls-remote) e Docker Hub: serve la rete. Le righe che non si possono "
               "correggere sono elencate dopo la lista come «non corretto». sicura=false: cambia cio' che il codice "
               "fa in qualche caso, si applica solo per id. Le correzioni degli strumenti (ruff, zizmor, eslint, "
               "shellcheck, psscriptanalyzer) sono provate in una copia; opengrep e clippy solo chiesti in regole, "
               "clippy mai con non_fidato.")
definisci("correzioni.applica", summary="applica le correzioni automatiche ai file del progetto",
          params={"correzioni": {"type": "string", "help": "tutte (default) o gli id di correzioni.list, "
                                                               "separati da virgola"},
                     "regole": {"type": "string", "help": "solo queste regole"},
                     "non_fidato": {"type": "boolean", "help": "progetto non fidato: niente correzioni che eseguono "
                                                               "codice del progetto (clippy, eslint)"}},
          example={"correzioni": "tutte"}, run=_correzioni_applica,
          notes="Modifica i file del progetto (azioni bloccate a uno SHA, versioni fissate, digest delle immagini, "
               "overrides delle dipendenze vulnerabili): provare prima con --dry-run o correzioni.list. Una riga "
               "cambiata nel frattempo viene saltata. I comandi che aggiornano i lockfile (pnpm, npm, cargo) non "
               "si lanciano da qui: sono in dati.comandi e nel testo («da lanciare»); tcv fix --yes li lancia.")
definisci("correzioni.proponi_ai", summary="fa scrivere a Claude le correzioni dei problemi confermati o gravi e "
                                             "propone solo quelle che passano la prova",
          params={"risultati": {"type": "string", "help": "solo questi risultati: id o inizio dell'id, separati da "
                                                           "virgola (default: confermati, poi critical e high)"},
                  "limite": {"type": "integer", "help": "problemi al massimo, dai piu' urgenti (default 5)"},
                  "percorso": {"type": "string", "help": "solo i file che cominciano cosi', es. src/"},
                  "strumento": {"type": "string", "help": "solo i risultati di questo strumento"},
                  "collaudi": {"type": "boolean", "help": "lancia i collaudi del progetto nella copia, prima e dopo "
                                                          "(mai con non_fidato)"},
                  "non_fidato": {"type": "boolean", "help": "nella prova non esegue codice del progetto"},
                  "modello": {"type": "string", "help": "default claude-opus-5-6"},
                  "sforzo": {"type": "string", "values": ["low", "medium", "high", "xhigh", "max"],
                             "help": "quanto ragiona il modello (default high)"},
                  "stima": {"type": "boolean", "help": "dice cosa manderebbe e quanto costerebbe, senza inviare"},
                  "tentativi": {"type": "integer", "help": "richieste al massimo per file: se la prova scarta una "
                                                           "correzione il motivo torna al modello e si riprova "
                                                           "(default 3, 1 = nessun nuovo tentativo)"}},
          example={"limite": 3, "stima": True}, run=_correzioni_proponi_ai,
          notes="Manda a Anthropic il codice dei file da correggere (righe con segreti oscurate) e costa: provare "
               "prima con stima=true; con --dry-run non chiama l'API. Ogni correzione si prova in una copia "
               "provvisoria del progetto (la cartella vera non si tocca): il file si riverifica con gli strumenti "
               "che avevano segnalato il problema e con quelli di base; passa solo se il problema sparisce, non ne "
               "compaiono altri e, con collaudi=true o [tests] enabled = true, i collaudi passano. Le proposte "
               "stanno in tcv-report/correzioni-ai.json e si applicano con correzioni.applica_ai. Segreti e "
               "dipendenze non si mandano (hanno le loro correzioni). Una correzione che cancella codice (troppe "
               "righe, funzioni o return tolti) o importa un pacchetto che il progetto non ha si scarta; ogni scarto "
               "torna al modello col motivo per un nuovo tentativo. Con [ai] fornitore = \"locale\" scrive le "
               "correzioni un modello sul PC (niente esce dal computer).")
definisci("correzioni.list_ai", summary="le correzioni di Claude provate e in attesa di conferma",
          params={}, example={}, run=_correzioni_elenco_ai, read=True, fields=CAMPI_CORREZIONI_AI,
          notes="Il diff di ognuna e' in dati[].diff (o in tcv-report/correzioni-ai.json).")
definisci("correzioni.applica_ai", summary="applica ai file del progetto le correzioni di Claude gia' provate",
          params={"correzioni": {"type": "string", "help": "tutte (default) o gli id di correzioni.list_ai, "
                                                           "separati da virgola"}},
          example={"correzioni": "tutte"}, run=_correzioni_applica_ai,
          notes="Una correzione si applica solo se il file e' identico a quando e' stata provata; altrimenti si "
               "salta (rilanciare correzioni.proponi_ai). Provare prima con --dry-run.")
definisci("verdetti.condivisi", summary="i falsi positivi imparati da tutti i progetti (stesso strumento, regola e "
                                              "riga di codice)",
          params={}, example={}, run=_verdetti_condivisi, read=True, fields=CAMPI_CONDIVISI,
          notes="Un verdetto false_positive di qualunque progetto insegna lo schema: lo stesso codice negli altri file "
               "e progetti diventa \"probabile falso positivo\" (un gradino in meno, mai nascosto). I segreti e le "
               "dipendenze non si imparano. L'elenco sta in verdetti-condivisi.json nella cartella di TCV; per "
               "dimenticare uno schema si toglie da li'.")
definisci("progetti.list", summary="i progetti seguiti da TCV, dal piu' a rischio, con l'ultima verifica",
          params={}, example={}, run=_progetti_elenco, read=True, fields=CAMPI_PROGETTI,
          notes="L'elenco e' di TCV, non del progetto in --data: e' lo stesso da qualunque cartella. "
               "gravi = problemi di sicurezza critical o high attivi.")
definisci("progetti.read", summary="un progetto: dove sta e i numeri della sua ultima verifica",
          params={"progetto": _ref("progetto", "id, nome o inizio dell'id")},
          example={"progetto": "THE-QUANT"}, run=_progetti_leggi, read=True,
          notes="dati = la cartella da dare a --data per i suoi risultati, verdetti e scansioni (per una cartella "
               "con i report fuori e' nella cartella di TCV; impostazioni e correzioni vogliono invece percorso).")
definisci("progetti.aggiungi", summary="aggiunge un progetto: una cartella o un repository GitHub",
          params={"sorgente": {"type": "string", "required": True,
                                  "help": "percorso di una cartella oppure github:proprietario/nome"},
                     "nome": {"type": "string", "help": "nome da mostrare (default: quello della cartella)"},
                     "non_fidato": {"type": "boolean", "help": "verificato senza eseguire il suo codice"},
                     "report_dentro": {"type": "boolean",
                                       "help": "per una cartella: report e storico nel progetto (default: fuori)"}},
          example={"sorgente": "github:Z0CC0/THE-QUANT"}, run=_progetti_aggiungi,
          notes="Un repository GitHub viene clonato nella cartella di TCV alla prima verifica, con il git del "
               "computer e le sue credenziali (partendo da un tuo clone, se c'e'). Per una cartella TCV non scrive "
               "niente nel progetto: report e storico stanno nella sua cartella (report_dentro=true per il "
               "contrario). Va bene anche una cartella in rete, come quella del Mac.")
definisci("progetti.togli", summary="toglie un progetto dall'elenco (i suoi file e i report restano)",
          params={"progetto": _ref("progetto", "il progetto da togliere")},
          example={"progetto": "THE-QUANT"}, run=_progetti_togli)
definisci("progetti.verifica", summary="verifica tutti i progetti (o uno) e aggiorna il cruscotto",
          params={"progetto": {"type": "progetto", "help": "solo questo (default: tutti)"},
                  "tutto": {"type": "boolean", "help": "riverifica anche i progetti invariati"}},
          example={}, run=_progetti_verifica,
          notes="Salta i progetti invariati (stesso commit senza modifiche, stessa versione di TCV, verificati da "
               "meno di 20 ore): tutto=true per rifarli. "
               "Per ogni progetto: aggiorna il clone se e' su GitHub, analizza confrontando con la volta prima, "
               "scrive il suo tcv-report/ e lo storico, poi il cruscotto. Lancia gli strumenti: puo' durare "
               "minuti per progetto. Il cruscotto: dati.cruscotto.")
definisci("progetti.cruscotto", summary="riscrive il cruscotto HTML dei progetti dai report che ci sono, senza analizzare",
          params={}, example={}, run=_progetti_cruscotto)
definisci("settings.read", summary="le impostazioni del progetto (.tcv.toml) e lo stato dell'hook Git",
          params={}, example={}, run=_impostazioni_leggi, read=True)
definisci("settings.crea", summary="crea .tcv.toml con tutti i valori predefiniti commentati",
          params={"sovrascrivi": {"type": "boolean", "help": "sostituisce un .tcv.toml esistente"}},
          example={"sovrascrivi": True}, run=_impostazioni_crea)
definisci("settings.cambia", summary="cambia una o piu' impostazioni di .tcv.toml (i commenti restano)",
          params={nome: spec for nome, (_s, _k, spec) in IMPOSTAZIONI.items()},
          example={"soglia": "high", "escludi": ["vendor/"]}, run=_impostazioni_cambia,
          notes="Crea .tcv.toml se manca e i valori sono diversi da quelli predefiniti.")
definisci("settings.installa_hook", summary="hook Git che blocca i commit con nuovi problemi di sicurezza",
          params={"soglia": {"type": "string", "values": _SEV, "help": "default: high"},
                     "forza": {"type": "boolean", "help": "sostituisce un hook pre-commit di altri"}},
          example={"soglia": "high"}, run=_hook_installa,
          notes="Scrive .git/hooks/pre-commit. Saltarlo una volta: git commit --no-verify")
definisci("settings.rimuovi_hook", summary="toglie l'hook Git di THE CODE VERIFIER",
          params={}, example={}, run=_hook_rimuovi)
definisci("soppressioni.list", summary="le soppressioni [[suppress]] di .tcv.toml, con la posizione",
          params={}, example={}, run=_soppressioni_elenco, read=True, fields=CAMPI_SOPPRESSIONI)
definisci("soppressioni.aggiungi", summary="nasconde una regola (in un percorso) con il motivo, che resta nel report",
          params={
              "regola": {"type": "string", "required": True, "help": "id della regola, es. B608"},
              "motivo": {"type": "string", "required": True, "help": "perché non è un problema"},
              "percorso": {"type": "string", "help": "glob relativo al progetto, es. src/db.py"},
              "strumento": {"type": "string", "help": "solo per questo strumento"},
              "fino_alla_correzione": {"type": "boolean", "help": "dipendenze: la soppressione decade da sola "
                                                                 "quando esce una versione corretta"},
          },
          example={"regola": "B608", "percorso": "src/db.py", "motivo": "colonne da un elenco fisso"},
          run=_soppressioni_aggiungi)
definisci("soppressioni.elimina", summary="toglie una soppressione da .tcv.toml",
          params={"posizione": {"type": "integer", "required": True, "help": "da soppressioni.list"}},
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
        "settings": {k: imp[k] for k in STATO_IMPOSTAZIONI},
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
