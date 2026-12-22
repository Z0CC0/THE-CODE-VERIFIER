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

PROGRAMMA = "tcv"
SCHEMA_VERDETTI = 1
SCHEMA_REPORT = 1
REPORT_DIR = "tcv-report"
EVENTI = "eventi.jsonl"
MAX_EVENTI = 1000
LIMITE = 20

TIPI_BASE = ("string", "integer", "number", "boolean", "object", "list")
RIFERIMENTI = {"risultato": "risultati", "verdetto": "verdetti", "scansione": "scansioni",
               "strumento": "strumenti", "progetto": "progetti"}
AREE = ("risultati", "verdetti", "scansioni", "strumenti", "progetti")
NON_COMANDI = [
    ("installare gli strumenti di sistema", "tcv setup usa winget, brew o pip e chiede conferma per ognuno"),
    ("guardare il report", "tcv-report/report.html si apre nel browser"),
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
        return "niente"
    return ", ".join(voci[:20]) + (", …" if len(voci) > 20 else "")


def _json(v) -> str:
    return json.dumps(v, ensure_ascii=False)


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
    return "\n".join(riga_voce(v, campi) for v in voci) if voci else "niente"


def testo_cosa(cosa: dict) -> str:
    """Una cosa sola: una riga `campo: valore` per campo, l'id intero."""
    righe = [f"{k}: {valore_testo(v)}" for k, v in cosa.items() if k != "schema" and not k.startswith("_")]
    return "\n".join(righe) if righe else "niente"


# ------------------------------------------------------------------ registro
@dataclass
class Comando:
    id: str
    sommario: str
    parametri: dict
    esempio: dict
    esegui: Callable
    lettura: bool = False
    irreversibile: bool = False
    note: str = ""
    campi: list[str] | None = None

    def descrizione(self) -> dict:
        parametri = {}
        for nome, spec in self.parametri.items():
            d = {"tipo": spec["tipo"], "obbligatorio": bool(spec.get("obbligatorio"))}
            if "valori" in spec:
                d["valori"] = list(spec["valori"])
            if "aiuto" in spec:
                d["aiuto"] = spec["aiuto"]
            parametri[nome] = d
        return {"id": self.id, "sommario": self.sommario, "parametri": parametri,
                "esempio": self.esempio, "lettura": self.lettura,
                "irreversibile": self.irreversibile, "note": self.note, "campi": self.campi}

    @property
    def chiave(self) -> str:
        """La chiave che identifica una voce (regola 15)."""
        return "id" if not self.campi or "id" in self.campi else self.campi[0]


REGISTRO: dict[str, Comando] = {}


def definisci(id: str, *, sommario: str, parametri: dict, esempio: dict, esegui: Callable,
              lettura: bool = False, irreversibile: bool = False, note: str = "",
              campi: list[str] | None = None) -> None:
    REGISTRO[id] = Comando(id, sommario, parametri, esempio, esegui, lettura, irreversibile, note, campi)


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
    _strumenti: list | None = None

    def lista(self, area: str) -> list[dict]:
        if area == "strumenti":
            if self._strumenti is None:
                from tcv.cli import tool_rows
                self._strumenti = [{"id": r["name"], "nome": r["name"],
                                    **{k: v for k, v in r.items() if k != "name"}} for r in tool_rows()]
            return self._strumenti
        return self.stato[area]

    def radice(self) -> dict:
        return {**{a: self.lista(a) for a in AREE}, "impostazioni": self.stato["impostazioni"]}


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


_CAMPI_VERDETTO = ("verdict", "reason", "severity", "fix", "reviewer", "date")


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
    "soglia": ("gate", "fail_on", {"tipo": "string", "valori": ["critical", "high", "medium", "low", "info", "none"],
                                   "aiuto": "gravita' che fa fallire tcv scan; none = mai"}),
    "solo_nuovi": ("gate", "only_new", {"tipo": "boolean", "aiuto": "con un confronto, la soglia guarda solo i nuovi"}),
    "errore_strumenti": ("gate", "fail_on_tool_error",
                         {"tipo": "boolean", "aiuto": "tcv scan esce con 3 se uno strumento fallisce"}),
    "escludi": ("scan", "exclude", {"tipo": "list", "aiuto": "cartelle (con / finale) o glob da non analizzare"}),
    "disattiva": ("scan", "disable", {"tipo": "list", "aiuto": "strumenti da non eseguire"}),
    "timeout": ("scan", "timeout", {"tipo": "integer", "aiuto": "secondi massimi per strumento (10-86400)"}),
    "regole_semgrep": ("semgrep", "config", {"tipo": "list", "aiuto": "regole Opengrep/Semgrep, es. p/python"}),
    "regole_incluse": ("semgrep", "bundled_rules", {"tipo": "boolean", "aiuto": "usa anche le regole incluse"}),
    "soglia_complessita": ("complexity", "threshold", {"tipo": "integer", "aiuto": "complessita' massima (1-1000)"}),
    "tipi_completi": ("types", "check_untyped", {"tipo": "boolean", "aiuto": "mypy anche sulle funzioni senza tipi"}),
    "dipendenze_online": ("dependencies", "online", {"tipo": "boolean", "aiuto": "interroga PyPI e npm"}),
    "cache": ("cache", "enabled", {"tipo": "boolean", "aiuto": "riusa i risultati se nessun file e' cambiato"}),
    "test": ("tests", "enabled", {"tipo": "boolean",
                                  "aiuto": "esegue i test del progetto (eseguono codice: solo se sicuri)"}),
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
                          "motivo": s["reason"]} for i, s in enumerate(eff["suppress"])],
        "avvisi": list(eff["warnings"]),
        "hook": {"git": (ctx.dati / ".git").is_dir(), "installato": MARKER in testo,
                 "soglia": m.group(1) if MARKER in testo and m else None,
                 "altro_hook": bool(testo) and MARKER not in testo},
    }


# ------------------------------------------------------------ parametri
def _va_bene(spec: dict) -> str:
    """Cosa va bene per un parametro: l'elenco dei valori o il nome del tipo (regola 10)."""
    return ", ".join(spec["valori"]) if spec.get("valori") else spec["tipo"]


_BOOL = {"true": True, "false": False, "on": True, "off": False, "yes": True, "no": False,
         "si": True, "sì": True, "1": True, "0": False}


def _converti(cid: str, nome: str, spec: dict, valore, da_terminale: bool):
    """Passo 4 di 2.4: dal testo del terminale o dal tipo JSON al tipo dichiarato."""
    tipo = spec["tipo"]

    def errore():
        return ErroreComando(f"{cid}: {nome}: dato {_json(valore)}, va bene: {tipo}", nome)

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
    cmd = REGISTRO.get(cid)
    if cmd is None:
        raise ErroreComando(f"{cid}: comando sconosciuto; vedi «commands»")
    term = (lambda n: n in da_terminale) if isinstance(da_terminale, set) else (lambda n: bool(da_terminale))
    for nome in params:
        if nome not in cmd.parametri:
            raise ErroreComando(f"{cid}: {nome}: parametro sconosciuto; va bene: {elenco(cmd.parametri)}", nome)
    presenti = {n: v for n, v in params.items() if not (v is None and not term(n))}  # null = mancante
    for nome, spec in cmd.parametri.items():
        if spec.get("obbligatorio") and nome not in presenti:
            raise ErroreComando(f"{cid}: {nome}: dato niente, va bene: {_va_bene(spec)}", nome)
    valori = {}
    for nome, spec in cmd.parametri.items():
        if nome in presenti:
            valori[nome] = _converti(cid, nome, spec, presenti[nome], term(nome))
    for nome, spec in cmd.parametri.items():
        if nome in valori and spec.get("valori"):
            for v in spec["valori"]:
                if str(valori[nome]).lower() == v.lower():
                    valori[nome] = v
                    break
            else:
                raise ErroreComando(f"{cid}: {nome}: dato {_json(presenti[nome])}, va bene: {elenco(spec['valori'])}",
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
        raise ErroreComando(f"{cid}: {nome}: dato {_json(valore)}, corrisponde a {len(trovate)}: "
                            f"{_corti(trovate)}; usa l'id", nome)
    raise ErroreComando(f"{cid}: {nome}: dato {_json(valore)}, va bene: una di queste: {_corti(cose)}", nome)


def esegui(ctx: Contesto, cid: str, params: dict, da_terminale: bool | set = False) -> dict:
    """Controlla i parametri, risolve i riferimenti ed esegue. Restituisce
    {"testo", "ids", "dati"}. Per i comandi non di lettura segna l'evento."""
    valori = controlla(cid, params, da_terminale)
    cmd = REGISTRO[cid]
    for nome, spec in cmd.parametri.items():
        if spec["tipo"] in RIFERIMENTI and nome in valori:
            valori[nome] = risolvi(ctx, cid, nome, spec["tipo"], valori[nome])
    res = cmd.esegui(ctx, valori)
    res.setdefault("ids", [])
    res.setdefault("dati", None)
    if cmd.irreversibile and not res["testo"].endswith(", non si può annullare"):
        res["testo"] += ", non si può annullare"
    if not cmd.lettura:
        ctx.eventi.append({"comando": cid, "ids": list(res["ids"]), "testo": res["testo"]})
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
        voce = {"fingerprint": r["id"], **{k: r.get(k) for k in _CAMPI_VERDETTO}}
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
        righe = (_leggi(path) or "").splitlines()
        n = _ultimo_evento(righe)
        quando = datetime.now(timezone.utc).isoformat(timespec="seconds")
        for e in ctx.eventi:
            n += 1
            righe.append(json.dumps({"n": n, "quando": quando, **e}, ensure_ascii=False))
        _scrivi(path, "\n".join(righe[-MAX_EVENTI:]) + "\n")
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


def leggi_eventi(dati: Path) -> list[dict]:
    out = []
    for riga in (_leggi(Path(dati) / EVENTI) or "").splitlines():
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
    r = progetti.per_progetto(pr, progetti.riassunto(Path(pr["percorso"])))
    return {**pr, **r, "copertura": progetti.copertura(r)}


def _progetti_elenco(ctx, p):
    from tcv import progetti
    righe = sorted((_con_riassunto(pr) for pr in ctx.lista("progetti")),
                   key=lambda r: (*progetti.ordine(r), r["nome"].lower()))
    return _lista(righe, CAMPI_PROGETTI)


def _progetti_leggi(ctx, p):
    return _cosa(_con_riassunto(p["progetto"]))


def _controlla_progetti(ctx, cid):
    from tcv import progetti
    if str(progetti.file_elenco()) in ctx.saltati:
        raise ErroreComando(f"{cid}: {progetti.file_elenco().name}: scritto da una versione più nuova; non si tocca")


def _progetti_aggiungi(ctx, p):
    from tcv import progetti

    _controlla_progetti(ctx, "progetti.aggiungi")
    try:
        nuovo = progetti.nuovo(p["sorgente"], p.get("nome"), bool(p.get("non_fidato")))
    except ValueError:
        raise ErroreComando(f"progetti.aggiungi: sorgente: dato {_json(p['sorgente'])}, va bene: una cartella che "
                            "esiste o github:proprietario/nome", "sorgente") from None
    if any(x["id"] == nuovo["id"] for x in ctx.stato["progetti"]):
        raise ErroreComando(f"progetti.aggiungi: sorgente: dato {_json(p['sorgente'])}, va bene: un progetto non "
                            "ancora nell'elenco", "sorgente")
    ctx.stato["progetti"].append(nuovo)
    ctx.ultimo = nuovo["id"]
    return {"testo": f'aggiunto {nuovo["id"][:8]} "{nuovo["nome"]}" {nuovo["sorgente"]}', "ids": [nuovo["id"]],
            "dati": nuovo}


def _progetti_togli(ctx, p):
    _controlla_progetti(ctx, "progetti.togli")
    pr = p["progetto"]
    ctx.stato["progetti"] = [x for x in ctx.stato["progetti"] if x["id"] != pr["id"]]
    if ctx.ultimo == pr["id"]:
        ctx.ultimo = None
    return {"testo": f'tolto {pr["id"][:8]} "{pr["nome"]}" (i suoi file restano)', "ids": [pr["id"]],
            "dati": {"id": pr["id"]}}


def _progetti_verifica(ctx, p):
    from tcv import progetti
    from tcv.engine import scan

    scelti = [p["progetto"]] if p.get("progetto") else list(ctx.lista("progetti"))
    fatti: list[tuple[dict, object, str | None]] = []
    for pr in scelti:  # analisi ora (i cloni GitHub si aggiornano qui), report scritti da commit
        try:
            progetti.aggiorna_clone(pr)
            root = Path(pr["percorso"])
            base = root / REPORT_DIR / "report.json"
            fatti.append((pr, scan(root, baseline_path=base if base.is_file() else None,
                                   untrusted=bool(pr.get("non_fidato"))), None))
        except (RuntimeError, ValueError, OSError) as exc:
            fatti.append((pr, None, str(exc)))

    def scrivi(c):
        from tcv.cli import write_outputs
        from tcv.history import append, entry_for
        from tcv.verifica import FORMATI
        out, errori = [], {}
        for pr, result, errore in fatti:
            if result is None:
                errori[pr["id"]] = errore
                continue
            out += write_outputs(result, Path(pr["percorso"]) / REPORT_DIR, FORMATI)
            append(result.root, entry_for(result, __version__))
        righe = {x["id"]: {**progetti.riassunto(Path(x["percorso"])),
                           **({"errore": errori[x["id"]]} if x["id"] in errori else {})} for x in c.stato["progetti"]}
        out.append(progetti.scrivi_cruscotto(c.stato["progetti"], righe))
        return out

    ctx.file_nuovi.append(scrivi)
    parti = [f"{pr['nome']}=" + (f"{r.scores.security}" if r is not None else "errore") for pr, r, _ in fatti]
    errori = [f"{pr['nome']}: {e}" for pr, _, e in fatti if e]
    testo = f"verificati {sum(1 for _, r, _ in fatti if r is not None)} progetti " + (" ".join(parti) or "niente")
    return {"testo": testo + (f" errori={len(errori)}" if errori else ""), "ids": [pr["id"] for pr, _, _ in fatti],
            "dati": {"progetti": [{"id": pr["id"], "nome": pr["nome"],
                                   "sicurezza": r.scores.security if r is not None else None,
                                   "difetti": r.scores.quality if r is not None else None, "errore": e}
                                  for pr, r, e in fatti],
                     "cruscotto": str(progetti.cartella() / "cruscotto.html")}}


def _progetti_cruscotto(ctx, p):
    from tcv import progetti

    def scrivi(c):
        righe = {x["id"]: progetti.riassunto(Path(x["percorso"])) for x in c.stato["progetti"]}
        return [progetti.scrivi_cruscotto(c.stato["progetti"], righe)]

    ctx.file_nuovi.append(scrivi)
    path = progetti.cartella() / "cruscotto.html"
    return {"testo": f"creato cruscotto {path} progetti={len(ctx.stato['progetti'])}", "dati": {"file": str(path)}}
CAMPI_SOPPRESSIONI = ["posizione", "regola", "percorso", "strumento", "motivo"]


def _lista(voci: list[dict], campi: list[str]) -> dict:
    dati = [proietta(v, campi) for v in voci]
    return {"testo": testo_lista(dati, campi), "dati": dati}


def _cosa(cosa: dict) -> dict:
    return {"testo": testo_cosa(cosa), "dati": cosa, "ids": [cosa["id"]]}


def _risultati_elenco(ctx, p):
    cose = ctx.lista("risultati")
    stato = p.get("stato", "attivi")
    if stato != "tutti":
        cose = [f for f in cose if (f.get("status") == "active") == (stato == "attivi")]
    if p.get("gravita"):
        cose = [f for f in cose if _RANK.get(f.get("severity"), 0) >= _RANK[p["gravita"]]]
    for chiave, campo in (("strumento", "tool"), ("categoria", "category")):
        if p.get(chiave):
            cose = [f for f in cose if str(f.get(campo, "")).lower() == p[chiave].lower()]
    if p.get("percorso"):
        cose = [f for f in cose if str(f.get("path") or "").startswith(p["percorso"].replace("\\", "/"))]
    if p.get("nuovi"):
        cose = [f for f in cose if f.get("baseline") == "new"]
    if p.get("da_rivedere"):
        cose = [f for f in cose if f.get("status") == "active" and not f.get("review")]
    return _lista(cose, CAMPI_RISULTATI)


def _risultati_leggi(ctx, p):
    return _cosa(p["risultato"])


def _risultati_esporta(ctx, p):
    from tcv.cli import FORMATS, _formats

    ammessi = [f for f in FORMATS if f != "sbom"]
    try:
        formati = _formats(p.get("formati"), ["html", "md"])
    except ValueError:
        formati = None
    if formati is None or "sbom" in formati:
        raise ErroreComando(f"risultati.esporta: formati: dato {_json(p.get('formati'))}, va bene: "
                            f"{elenco(ammessi)}", "formati")
    if ctx.report is None:
        return {"testo": "esportato niente: nessuna scansione (prima «scansioni.esegui»)",
                "dati": {"file": []}}

    def scrivi(c):
        from tcv.cli import write_outputs
        from tcv.engine import ScanResult
        return write_outputs(ScanResult.from_report(c.report), c.dati / REPORT_DIR, formati)

    ctx.file_nuovi.append(scrivi)
    file = [f"{REPORT_DIR}/{_NOMI_FILE[f]}" for f in formati]
    return {"testo": f"esportati risultati {', '.join(formati)} in {REPORT_DIR}/", "dati": {"file": file}}


_NOMI_FILE = {"json": "report.json", "html": "report.html", "sarif": "report.sarif", "md": "report.md",
              "review": "review.md", "sbom": "sbom.cdx.json", "dashboard": "dashboard.html"}


def _scansioni_esegui(ctx, p):
    from tcv.cli import FORMATS, _formats
    from tcv.engine import scan
    from tcv.history import entry_for
    from tcv.tools import all_tools

    try:
        formati = _formats(",".join(["json", p.get("formati") or "html"]), ["json"])
    except ValueError:
        raise ErroreComando(f"scansioni.esegui: formati: dato {_json(p.get('formati'))}, va bene: "
                            f"{elenco(FORMATS)}", "formati") from None
    formati = list(dict.fromkeys(formati))
    nomi = [t.name for t in all_tools()]
    split = lambda v: [x.strip().lower() for x in v.split(",") if x.strip()] if v else None
    for chiave in ("strumenti", "salta"):
        sconosciuti = [n for n in split(p.get(chiave)) or [] if n not in nomi]
        if sconosciuti:
            raise ErroreComando(f"scansioni.esegui: {chiave}: dato {_json(p[chiave])}, va bene: {elenco(nomi)}",
                                chiave)
    base = ctx.dati / REPORT_DIR / "report.json" if p.get("confronta") and ctx.report is not None else None
    try:
        result = scan(ctx.dati, only=split(p.get("strumenti")), skip=split(p.get("salta")),
                      baseline_path=base, untrusted=bool(p.get("non_fidato")), cache=p.get("cache"),
                      changed=p.get("cambiati"), staged=bool(p.get("in_stage")))
    except ValueError as exc:
        if p.get("cambiati") or p.get("in_stage"):
            chi = "cambiati" if p.get("cambiati") else "in_stage"
            raise ErroreComando(f"scansioni.esegui: {chi}: dato {_json(p[chi])}, va bene: {exc}", chi) from None
        raise ErroreComando(f"scansioni.esegui: --data: dato {_json(str(ctx.dati))}, va bene: "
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
    return {"testo": f'eseguita {voce["id"][:8]} "{voce["nome"]}" ' + _punteggi(result), "ids": [voce["id"]],
            "dati": voce}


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
    from tcv.review import apply_reviews
    from tcv.scoring import by_priority, compute

    nuovi = apply_reviews([f for f in result.findings if not f.review], {v["id"]: v for v in ctx.stato["verdetti"]})
    if nuovi:
        result.reviews_applied += nuovi
        result.findings = by_priority(result.findings)
        result.scores = compute(result.findings)


def _scansioni_verifica(ctx, p):
    from tcv import verifica

    res = _scansioni_esegui(ctx, {"confronta": True, "formati": "html,md,review",
                                  "non_fidato": bool(p.get("non_fidato"))})
    result = ctx.ultima_scansione
    parti = [f'verificato {res["ids"][0][:8]} "{res["dati"]["nome"]}"']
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
    return {"testo": " ".join(parti), "ids": res["ids"],
            "dati": {"scansione": res["dati"], "mancanti": mancanti,
                     "da_guardare": [proietta(f, CAMPI_RISULTATI) for f in top]}}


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
    return {"testo": f"creato grafico {REPORT_DIR}/dashboard.html scansioni={len(ctx.stato['scansioni'])}",
            "dati": {"file": f"{REPORT_DIR}/dashboard.html"}}


def _verdetti_elenco(ctx, p):
    cose = ctx.lista("verdetti")
    if p.get("verdetto"):
        cose = [r for r in cose if r.get("verdict") == p["verdetto"]]
    return _lista(cose, CAMPI_VERDETTI)


def _verdetti_leggi(ctx, p):
    return _cosa(p["verdetto"])


def _controlla_verdetti(ctx, cid):
    if ".tcv-reviews.json" in ctx.saltati:
        raise ErroreComando(f"{cid}: .tcv-reviews.json: scritto da una versione più nuova; non si tocca")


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
        raise ErroreComando(f"verdetti.aggiungi: motivo: dato {_json(p['motivo'])}, va bene: un motivo non vuoto",
                            "motivo")
    voce, nuovo = _salva_verdetto(ctx, {"fingerprint": f["id"], "verdict": p["verdetto"], "reason": motivo,
                                        "severity": p.get("gravita"), "fix": p.get("correzione"),
                                        "reviewer": p.get("revisore")}, f["nome"])
    ctx.ultimo = f["id"]
    fatto = "aggiunto" if nuovo else "cambiato"
    return {"testo": f'{fatto} {f["id"][:8]} "{f["nome"]}" {p["verdetto"]}', "ids": [f["id"]], "dati": voce}


def _verdetti_importa(ctx, p):
    from tcv.review import validate_verdicts

    _controlla_verdetti(ctx, "verdetti.importa")
    path = Path(p["file"])
    if not path.is_absolute():
        path = Path.cwd() / path
    try:
        verdicts = validate_verdicts(json.loads(path.read_text(encoding="utf-8-sig")))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        raise ErroreComando(f"verdetti.importa: file: dato {_json(p['file'])}, va bene: un file JSON di verdetti "
                            "(formato di review.md)", "file") from None
    nomi = {f["id"]: f["nome"] for f in ctx.lista("risultati")}
    voci, nuovi = [], 0
    for v in verdicts:
        voce, nuovo = _salva_verdetto(ctx, v, nomi.get(v["fingerprint"]))
        voci.append(voce)
        nuovi += nuovo
    if voci:
        ctx.ultimo = voci[-1]["id"]
    return {"testo": f"importati verdetti {p['file']} nuovi={nuovi} cambiati={len(voci) - nuovi}",
            "ids": [v["id"] for v in voci], "dati": voci}


def _verdetti_automatici(ctx, p):
    from tcv import autoreview

    _controlla_verdetti(ctx, "verdetti.automatici")
    if ctx.report is None:
        return {"testo": "giudicati niente: nessuna scansione (prima «scansioni.esegui»)", "dati": {"verdetti": []}}
    for nome, lo, hi in (("limite", 0, 500), ("paralleli", 1, 16)):
        if nome in p and not lo <= p[nome] <= hi:
            raise ErroreComando(f"verdetti.automatici: {nome}: dato {p[nome]}, va bene: da {lo} a {hi}", nome)
    modello = p.get("modello") or autoreview.MODELLO
    scelti = autoreview.da_rivedere(ctx.lista("risultati"), ctx.lista("verdetti"), p.get("gravita", "low"),
                                    p.get("strumento"), p.get("percorso"), p.get("limite", 30))
    lotti = autoreview.lotti(ctx.dati, scelti)
    if p.get("stima"):
        s = autoreview.stima(lotti, modello)
        costo = f" costo_stimato=${s['costo_stimato_usd']}" if s["costo_stimato_usd"] is not None else ""
        return {"testo": f"stimato invio di {s['risultati']} risultati in {s['richieste']} richieste a {modello}"
                         f"{costo}: niente inviato", "dati": s}
    try:
        esito = autoreview.esegui(lotti, modello, p.get("sforzo", autoreview.SFORZO), p.get("paralleli", 4),
                                  client=_CLIENT_AI)
    except autoreview.ErroreRevisione as exc:
        raise ErroreComando(f"verdetti.automatici: {exc}") from None
    nomi = {f["id"]: f["nome"] for f in ctx.lista("risultati")}
    voci = []
    for v in esito.verdetti:
        voce, _ = _salva_verdetto(ctx, {**v, "reviewer": f"claude:{modello}"}, nomi.get(v["fingerprint"]))
        voci.append(voce)
    if voci:
        ctx.ultimo = voci[-1]["id"]
    conta = {k: sum(1 for v in voci if v["verdict"] == k) for k in ("false_positive", "confirmed", "uncertain")}
    costo = esito.costo(modello)
    testo = (f"giudicati {len(voci)} risultati " + " ".join(f"{k}={n}" for k, n in conta.items())
             + f" richieste={esito.lotti} token={esito.token_in + esito.token_cache}/{esito.token_out}"
             + (f" costo=${costo:.2f}" if costo is not None else "")
             + (f" errori={len(esito.errori)}" if esito.errori else ""))
    return {"testo": testo, "ids": [v["id"] for v in voci],
            "dati": {"verdetti": voci, "errori": esito.errori, "costo_usd": costo}}


_CLIENT_AI = None  # i collaudi mettono qui un client finto


def _verdetti_elimina(ctx, p):
    _controlla_verdetti(ctx, "verdetti.elimina")
    r = p["verdetto"]
    ctx.stato["verdetti"] = [x for x in ctx.stato["verdetti"] if x["id"] != r["id"]]
    if ctx.ultimo == r["id"]:
        ctx.ultimo = None
    return {"testo": f'eliminato {r["id"][:8]} "{r["nome"]}"', "ids": [r["id"]], "dati": {"id": r["id"]}}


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
        raise ErroreComando(f"strumenti.scarica: strumenti: dato {_json(p['strumenti'])}, va bene: {elenco(ammessi)}",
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
    return {"testo": testo,
            "ids": [n for n, _, _ in pronti],
            "dati": {"scaricati": [{"strumento": n, "versione": i["versione"], "file": i["file"],
                                    "impronta": i["impronta"]} for n, i, _ in pronti], "errori": errori}}


REGOLE_CORREGGIBILI = ["unpinned-action", "unpinned-requirement", "unpinned-base-image", "unpinned-compose-image",
                       "vulnerable-dependency"]
CAMPI_CORREZIONI = ["id", "file", "riga", "regola", "prima", "dopo"]


def _proposte(ctx, cid: str, p) -> tuple[list, list[str]]:
    from tcv import correzioni

    regole = [x.strip() for x in (p.get("regole") or "").split(",") if x.strip()]
    if any(r not in REGOLE_CORREGGIBILI for r in regole):
        raise ErroreComando(f"{cid}: regole: dato {_json(p['regole'])}, va bene: {elenco(REGOLE_CORREGGIBILI)}", "regole")
    return correzioni.proponi(ctx.dati, getattr(ctx, "risolutori", None), set(regole) or None)


def _ci_leggi(ctx, p):
    from tcv import ci
    s = ci.stato(ctx.dati)
    if not s["installato"]:
        testo = f"{s['file']}: " + ("c'e' ma non e' di TCV" if (ctx.dati / s["file"]).is_file() else "non c'e'")
    else:
        testo = f"{s['file']}: TCV {s['versione']}" + ("" if s["aggiornato"] else f" (questa e' la {__version__}: "
                                                                                     "ci.installa per aggiornarlo)")
    return {"testo": testo, "dati": s}


def _ci_installa(ctx, p):
    from tcv import ci, correzioni
    soglia = p.get("fail_on") or ""
    try:
        ci.controlla(ctx.dati, soglia)
    except FileExistsError as exc:
        raise ErroreComando(f"ci.installa: {exc}") from None
    ris = getattr(ctx, "risolutori", None) or correzioni.Risolutori(ctx.dati)
    sha = ris.sha_del_tag(ci.REPO, f"v{__version__}")
    contenuto = ci.testo(sha, soglia)
    ctx.file_nuovi.append(lambda c: [ci.scrivi(c.dati, contenuto)])
    nota = "" if sha else f" (tag v{__version__} non trovato con git: azione indicata per tag)"
    return {"testo": f"scritto {ci.PERCORSO} con {ci.riferimento(sha)}{nota}",
            "dati": {"file": ci.PERCORSO, "azione": ci.riferimento(sha), "fail_on": soglia}}


def _correzioni_elenco(ctx, p):
    proposte, note = _proposte(ctx, "correzioni.elenco", p)
    out = _lista([c.to_dict() for c in proposte], CAMPI_CORREZIONI)
    if note:
        out["testo"] += "\n" + "\n".join(f"non corretto: {n}" for n in note)
    return out


def _correzioni_applica(ctx, p):
    from tcv import correzioni

    proposte, note = _proposte(ctx, "correzioni.applica", p)
    scelte = p.get("correzioni", "tutte").strip()
    if scelte != "tutte":
        ids = [x.strip() for x in scelte.split(",") if x.strip()]
        trovate = {c.id: c for c in proposte}
        mancanti = [i for i in ids if i not in trovate]
        if mancanti or not ids:
            raise ErroreComando(f"correzioni.applica: correzioni: dato {_json(scelte)}, va bene: tutte, "
                                f"{elenco(trovate)}", "correzioni")
        proposte = [trovate[i] for i in ids]
    nuovi = correzioni.testi_nuovi(ctx.dati, proposte)

    def scrivi(c):
        return [c.dati / f for f in correzioni.applica(c.dati, proposte)]

    if nuovi:
        ctx.file_nuovi.append(scrivi)
    comandi = [{"comando": c.comando, "cartella": c.cartella} for c in proposte if c.comando]
    testo = f"applicate {len(proposte) - len(comandi)} correzioni in {len(nuovi)} file"
    if note:
        testo += f" non_corretti={len(note)}"
    for c in comandi:
        testo += "\nda lanciare" + (f" in {c['cartella']}" if c["cartella"] else "") + ": " + " ".join(c["comando"])
    return {"testo": testo, "ids": [c.id for c in proposte],
            "dati": {"correzioni": [c.to_dict() for c in proposte], "file": sorted(nuovi), "non_corretti": note,
                     "comandi": comandi}}


def _impostazioni_leggi(ctx, p):
    imp = ctx.stato["impostazioni"]
    return {"testo": testo_cosa(imp), "dati": imp}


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
        raise ErroreComando("impostazioni.crea: sovrascrivi: dato niente, va bene: true (.tcv.toml esiste già)",
                            "sovrascrivi")
    _rileggi_toml(ctx, "impostazioni.crea", TEMPLATE)
    ctx.rotti.pop(".tcv.toml", None)
    ctx.forza_toml = True
    return {"testo": "creato .tcv.toml con i valori predefiniti commentati", "dati": ctx.stato["impostazioni"]}


def _impostazioni_cambia(ctx, p):
    from tcv.config import TEMPLATE
    from tcv.toml_edit import set_value, unset_value
    from tcv.tools import all_tools

    _controlla_toml(ctx, "impostazioni.cambia")
    testo = ctx.stato["toml"] or TEMPLATE
    nomi_strumenti = [t.name for t in all_tools()]
    for nome, valore in p.items():
        sez, chiave, spec = IMPOSTAZIONI[nome]
        if spec["tipo"] == "list" and not all(isinstance(v, str) for v in valore):
            raise ErroreComando(f"impostazioni.cambia: {nome}: dato {_json(valore)}, va bene: una lista di testi",
                                nome)
        if nome == "disattiva":
            sconosciuti = [v for v in valore if v.lower() not in nomi_strumenti]
            if sconosciuti:
                raise ErroreComando(f"impostazioni.cambia: disattiva: dato {_json(valore)}, va bene: "
                                    f"{elenco(nomi_strumenti)}", nome)
            valore = [v.lower() for v in valore]
        if nome == "timeout" and not 10 <= valore <= 86400:
            raise ErroreComando(f"impostazioni.cambia: timeout: dato {valore}, va bene: da 10 a 86400", nome)
        if nome == "soglia_complessita" and not 1 <= valore <= 1000:
            raise ErroreComando(f"impostazioni.cambia: soglia_complessita: dato {valore}, va bene: da 1 a 1000",
                                nome)
        testo = unset_value(testo, sez, chiave) if nome == "soglia" and valore == "none" \
            else set_value(testo, sez, chiave, valore)
    if p:
        _rileggi_toml(ctx, "impostazioni.cambia", testo)
    dettagli = " ".join(f"{k}={valore_testo(v)}" for k, v in p.items())
    return {"testo": f"cambiate impostazioni {dettagli}".rstrip(), "dati": ctx.stato["impostazioni"]}


def _soppressioni_elenco(ctx, p):
    return _lista(ctx.stato["impostazioni"]["soppressioni"], CAMPI_SOPPRESSIONI)


def _soppressioni_aggiungi(ctx, p):
    from tcv.config import TEMPLATE
    from tcv.toml_edit import append_table

    _controlla_toml(ctx, "soppressioni.aggiungi")
    for nome in ("regola", "motivo"):
        if not p[nome].strip():
            raise ErroreComando(f"soppressioni.aggiungi: {nome}: dato {_json(p[nome])}, va bene: un testo non vuoto",
                                nome)
    testo = append_table(ctx.stato["toml"] or TEMPLATE, "suppress",
                         {"rule": p["regola"].strip(), "path": p.get("percorso"), "tool": p.get("strumento"),
                          "reason": p["motivo"].strip()})
    _rileggi_toml(ctx, "soppressioni.aggiungi", testo)
    pos = len(ctx.stato["impostazioni"]["soppressioni"]) - 1
    dove = f" percorso={p['percorso']}" if p.get("percorso") else ""
    return {"testo": f"aggiunta soppressione {pos} {p['regola'].strip()}{dove}", "dati": ctx.stato["impostazioni"]}


def _soppressioni_elimina(ctx, p):
    from tcv.toml_edit import remove_table

    _controlla_toml(ctx, "soppressioni.elimina")
    cose = ctx.stato["impostazioni"]["soppressioni"]
    pos = p["posizione"]
    if not 0 <= pos < len(cose):
        va = f"da 0 a {len(cose) - 1}" if cose else "niente"
        raise ErroreComando(f"soppressioni.elimina: posizione: dato {pos}, va bene: {va}", "posizione")
    regola = cose[pos]["regola"]
    _rileggi_toml(ctx, "soppressioni.elimina", remove_table(ctx.stato["toml"], "suppress", pos))
    return {"testo": f"eliminata soppressione {pos} {regola}", "dati": ctx.stato["impostazioni"]}


def _hook_installa(ctx, p):
    from tcv.hooks import FAST_TOOLS, hook_script

    h = ctx.stato["impostazioni"]["hook"]
    if not h["git"]:
        raise ErroreComando(f"impostazioni.installa_hook: --data: dato {_json(str(ctx.dati))}, va bene: "
                            "un repository Git", "--data")
    if h["altro_hook"] and not p.get("forza"):
        raise ErroreComando("impostazioni.installa_hook: forza: dato niente, va bene: true (esiste già un hook "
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
    return {"testo": f"installato hook pre-commit soglia={soglia}", "dati": ctx.stato["impostazioni"]}


def _hook_rimuovi(ctx, p):
    h = ctx.stato["impostazioni"]["hook"]
    if h["installato"]:
        h.update(installato=False, soglia=None)
        ctx.cancella.append(("hook", ".git/hooks/pre-commit"))
        return {"testo": "rimosso hook pre-commit", "dati": ctx.stato["impostazioni"]}
    return {"testo": "rimosso hook pre-commit: niente da rimuovere", "dati": ctx.stato["impostazioni"]}


# ----------------------------------------------------------- definizioni
def _ref(tipo: str, aiuto: str) -> dict:
    return {"tipo": tipo, "obbligatorio": True, "aiuto": aiuto}


definisci("risultati.elenco", sommario="i risultati dell'ultima scansione, dal piu' urgente",
          parametri={
              "stato": {"tipo": "string", "valori": ["attivi", "soppressi", "tutti"], "aiuto": "default: attivi"},
              "gravita": {"tipo": "string", "valori": _SEV, "aiuto": "gravita' minima"},
              "strumento": {"tipo": "string", "aiuto": "es. bandit"},
              "categoria": {"tipo": "string",
                            "valori": ["security", "dependency", "secret", "supply-chain", "bug", "quality"]},
              "percorso": {"tipo": "string", "aiuto": "inizio del percorso, es. src/"},
              "nuovi": {"tipo": "boolean", "aiuto": "solo i nuovi rispetto al confronto"},
              "da_rivedere": {"tipo": "boolean", "aiuto": "solo gli attivi senza verdetto"},
          },
          esempio={"gravita": "medium"}, esegui=_risultati_elenco, lettura=True, campi=CAMPI_RISULTATI,
          note="nome = strumento/regola percorso:riga. Per tutti i campi: risultati.leggi; per le domande: tcv py")
definisci("risultati.leggi", sommario="un risultato con codice attorno, note e percorso dei dati",
          parametri={"risultato": _ref("risultato", "id, nome (strumento/regola percorso:riga) o inizio dell'id")},
          esempio={"risultato": "9e6e6d85"}, esegui=_risultati_leggi, lettura=True)
definisci("risultati.esporta", sommario="riscrive il report dell'ultima scansione in altri formati",
          parametri={"formati": {"tipo": "string", "aiuto": "separati da virgola: html, md, sarif, review, json, "
                                                            "dashboard (default: html,md)"}},
          esempio={"formati": "md,sarif"}, esegui=_risultati_esporta,
          note=f"scrive in {REPORT_DIR}/; non rifà la scansione")
definisci("scansioni.esegui", sommario="analizza il progetto e salva report, risultati e storico",
          parametri={
              "strumenti": {"tipo": "string", "aiuto": "solo questi, separati da virgola (default: tutti)"},
              "salta": {"tipo": "string", "aiuto": "strumenti da saltare, separati da virgola"},
              "formati": {"tipo": "string", "aiuto": "oltre a json: html, md, sarif, review, sbom, dashboard "
                                                     "(default: html)"},
              "confronta": {"tipo": "boolean", "aiuto": "confronta con il report precedente: segna nuovi e risolti"},
              "non_fidato": {"tipo": "boolean", "aiuto": "salta gli strumenti che eseguono codice del progetto"},
              "cache": {"tipo": "boolean", "aiuto": "riusa i risultati se nessun file e' cambiato"},
              "storico": {"tipo": "boolean", "aiuto": "registra in .tcv-history.jsonl (default: true)"},
              "cambiati": {"tipo": "string", "aiuto": "solo i file cambiati rispetto a questo riferimento Git "
                                                      "(HEAD = modifiche non committate, origin/main = il ramo)"},
              "in_stage": {"tipo": "boolean", "aiuto": "solo i file nell'area di stage (il prossimo commit)"},
          },
          esempio={"strumenti": "supplychain,secrets", "confronta": True}, esegui=_scansioni_esegui,
          note="Lancia gli strumenti installati: può durare minuti. Con --dry-run analizza e non scrive niente. "
               "Nello stesso script $last è la scansione nuova. Con cambiati o in_stage la scansione è "
               "parziale: i risultati sostituiscono quelli salvati e non entra nello storico.")
definisci("scansioni.verifica", sommario="analizza confrontando con la volta prima e dice cosa guardare e cosa manca",
          parametri={
              "claude": {"tipo": "boolean", "aiuto": "fa giudicare a Claude i risultati da rivedere (costa)"},
              "limite_claude": {"tipo": "integer", "aiuto": "con claude: risultati al massimo (default 30)"},
              "non_fidato": {"tipo": "boolean", "aiuto": "salta gli strumenti che eseguono codice del progetto"},
          },
          esempio={}, esegui=_scansioni_verifica,
          note="Come scansioni.esegui con confronta=true e i formati html, md e review, piu' gli strumenti utili "
               "che mancano (si scaricano con strumenti.scarica) e i 10 risultati piu' urgenti in dati.da_guardare.")
definisci("scansioni.elenco", sommario="le scansioni registrate, dalla piu' vecchia",
          parametri={}, esempio={}, esegui=_scansioni_elenco, lettura=True, campi=CAMPI_SCANSIONI,
          note="nome = data della scansione (UTC)")
definisci("scansioni.leggi", sommario="una scansione registrata: punteggi e conteggi",
          parametri={"scansione": _ref("scansione", "id, data (nome) o inizio dell'id")},
          esempio={"scansione": "2026-12-21T09:00:00+00:00"}, esegui=_scansioni_leggi, lettura=True)
definisci("scansioni.grafico", sommario="crea il grafico dell'andamento delle scansioni",
          parametri={}, esempio={}, esegui=_scansioni_grafico, note=f"scrive {REPORT_DIR}/dashboard.html")
definisci("verdetti.elenco", sommario="i verdetti della revisione salvati nel progetto",
          parametri={"verdetto": {"tipo": "string", "valori": ["false_positive", "confirmed", "uncertain"]}},
          esempio={}, esegui=_verdetti_elenco, lettura=True, campi=CAMPI_VERDETTI,
          note="l'id di un verdetto e' l'id del risultato giudicato")
definisci("verdetti.leggi", sommario="un verdetto con motivo e correzione",
          parametri={"verdetto": _ref("verdetto", "id (quello del risultato), nome o inizio dell'id")},
          esempio={"verdetto": "9e6e6d85"}, esegui=_verdetti_leggi, lettura=True)
definisci("verdetti.aggiungi", sommario="decide se un risultato e' un problema reale; vale finche' il codice non cambia",
          parametri={
              "risultato": _ref("risultato", "il risultato da giudicare"),
              "verdetto": {"tipo": "string", "obbligatorio": True,
                           "valori": ["false_positive", "confirmed", "uncertain"]},
              "motivo": {"tipo": "string", "obbligatorio": True, "aiuto": "perché (obbligatorio)"},
              "gravita": {"tipo": "string", "valori": _SEV, "aiuto": "gravità corretta, se diversa"},
              "correzione": {"tipo": "string", "aiuto": "correzione proposta"},
              "revisore": {"tipo": "string", "aiuto": "chi ha deciso"},
          },
          esempio={"risultato": "9e6e6d85", "verdetto": "false_positive",
                   "motivo": "la colonna viene da un elenco fisso"},
          esegui=_verdetti_aggiungi,
          note="Un verdetto già presente per lo stesso risultato viene sostituito. Si vede nel report dalla "
               "scansione successiva.")
definisci("verdetti.importa", sommario="salva i verdetti di un file JSON (formato di review.md)",
          parametri={"file": {"tipo": "string", "obbligatorio": True,
                              "aiuto": "percorso del file, relativo alla cartella da cui si lancia"}},
          esempio={"file": "verdetti.json"}, esegui=_verdetti_importa,
          note='Formato: {"reviews": [{"fingerprint", "verdict", "reason", "severity"?, "fix"?}]}')
definisci("verdetti.automatici", sommario="chiede a Claude un verdetto per i risultati ancora da rivedere",
          parametri={
              "limite": {"tipo": "integer", "aiuto": "risultati al massimo, dai piu' urgenti (default 30, 0 = tutti)"},
              "gravita": {"tipo": "string", "valori": _SEV, "aiuto": "gravita' minima (default low)"},
              "strumento": {"tipo": "string", "aiuto": "solo i risultati di questo strumento"},
              "percorso": {"tipo": "string", "aiuto": "solo i file che cominciano cosi', es. src/"},
              "modello": {"tipo": "string", "aiuto": "default claude-opus-5-5"},
              "sforzo": {"tipo": "string", "valori": ["low", "medium", "high", "xhigh", "max"],
                         "aiuto": "quanto ragiona il modello (default high)"},
              "paralleli": {"tipo": "integer", "aiuto": "richieste contemporanee (default 4)"},
              "stima": {"tipo": "boolean", "aiuto": "dice cosa manderebbe e quanto costerebbe, senza inviare niente"},
          },
          esempio={"limite": 10, "stima": True}, esegui=_verdetti_automatici,
          note="Manda a Anthropic il codice dei file con risultati da rivedere (righe con segreti oscurate, "
               "risultati sui segreti esclusi) e costa: provare prima con stima=true. Serve il pacchetto "
               "anthropic (pip install \"the-code-verifier[ai]\") e ANTHROPIC_API_KEY. --dry-run chiama comunque "
               "l'API ma non salva i verdetti.")
definisci("verdetti.elimina", sommario="toglie un verdetto: il risultato torna da rivedere",
          parametri={"verdetto": _ref("verdetto", "il verdetto da togliere")},
          esempio={"verdetto": "9e6e6d85"}, esegui=_verdetti_elimina, irreversibile=True)
definisci("strumenti.elenco", sommario="gli strumenti di analisi e se sono installati",
          parametri={"stato": {"tipo": "string", "valori": ["ok", "missing", "skipped"]}},
          esempio={"stato": "missing"}, esegui=_strumenti_elenco, lettura=True, campi=CAMPI_STRUMENTI)
definisci("strumenti.leggi", sommario="uno strumento: stato, programma, come installarlo",
          parametri={"strumento": _ref("strumento", "nome, es. bandit")},
          esempio={"strumento": "supplychain"}, esegui=_strumenti_leggi, lettura=True)
definisci("strumenti.scarica", sommario="scarica da GitHub gli strumenti ufficiali e li installa nella cartella di TCV",
          parametri={"strumenti": {"tipo": "string", "obbligatorio": True,
                                   "aiuto": "nomi separati da virgola, es. gitleaks,trivy"}},
          esempio={"strumenti": "gitleaks"}, esegui=_strumenti_scarica,
          note="Scarica programmi che poi THE CODE VERIFIER esegue: chiedere prima alla persona. Solo dai "
               "repository ufficiali, con l'impronta SHA-256 di GitHub controllata; senza permessi di "
               "amministratore. Con --dry-run scarica e controlla ma non installa.")
definisci("ci.leggi", sommario="se il progetto ha il controllo di TCV nella CI di GitHub, e di che versione",
          parametri={}, esempio={}, esegui=_ci_leggi, lettura=True)
definisci("ci.installa", sommario="mette TCV nella CI di GitHub del progetto (.github/workflows/tcv.yml)",
          parametri={"fail_on": {"tipo": "string", "valori": ["critical", "high", "medium", "low"],
                                 "aiuto": "gravita' di sicurezza che fa fallire il job (default: mai)"}},
          esempio={}, esegui=_ci_installa,
          note="A ogni push e pull request controlla i file cambiati, ogni lunedi' tutto il progetto. L'azione e' "
               "bloccata allo SHA della versione di TCV (serve git con accesso al repository di TCV, che e' "
               "privato: funziona solo nei repository privati dello stesso proprietario). Il file poi va messo "
               "nel repository con un commit. Sostituisce solo un tcv.yml scritto da TCV.")
definisci("correzioni.elenco", sommario="le correzioni automatiche possibili: azioni GitHub, requisiti, immagini Docker, "
                                         "dipendenze vulnerabili",
          parametri={"regole": {"tipo": "string", "aiuto": "solo queste, separate da virgola: "
                                                          + ", ".join(REGOLE_CORREGGIBILI)}},
          esempio={}, esegui=_correzioni_elenco, lettura=True, campi=CAMPI_CORREZIONI,
          note="Interroga GitHub (git ls-remote) e Docker Hub: serve la rete. Le righe che non si possono "
               "correggere sono elencate dopo la lista come «non corretto».")
definisci("correzioni.applica", sommario="applica le correzioni automatiche ai file del progetto",
          parametri={"correzioni": {"tipo": "string", "aiuto": "tutte (default) o gli id di correzioni.elenco, "
                                                               "separati da virgola"},
                     "regole": {"tipo": "string", "aiuto": "solo queste regole"}},
          esempio={"correzioni": "tutte"}, esegui=_correzioni_applica,
          note="Modifica i file del progetto (azioni bloccate a uno SHA, versioni fissate, digest delle immagini, "
               "overrides delle dipendenze vulnerabili): provare prima con --dry-run o correzioni.elenco. Una riga "
               "cambiata nel frattempo viene saltata. I comandi che aggiornano i lockfile (pnpm, npm, cargo) non "
               "si lanciano da qui: sono in dati.comandi e nel testo («da lanciare»); tcv fix --yes li lancia.")
definisci("progetti.elenco", sommario="i progetti seguiti da TCV, dal piu' a rischio, con l'ultima verifica",
          parametri={}, esempio={}, esegui=_progetti_elenco, lettura=True, campi=CAMPI_PROGETTI,
          note="L'elenco e' di TCV, non del progetto in --data: e' lo stesso da qualunque cartella. "
               "gravi = problemi di sicurezza critical o high attivi.")
definisci("progetti.leggi", sommario="un progetto: dove sta e i numeri della sua ultima verifica",
          parametri={"progetto": _ref("progetto", "id, nome o inizio dell'id")},
          esempio={"progetto": "THE-QUANT"}, esegui=_progetti_leggi, lettura=True)
definisci("progetti.aggiungi", sommario="aggiunge un progetto: una cartella o un repository GitHub",
          parametri={"sorgente": {"tipo": "string", "obbligatorio": True,
                                  "aiuto": "percorso di una cartella oppure github:proprietario/nome"},
                     "nome": {"tipo": "string", "aiuto": "nome da mostrare (default: quello della cartella)"},
                     "non_fidato": {"tipo": "boolean", "aiuto": "verificato senza eseguire il suo codice"}},
          esempio={"sorgente": "github:Z0CC0/THE-QUANT"}, esegui=_progetti_aggiungi,
          note="Un repository GitHub viene clonato nella cartella di TCV alla prima verifica, con il git del "
               "computer e le sue credenziali.")
definisci("progetti.togli", sommario="toglie un progetto dall'elenco (i suoi file e i report restano)",
          parametri={"progetto": _ref("progetto", "il progetto da togliere")},
          esempio={"progetto": "THE-QUANT"}, esegui=_progetti_togli)
definisci("progetti.verifica", sommario="verifica tutti i progetti (o uno) e aggiorna il cruscotto",
          parametri={"progetto": {"tipo": "progetto", "aiuto": "solo questo (default: tutti)"}},
          esempio={}, esegui=_progetti_verifica,
          note="Per ogni progetto: aggiorna il clone se e' su GitHub, analizza confrontando con la volta prima, "
               "scrive il suo tcv-report/ e lo storico, poi il cruscotto. Lancia gli strumenti: puo' durare "
               "minuti per progetto. Il cruscotto: dati.cruscotto.")
definisci("progetti.cruscotto", sommario="riscrive il cruscotto HTML dei progetti dai report che ci sono, senza analizzare",
          parametri={}, esempio={}, esegui=_progetti_cruscotto)
definisci("impostazioni.leggi", sommario="le impostazioni del progetto (.tcv.toml) e lo stato dell'hook Git",
          parametri={}, esempio={}, esegui=_impostazioni_leggi, lettura=True)
definisci("impostazioni.crea", sommario="crea .tcv.toml con tutti i valori predefiniti commentati",
          parametri={"sovrascrivi": {"tipo": "boolean", "aiuto": "sostituisce un .tcv.toml esistente"}},
          esempio={"sovrascrivi": True}, esegui=_impostazioni_crea)
definisci("impostazioni.cambia", sommario="cambia una o piu' impostazioni di .tcv.toml (i commenti restano)",
          parametri={nome: spec for nome, (_s, _k, spec) in IMPOSTAZIONI.items()},
          esempio={"soglia": "high", "escludi": ["vendor/"]}, esegui=_impostazioni_cambia,
          note="Crea .tcv.toml se manca e i valori sono diversi da quelli predefiniti.")
definisci("impostazioni.installa_hook", sommario="hook Git che blocca i commit con nuovi problemi di sicurezza",
          parametri={"soglia": {"tipo": "string", "valori": _SEV, "aiuto": "default: high"},
                     "forza": {"tipo": "boolean", "aiuto": "sostituisce un hook pre-commit di altri"}},
          esempio={"soglia": "high"}, esegui=_hook_installa,
          note="Scrive .git/hooks/pre-commit. Saltarlo una volta: git commit --no-verify")
definisci("impostazioni.rimuovi_hook", sommario="toglie l'hook Git di THE CODE VERIFIER",
          parametri={}, esempio={}, esegui=_hook_rimuovi)
definisci("soppressioni.elenco", sommario="le soppressioni [[suppress]] di .tcv.toml, con la posizione",
          parametri={}, esempio={}, esegui=_soppressioni_elenco, lettura=True, campi=CAMPI_SOPPRESSIONI)
definisci("soppressioni.aggiungi", sommario="nasconde una regola (in un percorso) con il motivo, che resta nel report",
          parametri={
              "regola": {"tipo": "string", "obbligatorio": True, "aiuto": "id della regola, es. B608"},
              "motivo": {"tipo": "string", "obbligatorio": True, "aiuto": "perché non è un problema"},
              "percorso": {"tipo": "string", "aiuto": "glob relativo al progetto, es. src/db.py"},
              "strumento": {"tipo": "string", "aiuto": "solo per questo strumento"},
          },
          esempio={"regola": "B608", "percorso": "src/db.py", "motivo": "colonne da un elenco fisso"},
          esegui=_soppressioni_aggiungi)
definisci("soppressioni.elimina", sommario="toglie una soppressione da .tcv.toml",
          parametri={"posizione": {"tipo": "integer", "obbligatorio": True, "aiuto": "da soppressioni.elenco"}},
          esempio={"posizione": 0}, esegui=_soppressioni_elimina, irreversibile=True)


# ----------------------------------------------------------------- stato
def riassunto(ctx: Contesto) -> dict:
    imp = ctx.stato["impostazioni"]
    return {
        "programma": PROGRAMMA,
        "versione": __version__,
        "aree": {a: len(ctx.lista(a)) for a in AREE},
        "impostazioni": {k: imp[k] for k in STATO_IMPOSTAZIONI},
        "saltati": list(ctx.saltati),
        "motore": None,
        "ultimo_evento": _ultimo_evento((_leggi(ctx.dati / EVENTI) or "").splitlines()),
    }


def righe_stato(ctx: Contesto) -> list[str]:
    r = riassunto(ctx)
    righe = [f"{r['programma']} {r['versione'] or '-'}"]
    righe += [f"{a}: {n}" for a, n in r["aree"].items()]
    righe.append("impostazioni: " + " ".join(f"{k}={valore_testo(v)}" for k, v in r["impostazioni"].items()))
    if r["saltati"]:
        righe.append(f"saltati, scritti da una versione più nuova: {', '.join(r['saltati'])}")
    righe.append(f"ultimo evento: {r['ultimo_evento']}")
    return righe
