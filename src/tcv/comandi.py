"""Il registro dei comandi di THE CODE VERIFIER (sistema dei comandi, vedi AGENTS.md).

Il registro non conosce la riga di comando: `comandi_cli.py` lo usa per i
sette verbi, e i sottocomandi classici (`tcv init`, `tcv hook`, `tcv review
apply`) chiamano gli stessi comandi.

La cartella dei dati e' quella del progetto analizzato. Lo stato sta nei file
che THE CODE VERIFIER usa gia':
- `tcv-report/report.json`  -> area `risultati`
- `.tcv-reviews.json`       -> area `verdetti`
- `.tcv-history.jsonl`      -> area `scansioni`
- `.tcv.toml`               -> `impostazioni` (e le sotto-cose `soppressioni`)
- gli strumenti installati  -> area `strumenti` (sola lettura)
- `tcv-report/eventi.jsonl` -> il registro degli eventi

I comandi lavorano sullo stato in memoria e segnano cosa scrivere; solo
`commit` tocca il disco.
"""

from __future__ import annotations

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
EVENTI = f"{REPORT_DIR}/eventi.jsonl"
MAX_EVENTI = 1000
LIMITE = 20

TIPI_BASE = ("string", "integer", "number", "boolean", "object", "list")
RIFERIMENTI = {"risultato": "risultati", "verdetto": "verdetti", "scansione": "scansioni",
               "strumento": "strumenti"}
AREE = ("risultati", "verdetti", "scansioni", "strumenti")
NON_COMANDI = ("installare gli strumenti (tcv setup: usa winget, brew o pip e chiede conferma per ognuno)",
               "guardare il report nel browser (tcv-report/report.html)")


class ErroreComando(Exception):
    """Errore di chi chiama (parametro sbagliato, riferimento non trovato...)."""

    def __init__(self, messaggio: str, parametro: str | None = None):
        super().__init__(messaggio)
        self.parametro = parametro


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

    def descrizione(self) -> dict:
        return {"id": self.id, "sommario": self.sommario, "parametri": self.parametri,
                "esempio": self.esempio, "lettura": self.lettura,
                "irreversibile": self.irreversibile, "note": self.note}


REGISTRO: dict[str, Comando] = {}


def definisci(id: str, *, sommario: str, parametri: dict, esempio: dict, esegui: Callable,
              lettura: bool = False, irreversibile: bool = False, note: str = "") -> None:
    REGISTRO[id] = Comando(id, sommario, parametri, esempio, esegui, lettura, irreversibile, note)


# ------------------------------------------------------------------ contesto
@dataclass
class Contesto:
    dati: Path
    stato: dict
    originali: dict[str, str | None] = field(default_factory=dict)  # file di stato come letti
    file_nuovi: list[tuple[str, Callable]] = field(default_factory=list)  # (descrizione, scrivi(ctx))
    cancella: list[tuple[str, str]] = field(default_factory=list)          # (tipo, percorso)
    eventi: list[dict] = field(default_factory=list)
    ultimo: str | None = None
    saltati: list[str] = field(default_factory=list)  # file scritti da una versione piu' nuova
    report: dict | None = None                          # report.json come letto
    _strumenti: list | None = None

    def lista(self, area: str) -> list[dict]:
        if area == "strumenti":
            if self._strumenti is None:
                from tcv.cli import tool_rows
                self._strumenti = [{"id": r["name"], "nome": r["name"], **r} for r in tool_rows()]
            return self._strumenti
        return self.stato[area]

    def radice(self) -> dict:
        return {**{a: self.lista(a) for a in AREE}, "impostazioni": self.stato["impostazioni"]}


def _leggi(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8-sig")
    except OSError:
        return None


def carica(dati: Path) -> Contesto:
    """Legge lo stato dalla cartella dei dati (il progetto)."""
    dati = Path(dati).resolve()
    if not dati.is_dir():
        raise ErroreComando(f"{PROGRAMMA}: cartella dei dati non trovata: {dati}")
    ctx = Contesto(dati, {})
    for rel in (".tcv-reviews.json", ".tcv.toml", ".tcv-history.jsonl", f"{REPORT_DIR}/report.json"):
        ctx.originali[rel] = _leggi(dati / rel)
    ctx.stato["risultati"] = _carica_risultati(ctx)
    ctx.stato["verdetti"] = _carica_verdetti(ctx)
    ctx.stato["scansioni"] = _carica_scansioni(ctx)
    ctx.stato["toml"] = ctx.originali[".tcv.toml"] or ""
    ctx.stato["impostazioni"] = _impostazioni(ctx, ctx.stato["toml"])
    return ctx


def _etichetta(f: dict) -> str:
    loc = f"{f.get('path') or '-'}" + (f":{f['line']}" if f.get("line") else "")
    return f"{f.get('tool')}/{f.get('rule_id')} {loc}"


def _carica_risultati(ctx: Contesto) -> list[dict]:
    text = ctx.originali[f"{REPORT_DIR}/report.json"]
    if not text:
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    if int(data.get("schema", 1)) > SCHEMA_REPORT:
        ctx.saltati.append(f"{REPORT_DIR}/report.json")
        return []
    ctx.report = data
    out = []
    for f in data.get("findings", []):
        if f.get("fingerprint"):
            out.append({"id": f["fingerprint"], "nome": _etichetta(f), **f})
    return out


def _carica_verdetti(ctx: Contesto) -> list[dict]:
    text = ctx.originali[".tcv-reviews.json"]
    if not text:
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ErroreComando(f"{PROGRAMMA}: .tcv-reviews.json non valido: {exc}") from None
    if int(data.get("schema", 1)) > SCHEMA_VERDETTI:
        ctx.saltati.append(".tcv-reviews.json")
        return []
    out = []
    for r in data.get("reviews", []):
        if r.get("fingerprint"):
            out.append({"id": r["fingerprint"], "nome": r.get("label") or r["fingerprint"], **r})
    return out


def _id_scansione(entry: dict) -> str:
    return hashlib.sha1(json.dumps([entry.get("date"), entry.get("commit")]).encode(),
                        usedforsecurity=False).hexdigest()[:12]


def _carica_scansioni(ctx: Contesto) -> list[dict]:
    text = ctx.originali[".tcv-history.jsonl"]
    out = []
    for line in (text or "").splitlines():
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(e, dict):
            out.append({"id": _id_scansione(e), "nome": e.get("date", "?"), **e})
    return sorted(out, key=lambda e: e.get("date", ""))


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


def _impostazioni(ctx: Contesto, toml_text: str) -> dict:
    from tcv.config import _from_dict
    from tcv.hooks import MARKER
    from tcv.toml_edit import parse

    try:
        data = parse(toml_text) if toml_text else {}
        cfg = _from_dict(data)
    except (ValueError, Exception) as exc:  # tomllib.TOMLDecodeError is a ValueError
        raise ErroreComando(f"{PROGRAMMA}: .tcv.toml non valido: {exc}") from None
    eff = cfg.effective()
    valori = {}
    for nome, (sez, chiave, _spec) in IMPOSTAZIONI.items():
        v = eff[sez][chiave] if sez in eff and chiave in eff[sez] else None
        valori[nome] = "none" if nome == "soglia" and v is None else v
    hook = ctx.dati / ".git" / "hooks" / "pre-commit"
    testo = _leggi(hook) or ""
    m = re.search(r"--fail-on (\w+)", testo)
    return {
        "file": bool(toml_text),
        **valori,
        "soppressioni": [{"id": i, "posizione": i, "regola": s.rule, "percorso": s.path, "strumento": s.tool,
                          "motivo": s.reason} for i, s in enumerate(cfg.suppressions)],
        "avvisi": cfg.warnings,
        "hook": {"git": (ctx.dati / ".git").is_dir(), "installato": MARKER in testo,
                 "soglia": m.group(1) if MARKER in testo and m else None,
                 "altro_hook": bool(testo) and MARKER not in testo},
    }


# ------------------------------------------------------------ parametri
def _json(v) -> str:
    return json.dumps(v, ensure_ascii=False)


def _va_bene(spec: dict) -> str:
    if spec.get("valori"):
        return ", ".join(spec["valori"])
    tipo = spec["tipo"]
    if tipo in RIFERIMENTI:
        return f"un {tipo} (id, nome, inizio dell'id o $last)"
    return {"string": "un testo", "integer": "un numero intero", "number": "un numero",
            "boolean": "true o false", "object": "un oggetto JSON", "list": "una lista JSON"}[tipo]


_BOOL = {"true": True, "false": False, "on": True, "off": False, "yes": True, "no": False,
         "si": True, "1": True, "0": False}


def converti(cid: str, nome: str, spec: dict, valore, da_terminale: bool):
    tipo = spec["tipo"]

    def errore():
        return ErroreComando(f"{cid}: {nome}: dato {_json(valore)}, va bene: {_va_bene(spec)}", nome)

    if da_terminale and tipo == "object" and isinstance(valore, dict):
        return valore  # costruito con nome.chiave=valore
    out: object
    if da_terminale:
        s = str(valore)
        if tipo == "string" or tipo in RIFERIMENTI:
            out = s
        elif tipo == "integer":
            if not re.fullmatch(r"[+-]?\d+", s):
                raise errore()
            out = int(s)
        elif tipo == "number":
            if not re.fullmatch(r"[+-]?(\d+(\.\d*)?|\.\d+)", s):
                raise errore()
            out = float(s)
        elif tipo == "boolean":
            if s.lower() not in _BOOL:
                raise errore()
            out = _BOOL[s.lower()]
        else:
            try:
                out = json.loads(s)
            except json.JSONDecodeError:
                raise errore() from None
            if (tipo == "object") != isinstance(out, dict) or (tipo == "list" and not isinstance(out, list)):
                raise errore()
    else:
        ok = {
            "string": isinstance(valore, str),
            "integer": isinstance(valore, int) and not isinstance(valore, bool),
            "number": isinstance(valore, (int, float)) and not isinstance(valore, bool),
            "boolean": isinstance(valore, bool),
            "object": isinstance(valore, dict),
            "list": isinstance(valore, list),
        }.get(tipo, isinstance(valore, str))
        if not ok:
            raise errore()
        out = float(valore) if tipo == "number" else valore
    if spec.get("valori"):
        for v in spec["valori"]:
            if str(out).lower() == v.lower():
                return v
        raise errore()
    return out


def controlla(cid: str, params: dict, da_terminale: bool | set = False) -> dict:
    """`da_terminale`: True (tutti), False (nessuno) o l'insieme dei nomi scritti come nome=valore."""
    cmd = REGISTRO.get(cid)
    if cmd is None:
        raise ErroreComando(f"{cid}: comando sconosciuto; vedi «commands»")
    for nome in params:
        if nome not in cmd.parametri:
            accettati = ", ".join(cmd.parametri) or "nessun parametro"
            raise ErroreComando(f"{cid}: {nome}: parametro sconosciuto; va bene: {accettati}", nome)
    for nome, spec in cmd.parametri.items():
        if spec.get("obbligatorio") and nome not in params:
            raise ErroreComando(f"{cid}: {nome}: dato niente, va bene: {_va_bene(spec)}", nome)
    term = (lambda n: n in da_terminale) if isinstance(da_terminale, set) else (lambda n: bool(da_terminale))
    return {nome: converti(cid, nome, cmd.parametri[nome], v, term(nome)) for nome, v in params.items()}


def risolvi(ctx: Contesto, cid: str, nome: str, tipo: str, valore: str) -> dict:
    """Riferimento: $last, id intero, nome, inizio dell'id (almeno 4 caratteri)."""
    cose = ctx.lista(RIFERIMENTI[tipo])
    v = str(valore)
    if v == "$last":
        trovate = [c for c in cose if ctx.ultimo is not None and c["id"] == ctx.ultimo]
    else:
        trovate = [c for c in cose if c["id"] == v]
        if not trovate:
            trovate = [c for c in cose if str(c.get("nome", "")).lower() == v.lower()]
        if not trovate and len(v) >= 4:
            trovate = [c for c in cose if c["id"].startswith(v)]
    if len(trovate) == 1:
        return trovate[0]
    if len(trovate) > 1:
        elenco = ", ".join(f'{c["id"][:8]} "{c.get("nome", "")}"' for c in trovate[:20])
        raise ErroreComando(f"{cid}: {nome}: dato {_json(valore)}, corrisponde a {len(trovate)}: {elenco}; usa l'id",
                            nome)
    elenco = ", ".join(f'{c["id"][:8]} "{c.get("nome", "")}"' for c in cose[:20]) or "nessuna"
    raise ErroreComando(f"{cid}: {nome}: dato {_json(valore)}, va bene: una di queste: {elenco}", nome)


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


def _testo_verdetti(ctx: Contesto) -> str | None:
    if not ctx.stato["verdetti"] and ctx.originali[".tcv-reviews.json"] is None:
        return None
    reviews = [{k: v for k, v in r.items() if k not in ("id", "nome")}
               for r in sorted(ctx.stato["verdetti"], key=lambda r: r["id"])]
    return json.dumps({"schema": SCHEMA_VERDETTI, "version": 1, "reviews": reviews},
                      indent=2, ensure_ascii=False) + "\n"


def _testo_storico(ctx: Contesto) -> str | None:
    if not ctx.stato["scansioni"] and ctx.originali[".tcv-history.jsonl"] is None:
        return None
    return "".join(json.dumps({k: v for k, v in e.items() if k not in ("id", "nome")}, ensure_ascii=False) + "\n"
                   for e in ctx.stato["scansioni"])


def _stato_su_disco(ctx: Contesto) -> dict[str, str | None]:
    return {
        ".tcv-reviews.json": _testo_verdetti(ctx),
        ".tcv.toml": ctx.stato["toml"] or None,
        ".tcv-history.jsonl": _testo_storico(ctx),
    }


def commit(ctx: Contesto) -> list[str]:
    """Scrive su disco, in quest'ordine: file nuovi, stato (solo se cambia),
    cancellazioni, eventi. Restituisce i file scritti."""
    scritti: list[str] = []
    # 1. file nuovi (report, grafico, hook): calcolati adesso, dallo stato finale
    for _descr, scrivi in ctx.file_nuovi:
        out = scrivi(ctx)
        scritti += [str(p) for p in (out or [])]
    # 2. lo stato, solo i file il cui contenuto cambia
    for rel, testo in _stato_su_disco(ctx).items():
        if testo is None or testo == ctx.originali.get(rel):
            continue
        if rel == ".tcv-reviews.json" and ".tcv-reviews.json" in ctx.saltati:
            continue  # mai toccare un file di una versione piu' nuova
        _scrivi(ctx.dati / rel, testo)
        ctx.originali[rel] = testo
        scritti.append(str(ctx.dati / rel))
    # 3. le cancellazioni, se lo stato finale non usa piu' la cosa
    for tipo, rel in ctx.cancella:
        if tipo == "hook" and not ctx.stato["impostazioni"]["hook"]["installato"]:
            from tcv.hooks import MARKER
            path = ctx.dati / rel
            if MARKER in (_leggi(path) or ""):
                path.unlink()
                scritti.append(str(path))
    # 4. gli eventi
    if ctx.eventi:
        path = ctx.dati / EVENTI
        righe = (_leggi(path) or "").splitlines()
        n = _ultimo_evento(righe)
        quando = datetime.now(timezone.utc).isoformat(timespec="seconds")
        for e in ctx.eventi:
            n += 1
            righe.append(json.dumps({"n": n, "quando": quando, **e}, ensure_ascii=False))
        _scrivi(path, "\n".join(righe[-MAX_EVENTI:]) + "\n")
    ctx.file_nuovi, ctx.cancella, ctx.eventi = [], [], []
    return scritti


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
            out.append(json.loads(riga))
        except json.JSONDecodeError:
            continue
    return out


# ------------------------------------------------------------- comandi
_SEV = ["critical", "high", "medium", "low", "info"]
_RANK = {s: 4 - i for i, s in enumerate(_SEV)}


def _riga_risultato(f: dict) -> str:
    stato = "" if f.get("status") == "active" else " soppresso"
    nuovo = " nuovo" if f.get("baseline") == "new" else ""
    msg = " ".join(str(f.get("message", "")).split())
    return f"{f['id'][:8]}  [{f.get('severity')}{nuovo}{stato}] {f['nome']}  {msg[:100]}"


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
    return {"testo": [_riga_risultato(f) for f in cose], "dati": cose}


def _risultati_leggi(ctx, p):
    f = p["risultato"]
    righe = [f"{f['id']}  {f['nome']}", f"gravita': {f.get('severity')}  categoria: {f.get('category')}  "
             f"stato: {f.get('status')}", f"descrizione: {f.get('message')}"]
    righe += [f"nota: {n}" for n in f.get("notes") or []]
    if f.get("trace"):
        righe.append("percorso dei dati:")
        righe += [f"  {i}. {pp}:{ln} {t}" for i, (pp, ln, t) in enumerate(f["trace"], 1)]
    for n, t in f.get("snippet") or []:
        righe.append(f"{'>' if n == f.get('line') else ' '}{n:>5}  {t}")
    return {"testo": "\n".join(righe), "dati": f, "ids": [f["id"]]}


def _risultati_esporta(ctx, p):
    if ctx.report is None:
        raise ErroreComando("risultati.esporta: nessun report: eseguire prima «scansioni.esegui»")
    from tcv.cli import FORMATS, _formats
    try:
        formati = _formats(p.get("formati"), ["html", "md"])
    except ValueError:
        raise ErroreComando(f"risultati.esporta: formati: dato {_json(p.get('formati'))}, va bene: "
                            f"{', '.join(f for f in FORMATS if f != 'sbom')}", "formati") from None
    if "sbom" in formati:
        raise ErroreComando(f"risultati.esporta: formati: dato {_json(p.get('formati'))}, va bene: "
                            "json, html, sarif, md, review, dashboard (sbom richiede una scansione)", "formati")

    def scrivi(c):
        from tcv.cli import write_outputs
        from tcv.engine import ScanResult
        return write_outputs(ScanResult.from_report(c.report), c.dati / REPORT_DIR, formati)

    ctx.file_nuovi.append(("report", scrivi))
    return {"testo": f"esportati risultati {', '.join(formati)} in {REPORT_DIR}/"}


def _scansioni_esegui(ctx, p):
    from tcv.engine import scan
    from tcv.history import entry_for

    try:
        formati = ["json"] + [f for f in (p.get("formati") or "html").split(",") if f.strip() and f != "json"]
        from tcv.cli import _formats
        formati = _formats(",".join(formati), ["json"])
    except ValueError as exc:
        raise ErroreComando(f"scansioni.esegui: formati: dato {_json(p.get('formati'))}, va bene: {exc}",
                            "formati") from None
    split = lambda v: [x.strip().lower() for x in v.split(",") if x.strip()] if v else None
    base = ctx.dati / REPORT_DIR / "report.json" if p.get("confronta") and ctx.report is not None else None
    try:
        result = scan(ctx.dati, only=split(p.get("strumenti")), skip=split(p.get("salta")),
                      baseline_path=base, untrusted=bool(p.get("non_fidato")), cache=p.get("cache"))
    except ValueError as exc:
        chi = "strumenti" if "strumento sconosciuto" in str(exc) else None
        valore = p.get("strumenti") if chi else None
        if chi:
            raise ErroreComando(f"scansioni.esegui: strumenti: dato {_json(valore)}, va bene: "
                                f"{str(exc).split('disponibili: ')[-1].rstrip(')')}", chi) from None
        raise ErroreComando(f"scansioni.esegui: {exc}") from None
    voce = entry_for(result, __version__)
    voce = {"id": _id_scansione(voce), "nome": voce["date"], **voce}
    if p.get("storico", True):
        ctx.stato["scansioni"].append(voce)
    data = result.to_dict()
    ctx.report = data
    ctx.stato["risultati"] = [{"id": f["fingerprint"], "nome": _etichetta(f), **f}
                              for f in data["findings"] if f.get("fingerprint")]

    def scrivi(c):
        from tcv.cli import write_outputs
        return write_outputs(result, c.dati / REPORT_DIR, formati)

    ctx.file_nuovi.append(("report", scrivi))
    ctx.ultimo = voce["id"]
    s = result.scores
    testo = (f'eseguita {voce["id"][:8]} "{voce["nome"]}" sicurezza {s.security}/100 difetti {s.quality}/100 '
             f"attivi {len(result.active)} soppressi {len(result.suppressed)}")
    if result.baseline:
        testo += f" nuovi {result.baseline.new} risolti {len(result.baseline.resolved)}"
    if result.coverage_gaps():
        testo += f" strumenti mancanti o falliti {len(result.coverage_gaps())}"
    return {"testo": testo, "ids": [voce["id"]], "dati": {k: data[k] for k in
                                                          ("scores", "summary", "coverage_gaps", "baseline")}}


def _scansioni_elenco(ctx, p):
    cose = list(reversed(ctx.lista("scansioni")))
    righe = [f"{e['id'][:8]}  {e['nome']}  sicurezza {e.get('security')}/100 difetti {e.get('quality')}/100 "
             f"attivi {e.get('active')}" for e in cose]
    return {"testo": righe, "dati": cose}


def _scansioni_leggi(ctx, p):
    e = p["scansione"]
    righe = [f"{e['id']}  {e['nome']}  versione {e.get('tcv_version')}  commit {e.get('commit') or '-'}",
             f"sicurezza {e.get('security')}/100  difetti {e.get('quality')}/100  attivi {e.get('active')}  "
             f"soppressi {e.get('suppressed')}  da rivedere {e.get('pending_review')}",
             "per gravita': " + " ".join(f"{k}={v}" for k, v in (e.get("by_severity") or {}).items()),
             "strumenti: " + ", ".join(e.get("tools_ok") or [])]
    return {"testo": "\n".join(righe), "dati": e, "ids": [e["id"]]}


def _scansioni_grafico(ctx, p):
    def scrivi(c):
        from tcv.history import render_dashboard
        path = c.dati / REPORT_DIR / "dashboard.html"
        entries = [{k: v for k, v in e.items() if k not in ("id", "nome")} for e in c.stato["scansioni"]]
        _scrivi(path, render_dashboard(c.dati.name, entries))
        return [path]

    ctx.file_nuovi.append(("grafico", scrivi))
    return {"testo": f"creato grafico {REPORT_DIR}/dashboard.html con {len(ctx.stato['scansioni'])} scansioni"}


def _verdetti_elenco(ctx, p):
    cose = ctx.lista("verdetti")
    if p.get("verdetto"):
        cose = [r for r in cose if r.get("verdict") == p["verdetto"]]
    righe = [f"{r['id'][:8]}  {r.get('verdict')}  {r['nome']}  {str(r.get('reason', ''))[:80]}" for r in cose]
    return {"testo": righe, "dati": cose}


def _verdetti_leggi(ctx, p):
    r = p["verdetto"]
    righe = [f"{r['id']}  {r['nome']}", f"verdetto: {r.get('verdict')}", f"motivo: {r.get('reason')}"]
    for chiave, etichetta in (("severity", "gravita'"), ("fix", "correzione"), ("reviewer", "revisore"),
                              ("date", "data")):
        if r.get(chiave):
            righe.append(f"{etichetta}: {r[chiave]}")
    return {"testo": "\n".join(righe), "dati": r, "ids": [r["id"]]}


def _controlla_verdetti(ctx, cid):
    if ".tcv-reviews.json" in ctx.saltati:
        raise ErroreComando(f"{cid}: .tcv-reviews.json: scritto da una versione più nuova; non si tocca")


def _salva_verdetto(ctx, v: dict, etichetta: str | None) -> bool:
    """Aggiunge o sostituisce. True se era nuovo."""
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    voce = {k: v.get(k) for k in ("fingerprint", "verdict", "reason", "severity", "fix", "reviewer")}
    voce["date"] = now
    if etichetta:
        voce["label"] = etichetta
    voce = {"id": voce["fingerprint"], "nome": etichetta or voce["fingerprint"], **voce}
    lista = ctx.stato["verdetti"]
    for i, r in enumerate(lista):
        if r["id"] == voce["id"]:
            if not etichetta and r.get("label"):
                voce["label"] = voce["nome"] = r["label"]
            lista[i] = voce
            return False
    lista.append(voce)
    return True


def _verdetti_aggiungi(ctx, p):
    _controlla_verdetti(ctx, "verdetti.aggiungi")
    f = p["risultato"]
    motivo = p["motivo"].strip()
    if not motivo:
        raise ErroreComando(f"verdetti.aggiungi: motivo: dato {_json(p['motivo'])}, va bene: un testo non vuoto",
                            "motivo")
    nuovo = _salva_verdetto(ctx, {"fingerprint": f["id"], "verdict": p["verdetto"], "reason": motivo,
                                  "severity": p.get("gravita"), "fix": p.get("correzione"),
                                  "reviewer": p.get("revisore")}, f["nome"])
    ctx.ultimo = f["id"]
    fatto = "aggiunto" if nuovo else "cambiato"
    return {"testo": f'{fatto} verdetto {f["id"][:8]} "{f["nome"]}" {p["verdetto"]}', "ids": [f["id"]]}


def _verdetti_importa(ctx, p):
    from tcv.review import validate_verdicts

    _controlla_verdetti(ctx, "verdetti.importa")
    path = Path(p["file"])
    if not path.is_absolute():
        path = Path.cwd() / path
    try:
        verdicts = validate_verdicts(json.loads(path.read_text(encoding="utf-8-sig")))
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        raise ErroreComando(f"verdetti.importa: file: dato {_json(p['file'])}, va bene: un file JSON di "
                            f"verdetti valido ({exc})", "file") from None
    nomi = {f["id"]: f["nome"] for f in ctx.lista("risultati")}
    nuovi = 0
    ids = []
    for v in verdicts:
        nuovi += _salva_verdetto(ctx, v, nomi.get(v["fingerprint"]))
        ids.append(v["fingerprint"])
    if ids:
        ctx.ultimo = ids[-1]
    return {"testo": f"importati {len(verdicts)} verdetti da {p['file']}: {nuovi} nuovi, "
                     f"{len(verdicts) - nuovi} cambiati", "ids": ids}


def _verdetti_elimina(ctx, p):
    _controlla_verdetti(ctx, "verdetti.elimina")
    r = p["verdetto"]
    ctx.stato["verdetti"] = [x for x in ctx.stato["verdetti"] if x["id"] != r["id"]]
    if ctx.ultimo == r["id"]:
        ctx.ultimo = None
    return {"testo": f'eliminato verdetto {r["id"][:8]} "{r["nome"]}"', "ids": [r["id"]]}


def _strumenti_elenco(ctx, p):
    cose = ctx.lista("strumenti")
    if p.get("stato"):
        cose = [t for t in cose if t["state"] == p["stato"]]
    righe = [f"{t['id']:<14} {t['state']:<8} {t['description']}" for t in cose]
    return {"testo": righe, "dati": cose}


def _strumenti_leggi(ctx, p):
    t = p["strumento"]
    righe = [f"{t['id']}: {t['description']}", f"stato: {t['state']}"]
    if t.get("executable"):
        righe.append(f"programma: {t['executable']}")
    if t.get("install"):
        righe.append(f"installa: {t['install']}")
    if t.get("note"):
        righe.append(f"nota: {t['note']}")
    if t.get("runs_project_code"):
        righe.append("esegue codice del progetto: saltato con non_fidato=true")
    if t.get("license"):
        righe.append(f"licenza: {t['license']}")
    return {"testo": "\n".join(righe), "dati": t, "ids": [t["id"]]}


def _impostazioni_leggi(ctx, p):
    imp = ctx.stato["impostazioni"]
    righe = [f"file .tcv.toml: {'si' if imp['file'] else 'no (valori predefiniti)'}"]
    righe += [f"{k} = {_json(imp[k])}" for k in IMPOSTAZIONI]
    righe.append(f"soppressioni: {len(imp['soppressioni'])}")
    h = imp["hook"]
    righe.append("hook: " + (f"installato, soglia {h['soglia']}" if h["installato"]
                             else "un altro hook pre-commit" if h["altro_hook"] else "non installato"))
    righe += [f"avviso: {a}" for a in imp["avvisi"]]
    return {"testo": "\n".join(righe), "dati": imp}


def _rileggi_toml(ctx, cid: str, testo: str) -> None:
    from tcv.toml_edit import parse
    try:
        parse(testo)
        ctx.stato["impostazioni"] = _impostazioni(ctx, testo)
    except ErroreComando as exc:
        raise ErroreComando(f"{cid}: {str(exc).split(': ', 1)[-1]}") from None
    except Exception as exc:
        raise ErroreComando(f"{cid}: .tcv.toml non valido dopo la modifica: {exc}") from None
    ctx.stato["toml"] = testo


def _impostazioni_crea(ctx, p):
    from tcv.config import TEMPLATE
    if ctx.stato["toml"] and not p.get("sovrascrivi"):
        raise ErroreComando("impostazioni.crea: sovrascrivi: dato niente, va bene: true (.tcv.toml esiste gia')",
                            "sovrascrivi")
    _rileggi_toml(ctx, "impostazioni.crea", TEMPLATE)
    return {"testo": "creato .tcv.toml con i valori predefiniti commentati"}


def _impostazioni_cambia(ctx, p):
    from tcv.config import TEMPLATE
    from tcv.toml_edit import set_value, unset_value
    from tcv.tools import all_tools

    if not p:
        return {"testo": "cambiate impostazioni: niente da cambiare"}
    testo = ctx.stato["toml"] or TEMPLATE
    nomi_strumenti = {t.name for t in all_tools()}
    for nome, valore in p.items():
        sez, chiave, spec = IMPOSTAZIONI[nome]
        if spec["tipo"] == "list" and not all(isinstance(v, str) for v in valore):
            raise ErroreComando(f"impostazioni.cambia: {nome}: dato {_json(valore)}, va bene: una lista di testi",
                                nome)
        if nome == "disattiva":
            sconosciuti = [v for v in valore if v.lower() not in nomi_strumenti]
            if sconosciuti:
                raise ErroreComando(f"impostazioni.cambia: disattiva: dato {_json(valore)}, va bene: "
                                    f"nomi di strumenti: {', '.join(sorted(nomi_strumenti))}", nome)
            valore = [v.lower() for v in valore]
        if nome == "timeout" and not 10 <= valore <= 86400:
            raise ErroreComando(f"impostazioni.cambia: timeout: dato {valore}, va bene: da 10 a 86400", nome)
        if nome == "soglia_complessita" and not 1 <= valore <= 1000:
            raise ErroreComando(f"impostazioni.cambia: soglia_complessita: dato {valore}, va bene: da 1 a 1000",
                                nome)
        testo = unset_value(testo, sez, chiave) if nome == "soglia" and valore == "none" \
            else set_value(testo, sez, chiave, valore)
    _rileggi_toml(ctx, "impostazioni.cambia", testo)
    dettagli = " ".join(f"{k}={_json(v) if not isinstance(v, str) else v}" for k, v in p.items())
    return {"testo": f"cambiate impostazioni {dettagli}"}


def _soppressioni_elenco(ctx, p):
    cose = ctx.stato["impostazioni"]["soppressioni"]
    righe = [f"{s['posizione']}  {s['regola']}" + (f" in {s['percorso']}" if s["percorso"] else "")
             + (f" ({s['strumento']})" if s["strumento"] else "") + f"  {s['motivo']}" for s in cose]
    return {"testo": righe, "dati": cose}


def _soppressioni_aggiungi(ctx, p):
    from tcv.config import TEMPLATE
    from tcv.toml_edit import append_table

    if not p["motivo"].strip():
        raise ErroreComando(f"soppressioni.aggiungi: motivo: dato {_json(p['motivo'])}, va bene: un testo non vuoto",
                            "motivo")
    if not p["regola"].strip():
        raise ErroreComando(f"soppressioni.aggiungi: regola: dato {_json(p['regola'])}, va bene: un id di regola, "
                            "es. B608", "regola")
    testo = append_table(ctx.stato["toml"] or TEMPLATE, "suppress",
                         {"rule": p["regola"].strip(), "path": p.get("percorso"), "tool": p.get("strumento"),
                          "reason": p["motivo"].strip()})
    _rileggi_toml(ctx, "soppressioni.aggiungi", testo)
    pos = len(ctx.stato["impostazioni"]["soppressioni"]) - 1
    dove = f" in {p['percorso']}" if p.get("percorso") else ""
    return {"testo": f"aggiunta soppressione {pos} {p['regola']}{dove}"}


def _soppressioni_elimina(ctx, p):
    from tcv.toml_edit import remove_table

    cose = ctx.stato["impostazioni"]["soppressioni"]
    pos = p["posizione"]
    if not 0 <= pos < len(cose):
        va = f"da 0 a {len(cose) - 1}" if cose else "nessuna soppressione presente"
        raise ErroreComando(f"soppressioni.elimina: posizione: dato {pos}, va bene: {va}", "posizione")
    regola = cose[pos]["regola"]
    _rileggi_toml(ctx, "soppressioni.elimina", remove_table(ctx.stato["toml"], "suppress", pos))
    return {"testo": f"eliminata soppressione {pos} {regola}"}


def _hook_installa(ctx, p):
    from tcv.hooks import FAST_TOOLS, hook_script

    h = ctx.stato["impostazioni"]["hook"]
    if not h["git"]:
        raise ErroreComando(f"impostazioni.installa_hook: {ctx.dati} non e' un repository Git")
    if h["altro_hook"] and not p.get("forza"):
        raise ErroreComando("impostazioni.installa_hook: forza: dato niente, va bene: true (esiste gia' un hook "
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

    ctx.file_nuovi.append(("hook", scrivi))
    return {"testo": f"installato hook pre-commit soglia={soglia}"}


def _hook_rimuovi(ctx, p):
    h = ctx.stato["impostazioni"]["hook"]
    if not h["installato"]:
        return {"testo": "rimosso hook pre-commit: niente da rimuovere"}
    h.update(installato=False, soglia=None)
    ctx.cancella.append(("hook", ".git/hooks/pre-commit"))
    return {"testo": "rimosso hook pre-commit"}


# ----------------------------------------------------------- definizioni
_REF = lambda tipo, aiuto: {"tipo": tipo, "obbligatorio": True, "aiuto": aiuto}
_CAMPI_RISULTATI = ("campi: id, nome, tool, rule_id, message, severity, category, path, line, cwe, status, "
                    "notes, also_reported_by, fixed_in, baseline, review, trace, snippet, fingerprint")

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
          esempio={"gravita": "medium"}, esegui=_risultati_elenco, lettura=True, note=_CAMPI_RISULTATI)
definisci("risultati.leggi", sommario="un risultato con codice attorno, note e percorso dei dati",
          parametri={"risultato": _REF("risultato", "id, nome (strumento/regola percorso:riga) o inizio dell'id")},
          esempio={"risultato": "9e6e6d85"}, esegui=_risultati_leggi, lettura=True, note=_CAMPI_RISULTATI)
definisci("risultati.esporta", sommario="riscrive il report dell'ultima scansione in altri formati",
          parametri={"formati": {"tipo": "string", "aiuto": "separati da virgola: html, md, sarif, review, json, "
                                                            "dashboard (default: html,md)"}},
          esempio={"formati": "md,sarif"}, esegui=_risultati_esporta,
          note=f"scrive in {REPORT_DIR}/; non rifa' la scansione")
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
          },
          esempio={"strumenti": "supplychain,secrets", "confronta": True}, esegui=_scansioni_esegui,
          note="Lancia gli strumenti installati: puo' durare minuti. Con --dry-run analizza e non scrive niente. "
               "$last diventa la scansione nuova.")
definisci("scansioni.elenco", sommario="le scansioni registrate, dalla piu' recente",
          parametri={}, esempio={}, esegui=_scansioni_elenco, lettura=True,
          note="campi: id, nome, date, tcv_version, commit, security, quality, active, suppressed, by_severity, "
               "security_by_severity, by_category, top_rules, tools_ok, coverage_gaps, pending_review, new, resolved")
definisci("scansioni.leggi", sommario="una scansione registrata: punteggi e conteggi",
          parametri={"scansione": _REF("scansione", "id, data (nome) o inizio dell'id")},
          esempio={"scansione": "2026-12-21T09:00:00+00:00"}, esegui=_scansioni_leggi, lettura=True)
definisci("scansioni.grafico", sommario="crea il grafico dell'andamento delle scansioni",
          parametri={}, esempio={}, esegui=_scansioni_grafico, note=f"scrive {REPORT_DIR}/dashboard.html")
definisci("verdetti.elenco", sommario="i verdetti della revisione salvati nel progetto",
          parametri={"verdetto": {"tipo": "string", "valori": ["false_positive", "confirmed", "uncertain"]}},
          esempio={}, esegui=_verdetti_elenco, lettura=True,
          note="campi: id, nome, fingerprint, verdict, reason, severity, fix, reviewer, date, label")
definisci("verdetti.leggi", sommario="un verdetto con motivo e correzione",
          parametri={"verdetto": _REF("verdetto", "id (impronta del risultato), nome o inizio dell'id")},
          esempio={"verdetto": "9e6e6d85"}, esegui=_verdetti_leggi, lettura=True)
definisci("verdetti.aggiungi", sommario="decide se un risultato e' un problema reale; vale finche' il codice non cambia",
          parametri={
              "risultato": _REF("risultato", "il risultato da giudicare"),
              "verdetto": {"tipo": "string", "obbligatorio": True,
                           "valori": ["false_positive", "confirmed", "uncertain"]},
              "motivo": {"tipo": "string", "obbligatorio": True, "aiuto": "perche' (obbligatorio)"},
              "gravita": {"tipo": "string", "valori": _SEV, "aiuto": "gravita' corretta, se diversa"},
              "correzione": {"tipo": "string", "aiuto": "correzione proposta"},
              "revisore": {"tipo": "string", "aiuto": "chi ha deciso"},
          },
          esempio={"risultato": "9e6e6d85", "verdetto": "false_positive",
                   "motivo": "la colonna viene da un elenco fisso"},
          esegui=_verdetti_aggiungi,
          note="Un verdetto gia' presente per lo stesso risultato viene sostituito. Si vede nel report dalla "
               "scansione successiva.")
definisci("verdetti.importa", sommario="salva i verdetti di un file JSON (formato di review.md)",
          parametri={"file": {"tipo": "string", "obbligatorio": True,
                              "aiuto": "percorso del file, relativo alla cartella da cui si lancia"}},
          esempio={"file": "verdetti.json"}, esegui=_verdetti_importa,
          note='Formato: {"reviews": [{"fingerprint", "verdict", "reason", "severity"?, "fix"?}]}')
definisci("verdetti.elimina", sommario="toglie un verdetto: il risultato torna da rivedere",
          parametri={"verdetto": _REF("verdetto", "il verdetto da togliere")},
          esempio={"verdetto": "9e6e6d85"}, esegui=_verdetti_elimina, irreversibile=True)
definisci("strumenti.elenco", sommario="gli strumenti di analisi e se sono installati",
          parametri={"stato": {"tipo": "string", "valori": ["ok", "missing", "skipped"]}},
          esempio={"stato": "missing"}, esegui=_strumenti_elenco, lettura=True,
          note="campi: id, nome, name, state, description, executable, install, note, runs_project_code, "
               "cacheable, builtin, license")
definisci("strumenti.leggi", sommario="uno strumento: stato, programma, come installarlo",
          parametri={"strumento": _REF("strumento", "nome, es. bandit")},
          esempio={"strumento": "supplychain"}, esegui=_strumenti_leggi, lettura=True)
definisci("impostazioni.leggi", sommario="le impostazioni del progetto (.tcv.toml) e lo stato dell'hook Git",
          parametri={}, esempio={}, esegui=_impostazioni_leggi, lettura=True)
definisci("impostazioni.crea", sommario="crea .tcv.toml con tutti i valori predefiniti commentati",
          parametri={"sovrascrivi": {"tipo": "boolean", "aiuto": "sostituisce un .tcv.toml esistente"}},
          esempio={"sovrascrivi": True}, esegui=_impostazioni_crea)
definisci("impostazioni.cambia", sommario="cambia una o piu' impostazioni di .tcv.toml (i commenti restano)",
          parametri={nome: spec for nome, (_s, _k, spec) in IMPOSTAZIONI.items()},
          esempio={"soglia": "high", "escludi": ["vendor/"]}, esegui=_impostazioni_cambia,
          note="Liste: escludi='[\"vendor/\"]' oppure --params-file. Crea .tcv.toml se manca.")
definisci("soppressioni.elenco", sommario="le soppressioni [[suppress]] di .tcv.toml, con la posizione",
          parametri={}, esempio={}, esegui=_soppressioni_elenco, lettura=True,
          note="campi: id, posizione, regola, percorso, strumento, motivo (id = posizione)")
definisci("soppressioni.aggiungi", sommario="nasconde una regola (in un percorso) con il motivo, che resta nel report",
          parametri={
              "regola": {"tipo": "string", "obbligatorio": True, "aiuto": "id della regola, es. B608"},
              "motivo": {"tipo": "string", "obbligatorio": True, "aiuto": "perche' non e' un problema"},
              "percorso": {"tipo": "string", "aiuto": "glob relativo al progetto, es. src/db.py"},
              "strumento": {"tipo": "string", "aiuto": "solo per questo strumento"},
          },
          esempio={"regola": "B608", "percorso": "src/db.py", "motivo": "colonne da un elenco fisso"},
          esegui=_soppressioni_aggiungi)
definisci("soppressioni.elimina", sommario="toglie una soppressione da .tcv.toml",
          parametri={"posizione": {"tipo": "integer", "obbligatorio": True, "aiuto": "da soppressioni.elenco"}},
          esempio={"posizione": 0}, esegui=_soppressioni_elimina, irreversibile=True)
definisci("impostazioni.installa_hook", sommario="hook Git che blocca i commit con nuovi problemi di sicurezza",
          parametri={"soglia": {"tipo": "string", "valori": _SEV, "aiuto": "default: high"},
                     "forza": {"tipo": "boolean", "aiuto": "sostituisce un hook pre-commit di altri"}},
          esempio={"soglia": "high"}, esegui=_hook_installa,
          note="Scrive .git/hooks/pre-commit. Saltarlo una volta: git commit --no-verify")
definisci("impostazioni.rimuovi_hook", sommario="toglie l'hook Git di THE CODE VERIFIER",
          parametri={}, esempio={}, esegui=_hook_rimuovi)


# ----------------------------------------------------------------- stato
def riassunto(ctx: Contesto) -> dict:
    imp = ctx.stato["impostazioni"]
    return {
        "programma": PROGRAMMA,
        "versione": __version__,
        "aree": {a: len(ctx.lista(a)) for a in AREE},
        "impostazioni": {k: imp[k] for k in STATO_IMPOSTAZIONI},
        "saltati": list(ctx.saltati),
        "ultimo_evento": _ultimo_evento((_leggi(ctx.dati / EVENTI) or "").splitlines()),
    }


def righe_stato(ctx: Contesto) -> list[str]:
    r = riassunto(ctx)
    righe = [f"{r['programma']} {r['versione']}"]
    righe += [f"{a}: {n}" for a, n in r["aree"].items()]
    righe.append("impostazioni: " + " ".join(
        f"{k}={v if isinstance(v, str) else _json(v)}" for k, v in r["impostazioni"].items()))
    if r["saltati"]:
        righe.append(f"saltati, scritti da una versione più nuova: {', '.join(r['saltati'])}")
    righe.append(f"ultimo evento: {r['ultimo_evento']}")
    return righe
