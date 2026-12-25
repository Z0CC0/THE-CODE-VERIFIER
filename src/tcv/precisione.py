"""Gruppo 7, precisione: quanto conta un risultato, oltre alla sua gravita'.

- esposizione: lo stesso difetto pesa di piu' in un file che risponde alla rete e meno in uno script di sviluppo;
- codice morto: un difetto in una funzione che nessuno chiama si segnala ma non conta;
- fiducia combinata: piu' strumenti, un percorso dei dati o una revisione la alzano; una regola rumorosa o una
  gravita' gia' ridotta la abbassano;
- verdetti condivisi: un falso positivo giudicato una volta rende «probabile falso positivo» lo stesso codice
  negli altri file e negli altri progetti.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import tempfile
from datetime import date
from pathlib import Path, PurePosixPath

from tcv.context import ProjectContext
from tcv.lingua import tr

from tcv.models import Category, Finding, Severity, Status

# ------------------------------------------------------------------ esposizione
_SERVER_PY = re.compile(
    r"\b(?:from|import)\s+(?:flask|fastapi|django|starlette|aiohttp|tornado|bottle|sanic|falcon|quart|litestar)\b"
    r"|\bhttp\.server\b|BaseHTTPRequestHandler|\bsocketserver\b|\bwebsockets\.serve\b|@\w+\.(?:route|get|post|put|"
    r"patch|delete|websocket)\s*\(|\bAPIRouter\s*\(|\brequest\.(?:args|form|json|data|files|values|query_params|"
    r"GET|POST)\b")
_SERVER_JS = re.compile(
    r"\bcreateServer\s*\(|\bexpress\s*\(|\bfastify\s*\(|\bnew\s+Koa\b|\bnew\s+Hono\b|\bWebSocketServer\b"
    r"|\b(?:app|router|server)\s*\.\s*(?:get|post|put|patch|delete|all|route)\s*\(\s*['\"`/]"
    r"|\bexport\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE)\b|\bNextRequest\b")
_CARTELLE_SVILUPPO = {"scripts", "script", "tools", "tool", "dev", "hack", "ci", "build-tools", "devtools", "utils-dev"}
_FILE_SVILUPPO = re.compile(r"^(?:setup\.py|noxfile\.py|tasks\.py|fabfile\.py|dodo\.py|gulpfile\.\w+|gruntfile\.\w+|"
                            r"[\w.-]+\.config\.(?:js|cjs|mjs|ts|mts|cts))$", re.I)
PESO_ESPOSIZIONE = {"rete": 1.5, "sviluppo": 0.5}


def esposizione_file(ctx: ProjectContext, rel: str, cache: dict[str, str | None]) -> str | None:
    if rel in cache:
        return cache[rel]
    p = PurePosixPath(rel)
    val: str | None = None
    if p.parts and (p.parts[0].lower() in _CARTELLE_SVILUPPO or _FILE_SVILUPPO.match(p.name)):
        val = "sviluppo"
    elif rel.endswith((".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx")):
        try:
            testo = (ctx.root / rel).read_text(encoding="utf-8", errors="replace")[:1_000_000]
        except OSError:
            testo = ""
        modello = _SERVER_PY if rel.endswith(".py") else _SERVER_JS
        if modello.search(testo):
            val = "rete"
    cache[rel] = val
    return val


def segna_esposizione(findings: list[Finding], ctx: ProjectContext) -> None:
    """Solo i difetti di sicurezza del codice: segreti, dipendenze e workflow contano uguale ovunque."""
    cache: dict[str, str | None] = {}
    for f in findings:
        if f.status is not Status.ACTIVE or f.category is not Category.SECURITY or not f.path or f.in_test:
            continue
        f.esposizione = esposizione_file(ctx, f.path, cache)
        if f.esposizione == "rete":
            f.notes.append(tr("Esposizione: il file risponde alla rete (server, route, richieste): pesa una volta e "
                              "mezza"))
        elif f.esposizione == "sviluppo":
            f.notes.append(tr("Esposizione: script di sviluppo (gira sul PC di chi sviluppa, con i suoi dati): pesa la "
                              "meta'"))


# ------------------------------------------------------------------ codice morto
_FUNZIONE_MORTA = re.compile(r"^unused (?:function|method|class) '([^']+)'")
_TESTI = (".py", ".pyi", ".html", ".jinja", ".j2", ".toml", ".cfg", ".ini", ".yml", ".yaml", ".json", ".txt", ".js",
          ".ts", ".md")


def segna_codice_morto(findings: list[Finding], ctx: ProjectContext) -> None:
    """I risultati dentro una funzione che vulture dice mai usata (senza decoratori, nome che non compare in nessun
    altro file) restano visibili ma non contano."""
    morte = []
    for f in findings:
        m = _FUNZIONE_MORTA.match(f.message) if f.tool == "vulture" else None
        if m and f.path and f.line:
            morte.append((f.path, f.line, m.group(1)))
    if not morte:
        return
    testi: dict[str, str] = {}

    def testo(rel: str) -> str:
        if rel not in testi:
            try:
                testi[rel] = (ctx.root / rel).read_text(encoding="utf-8", errors="replace")[:2_000_000]
            except OSError:
                testi[rel] = ""
        return testi[rel]

    intervalli: dict[str, list[tuple[int, int, str]]] = {}
    for rel, riga, nome in morte:
        try:
            albero = ast.parse(testo(rel))
        except (SyntaxError, ValueError):
            continue
        nodo = next((n for n in ast.walk(albero) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef,
                                                                    ast.ClassDef)) and n.lineno == riga), None)
        if nodo is None or nodo.decorator_list or nodo.end_lineno is None:
            continue  # con un decoratore (route, comando, evento) qualcuno la chiama
        parola = re.compile(rf"\b{re.escape(nome)}\b")
        altrove = sum(len(parola.findall(testo(g))) for g in ctx.files if g.endswith(_TESTI) and g != rel)
        if altrove or len(parola.findall(testo(rel))) > 1:
            continue  # il nome compare altrove: forse chiamata per nome
        intervalli.setdefault(rel, []).append((nodo.lineno, nodo.end_lineno, nome))
    for f in findings:
        if f.status is not Status.ACTIVE or f.tool == "vulture" or not f.path or not f.line:
            continue
        if f.category in (Category.SECRET, Category.DEPENDENCY, Category.SUPPLY_CHAIN):
            continue
        for a, b, nome in intervalli.get(f.path, []):
            if a <= f.line <= b:
                f.codice_morto = True
                f.notes.append(tr("Codice morto: si trova in {nome}, che nessuno chiama (vulture, e il nome non compare "
                                  "in nessun altro file): segnalato, ma non conta finche' resta inutilizzato", nome=nome))
                break


# ------------------------------------------------------------------ fiducia combinata
# regole che da sole dicono poco (segnalano un uso, non un difetto)
_RUMOROSE = {"B404", "B603", "B607", "B110", "B112", "B311", "B105", "B106", "B107", "S404", "S603", "S607",
             "detect-non-literal-regexp", "detect-non-literal-fs-filename", "detect-object-injection",
             "generic-api-key", "generic-secret"}


def calcola_fiducia(findings: list[Finding]) -> None:
    for f in findings:
        if f.status is not Status.ACTIVE:
            continue
        punti = 0
        perche = []
        if f.review and f.review.get("verdict") == "confirmed":
            punti += 3
            perche.append(tr("confermato in revisione"))
        elif f.review and f.review.get("verdict") == "uncertain":
            punti -= 1
            perche.append(tr("incerto in revisione"))
        if f.also_reported_by:
            punti += min(len(f.also_reported_by), 2)
            perche.append(tr("segnalato anche da {strumenti}", strumenti=", ".join(f.also_reported_by)))
        if f.trace:
            punti += 1
            perche.append(tr("c'e' il percorso dei dati"))
        if f.category is Category.DEPENDENCY and f.package:
            punti += 1
            perche.append(tr("avviso pubblicato per quella versione"))
        conf = (f.confidence or "").lower()
        if conf == "high":
            punti += 1
        elif conf == "low":
            punti -= 1
            perche.append(tr("lo strumento stesso e' poco sicuro"))
        nome = f.rule_id.rsplit(".", 1)[-1]
        if (f.rule_id in _RUMOROSE or nome in _RUMOROSE) and not f.also_reported_by:
            punti -= 1
            perche.append(tr("regola che segnala un uso, non un difetto"))
        if f.original_severity is not None and f.original_severity.rank > f.severity.rank:
            punti -= 1
            perche.append(tr("gravita' gia' ridotta dal contesto"))
        if any(n.startswith(("Probabile falso positivo", tr("Probabile falso positivo"))) for n in f.notes):
            punti -= 2
        f.fiducia = "alta" if punti >= 2 else ("bassa" if punti <= -1 else "media")
        if perche and f.fiducia != "media":
            etichetta = tr("Fiducia alta: {motivi}") if f.fiducia == "alta" else tr("Fiducia bassa: {motivi}")
            f.notes.append(etichetta.format(motivi="; ".join(perche)))


# ------------------------------------------------------------------ verdetti condivisi
def _file_condivisi() -> Path:
    from tcv.luoghi import base
    return base() / "verdetti-condivisi.json"


def _chiave(f: Finding, riga: str) -> str | None:
    testo = " ".join(riga.split())
    if len(testo) < 12 or f.category in (Category.SECRET, Category.DEPENDENCY):
        return None  # righe troppo corte per dire che e' lo stesso codice; i segreti non si salvano mai
    return hashlib.sha256(f"{f.tool}|{f.rule_id}|{testo}".encode("utf-8")).hexdigest()[:24]


def leggi_condivisi() -> dict[str, dict]:
    try:
        dati = json.loads(_file_condivisi().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {v["chiave"]: v for v in dati.get("schemi", []) if isinstance(v, dict) and v.get("chiave")}


def _scrivi_condivisi(schemi: dict[str, dict]) -> None:
    path = _file_condivisi()
    path.parent.mkdir(parents=True, exist_ok=True)
    testo = json.dumps({"versione": 1, "schemi": sorted(schemi.values(), key=lambda v: v["chiave"])},
                       ensure_ascii=False, indent=2) + "\n"
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".verdetti-")
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(testo)
    os.replace(tmp, path)


def applica_condivisi(findings: list[Finding], src, progetto: str) -> int:
    """Impara i falsi positivi di questo progetto e segna lo stesso codice altrove. Restituisce quanti segnati."""
    schemi = leggi_condivisi()
    cambiato = False
    for f in findings:
        if f.review and f.review.get("verdict") == "false_positive" and f.path and f.line:
            k = _chiave(f, src.line(f.path, f.line))
            if k and k not in schemi:
                schemi[k] = {"chiave": k, "strumento": f.tool, "regola": f.rule_id, "progetto": progetto,
                             "file": f.path, "motivo": str(f.review.get("reason") or "")[:300],
                             "data": date.today().isoformat()}
                cambiato = True
    if cambiato:
        try:
            _scrivi_condivisi(schemi)
        except OSError:
            pass
    segnati = 0
    for f in findings:
        if f.status is not Status.ACTIVE or f.review or not f.path or not f.line:
            continue
        k = _chiave(f, src.line(f.path, f.line))
        v = schemi.get(k or "")
        if not v or (v["progetto"] == progetto and v["file"] == f.path):
            continue
        dove = v["file"] if v["progetto"] == progetto else f"{v['progetto']}/{v['file']}"
        f.notes.append(tr("Probabile falso positivo: lo stesso codice e' stato giudicato falso positivo in {dove} "
                          "({motivo})", dove=dove, motivo=v["motivo"]))
        if f.severity is not Severity.INFO:
            f.downgrade(tr("stesso codice gia' giudicato falso positivo"))
        segnati += 1
    return segnati
