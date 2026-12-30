"""Dai risultati alle prove: quali risultati si guardano, di che pericolo parlano, e la nota di quelli gia' sicuri.

Un risultato provato scende a informativo con il motivo scritto accanto: resta nel report, chi legge puo' non essere
d'accordo. Senza un motivo preciso non cambia niente."""

from __future__ import annotations

import json
import re
import tempfile
from pathlib import Path

from tcv.context import ProjectContext
from tcv.letture import leggi_testo
from tcv.lingua import M_
from tcv.models import Category, Finding, Severity, Status
from tcv.prove.javascript import ProveJavascript, da_leggere
from tcv.prove.python import ProvePython
from tcv.runner import run, which
from tcv.tools.flow_js import (
    JS_EXT,
    SCRIPT,
    Resolver,
    parser_dir,
    parser_version,
    select_files,
    tsconfigs,
)

SECONDI_DI_LETTURA = 120

STRUMENTI = {"opengrep", "bandit", "ruff", "flow", "flow-js", "web"}
_PER_CWE = {"CWE-89": "sql", "CWE-564": "sql", "CWE-78": "shell", "CWE-77": "shell", "CWE-88": "shell",
            "CWE-22": "path", "CWE-23": "path", "CWE-36": "path", "CWE-73": "path", "CWE-918": "url", "CWE-939": "url",
            "CWE-79": "html", "CWE-80": "html", "CWE-601": "redirect", "CWE-94": "code", "CWE-95": "code",
            "CWE-502": "code", "CWE-96": "modello", "CWE-1336": "modello", "CWE-1333": "regex"}
# bandit e ruff danno allo stesso CWE pericoli diversi (eval e' CWE-78): si va per regola, e solo per queste.
_PER_REGOLA = {"B608": "sql", "B602": "shell", "B604": "shell", "B605": "shell", "B609": "shell", "B310": "url",
               "B102": "code", "B307": "code", "B301": "code", "B506": "code", "B308": "html", "B703": "html"}
# Regole che parlano d'altro anche se il CWE e' lo stesso: un filtro scritto male, la libreria usata.
_ALTRO = ("sanitization", "autoescape", "message-origin")


def tipo_di(f: Finding) -> str | None:
    """Il pericolo di cui parla il risultato, se e' uno di quelli che le prove conoscono."""
    if f.tool in ("bandit", "ruff"):
        return _PER_REGOLA.get("B" + f.rule_id[1:])
    if "extractall" in f.rule_id:
        return "archivio"
    if any(p in f.rule_id for p in _ALTRO) or (f.tool == "web" and f.cwe != ["CWE-601"]):
        return None
    if f.rule_id.endswith("direct-use-of-jinja2"):
        return "ambiente"
    if re.search(r"(?:-|\.)(?:sqli|sql-string)$", f.rule_id):   # il CWE di queste regole non e' sempre quello delle query
        return "sql"
    tipi = {_PER_CWE.get(c) for c in f.cwe if c != "CWE-94" or "CWE-1336" not in f.cwe}   # un modello e' anche «codice»
    return next(iter(tipi)) if len(tipi) == 1 else None


def explain_guarded(findings: list[Finding], ctx: ProjectContext) -> None:
    """Il dato e' gia' stato reso sicuro prima dell'operazione (un numero, un elenco fisso, un percorso controllato, un
    testo con l'escape): il risultato scende a informativo e dice quale controllo, e a quale riga."""
    da_guardare = [(f, tipo) for f in findings
                   if f.status is Status.ACTIVE and f.category is Category.SECURITY and f.tool in STRUMENTI
                   and f.path and f.line and f.severity.rank > Severity.INFO.rank and (tipo := tipo_di(f))]
    python = [(f, tipo) for f, tipo in da_guardare if str(f.path).endswith((".py", ".pyw"))]
    if python:
        _nota(python, ProvePython(_sorgenti(ctx, (".py", ".pyw")), {str(f.path) for f, _ in python}))
    javascript = [(f, tipo) for f, tipo in da_guardare if str(f.path).endswith(JS_EXT)]
    if javascript:
        prove = _prove_js(ctx, {str(f.path) for f, _ in javascript})
        if prove is not None:
            _nota(javascript, prove)


def _prove_js(ctx: ProjectContext, scelti: set[str]) -> ProveJavascript | None:
    """None senza Node.js o senza il lettore di JavaScript, o se la lettura non riesce."""
    node = which("node")
    if node is None or parser_version() is None:
        return None
    sorgenti = {rel: t for rel in select_files(ctx)[0] if (t := leggi_testo(ctx.root / rel)) is not None}
    risolvi = Resolver(sorgenti, tsconfigs(ctx))
    alberi = leggi_alberi(node, {rel: ctx.root / rel for rel in da_leggere(sorgenti, scelti, risolvi)})
    pacchetti = {}
    for rel in ctx.files:
        if rel.rsplit("/", 1)[-1] == "package.json":
            try:
                dati = json.loads(leggi_testo(ctx.root / rel) or "")
            except (ValueError, RecursionError):
                continue
            if isinstance(dati, dict):
                pacchetti[rel] = dati
    return ProveJavascript(sorgenti, alberi, risolvi, pacchetti) if alberi else None


def leggi_alberi(node: str, file: dict[str, Path]) -> dict[str, list]:
    """Gli alberi di @babel/parser; un file che non si legge manca."""
    with tempfile.TemporaryDirectory(prefix="tcv-prove-") as d:
        elenco, uscita = Path(d) / "elenco.json", Path(d) / "alberi.jsonl"
        elenco.write_text(json.dumps([[rel, str(p)] for rel, p in sorted(file.items())]), encoding="utf-8")
        res = run([node, str(SCRIPT), str(parser_dir()), str(elenco), str(uscita), "intero"], timeout=SECONDI_DI_LETTURA)
        if res.timed_out or res.returncode != 0 or not uscita.is_file():
            return {}
        alberi = {}
        with uscita.open(encoding="utf-8") as fh:
            for riga in fh:
                try:
                    dati = json.loads(riga)
                except (ValueError, RecursionError):
                    continue
                if "a" in dati:
                    alberi[dati["p"]] = dati["a"]
        return alberi


def _nota(scelti: list[tuple[Finding, str]], prove) -> None:
    for f, tipo in scelti:
        regione = f.regione or (f.line, None, f.line, None)
        try:
            motivo = prove.motivo(f.path, tipo, regione)
        except Exception:  # noqa: BLE001  un codice che le prove non sanno leggere: il risultato resta com'e'
            motivo = None
        if motivo is not None:
            f.downgrade(M_("TCV ha guardato questa operazione e il dato e' gia' reso sicuro: {motivo}", motivo=motivo),
                        steps=f.severity.rank)


def _sorgenti(ctx: ProjectContext, estensioni: tuple[str, ...]) -> dict[str, str]:
    letti = ((rel, leggi_testo(ctx.root / rel)) for rel in ctx.files if rel.endswith(estensioni))
    return {rel: testo for rel, testo in letti if testo is not None}
