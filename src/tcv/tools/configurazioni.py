"""Strumento interno `configurazioni`: file di configurazione che non si leggono.

Un package.json, tsconfig.json o composer.json rotto ferma la build o fa ignorare
impostazioni senza errori evidenti. Si controlla che siano JSON validi (per tsconfig e
jsconfig anche con commenti e virgole finali, come li accetta TypeScript) e che in
package.json gli script e i campi principali abbiano il tipo giusto.
"""

from __future__ import annotations

import json
import re
from pathlib import Path, PurePosixPath

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.tools.base import Tool
from tcv.lingua import M_, N_, tr, tr_n

_JSON = {"package.json", "composer.json", "renovate.json", ".eslintrc.json", "app.json", "manifest.json",
         ".babelrc", "lerna.json", "turbo.json", "vercel.json", "netlify.json", "firebase.json", "deno.json",
         "tauri.conf.json", "biome.json", ".prettierrc.json", "angular.json", "nx.json"}
_JSONC = {"tsconfig.json", "jsconfig.json", "deno.jsonc", ".vscode/settings.json", ".vscode/launch.json",
          ".vscode/tasks.json", "devcontainer.json", ".devcontainer/devcontainer.json"}


def senza_commenti(testo: str) -> str:
    """JSON con commenti (// e /* */) e virgole finali -> JSON, rispettando le stringhe."""
    out, i, n = [], 0, len(testo)
    while i < n:
        c = testo[i]
        if c == '"':
            j = i + 1
            while j < n and testo[j] != '"':
                j += 2 if testo[j] == "\\" else 1
            out.append(testo[i:j + 1])
            i = j + 1
        elif testo.startswith("//", i):
            j = testo.find("\n", i)
            i = n if j < 0 else j
        elif testo.startswith("/*", i):
            j = testo.find("*/", i + 2)
            out.append("\n" * testo.count("\n", i, n if j < 0 else j))
            i = n if j < 0 else j + 2
        else:
            out.append(c)
            i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def _quale(rel: str) -> str | None:
    nome = PurePosixPath(rel).name
    if rel in _JSONC or nome in _JSONC or re.fullmatch(r"tsconfig\..+\.json", nome):
        return "jsonc"
    if nome in _JSON:
        return "json"
    return None


def controlla(rel: str, testo: str) -> list[Finding]:
    tipo = _quale(rel)
    if not tipo:
        return []
    try:
        dati = json.loads(senza_commenti(testo) if tipo == "jsonc" else testo)
    except json.JSONDecodeError as exc:
        return [Finding(tool="configurazioni", rule_id="config-non-valida", severity=Severity.MEDIUM,
                        category=Category.BUG, path=rel, line=exc.lineno,
                        message=M_("{nome} non e' JSON valido ({errore}, colonna {colonna}): chi lo legge si ferma "
                                   "o ignora le impostazioni", nome=PurePosixPath(rel).name, errore=exc.msg,
                                   colonna=exc.colno))]
    out = []
    if PurePosixPath(rel).name == "package.json" and isinstance(dati, dict):
        for campo, tipo_atteso in (("scripts", dict), ("dependencies", dict), ("devDependencies", dict),
                                   ("name", str), ("version", str), ("main", str)):
            if campo in dati and not isinstance(dati[campo], tipo_atteso):
                out.append(Finding(tool="configurazioni", rule_id="package-json-campo", severity=Severity.MEDIUM,
                                   category=Category.BUG, path=rel, line=1,
                                   message=M_("package.json: \"{campo}\" dovrebbe essere un oggetto", campo=campo)
                                   if tipo_atteso is dict else
                                   M_("package.json: \"{campo}\" dovrebbe essere un testo", campo=campo)))
        for nome in (dati.get("dependencies") or {}) if isinstance(dati.get("dependencies"), dict) else []:
            if nome in (dati.get("devDependencies") or {}):
                out.append(Finding(tool="configurazioni", rule_id="package-json-doppione", severity=Severity.LOW,
                                   category=Category.QUALITY, path=rel, line=1,
                                   message=M_("package.json: {nome} e' sia in dependencies sia in devDependencies "
                                              "(una delle due versioni viene ignorata)", nome=nome)))
    return out


class Configurazioni(Tool):
    name = "configurazioni"
    description = N_("Interno: package.json, tsconfig.json e altri file di configurazione JSON che non si leggono")
    builtin = True
    cacheable = True

    def applicable(self, ctx: ProjectContext):
        return any(_quale(f) for f in ctx.files), tr("nessun file di configurazione JSON conosciuto")

    def relevant(self, ctx: ProjectContext) -> bool:
        return ctx.touches([f for f in ctx.files if _quale(f)])

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        out: list[Finding] = []
        file = [f for f in ctx.scan_files if _quale(f)]
        for rel in file:
            try:
                testo = (ctx.root / rel).read_text(encoding="utf-8-sig", errors="replace")
            except OSError:
                continue
            out += controlla(rel, testo)
        return out, tr_n(N_("un file"), N_("{n} file"), n=len(file))
