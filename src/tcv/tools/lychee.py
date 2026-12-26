"""lychee: link rotti nella documentazione.

Un link a un file spostato o a un titolo rinominato (`README.md#installazione`) porta il lettore nel vuoto.
lychee (https://lychee.cli.rs) controlla i link dei file Markdown del progetto. Di default solo quelli locali,
senza rete: file e cartelle del progetto e ancore verso i titoli (anche nello stesso file). Con
`[links] online = true` controlla anche gli indirizzi internet (mai con --untrusted).
"""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import unquote, urlparse

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.runner import chiesti, first_line, run
from tcv.tools.base import Tool, ToolFailure
from tcv.lingua import M_, N_, tr, tr_n

_DOCUMENTI = (".md", ".markdown")
_MANCANTE = ("file not found", "cannot find file")
_ANCORA = ("fragment",)
# pagine di GitHub raggiunte con un percorso relativo (`../../issues`): esistono sul sito, non tra i file
_PAGINE_GITHUB = {"issues", "pulls", "discussions", "wiki", "releases", "actions", "security", "compare",
                  "milestones", "labels", "projects", "graphs", "network", "tags", "branches", "commits"}


def documenti(ctx: ProjectContext) -> list[str]:
    return [f for f in ctx.scan_files if f.lower().endswith(_DOCUMENTI)]


def _destinazione(url: str, ctx: ProjectContext) -> str:
    """L'indirizzo come lo leggerebbe una persona: il percorso nel progetto per i file locali."""
    if not url.startswith("file:"):
        return url
    parti = urlparse(url)
    percorso = unquote(parti.path)
    if len(percorso) > 2 and percorso[0] == "/" and percorso[2] == ":":  # file:///C:/...
        percorso = percorso[1:]
    rel = ctx.rel(percorso) or percorso
    return rel + (f"#{unquote(parti.fragment)}" if parti.fragment else "")


class Lychee(Tool):
    name = "lychee"
    description = (N_("Link rotti nella documentazione Markdown: file e ancore locali, senza rete (con [links] "
                   "online = true anche gli indirizzi internet)"))
    executables = ("lychee",)
    cacheable = True
    license = "Apache-2.0 / MIT"
    install = {"any": N_("tcv setup --only lychee (scaricato da GitHub con l'impronta controllata)")}

    def cache_options(self, cfg: Config) -> dict:
        return {"online": cfg.links_online and not cfg.untrusted}

    def applicable(self, ctx: ProjectContext):
        return bool(documenti(ctx)), tr("nessun file Markdown")

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        online = cfg.links_online and not cfg.untrusted
        file = documenti(ctx)
        base = [exe, "--format", "json", "--no-progress", "--include-fragments", "--root-dir", str(ctx.root)]
        if not online:
            base.append("--offline")
        out: list[Finding] = []
        for i in range(0, len(file), 200):  # la riga di comando di Windows ha un limite
            # GITHUB_TOKEN: lychee lo usa solo verso github.com, e solo con la rete accesa
            res = run([*base, *file[i:i + 200]], cwd=ctx.root, timeout=cfg.timeout,
                      env=chiesti(("GITHUB_TOKEN",)) if online else None)
            if res.timed_out:
                raise ToolFailure("timeout")
            # 0 tutto bene, 2 link rotti; 1 errore, 3 configurazione sbagliata
            if res.returncode not in (0, 2) or not res.stdout.lstrip().startswith("{"):
                raise ToolFailure(first_line(res.stderr) or first_line(res.stdout) or f"exit code {res.returncode}")
            out += parse_lychee(res.stdout, ctx)
        quali = tr("anche i link verso internet") if online else tr("solo link locali e ancore, senza rete")
        return out, tr_n(N_("un file Markdown; {quali}"), N_("{n} file Markdown; {quali}"), n=len(file), quali=quali)


def _classifica(url: str, stato: str, dove: str) -> tuple[str, str]:
    basso = stato.lower()
    if not url.startswith("file:"):
        return "link-esterno-rotto", M_("indirizzo che non risponde come dovrebbe ({dove}): {stato}", dove=dove,
                                        stato=stato)
    if any(k in basso for k in _ANCORA):
        return "ancora-rotta", M_("il link porta a un titolo che non c'e' ({dove}): rinominato o tolto?", dove=dove)
    if any(k in basso for k in _MANCANTE):
        return "file-mancante", M_("il link porta a un file che non c'e' ({dove}): spostato o cancellato?", dove=dove)
    return "link-locale-rotto", M_("link locale che non funziona ({dove}): {stato}", dove=dove, stato=stato)


def parse_lychee(testo: str, ctx: ProjectContext) -> list[Finding]:
    try:
        dati = json.loads(testo or "{}")
    except json.JSONDecodeError as exc:
        raise ToolFailure(tr("output non JSON: {errore}", errore=exc)) from exc
    out = []
    # error_map dalla 0.15; prima fail_map
    for sorgente, voci in {**(dati.get("fail_map") or {}), **(dati.get("error_map") or {})}.items():
        rel = ctx.rel(sorgente)
        for v in voci or []:
            url = str(v.get("url", ""))
            if url.startswith("file:") and unquote(urlparse(url).path).rstrip("/").rsplit("/", 1)[-1] in _PAGINE_GITHUB:
                continue
            stato = v.get("status") or {}
            testo_stato = str(stato.get("text") or stato.get("details") or "") if isinstance(stato, dict) else str(stato)
            regola, msg = _classifica(url, testo_stato, _destinazione(url, ctx))
            span = v.get("span") or {}
            out.append(Finding(tool="lychee", rule_id=regola, message=msg, severity=Severity.LOW,
                               category=Category.QUALITY, path=rel,
                               line=span.get("line") if isinstance(span.get("line"), int) else None))
    return out
