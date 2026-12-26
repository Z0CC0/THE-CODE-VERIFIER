"""zizmor: la sicurezza dei workflow di GitHub Actions.

Trova cio' che gli altri strumenti non vedono nei workflow: testi scelti da altri dentro i
comandi (`${{ github.event.issue.title }}` in un `run:`), trigger pericolosi
(`pull_request_target`, `workflow_run`), permessi piu' larghi del necessario, il token
lasciato nella cartella dopo `actions/checkout`, cache avvelenabili, azioni non bloccate.
Con GH_TOKEN (o GITHUB_TOKEN) fa anche i controlli che chiedono a GitHub (azioni con
vulnerabilita' note, commit che non stanno nel repository dell'azione); senza, solo quelli locali.
"""

from __future__ import annotations

import json
import os
from pathlib import Path, PurePosixPath

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.runner import SEGRETI_GITHUB, first_line, run
from tcv.tools.base import Tool, ToolFailure
from tcv.lingua import N_, tr

_GRAVITA = {"informational": Severity.INFO, "unknown": Severity.INFO, "low": Severity.LOW,
            "medium": Severity.MEDIUM, "high": Severity.HIGH}
_CATENA = {"unpinned-uses", "unpinned-images", "adhoc-packages", "impostor-commit", "ref-confusion",
           "known-vulnerable-actions", "stale-action-refs", "forbidden-uses", "ref-version-mismatch"}
_CWE = {"unpinned-uses": ["CWE-829", "CWE-1357"], "template-injection": ["CWE-94"], "artipacked": ["CWE-522"],
        "excessive-permissions": ["CWE-250"], "dangerous-triggers": ["CWE-829"], "cache-poisoning": ["CWE-349"],
        "github-env": ["CWE-94"], "known-vulnerable-actions": ["CWE-1395"], "impostor-commit": ["CWE-829"],
        "hardcoded-container-credentials": ["CWE-798"], "secrets-inherit": ["CWE-250"]}


def _workflow(f: str) -> bool:
    p = PurePosixPath(f)
    return (f.startswith(".github/workflows/") and p.suffix in (".yml", ".yaml")) or p.name in (
        "action.yml", "action.yaml", "dependabot.yml", "dependabot.yaml")


def _gravita(det: dict) -> Severity:
    sev = _GRAVITA.get(str(det.get("severity", "")).lower(), Severity.LOW)
    if str(det.get("confidence", "")).lower() == "low" and sev.rank > Severity.INFO.rank:
        sev = sev.lowered(1)  # zizmor stesso non ne e' sicuro
    return sev


def _posizione(x: dict, ctx: ProjectContext) -> tuple[str | None, int | None, str]:
    """File, riga (da 1) e nota della posizione principale di un risultato."""
    locs = x.get("locations") or []
    loc: dict = next((l for l in locs if (l.get("symbolic") or {}).get("kind") == "Primary"), locs[0] if locs else {})
    sym, conc = loc.get("symbolic") or {}, (loc.get("concrete") or {}).get("location") or {}
    rel = _percorso(sym, ctx)
    riga = (conc.get("start_point") or {}).get("row")
    return rel, riga + 1 if isinstance(riga, int) else None, sym.get("annotation") or ""


def _percorso(sym: dict, ctx: ProjectContext) -> str | None:
    chiave = (sym.get("key") or {})
    percorso = (chiave.get("Local") or {}).get("verbatim_path") or (chiave.get("Local") or {}).get("given_path")
    return ctx.rel(str(ctx.root / str(percorso).replace("\\", "/"))) if percorso else None


def parse_zizmor(text: str, ctx: ProjectContext, anche_ignorati: bool = False) -> list[Finding]:
    """I risultati di zizmor. `anche_ignorati` (progetto non fidato, con --no-ignores): anche quelli che un commento
    `zizmor: ignore[...]` del progetto nasconderebbe."""
    try:
        data = json.loads(text or "[]")
    except json.JSONDecodeError as exc:
        raise ToolFailure(tr("output non JSON: {errore}", errore=exc)) from exc
    out = []
    for x in data or []:
        if x.get("ignored") and not anche_ignorati:
            continue
        sev = _gravita(x.get("determinations") or {})
        rel, riga, nota = _posizione(x, ctx)
        ident = str(x.get("ident") or "?")
        out.append(Finding(tool="zizmor", rule_id=ident,
                           message=f"{x.get('desc') or ident}" + (f": {nota}" if nota else ""),
                           severity=sev, category=Category.SUPPLY_CHAIN if ident in _CATENA else Category.SECURITY,
                           path=rel, line=riga, cwe=list(_CWE.get(ident, []))))
    return out


class Zizmor(Tool):
    name = "zizmor"
    description = N_("Workflow di GitHub Actions: comandi con testi scelti da altri, trigger pericolosi, permessi, token")
    executables = ("zizmor",)
    license = "MIT"
    install = {"any": N_("tcv setup --only zizmor (oppure pip install zizmor)")}

    def applicable(self, ctx: ProjectContext):
        return any(_workflow(f) for f in ctx.files), tr("nessun workflow di GitHub Actions")

    def relevant(self, ctx: ProjectContext) -> bool:
        return ctx.touches([f for f in ctx.files if _workflow(f)])

    def version(self, exe):
        res = run([exe, "--version"], timeout=60)
        return first_line(res.stdout, 40) or None

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
        cmd = [exe, "--format", "json", "--no-exit-codes", "--no-progress"] + ([] if token else ["--offline"])
        # Con --untrusted: niente zizmor.yml e commenti `zizmor: ignore[...]` del progetto, e i file uno per uno (con
        # "." zizmor salta cio' che il .gitignore del progetto elenca, e una pull request lo puo' cambiare)
        gruppi = ([["--no-config", "--no-ignores", "--", *g] for g in _a_gruppi(sorted(f for f in ctx.files
                                                                                      if _workflow(f)))]
                  if cfg.untrusted else [["."]])
        out: list[Finding] = []
        for bersagli in gruppi:
            res = run([*cmd, *bersagli], cwd=ctx.root, timeout=min(cfg.timeout, 600),
                      segreti=SEGRETI_GITHUB if token else ())
            if res.timed_out:
                raise ToolFailure("timeout")
            if res.returncode != 0 or not res.stdout.strip().startswith("["):
                raise ToolFailure(first_line(res.stderr) or f"exit code {res.returncode}")
            out += parse_zizmor(res.stdout, ctx, anche_ignorati=cfg.untrusted)
        return out, tr("con i controlli online (GH_TOKEN)") if token else tr("solo controlli locali")


def _a_gruppi(file: list[str], quanti: int = 200) -> list[list[str]]:
    """I file a gruppi: la riga di comando di Windows ha un limite."""
    return [file[i:i + quanti] for i in range(0, len(file), quanti)]
