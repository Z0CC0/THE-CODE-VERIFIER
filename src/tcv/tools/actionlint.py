"""actionlint: i workflow di GitHub Actions controllati come li legge GitHub.

Trova cio' che rompe un workflow prima che giri: sintassi, espressioni `${{ }}` sbagliate,
job che dipendono da job inesistenti, eventi e input sconosciuti, etichette dei runner,
e con shellcheck (se c'e') i difetti degli script nei `run:`. zizmor guarda la sicurezza,
actionlint la correttezza.
"""

from __future__ import annotations

import json
from pathlib import Path

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.runner import first_line, run, which
from tcv.tools.base import Tool, ToolFailure
from tcv.tools.zizmor import _workflow
from tcv.lingua import N_, tr

_GRAVI = {"syntax-check", "expression", "job-needs", "events", "matrix", "workflow-call", "id", "if-cond",
          "action", "runner-label", "glob", "permissions"}


def parse_actionlint(testo: str, ctx: ProjectContext) -> list[Finding]:
    try:
        dati = json.loads(testo or "[]")
    except json.JSONDecodeError as exc:
        raise ToolFailure(tr("output non JSON: {errore}", errore=exc)) from exc
    out = []
    for e in dati or []:
        tipo = str(e.get("kind") or "?")
        credenziali = tipo == "credentials"
        out.append(Finding(
            tool="actionlint", rule_id=tipo, message=str(e.get("message") or tipo),
            severity=Severity.MEDIUM if tipo in _GRAVI or credenziali else Severity.LOW,
            category=Category.SECURITY if credenziali else Category.BUG,
            path=ctx.rel(str(ctx.root / str(e.get("filepath") or ""))), line=e.get("line")))
    return out


class Actionlint(Tool):
    name = "actionlint"
    description = N_("Workflow di GitHub Actions: sintassi, espressioni, job, eventi, script dei run (con shellcheck)")
    executables = ("actionlint",)
    cacheable = True
    license = "MIT"
    install = {"any": "tcv setup --only actionlint"}

    def applicable(self, ctx: ProjectContext):
        if not any(f.startswith(".github/workflows/") and _workflow(f) for f in ctx.files):
            return False, tr("nessun workflow in .github/workflows")
        return True, ""

    def relevant(self, ctx: ProjectContext) -> bool:
        return ctx.touches([f for f in ctx.files if f.startswith(".github/workflows/")])

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        sc = which("shellcheck")
        cmd = [exe, "-format", "{{json .}}", "-no-color", f"-shellcheck={sc or ''}", "-pyflakes="]
        # i file uno per uno: senza argomenti actionlint cerca il repository git e fuori da uno fallisce
        # ("no project was found in any parent directories")
        cmd += [f for f in ctx.files if f.startswith(".github/workflows/") and f.count("/") == 2
                and f.lower().endswith((".yml", ".yaml"))]
        res = run(cmd, cwd=ctx.root, timeout=min(cfg.timeout, 600))
        if res.timed_out:
            raise ToolFailure("timeout")
        if res.returncode not in (0, 1) or not res.stdout.strip().startswith("["):
            raise ToolFailure(first_line(res.stderr) or first_line(res.stdout) or f"exit code {res.returncode}")
        return parse_actionlint(res.stdout, ctx), "con shellcheck" if sc else "senza shellcheck"
