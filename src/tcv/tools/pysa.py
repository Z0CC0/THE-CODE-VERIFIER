"""Pysa (Meta): interprocedural taint analysis for Python.

Experimental adapter. Runs only when the project already has a
`.pyre_configuration` (Pysa needs sources/sinks models to be useful).
Pyre does not run natively on Windows (use WSL there).
"""

from __future__ import annotations

import json
from pathlib import Path

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.runner import first_line, run
from tcv.tools.base import Tool, ToolFailure
from tcv.lingua import N_, tr


class Pysa(Tool):
    name = "pysa"
    solo_progetto_intero = True
    description = N_("Taint analysis Python tra funzioni e file (sperimentale, richiede .pyre_configuration)")
    executables = ("pyre",)
    install = {"any": N_("pip install pyre-check (su Windows solo tramite WSL)")}
    unsupported_os = ("windows",)

    def applicable(self, ctx: ProjectContext):
        if not ctx.has_language("python"):
            return False, tr("nessun file Python")
        if not (ctx.root / ".pyre_configuration").is_file():
            return False, tr("manca .pyre_configuration nel progetto (vedi README)")
        return True, ""

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        res = run([exe, "--noninteractive", "analyze"], cwd=ctx.root, timeout=3600)
        if res.timed_out:
            raise ToolFailure("timeout")
        if res.returncode != 0:
            raise ToolFailure(first_line(res.stderr) or f"exit code {res.returncode}")
        return parse(res.stdout, ctx), "sperimentale"


def parse(stdout: str, ctx: ProjectContext) -> list[Finding]:
    start = stdout.find("[")
    if start < 0:
        return []
    try:
        data = json.loads(stdout[start:])
    except json.JSONDecodeError as exc:
        raise ToolFailure(tr("output non JSON: {errore}", errore=exc)) from exc
    out = []
    for r in data:
        out.append(Finding(
            tool="pysa",
            rule_id=f"pysa-{r.get('code', '?')}",
            message=f"{r.get('name', '')}: {r.get('description', '')}".strip(": "),
            severity=Severity.HIGH,
            category=Category.SECURITY,
            path=ctx.rel(r.get("path")),
            line=r.get("line"),
            confidence="high",
        ))
    return out
