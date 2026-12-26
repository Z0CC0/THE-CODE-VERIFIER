"""Strumento interno `workflow`: cio' che i passi dei workflow di GitHub Actions fanno con la rete e con i segreti.

Le azioni non bloccate a uno SHA le guarda `supplychain`, le espressioni pericolose e i permessi
`zizmor` e `actionlint`. Qui:

- un passo `run:` che scarica uno script e lo esegue subito (`curl ... | bash`, `iwr ... | iex`,
  `bash <(curl ...)`): gira quello che il sito serve quel giorno, con i segreti e il token del
  workflow, e nessuno lo ha letto;
- segreti messi nell'`env:` di tutto il workflow: arrivano a ogni job e a ogni passo, anche alle
  azioni di altri, invece che solo al passo che li usa.
"""

from __future__ import annotations

import re
from pathlib import Path, PurePosixPath

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.tools.base import Tool
from tcv.tools.sorgente import SCARICA_ESEGUE, leggi, righe_yaml
from tcv.lingua import M_, N_, tr, tr_n

_SEGRETO = re.compile(r"\$\{\{\s*secrets\.(\w+)\s*\}\}")
_SEGRETI_INNOCUI = {"GITHUB_TOKEN"}  # il token del workflow: c'e' comunque, i permessi si guardano a parte


def is_workflow(rel: str) -> bool:
    nome = PurePosixPath(rel).name
    return (rel.startswith(".github/workflows/") and nome.endswith((".yml", ".yaml"))) or \
        nome in ("action.yml", "action.yaml")


def _f(regola: str, msg, rel: str, riga: int, sev: Severity, cwe: str) -> Finding:
    return Finding(tool="workflow", rule_id=f"workflow-{regola}", message=msg, severity=sev,
                   category=Category.SUPPLY_CHAIN, path=rel, line=riga, cwe=[cwe])


def analizza(rel: str, testo: str) -> list[Finding]:
    out: list[Finding] = []
    for n, percorso, chiave, valore, _ in righe_yaml(testo):
        if chiave == "run" and valore:
            for m in SCARICA_ESEGUE.finditer(valore):
                riga = n + valore.count("\n", 0, m.start()) + (1 if "\n" in valore else 0)
                out.append(_f("scarica-esegue", M_("il passo scarica uno script e lo esegue subito: gira quello che il "
                              "sito serve oggi, con i segreti e il token del workflow. Scaricarlo, controllarne "
                              "l'impronta (sha256sum -c) e poi eseguirlo, oppure usare un'azione bloccata a uno SHA"),
                              rel, riga, Severity.MEDIUM, "CWE-494"))
        elif percorso == ("env",) and chiave:
            for nome in _SEGRETO.findall(valore):
                if nome.upper() not in _SEGRETI_INNOCUI:
                    out.append(_f("segreti-globali", M_("il segreto {nome} sta nell'env di tutto il workflow: lo vedono "
                                  "ogni job e ogni passo, comprese le azioni scritte da altri. Spostarlo nell'env del "
                                  "solo passo che lo usa", nome=nome), rel, n, Severity.LOW, "CWE-200"))
    return out


class Workflow(Tool):
    name = "workflow"
    description = (N_("Interno: workflow di GitHub Actions, passi che scaricano ed eseguono script (curl | bash), segreti "
                   "nell'env di tutto il workflow"))
    builtin = True
    cacheable = True

    def applicable(self, ctx: ProjectContext):
        return any(is_workflow(f) for f in ctx.files), tr("nessun workflow di GitHub Actions")

    def relevant(self, ctx: ProjectContext) -> bool:
        return ctx.touches([f for f in ctx.files if is_workflow(f)])

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        out: list[Finding] = []
        file = [r for r in ctx.scan_files if is_workflow(r)]
        for rel in file:
            out += analizza(rel, leggi(ctx.root / rel))
        return out, tr_n(N_("un workflow"), N_("{n} workflow"), n=len(file))
