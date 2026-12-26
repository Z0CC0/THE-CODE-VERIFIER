from __future__ import annotations

import json
from pathlib import Path

from tcv.config import Config
from tcv.context import DEFAULT_EXCLUDED_DIRS, NON_LETTO_ALTRO, ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.runner import first_line, run
from tcv.tools.base import Tool, ToolFailure, come_argomenti, elenco_parziale
from tcv.lingua import N_, tr


class Bandit(Tool):
    name = "bandit"
    description = N_("SAST per Python (pattern su singole istruzioni)")
    executables = ("bandit",)
    cacheable = True
    install = {"any": "pip install bandit"}

    def applicable(self, ctx: ProjectContext):
        return (ctx.has_language("python"), tr("nessun file Python"))

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        excludes = sorted(DEFAULT_EXCLUDED_DIRS) + [e.rstrip("/") for e in cfg.exclude]
        elenco = elenco_parziale(ctx, (".py", ".pyw"))  # scansione parziale: solo i file dati, non tutto il progetto
        if elenco == []:
            return [], ""
        cmd = [exe, *(["-r", "."] if elenco is None else come_argomenti(elenco)), "-f", "json", "-q",
               "-x", ",".join(f"./{e}" for e in excludes)]
        if cfg.untrusted:  # ne' un # nosec ne' il .bandit (skips) aggiunti da una pull request nascondono il problema
            from tcv.non_fidati import file_di_tcv
            cmd += ["--ignore-nosec", "--ini", str(file_di_tcv(workdir, "bandit-tcv.ini", "[bandit]\n"))]
        res = run(cmd, cwd=ctx.root)
        if res.timed_out:
            raise ToolFailure("timeout")
        # bandit exits 1 when it finds issues; that is not a failure.
        if res.returncode not in (0, 1):
            raise ToolFailure(first_line(res.stderr) or f"exit code {res.returncode}")
        trovati = parse(res.stdout, ctx)
        non_letti = len(ctx.non_letti_di(self.name))
        return trovati, tr("file non letti: {n} (vedi la copertura incompleta)", n=non_letti) if non_letti else ""


def parse(stdout: str, ctx: ProjectContext) -> list[Finding]:
    try:
        data = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise ToolFailure(tr("output non JSON: {errore}", errore=exc)) from exc
    out = []
    for r in data.get("results", []):
        cwe = r.get("issue_cwe") or {}
        out.append(Finding(
            tool="bandit",
            rule_id=r.get("test_id", "?"),
            message=f"{r.get('test_name', '')}: {r.get('issue_text', '')}".strip(": "),
            severity=Severity.parse(r.get("issue_severity")),
            category=Category.SECURITY,
            path=ctx.rel(r.get("filename")),
            line=r.get("line_number"),
            cwe=[f"CWE-{cwe['id']}"] if cwe.get("id") else [],
            confidence=(r.get("issue_confidence") or "").lower() or None,
        ))
    _errori(data, ctx)
    return out


def _errori(data: dict, ctx: ProjectContext) -> None:
    """I file che bandit non ha potuto leggere (`errors`): di solito sintassi di un Python piu' nuovo del suo. Senza
    leggerli bandit risponde "ok, 0 risultati": vanno fra le lacune di copertura."""
    for e in data.get("errors") or []:
        rel = ctx.rel(e.get("filename")) if isinstance(e, dict) else None
        if not rel:
            continue
        motivo = str(e.get("reason") or "")
        if "syntax error" in motivo.lower():
            ctx.segna_sintassi("bandit", rel)
        else:
            ctx.segna_non_letto("bandit", rel, NON_LETTO_ALTRO, motivo[:200])
