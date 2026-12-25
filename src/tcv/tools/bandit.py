from __future__ import annotations

import json
from pathlib import Path

from tcv.config import Config
from tcv.context import DEFAULT_EXCLUDED_DIRS, ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.runner import first_line, run
from tcv.tools.base import Tool, ToolFailure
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
        cmd = [exe, "-r", ".", "-f", "json", "-q",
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
        return parse(res.stdout, ctx), ""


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
    return out
