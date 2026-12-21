from __future__ import annotations

import json
from pathlib import Path

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.runner import first_line, run
from tcv.tools.base import Tool, ToolFailure

# Only rules that point at probable defects. Pure style (line length,
# import order...) is deliberately left out: it is not what this tool is for.
# DTZ: naive datetimes; S110/S112: errors silently swallowed; RUF006: lost asyncio tasks.
SELECT = "F,E9,B,PLE,ASYNC,DTZ,S110,S112,RUF006"

# Severity for probable bugs, by rule prefix (longest prefix wins).
_BUG_SEVERITY = {
    "F821": Severity.HIGH,    # undefined name
    "F811": Severity.MEDIUM,  # redefinition
    "E9": Severity.HIGH,      # syntax / IO errors
    "PLE": Severity.MEDIUM,
    "B": Severity.LOW,
    "F": Severity.LOW,
    "ASYNC": Severity.MEDIUM,
    "S110": Severity.MEDIUM,  # try/except/pass: failures disappear silently
    "S112": Severity.MEDIUM,
    "RUF006": Severity.MEDIUM,
    "DTZ": Severity.LOW,
}


def _severity(code: str) -> Severity:
    for prefix in sorted(_BUG_SEVERITY, key=len, reverse=True):
        if code.startswith(prefix):
            return _BUG_SEVERITY[prefix]
    return Severity.LOW


class Ruff(Tool):
    name = "ruff"
    description = "Linter Python, limitato ai probabili difetti (non lo stile)"
    executables = ("ruff",)
    cacheable = True
    install = {"any": "pip install ruff"}

    def applicable(self, ctx: ProjectContext):
        return (ctx.has_language("python"), "nessun file Python")

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        cmd = [exe, "check", ".", "--output-format", "json", "--no-cache",
               "--select", SELECT, "--exit-zero"]
        for e in cfg.exclude:
            cmd += ["--extend-exclude", e.rstrip("/")]
        res = run(cmd, cwd=ctx.root)
        if res.timed_out:
            raise ToolFailure("timeout")
        if res.returncode != 0:
            raise ToolFailure(first_line(res.stderr) or f"exit code {res.returncode}")
        return parse(res.stdout, ctx), f"regole: {SELECT}"


def parse(stdout: str, ctx: ProjectContext) -> list[Finding]:
    try:
        data = json.loads(stdout or "[]")
    except json.JSONDecodeError as exc:
        raise ToolFailure(f"output non JSON: {exc}") from exc
    out = []
    for r in data:
        code = r.get("code") or "syntax-error"
        out.append(Finding(
            tool="ruff",
            rule_id=code,
            message=r.get("message", ""),
            severity=_severity(code),
            category=Category.BUG,
            path=ctx.rel(r.get("filename")),
            line=(r.get("location") or {}).get("row"),
        ))
    return out
