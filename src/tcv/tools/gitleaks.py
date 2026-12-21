from __future__ import annotations

import json
from pathlib import Path

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.runner import first_line, run
from tcv.tools.base import Tool, ToolFailure


class Gitleaks(Tool):
    name = "gitleaks"
    description = "Segreti nei file e nella storia Git"
    executables = ("gitleaks",)
    version_args = ("version",)
    install = {
        "windows": "winget install Gitleaks.Gitleaks (oppure il binario da https://github.com/gitleaks/gitleaks/releases)",
        "macos": "brew install gitleaks",
        "linux": "binario da https://github.com/gitleaks/gitleaks/releases",
    }

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        report = workdir / "gitleaks.json"
        # 'detect' scans git history when available; --no-git scans files only.
        cmd = [exe, "detect", "--source", ".", "--report-format", "json",
               "--report-path", str(report), "--no-banner", "--exit-code", "0",
               "--redact"]
        if not ctx.is_git_repo:
            cmd.append("--no-git")
        res = run(cmd, cwd=ctx.root)
        if res.timed_out:
            raise ToolFailure("timeout")
        if res.returncode != 0 or not report.exists():
            raise ToolFailure(first_line(res.stderr) or f"exit code {res.returncode}")
        scope = "storia Git + file" if ctx.is_git_repo else "solo file"
        return parse(report.read_text(encoding="utf-8") or "[]", ctx), scope


def parse(text: str, ctx: ProjectContext) -> list[Finding]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ToolFailure(f"output non JSON: {exc}") from exc
    out = []
    for r in data or []:
        commit = r.get("Commit")
        msg = r.get("Description") or r.get("RuleID", "secret")
        if commit:
            msg += f" (commit {commit[:8]})"
        # The secret itself is never copied into the report.
        out.append(Finding(
            tool="gitleaks",
            rule_id=r.get("RuleID", "secret"),
            message=msg,
            severity=Severity.HIGH,
            category=Category.SECRET,
            path=ctx.rel(r.get("File")),
            line=r.get("StartLine"),
            cwe=["CWE-798"],
        ))
    return out
