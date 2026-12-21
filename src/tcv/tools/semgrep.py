"""Opengrep (preferred) or Semgrep CE.

Opengrep keeps cross-function taint analysis open source; with it we pass
`--taint-intrafile`. Semgrep CE is used only as a fallback.
"""

from __future__ import annotations

import json
from pathlib import Path

from tcv.config import Config
from tcv.context import DEFAULT_EXCLUDED_DIRS, ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.runner import first_line, run
from tcv.tools.base import Tool, ToolFailure

# Default rulesets when .tcv.toml does not specify [semgrep].config.
# NOTE: registry rulesets need network access on first run.
DEFAULT_CONFIG = ["p/default"]


class Opengrep(Tool):
    name = "opengrep"
    description = "SAST multi-linguaggio con taint analysis tra funzioni (fallback: semgrep)"
    executables = ("opengrep", "semgrep")
    install = {
        "any": "scarica il binario da https://github.com/opengrep/opengrep/releases "
               "(oppure: pip install semgrep, senza taint tra funzioni)",
    }

    def is_opengrep(self, exe: str) -> bool:
        return "opengrep" in Path(exe).name.lower()

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        configs = cfg.semgrep_config or DEFAULT_CONFIG
        out_file = workdir / "opengrep.json"
        cmd = [exe, "scan", "--json", "--output", str(out_file), "--quiet",
               "--disable-version-check"]
        if self.is_opengrep(exe):
            cmd.append("--taint-intrafile")
        else:
            cmd.append("--metrics=off")
        for c in configs:
            cmd += ["--config", c]
        for e in sorted(DEFAULT_EXCLUDED_DIRS) + cfg.exclude:
            cmd += ["--exclude", e.rstrip("/")]
        cmd.append(".")
        res = run(cmd, cwd=ctx.root, timeout=1800)
        if res.timed_out:
            raise ToolFailure("timeout")
        # 0 = no findings, 1 = findings; >1 = error.
        if res.returncode not in (0, 1) or not out_file.exists():
            raise ToolFailure(first_line(res.stderr) or f"exit code {res.returncode}")
        findings, errors = parse(out_file.read_text(encoding="utf-8"), ctx)
        engine = "opengrep + taint-intrafile" if self.is_opengrep(exe) else "semgrep CE (senza taint tra funzioni)"
        detail = f"{engine}; regole: {', '.join(configs)}"
        if errors:
            detail += f"; {errors} errori di parsing su singoli file"
        return findings, detail


def _cwe(meta: dict) -> list[str]:
    raw = meta.get("cwe") or []
    if isinstance(raw, str):
        raw = [raw]
    out = []
    for c in raw:
        head = str(c).split(":")[0].strip()
        if head.upper().startswith("CWE-"):
            out.append(head.upper())
    return out


def parse(text: str, ctx: ProjectContext) -> tuple[list[Finding], int]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ToolFailure(f"output non JSON: {exc}") from exc
    out = []
    for r in data.get("results", []):
        extra = r.get("extra") or {}
        meta = extra.get("metadata") or {}
        cwe = _cwe(meta)
        category_meta = str(meta.get("category", "")).lower()
        category = Category.SECURITY if (cwe or category_meta == "security") else Category.BUG
        out.append(Finding(
            tool="opengrep",
            rule_id=r.get("check_id", "?"),
            message=" ".join(str(extra.get("message", "")).split()),
            severity=Severity.parse(extra.get("severity")),
            category=category,
            path=ctx.rel(r.get("path")),
            line=(r.get("start") or {}).get("line"),
            cwe=cwe,
            confidence=(str(meta.get("confidence", "")).lower() or None),
        ))
    return out, len(data.get("errors", []))
