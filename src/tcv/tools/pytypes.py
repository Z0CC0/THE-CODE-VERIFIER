"""Whole-project Python analysis: type checking (mypy) and dead code (vulture).

mypy reads every module of the project together, so it catches errors that
cross file boundaries: a function called with the wrong arguments from
another file, a value that may be None used as a number, a missing attribute.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

from tcv.config import Config
from tcv.context import DEFAULT_EXCLUDED_DIRS, ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.runner import first_line, run
from tcv.tools.base import Tool, ToolFailure
from tcv.tools.tests_runner import project_python

# mypy error codes that usually mean a real runtime failure.
LIKELY_RUNTIME = {"union-attr", "operator", "attr-defined", "call-arg", "arg-type", "index",
                  "return-value", "call-overload", "has-type", "func-returns-value",
                  "name-defined", "assignment", "list-item", "dict-item", "typeddict-item"}


class Mypy(Tool):
    name = "mypy"
    description = "Controllo dei tipi su tutto il progetto Python (errori tra file diversi, None usati come valori)"
    executables = ("mypy",)
    install = {"any": "pip install mypy"}

    def applicable(self, ctx):
        return ctx.has_language("python"), "nessun file Python"

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        cmd = [exe, ".", "-O", "json", "--no-error-summary", "--show-error-codes",
               "--ignore-missing-imports", "--cache-dir", str(workdir / "mypy-cache"),
               "--python-executable", project_python(ctx.root, cfg.untrusted),
               "--exclude", "|".join(re.escape(d) for d in sorted(DEFAULT_EXCLUDED_DIRS)
                                     + [e.rstrip("/") for e in cfg.exclude])]
        if cfg.types_check_untyped:
            cmd.append("--check-untyped-defs")
        if cfg.untrusted:  # mypy plugins named in the project's config are Python code
            empty = workdir / "mypy.ini"
            empty.write_text("[mypy]\n", encoding="utf-8")
            cmd += ["--config-file", str(empty)]
        res = run(cmd, cwd=ctx.root, timeout=cfg.timeout)
        if res.returncode == 2 and "found twice under different module names" in res.stdout + res.stderr:
            # tests/ senza __init__.py importati anche come tests.x: nomi dei moduli dai percorsi,
            # con src/ come radice se il progetto la usa
            radici = [d for d in ("src",) if (ctx.root / d).is_dir()]
            res = run([*cmd, "--explicit-package-bases"], cwd=ctx.root, timeout=cfg.timeout,
                      env={"MYPYPATH": os.pathsep.join(radici)} if radici else None)
        if res.timed_out:
            raise ToolFailure("timeout")
        if res.returncode not in (0, 1):
            raise ToolFailure(first_line(res.stderr) or first_line(res.stdout) or f"exit code {res.returncode}")
        if res.returncode == 1 and not res.stdout.lstrip().startswith("{"):
            # e.g. "duplicate module named": a configuration problem, not findings
            raise ToolFailure(first_line(res.stdout) or first_line(res.stderr))
        mode = "anche funzioni senza annotazioni" if cfg.types_check_untyped else "solo funzioni annotate"
        return parse_mypy(res.stdout, ctx), mode


def parse_mypy(text: str, ctx: ProjectContext) -> list[Finding]:
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            r = json.loads(line)
        except json.JSONDecodeError:
            continue
        if r.get("severity") != "error":
            continue
        code = r.get("code") or "error"
        msg = r.get("message", "")
        if r.get("hint"):
            msg += f" ({r['hint'].splitlines()[0]})"
        out.append(Finding(
            tool="mypy", rule_id=code, message=msg,
            severity=Severity.MEDIUM if code in LIKELY_RUNTIME else Severity.LOW,
            category=Category.BUG, path=ctx.rel(r.get("file")), line=r.get("line"),
        ))
    return out


_VULTURE_RE = re.compile(r"^(?P<path>.+?):(?P<line>\d+): (?P<msg>.+?) \((?P<conf>\d+)% confidence")


class Vulture(Tool):
    name = "vulture"
    description = "Codice morto Python: codice irraggiungibile, funzioni e classi mai usate"
    executables = ("vulture",)
    install = {"any": "pip install vulture"}

    def applicable(self, ctx):
        return ctx.has_language("python"), "nessun file Python"

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        excludes = ",".join(f"*/{d}/*" for d in sorted(DEFAULT_EXCLUDED_DIRS)) + "," + \
                   ",".join(e.rstrip("/") for e in cfg.exclude)
        res = run([exe, ".", "--min-confidence", "60", "--exclude", excludes.strip(",")],
                  cwd=ctx.root, timeout=cfg.timeout)
        if res.timed_out:
            raise ToolFailure("timeout")
        # 0 = nothing, 3 = dead code found; 1/2 = errors
        if res.returncode not in (0, 3):
            raise ToolFailure(first_line(res.stderr) or first_line(res.stdout) or f"exit code {res.returncode}")
        return parse_vulture(res.stdout, ctx), ""


def parse_vulture(text: str, ctx: ProjectContext) -> list[Finding]:
    out = []
    for line in text.splitlines():
        m = _VULTURE_RE.match(line.strip())
        if not m:
            continue
        msg, conf, path = m.group("msg"), int(m.group("conf")), ctx.rel(m.group("path"))
        if ctx.is_test_path(path):
            continue
        if msg.startswith("unreachable code"):
            rule, sev, cat = "unreachable-code", Severity.MEDIUM, Category.BUG
            msg = "codice irraggiungibile: " + msg
        elif msg.startswith(("unused import", "unused variable", "unused argument")):
            continue  # already covered by ruff, and function arguments are often required
        else:
            rule = "unused-" + msg.split()[1] if len(msg.split()) > 1 else "unused"
            sev, cat = Severity.INFO, Category.QUALITY
            msg = f"{msg} (probabilita' {conf}%: verificare usi dinamici prima di rimuovere)"
        out.append(Finding(tool="vulture", rule_id=rule, message=msg, severity=sev, category=cat,
                           path=path, line=int(m.group("line"))))
    return out
