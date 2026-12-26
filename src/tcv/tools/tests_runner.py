"""Run the project's own test suite (opt-in) with coverage.

Turns failing tests into findings and reports complex functions that the
tests never execute: that is where logic errors survive unnoticed.
Disabled by default because tests execute the project's code.
"""

from __future__ import annotations

import json
import sys
import xml.etree.ElementTree as ET  # tcv: ignore[B405] legge solo il report JUnit prodotto in locale da pytest
from pathlib import Path

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.runner import first_line, run
from tcv.tools.base import Tool, ToolFailure
from tcv.tools.complexity import function_spans
from tcv.lingua import M_, N_, tr
from tcv.letture import cifre

UNTESTED_MIN_COMPLEXITY = 5


def project_python(root: Path, untrusted: bool = False) -> str:
    """The interpreter of the project's virtual environment, if there is one.

    Not for an untrusted project: its .venv could hold any program."""
    if untrusted:
        return sys.executable
    for venv in (".venv", "venv", "env"):
        for rel in ("Scripts/python.exe", "bin/python"):
            cand = root / venv / rel
            if cand.exists():
                return str(cand)
    return sys.executable


class Tests(Tool):
    name = "tests"
    description = N_("Esegue i test del progetto con la copertura (opzionale, [tests] enabled = true)")
    builtin = True

    def applicable(self, ctx: ProjectContext):
        if not self._enabled:
            return False, tr("disattivato: abilitare [tests] enabled = true in .tcv.toml")
        if not any(ctx.is_test_path(f) for f in ctx.files):
            return False, tr("nessun file di test trovato")
        return True, ""

    _enabled = False

    runs_project_code = True

    def execute(self, ctx, cfg, workdir, cache=None):
        # applicable() does not receive the config: remember the switch first.
        self._enabled = cfg.tests_enabled
        return super().execute(ctx, cfg, workdir)

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        py = project_python(ctx.root)
        junit = workdir / "junit.xml"
        data_file = workdir / ".coverage"
        has_cov = run([py, "-c", "import coverage, pytest"], cwd=ctx.root, timeout=60).returncode == 0
        has_pytest = has_cov or run([py, "-c", "import pytest"], cwd=ctx.root, timeout=60).returncode == 0
        if not has_pytest and not cfg.tests_command:
            raise ToolFailure(tr("pytest non installato in {python} (pip install pytest coverage)", python=py))
        test_cmd = cfg.tests_command or ["pytest", "-q"]
        if test_cmd[0] == "pytest":
            test_cmd = [*test_cmd, "-p", "no:cacheprovider", f"--junitxml={junit}"]
        if has_cov and test_cmd[0] == "pytest":
            cmd = [py, "-m", "coverage", "run", f"--data-file={data_file}", "--source=.",
                   "--omit=*/.venv/*,*/venv/*,*/env/*,*/site-packages/*", "-m", *test_cmd]
        elif test_cmd[0] == "pytest":
            cmd = [py, "-m", *test_cmd]
        else:
            cmd = test_cmd
        res = run(cmd, cwd=ctx.root, timeout=cfg.tests_timeout)
        if res.timed_out:
            raise ToolFailure(tr("i test non sono terminati entro {secondi} s", secondi=cfg.tests_timeout))
        # pytest: 0 ok, 1 failures, 5 no tests collected
        if res.returncode not in (0, 1, 5):
            raise ToolFailure(first_line(res.stderr) or first_line(res.stdout) or f"exit code {res.returncode}")
        findings = parse_junit(junit.read_text(encoding="utf-8"), ctx) if junit.exists() else []
        if res.returncode == 1 and not findings:
            findings.append(Finding(tool="tests", rule_id="tests-failed", message=M_("la suite di test fallisce"),
                                    severity=Severity.HIGH, category=Category.BUG))
        detail = tr("senza copertura (pip install coverage)")
        if has_cov and data_file.exists():
            cov_json = workdir / "coverage.json"
            run([py, "-m", "coverage", "json", f"--data-file={data_file}", "-o", str(cov_json)],
                cwd=ctx.root, timeout=300)
            if cov_json.exists():
                cov = json.loads(cov_json.read_text(encoding="utf-8"))
                total = (cov.get("totals") or {}).get("percent_covered")
                untested = untested_functions(cov, ctx)
                findings += untested
                detail = (f"copertura {total:.0f}%" if isinstance(total, (int, float)) else "copertura") + \
                          f"; {len(untested)} funzioni complesse mai eseguite dai test"
        return findings, detail


def parse_junit(text: str, ctx: ProjectContext) -> list[Finding]:
    try:
        root = ET.fromstring(text)  # tcv: ignore[B314] report JUnit generato in locale da pytest
    except ET.ParseError as exc:
        raise ToolFailure(tr("report JUnit non valido: {errore}", errore=exc)) from exc
    out = []
    for case in root.iter("testcase"):
        for kind in ("failure", "error"):
            el = case.find(kind)
            if el is None:
                continue
            path = case.get("file")
            if not path and case.get("classname"):
                path = str(case.get("classname")).replace(".", "/") + ".py"
            msg = (el.get("message") or (el.text or "").strip().splitlines()[-1:] or [""])
            msg = msg if isinstance(msg, str) else msg[0]
            out.append(Finding(
                tool="tests", rule_id=f"test-{kind}",
                message=(M_("test fallito: {nome}: {msg}", nome=case.get("name"), msg=msg[:300]) if kind == "failure"
                         else M_("test in errore: {nome}: {msg}", nome=case.get("name"), msg=msg[:300])),
                severity=Severity.HIGH, category=Category.BUG,
                path=ctx.rel(path) if path else None,
                line=int(case.get("line") or 0) + 1 if cifre(case.get("line") or "") else None,
            ))
    return out


def untested_functions(cov: dict, ctx: ProjectContext) -> list[Finding]:
    out = []
    for path, info in (cov.get("files") or {}).items():
        rel = ctx.rel(path)
        if not rel or ctx.is_test_path(rel) or not rel.endswith(".py"):
            continue
        executed = set(info.get("executed_lines") or [])
        try:
            text = (ctx.root / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for name, start, end, score in function_spans(text):
            if score < UNTESTED_MIN_COMPLEXITY:
                continue
            if not any(start < n <= end for n in executed):
                out.append(Finding(
                    tool="tests", rule_id="untested-complex-function",
                    message=M_("'{nome}' (complessita' {n}) non viene mai eseguita dai test", nome=name, n=score),
                    severity=Severity.MEDIUM if score >= 10 else Severity.LOW,
                    category=Category.QUALITY, path=rel, line=start,
                ))
    return out
