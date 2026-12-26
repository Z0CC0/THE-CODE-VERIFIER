import json
from pathlib import Path

import pytest

from tcv.dedup import deduplicate
from tcv.config import Config
from tcv.context import build_context
from tcv.models import Category, Severity
from tcv.runner import which
from tcv.tools import extra
from tcv.tools.complexity import function_complexities, severity_for
from tcv.tools.semgrep import BUNDLED_RULES, Opengrep, parse as parse_semgrep


def _motore_o_salta() -> None:
    """Opengrep o semgrep, cercati mentre il collaudo gira (con strumenti_veri anche nella cartella degli strumenti di
    TCV, in sola lettura): alla raccolta l'ambiente non e' ancora quello del collaudo."""
    if not which("opengrep", "semgrep"):
        pytest.skip("opengrep/semgrep non installato")


def test_shellcheck(ctx):
    out = json.dumps({"comments": [{"file": "run.sh", "line": 3, "level": "warning",
                                    "code": 2086, "message": "Double quote"}]})
    [f] = extra.parse_shellcheck(out, ctx)
    assert f.rule_id == "SC2086" and f.cwe == ["CWE-78"] and f.severity is Severity.MEDIUM


def test_hadolint(ctx):
    [f] = extra.parse_hadolint(json.dumps([{"file": "Dockerfile", "line": 1, "code": "DL3006",
                                            "level": "warning", "message": "tag"}]), ctx)
    assert f.rule_id == "DL3006" and f.category is Category.SUPPLY_CHAIN


def test_checkov_list_and_dict(ctx):
    rep = {"results": {"failed_checks": [{"check_id": "CKV_AWS_1", "check_name": "x",
                                          "file_path": "/main.tf", "file_line_range": [4, 9],
                                          "severity": None}]}}
    for payload in (rep, [rep]):
        [f] = extra.parse_checkov(json.dumps(payload), ctx)
        assert f.path == "main.tf" and f.line == 4 and f.severity is Severity.MEDIUM


def test_osv(ctx):
    out = json.dumps({"results": [{"source": {"path": str(ctx.root / "requirements.txt")},
        "packages": [{"package": {"name": "requests", "version": "2.0"},
                      "vulnerabilities": [{"id": "GHSA-x", "aliases": ["CVE-2024-1", "PYSEC-1"],
                                           "summary": "bad"}],
                      "groups": [{"ids": ["GHSA-x", "PYSEC-1"], "max_severity": "7.5"}]}]}]})
    [f] = extra.parse_osv(out, ctx)
    assert f.rule_id == "GHSA-x" and f.severity is Severity.HIGH and "CVE-2024-1" in f.aliases
    assert f.package == "requests" and f.path == "requirements.txt"


def test_pip_audit(ctx):
    out = json.dumps({"dependencies": [{"name": "requests", "version": "2.0", "vulns": [
        {"id": "PYSEC-1", "fix_versions": ["2.32"], "aliases": ["CVE-2024-1"], "description": "d"}]},
        {"name": "ok", "version": "1", "vulns": []}]})
    [f] = extra.parse_pip_audit(out, ctx, "requirements.txt")
    assert f.package == "requests" and "2.32" in f.message


def test_dependency_dedup_across_tools(ctx):
    osv = extra.parse_osv(json.dumps({"results": [{"source": {"path": "requirements.txt"},
        "packages": [{"package": {"name": "requests", "version": "2.0"},
                      "vulnerabilities": [{"id": "GHSA-x", "aliases": ["CVE-2024-1"]}],
                      "groups": [{"ids": ["GHSA-x"], "max_severity": "9.8"}]}]}]}), ctx)
    pa = extra.parse_pip_audit(json.dumps({"dependencies": [{"name": "Requests", "version": "2.0",
        "vulns": [{"id": "PYSEC-1", "aliases": ["CVE-2024-1"]}]}]}), ctx, "requirements.txt")
    out = deduplicate(osv + pa)
    assert len(out) == 1 and out[0].tool == "osv-scanner" and out[0].also_reported_by == ["pip-audit"]


def test_eslint(ctx):
    out = json.dumps([{"filePath": str(ctx.root / "a.js"), "messages": [
        {"ruleId": "no-eval", "severity": 2, "message": "eval", "line": 2},
        {"ruleId": "no-unused-vars", "severity": 1, "message": "x", "line": 3}]}])
    a, b = extra.parse_eslint(out, ctx)
    assert a.category is Category.SECURITY and a.severity is Severity.MEDIUM
    assert b.category is Category.BUG and b.path == "a.js"


def test_cppcheck(ctx):
    xml = ('noise\n<?xml version="1.0"?><results version="2"><errors>'
           '<error id="nullPointer" severity="error" msg="Null" cwe="476">'
           '<location file="a.c" line="7"/></error>'
           '<error id="missingInclude" severity="information" msg="i"/></errors></results>')
    [f] = extra.parse_cppcheck(xml, ctx)
    assert f.cwe == ["CWE-476"] and f.line == 7 and f.severity is Severity.HIGH


def test_golangci(ctx):
    out = json.dumps({"Issues": [{"FromLinter": "gosec", "Text": "G101", "Pos": {"Filename": "a.go", "Line": 3}},
                                 {"FromLinter": "errcheck", "Text": "e", "Pos": {"Filename": "a.go", "Line": 4}}]})
    a, b = extra.parse_golangci(out, ctx)
    assert a.category is Category.SECURITY and b.category is Category.BUG


def test_complexity():
    src = '''
def simple(x):
    return x

def busy(a, b):
    if a and b or a:
        for i in range(3):
            if i:
                pass
    elif b:
        while a:
            a -= 1
    try:
        pass
    except ValueError:
        pass
    return [x for x in a if x]

class K:
    def m(self):
        def inner():
            if 1:
                pass
        return inner
'''
    got = {name: score for name, _, score in function_complexities(src)}
    assert got["simple"] == 1
    assert got["busy"] == 1 + 1 + 2 + 1 + 1 + 1 + 1 + 1 + 2  # if, boolop(3 values), for, if, elif, while, except, comp+if
    assert got["K.m"] == 1 and got["K.m.inner"] == 2
    assert severity_for(16, 15) is Severity.LOW and severity_for(45, 15) is Severity.MEDIUM  # 1.1.4: mai grave


def test_bundled_rule_ids_are_shortened(ctx):
    out = json.dumps({"results": [{"check_id": "home.x.src.tcv.rules.tcv-python-external-to-shell",
                                   "path": "a.py", "start": {"line": 1},
                                   "extra": {"severity": "ERROR", "message": "m",
                                             "metadata": {"cwe": ["CWE-78: x"]}}}]})
    [f], _ = parse_semgrep(out, ctx)
    assert f.rule_id == "tcv-python-external-to-shell"


def test_bundled_rules_on_real_engine(tmp_path, strumenti_veri):
    _motore_o_salta()
    import subprocess
    (tmp_path / "a.py").write_text(
        "import os, subprocess, sqlite3\n"
        "cmd = input()\n"
        "subprocess.call(cmd, shell=True)\n"           # 3: flagged
        "subprocess.call(['ls', cmd])\n"               # 4: not flagged
        "n = int(os.getenv('N'))\n"
        "c = sqlite3.connect('x')\n"
        "c.execute(f'SELECT * FROM t LIMIT {n}')\n"    # 7: sanitized by int()
        "s = os.getenv('S')\n"
        "c.execute(f\"SELECT * FROM t WHERE s='{s}'\")\n"  # 9: flagged
        "c.execute('SELECT * FROM t WHERE s=?', (s,))\n",  # 10: not flagged
        encoding="utf-8")
    exe = which("opengrep", "semgrep")
    flags = ["--metrics=off"] if "semgrep" in Path(exe).name else []
    cp = subprocess.run([exe, "scan", "--json", "--quiet", *flags, "--config",
                         str(BUNDLED_RULES), str(tmp_path)], capture_output=True, text=True)
    lines = sorted(r["start"]["line"] for r in json.loads(cp.stdout)["results"])
    assert lines == [3, 9]


def test_report_in_system_code_page_does_not_fail(ctx, tmp_path, monkeypatch):
    # Seen on Windows with semgrep 1.190.0: the JSON was written in cp1252.
    from tcv.runner import ProcResult
    from tcv.tools import semgrep
    seen = {}

    def fake_run(cmd, cwd=None, timeout=0, env=None):
        seen.update(env or {})
        report = {"results": [{"check_id": "r", "path": "src/db.py", "start": {"line": 1},
                               "extra": {"severity": "ERROR", "message": "perch\u00e9"}}]}
        Path(cmd[cmd.index("--output") + 1]).write_bytes(
            json.dumps(report, ensure_ascii=False).encode("cp1252"))
        return ProcResult(0, "", "")

    monkeypatch.setattr(semgrep, "run", fake_run)
    findings, _ = Opengrep().scan("semgrep", ctx, Config(), tmp_path)
    assert [f.rule_id for f in findings] == ["r"] and seen["PYTHONUTF8"] == "1"


def test_adapter_on_real_engine_with_non_ascii_source(tmp_path, strumenti_veri):
    _motore_o_salta()
    root, work = tmp_path / "p", tmp_path / "w"
    root.mkdir()
    work.mkdir()
    (root / "a.py").write_text("import subprocess\ncmd = input('perch\u00e9 \u2192 ')\n"
                               "subprocess.call(cmd, shell=True)  # \u00e8 \u2192\n", encoding="utf-8")
    cfg = Config()
    cfg.semgrep_config = [str(BUNDLED_RULES)]
    cfg.bundled_rules = False
    findings, _ = Opengrep().scan(which("opengrep", "semgrep"), build_context(root), cfg, work)
    assert [f.line for f in findings] == [3]


def test_crash_with_exit_code_1_is_a_failure(ctx, tmp_path, monkeypatch):
    # checkov.cmd on Windows: traceback, exit code 1, empty output.
    from tcv.runner import ProcResult
    from tcv.tools.base import ToolFailure
    crash = ProcResult(1, "", "Traceback (most recent call last):\n  File x\nModuleNotFoundError: No module named 'checkov'\n")
    monkeypatch.setattr(extra, "run", lambda *a, **k: crash)
    for tool in (extra.Checkov, extra.ShellCheck, extra.Hadolint, extra.Cppcheck, extra.ESLint):
        with pytest.raises(ToolFailure, match="No module named 'checkov'"):
            tool().scan("x", ctx, Config(), tmp_path)


def test_checkov_on_windows_uses_its_python(tmp_path):
    exe = tmp_path / "Scripts" / "checkov.cmd"
    exe.parent.mkdir()
    assert extra.Checkov._command(str(exe)) == [str(exe)]
    (tmp_path / "python.exe").write_bytes(b"")
    assert extra.Checkov._command(str(exe)) == [str(tmp_path / "python.exe"), "-m", "checkov.main"]


def test_cppcheck_skips_a_broken_copy(tmp_path, monkeypatch):
    # A copy without std.cfg comes first on PATH; the installed one is not on PATH.
    from tcv.runner import ProcResult
    good = tmp_path / "Cppcheck" / "cppcheck.exe"
    good.parent.mkdir()
    good.write_bytes(b"")
    monkeypatch.setenv("ProgramFiles", str(tmp_path))
    monkeypatch.setattr(extra, "current_os", lambda: "windows")
    monkeypatch.setattr(extra, "which", lambda *n: "rotto/cppcheck")
    monkeypatch.setattr(extra, "run", lambda cmd, **k: ProcResult(int("rotto" in cmd[0]), "", ""))
    extra._cppcheck_works.cache_clear()
    try:
        assert extra.Cppcheck().executable() == str(good)
        good.unlink()
        assert extra.Cppcheck().executable() is None
    finally:
        extra._cppcheck_works.cache_clear()


JS_APP = """const express = require('express');
const { exec, execFile } = require('child_process');
const fs = require('fs');
const app = express();
app.get('/a', (req, res) => {
  const name = req.query.name;
  exec(`git log ${name}`);
  execFile('git', ['log', name]);
  const id = parseInt(req.params.id);
  db.query('SELECT * FROM t WHERE id = ' + id);
  db.query('SELECT * FROM u WHERE n = ' + req.body.n);
  db.query('SELECT * FROM u WHERE n = ?', [req.body.n]);
  fs.readFile('/data/' + req.query.f, () => {});
  res.redirect(req.query.next);
  fetch(req.body.url);
  eval(req.body.code);
  /x/.exec(req.query.q);
});
"""
TS_PAGE = """const q: string = location.search;
const el = document.getElementById('x') as HTMLElement;
el.innerHTML = q;
el.textContent = q;
el.innerHTML = DOMPurify.sanitize(q);
document.write(location.hash);
"""


def test_bundled_js_rules_on_real_engine(tmp_path, strumenti_veri):
    _motore_o_salta()
    import subprocess
    (tmp_path / "app.js").write_text(JS_APP, encoding="utf-8")
    (tmp_path / "page.ts").write_text(TS_PAGE, encoding="utf-8")
    exe = which("opengrep", "semgrep")
    flags = ["--metrics=off"] if "semgrep" in Path(exe).name else []
    cp = subprocess.run([exe, "scan", "--json", "--quiet", *flags, "--config",
                         str(BUNDLED_RULES / "javascript-taint.yml"), str(tmp_path)],
                        capture_output=True, text=True, encoding="utf-8")
    found = sorted((Path(r["path"]).name, r["start"]["line"], r["check_id"].rsplit(".", 1)[-1])
                   for r in json.loads(cp.stdout)["results"])
    assert found == [("app.js", 7, "tcv-js-external-to-shell"), ("app.js", 11, "tcv-js-external-to-sql-text"),
                     ("app.js", 13, "tcv-js-external-to-path"), ("app.js", 14, "tcv-js-external-to-redirect"),
                     ("app.js", 15, "tcv-js-external-to-request"), ("app.js", 16, "tcv-js-external-to-code"),
                     ("page.ts", 3, "tcv-js-external-to-html"), ("page.ts", 6, "tcv-js-external-to-html")]


def test_dataflow_trace_becomes_the_data_path(ctx):
    from tcv.tools.semgrep import parse
    loc = lambda line: {"path": str(ctx.root / "src" / "db.py"), "start": {"line": line, "col": 1}}  # noqa: E731
    report = {"results": [{"check_id": "x.tcv-js-external-to-shell", "path": "src/db.py", "start": {"line": 9},
                           "extra": {"message": "m", "severity": "ERROR", "metadata": {"category": "security"},
                                     "dataflow_trace": {
                                         "taint_source": ["CliLoc", [loc(2), "req.query"]],
                                         "intermediate_vars": [{"location": loc(5), "content": "name"}],
                                         "taint_sink": ["CliCall", [[loc(9), "exec(cmd)"], [], ["CliLoc", [loc(9), "exec(cmd)"]]]],
                                     }}}]}
    (f,), _ = parse(json.dumps(report), ctx)
    assert f.trace == [["src/db.py", 2, "req.query"], ["src/db.py", 5, "name"], ["src/db.py", 9, "exec(cmd)"]]
