"""Parsers of the adapters taken from CodeGuard (Java, PHP, Ruby, C#, C/C++)."""

import json

from tcv.context import build_context
from tcv.models import Category, Severity
from tcv.tools.languages import (parse_brakeman, parse_dotnet, parse_flawfinder, parse_phpstan, parse_pmd,
                                 parse_psalm, parse_rubocop, parse_spotbugs)


def _ctx(tmp_path, *files):
    for f in files:
        p = tmp_path / f
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("x\n", encoding="utf-8")
    return build_context(tmp_path)


def test_pmd_categories_and_paths(tmp_path):
    ctx = _ctx(tmp_path, "src/main/java/A.java")
    xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<pmd xmlns="http://pmd.sourceforge.net/report/2.0.0" version="7.9.0">
<file name="{tmp_path / 'src/main/java/A.java'}">
<violation beginline="3" endline="3" rule="EmptyCatchBlock" ruleset="Error Prone" priority="3">Empty catch block</violation>
<violation beginline="9" rule="HardCodedCryptoKey" ruleset="Security" priority="2">Hard coded key</violation>
<violation beginline="12" rule="UseVarargs" ruleset="Best Practices" priority="4">Use varargs</violation>
</file></pmd>"""
    out = parse_pmd(xml, ctx)
    assert [f.category for f in out] == [Category.BUG, Category.SECURITY, Category.QUALITY]
    assert out[0].path == "src/main/java/A.java" and out[0].line == 3
    assert out[1].severity is Severity.MEDIUM and out[2].severity is Severity.LOW


def test_spotbugs_maps_source_path_and_cwe(tmp_path):
    ctx = _ctx(tmp_path, "src/main/java/com/x/Db.java")
    xml = """<BugCollection><BugInstance type="SQL_INJECTION_JDBC" priority="1" category="SECURITY">
<ShortMessage>SQL injection</ShortMessage><LongMessage>Possible SQL injection in Db.find</LongMessage>
<SourceLine classname="com.x.Db" start="42" sourcepath="com/x/Db.java"/></BugInstance>
<BugInstance type="NP_NULL_ON_SOME_PATH" priority="2" category="CORRECTNESS">
<LongMessage>Null pointer</LongMessage><SourceLine start="7" sourcepath="com/x/Db.java"/></BugInstance>
<BugPattern type="SQL_INJECTION_JDBC" cweid="89"/></BugCollection>"""
    sql, npe = parse_spotbugs(xml, ctx)
    assert sql.category is Category.SECURITY and sql.severity is Severity.HIGH and sql.cwe == ["CWE-89"]
    assert sql.path == "src/main/java/com/x/Db.java" and sql.line == 42
    assert npe.category is Category.BUG and npe.severity is Severity.MEDIUM


def test_phpstan(tmp_path):
    ctx = _ctx(tmp_path, "src/a.php")
    data = {"totals": {}, "files": {str(tmp_path / "src/a.php"): {"messages": [
        {"message": "Call to undefined method Foo::bar().", "line": 5, "identifier": "method.notFound"},
        {"message": "Parameter #1 expects int, string given.", "line": 8, "identifier": "argument.type"}]}}}
    a, b = parse_phpstan(json.dumps(data), ctx)
    assert a.severity is Severity.MEDIUM and b.severity is Severity.LOW and a.path == "src/a.php"


def test_psalm_taint_trace(tmp_path):
    ctx = _ctx(tmp_path, "src/a.php")
    issues = [{"type": "TaintedSql", "severity": "error", "message": "Detected tainted SQL", "is_security": True,
               "cwe_ids": [89], "file_path": str(tmp_path / "src/a.php"), "file_name": "src/a.php", "line_from": 9,
               "taint_trace": [{"label": "$_GET", "file_name": "src/a.php", "file_path": str(tmp_path / "src/a.php"),
                                "line_from": 2}]},
              {"type": "PossiblyNullReference", "severity": "info", "message": "null", "file_name": "src/a.php",
               "line_from": 3}]
    sec, bug = parse_psalm(json.dumps(issues), ctx)
    assert sec.category is Category.SECURITY and sec.severity is Severity.HIGH and sec.cwe == ["CWE-89"]
    assert sec.trace == [["src/a.php", 2, "$_GET"]]
    assert bug.category is Category.BUG and bug.severity is Severity.LOW


def test_rubocop_and_brakeman(tmp_path):
    ctx = _ctx(tmp_path, "app/x.rb")
    rc = {"files": [{"path": "app/x.rb", "offenses": [
        {"cop_name": "Security/Eval", "severity": "convention", "message": "eval", "location": {"start_line": 4}},
        {"cop_name": "Lint/UselessAssignment", "severity": "warning", "message": "x", "location": {"start_line": 6}}]}]}
    sec, lint = parse_rubocop(json.dumps(rc), ctx)
    assert sec.category is Category.SECURITY and sec.severity is Severity.MEDIUM
    assert lint.category is Category.BUG
    bm = {"warnings": [{"warning_type": "SQL Injection", "check_name": "SQL", "message": "Possible SQL injection",
                        "file": "app/x.rb", "line": 10, "confidence": "High", "cwe_id": [89]}]}
    (w,) = parse_brakeman(json.dumps(bm), ctx)
    assert w.severity is Severity.HIGH and w.cwe == ["CWE-89"] and w.confidence == "high"


def test_flawfinder_sarif(tmp_path):
    ctx = _ctx(tmp_path, "src/a.c")
    sarif = {"runs": [{"tool": {"driver": {"rules": [
        {"id": "FF1001", "shortDescription": {"text": "strcpy"},
         "relationships": [{"target": {"id": "CWE-120"}}]}]}},
        "results": [{"ruleId": "FF1001", "level": "error", "message": {"text": "Does not check for buffer overflows"},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/a.c"},
                                                         "region": {"startLine": 12}}}]}]}]}
    (f,) = parse_flawfinder(json.dumps(sarif), ctx)
    assert f.path == "src/a.c" and f.line == 12 and f.cwe == ["CWE-120"] and f.severity is Severity.MEDIUM


def test_dotnet_skips_style(tmp_path):
    ctx = _ctx(tmp_path, "src/A.cs")
    text = (f"{tmp_path / 'src/A.cs'}(4,9): warning CA5350: Do not use weak algorithm [x.csproj]\n"
            f"{tmp_path / 'src/A.cs'}(5,1): warning IDE0005: Using directive is unnecessary [x.csproj]\n"
            f"{tmp_path / 'src/A.cs'}(7,1): warning CA1822: Mark members as static [x.csproj]\n")
    out = parse_dotnet(text, ctx)
    assert [f.rule_id for f in out] == ["CA5350", "CA1822"]
    assert out[0].category is Category.SECURITY and out[0].severity is Severity.MEDIUM


def test_new_tools_registered_and_flags():
    from tcv.tools import all_tools
    tools = {t.name: t for t in all_tools()}
    for name in ("pmd", "spotbugs", "phpstan", "psalm", "rubocop", "brakeman", "flawfinder", "dotnet",
                 "supabase"):
        assert name in tools
    # eslint no: con --untrusted usa le regole di TCV invece della configurazione del progetto
    for name in ("clippy", "phpstan", "psalm", "rubocop", "dotnet", "tests"):
        assert tools[name].runs_project_code, name
    for name in ("trivy", "opengrep", "osv-scanner", "pip-audit", "dependencies", "gitleaks"):
        assert not tools[name].cacheable, name  # databases or rules that change on their own


def test_psalm_needs_composer_autoloader(tmp_path):
    from tcv.tools.languages import Psalm
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.php").write_text("<?php\n", encoding="utf-8")
    (tmp_path / "psalm.xml").write_text("<psalm/>", encoding="utf-8")
    ok, why = Psalm().applicable(build_context(tmp_path))
    assert not ok and "composer install" in why
    (tmp_path / "vendor").mkdir()
    (tmp_path / "vendor" / "autoload.php").write_text("<?php\n", encoding="utf-8")
    assert Psalm().applicable(build_context(tmp_path))[0]


def test_cppcheck_downloaded_copy_wins_over_a_broken_one_on_path(monkeypatch):
    """Strawberry Perl mette nel PATH un cppcheck senza cfg: TCV deve usare quello che ha scaricato."""
    from tcv import download
    from tcv.tools import extra
    monkeypatch.setattr(extra, "which", lambda *n: "C:/strawberry/c/bin/cppcheck.exe")
    monkeypatch.setattr(download, "find", lambda n: "C:/tcv/strumenti/cppcheck/cppcheck.exe")
    monkeypatch.setattr(extra, "_cppcheck_works", lambda exe: "strumenti" in exe)
    assert extra.Cppcheck().executable() == "C:/tcv/strumenti/cppcheck/cppcheck.exe"


def test_eslint_uses_tcv_rules_without_a_project_config_or_when_untrusted(tmp_path, monkeypatch):
    import json as _json
    from tcv.config import Config
    from tcv.context import build_context
    from tcv.runner import ProcResult
    from tcv.tools import extra
    lanciati = []

    def finto_run(cmd, **kw):
        lanciati.append(cmd)
        return ProcResult(0, _json.dumps([{"filePath": str(tmp_path / "a.mjs"), "messages": [
            {"ruleId": "no-dupe-keys", "severity": 2, "message": "Duplicate key 'a'.", "line": 1},
            {"ruleId": None, "fatal": True, "severity": 2, "message": "Parsing error", "line": 3}]}]), "")
    monkeypatch.setattr(extra, "run", finto_run)
    monkeypatch.setattr(extra, "which", lambda *n: "eslint")
    (tmp_path / "a.mjs").write_text("const o = {a: 1, a: 2};\n", encoding="utf-8")
    t = extra.ESLint()
    ctx = build_context(tmp_path)
    assert t.applicable(ctx)[0]
    findings, detail = t.scan("eslint", ctx, Config(), tmp_path)
    assert "-c" in lanciati[-1] and lanciati[-1][lanciati[-1].index("-c") + 1].endswith("eslint-difetti.mjs")
    assert [(f.rule_id, f.line) for f in findings] == [("no-dupe-keys", 1)] and "regole di difetti di TCV" in detail
    (tmp_path / "eslint.config.js").write_text("export default [];\n", encoding="utf-8")
    ctx = build_context(tmp_path)
    t.applicable(ctx)
    t.scan("eslint", ctx, Config(), tmp_path)
    assert "-c" not in lanciati[-1]                       # la configurazione del progetto
    t.scan("eslint", ctx, Config(untrusted=True), tmp_path)
    assert "-c" in lanciati[-1]                           # progetto non fidato: le regole di TCV
    solo_ts = tmp_path / "ts"
    solo_ts.mkdir()
    (solo_ts / "a.ts").write_text("export const a = 1;\n", encoding="utf-8")
    assert not t.applicable(build_context(solo_ts))[0]
