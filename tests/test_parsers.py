"""Parsers are tested against representative tool output, so no scanner
needs to be installed for the test suite to run."""

import json

import pytest

from tcv.models import Category, Severity
from tcv.tools import bandit, clippy, gitleaks, pysa, ruff, semgrep, trivy
from tcv.tools.base import ToolFailure


def test_bandit(ctx):
    out = json.dumps({"results": [{
        "filename": "./src/db.py", "line_number": 5, "issue_severity": "HIGH",
        "issue_confidence": "HIGH", "test_id": "B324", "test_name": "hashlib",
        "issue_text": "Use of weak MD5 hash", "issue_cwe": {"id": 327},
    }], "errors": []})
    [f] = bandit.parse(out, ctx)
    assert (f.rule_id, f.path, f.line, f.severity) == ("B324", "src/db.py", 5, Severity.HIGH)
    assert f.cwe == ["CWE-327"]


def test_bandit_bad_output(ctx):
    with pytest.raises(ToolFailure):
        bandit.parse("not json", ctx)


def test_ruff(ctx):
    out = json.dumps([{"code": "F821", "message": "Undefined name `x`",
                       "filename": str(ctx.root / "src" / "db.py"),
                       "location": {"row": 3, "column": 1}}])
    [f] = ruff.parse(out, ctx)
    assert f.path == "src/db.py" and f.severity is Severity.HIGH and f.category is Category.BUG


def test_semgrep(ctx):
    out = json.dumps({"results": [{
        "check_id": "python.sqlalchemy.security.sqlalchemy-execute-raw-query",
        "path": "src/db.py", "start": {"line": 4, "col": 1},
        "extra": {"message": "raw  query", "severity": "ERROR",
                  "metadata": {"cwe": ["CWE-89: SQL Injection"], "confidence": "LOW"}},
    }], "errors": [{"type": "x"}]})
    findings, errors = semgrep.parse(out, ctx)
    [f] = findings
    assert f.cwe == ["CWE-89"] and f.severity is Severity.HIGH and f.message == "raw query"
    assert f.category is Category.SECURITY and errors == 1


def test_gitleaks_never_copies_secret(ctx):
    out = json.dumps([{"RuleID": "generic-api-key", "Description": "API key",
                       "File": "src/db.py", "StartLine": 2, "Secret": "SUPERSECRET",
                       "Match": "key=SUPERSECRET", "Commit": "abcdef1234567"}])
    [f] = gitleaks.parse(out, ctx)
    assert "SUPERSECRET" not in json.dumps(f.to_dict())
    assert f.category is Category.SECRET and "abcdef12" in f.message


def test_trivy(ctx):
    out = json.dumps({"Results": [{"Target": "requirements.txt", "Vulnerabilities": [{
        "VulnerabilityID": "CVE-2024-1", "PkgName": "requests", "InstalledVersion": "2.0",
        "FixedVersion": "2.32", "Severity": "CRITICAL", "Title": "bad", "CweIDs": ["CWE-20"],
    }]}, {"Target": "Cargo.lock", "Vulnerabilities": None}]})
    [f] = trivy.parse(out, ctx)
    assert f.severity is Severity.CRITICAL and f.category is Category.DEPENDENCY
    assert "2.32" in f.message


def test_pysa(ctx):
    out = 'log line\n[{"path": "src/db.py", "line": 7, "code": 5001, "name": "SQL", "description": "flow"}]'
    [f] = pysa.parse(out, ctx)
    assert f.rule_id == "pysa-5001" and f.line == 7


def _msg(**kw):
    return json.dumps({"reason": "compiler-message", "message": kw})


def test_clippy_lints(ctx):
    lines = "\n".join([
        _msg(level="warning", message="needless return",
             code={"code": "clippy::needless_return"},
             spans=[{"file_name": "src/main.rs", "line_start": 3, "is_primary": True}],
             children=[{"message": "`#[warn(clippy::style)]` on by default"}]),
        _msg(level="warning", message="unused variable", code={"code": "unused_variables"}, spans=[]),
        json.dumps({"reason": "build-finished", "success": True}),
    ])
    findings, errors, ok = clippy.parse(lines, ctx)
    assert ok and not errors and len(findings) == 1
    assert findings[0].rule_id == "clippy::needless_return"


def test_clippy_compile_error_is_not_a_finding(ctx):
    lines = "\n".join([
        _msg(level="error", message="could not find `windows` crate", code=None, spans=[]),
        json.dumps({"reason": "build-finished", "success": False}),
    ])
    findings, errors, ok = clippy.parse(lines, ctx)
    assert findings == [] and errors and not ok


def test_clippy_deny_lints_fail_the_build_but_are_findings(ctx):
    lines = "\n".join([
        _msg(level="error", message="approximate value of PI", code={"code": "clippy::approx_constant"},
             spans=[{"file_name": "src/lib.rs", "line_start": 2, "is_primary": True}]),
        _msg(level="error", message="aborting due to 1 previous error", code=None, spans=[]),
        json.dumps({"reason": "build-finished", "success": False}),
    ])
    findings, errors, ok = clippy.parse(lines, ctx)
    assert [f.rule_id for f in findings] == ["clippy::approx_constant"] and not errors and not ok


def test_clippy_platform_constraints():
    toml = "[target.'cfg(windows)'.dependencies]\nx = '1'\n[target.'cfg(target_os = \"macos\")'.dependencies]\n"
    assert clippy.platform_constraints(toml) == {"windows", "macos"}


def test_clippy_workspace_members_skipped():
    files = {"Cargo.toml": "[workspace]\nmembers=['crates/*']",
             "crates/a/Cargo.toml": "[package]\nname='a'",
             "other/Cargo.toml": "[package]\nname='o'"}
    assert clippy.top_level_manifests(list(files), files.get) == ["Cargo.toml", "other/Cargo.toml"]


def test_shellcheck_unsupported_shell_is_not_a_defect(ctx):
    import json as _json
    from tcv.models import Severity
    from tcv.tools.extra import parse_shellcheck
    out = parse_shellcheck(_json.dumps({"comments": [
        {"file": "a.sh", "line": 1, "code": 1071, "level": "error", "message": "ShellCheck only supports sh/bash"},
        {"file": "b.sh", "line": 2, "code": 2086, "level": "info", "message": "Double quote"}]}), ctx)
    assert [(f.rule_id, f.severity) for f in out] == [("SC1071", Severity.INFO), ("SC2086", Severity.LOW)]
    assert "non e' stato controllato" in out[0].message
