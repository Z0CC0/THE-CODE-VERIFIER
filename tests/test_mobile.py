"""SwiftLint e detekt: solo regole di difetti, letti dai loro report."""

import json

import pytest

from tcv.models import Category, Severity, ToolState
from tcv.tools import mobile


def test_parse_swiftlint(ctx):
    out = mobile.parse_swiftlint(json.dumps([
        {"file": str(ctx.root / "App" / "A.swift"), "line": 3, "character": 9, "severity": "Error",
         "type": "Force Cast", "rule_id": "force_cast", "reason": "Force casts should be avoided"},
        {"file": str(ctx.root / "B.swift"), "line": 1, "severity": "Warning", "rule_id": "force_unwrapping",
         "reason": "Force unwrapping should be avoided"}]), ctx)
    assert [(f.rule_id, f.path, f.line, f.severity, f.category) for f in out] == [
        ("force_cast", "App/A.swift", 3, Severity.MEDIUM, Category.BUG),
        ("force_unwrapping", "B.swift", 1, Severity.LOW, Category.BUG)]


def test_swiftlint_config_has_only_defect_rules(tmp_path):
    testo = mobile._swiftlint_config(tmp_path, ["vendor/"]).read_text(encoding="utf-8")
    assert "only_rules:" in testo and "  - force_cast" in testo and "line_length" not in testo
    assert '  - "vendor"' in testo and '  - "Pods"' in testo


def test_swiftlint_on_windows_runs_without_the_swift_toolchain(monkeypatch, tmp_path):
    """Lo zip ufficiale per Windows ha solo swiftlint.exe: senza sourcekitdInProc.dll parte con
    --disable-sourcekit (le regole di TCV non usano SourceKit); con la toolchain si lancia come prima."""
    from tcv.config import Config
    from tcv.context import build_context
    from tcv.runner import ProcResult
    from tcv.tools.base import ToolFailure

    (tmp_path / "a.swift").write_text("let b = a as! Int\n", encoding="utf-8")
    monkeypatch.setattr(mobile, "current_os", lambda: "windows")
    monkeypatch.setattr(mobile.SwiftLint, "executable", lambda self: "C:/x/swiftlint.exe")
    monkeypatch.setattr(mobile.shutil, "which", lambda name: None)
    monkeypatch.setattr("tcv.tools.base.which", lambda *n: None)
    assert mobile.SwiftLint().availability()[0] is ToolState.OK
    chiamate = []
    risposta = ProcResult(2, json.dumps([{"file": str(tmp_path / "a.swift"), "line": 1, "rule_id": "force_cast",
                                          "severity": "Error", "reason": "Force casts should be avoided"}]), "", False)
    monkeypatch.setattr(mobile, "run", lambda cmd, **kw: chiamate.append(cmd) or risposta)
    ctx = build_context(tmp_path)
    findings, _ = mobile.SwiftLint().scan("C:/x/swiftlint.exe", ctx, Config(), tmp_path)
    assert [f.rule_id for f in findings] == ["force_cast"] and chiamate[-1][-1] == "--disable-sourcekit"
    monkeypatch.setattr(mobile, "run", lambda cmd, **kw: chiamate.append(cmd) or ProcResult(
        132, "", "library_wrapper.swift:63: Fatal error: Loading sourcekitdInProc.dll failed.", False))
    with pytest.raises(ToolFailure, match="tcv setup --only swiftlint"):
        mobile.SwiftLint().scan("C:/x/swiftlint.exe", ctx, Config(), tmp_path)
    monkeypatch.setattr(mobile.shutil, "which", lambda name: "C:/Swift/bin/sourcekitdInProc.dll")
    monkeypatch.setattr(mobile, "run", lambda cmd, **kw: chiamate.append(cmd) or risposta)
    mobile.SwiftLint().scan("C:/x/swiftlint.exe", ctx, Config(), tmp_path)
    assert "--disable-sourcekit" not in chiamate[-1]


def test_parse_detekt_keeps_only_defects(ctx):
    def r(rid, line, level="warning"):
        return {"ruleId": rid, "level": level, "message": {"text": rid.split(".")[-1]},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": (ctx.root / "src" / "a.kt").as_uri()},
                                                    "region": {"startLine": line}}}]}
    sarif = {"runs": [{"results": [r("detekt.potential-bugs.UnsafeCallOnNullableType", 2),
                                   r("detekt.style.MagicNumber", 3), r("detekt.coroutines.GlobalCoroutineUsage", 4),
                                   r("detekt.exceptions.TooGenericExceptionCaught", 5, "error")]}]}
    out = mobile.parse_detekt(json.dumps(sarif), ctx)
    assert [(f.rule_id, f.path, f.line, f.severity) for f in out] == [
        ("UnsafeCallOnNullableType", "src/a.kt", 2, Severity.MEDIUM),
        ("GlobalCoroutineUsage", "src/a.kt", 4, Severity.MEDIUM),
        ("TooGenericExceptionCaught", "src/a.kt", 5, Severity.MEDIUM)]


def test_tools_say_which_runtime_is_missing(monkeypatch):
    """golangci-lint senza Go, phpstan senza PHP, detekt senza Java: «manca», non un errore a meta' scansione."""
    from tcv.tools import base
    from tcv.tools.extra import GolangciLint
    monkeypatch.setattr(GolangciLint, "executable", lambda self: "/x/golangci-lint")
    monkeypatch.setattr(base, "which", lambda *n: None)
    state, hint = GolangciLint().availability()
    assert state is ToolState.MISSING and hint == "c'e' ma per funzionare serve go"
    monkeypatch.setattr(base, "which", lambda *n: "/usr/bin/go")
    assert GolangciLint().availability()[0] is ToolState.OK
