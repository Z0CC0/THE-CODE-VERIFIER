"""SwiftLint e detekt: solo regole di difetti, letti dai loro report."""

import json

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


def test_swiftlint_on_windows_needs_the_swift_toolchain(monkeypatch):
    monkeypatch.setattr(mobile, "current_os", lambda: "windows")
    monkeypatch.setattr(mobile.SwiftLint, "executable", lambda self: "C:/x/swiftlint.exe")
    monkeypatch.setattr(mobile.shutil, "which", lambda name: None)
    state, hint = mobile.SwiftLint().availability()
    assert state is ToolState.MISSING and "toolchain di Swift" in hint
    monkeypatch.setattr(mobile.shutil, "which", lambda name: "C:/Swift/bin/sourcekitdInProc.dll")
    assert mobile.SwiftLint().availability()[0] is ToolState.OK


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
