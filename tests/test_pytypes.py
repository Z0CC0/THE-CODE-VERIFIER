import json

import pytest

from tcv.cli import main
from tcv.models import Category, Severity
from tcv.runner import which
from tcv.tools.pytypes import parse_mypy, parse_vulture


def test_parse_mypy(ctx):
    lines = "\n".join([
        json.dumps({"file": "src/db.py", "line": 9, "message": "Unsupported operand", "hint": "Left is int | None",
                    "code": "operator", "severity": "error"}),
        json.dumps({"file": "src/db.py", "line": 2, "message": "x", "code": "no-redef", "severity": "error"}),
        json.dumps({"file": "src/db.py", "line": 3, "message": "see docs", "code": None, "severity": "note"}),
        "garbage",
    ])
    a, b = parse_mypy(lines, ctx)
    assert a.severity is Severity.MEDIUM and "int | None" in a.message and a.category is Category.BUG
    assert b.severity is Severity.LOW


def test_parse_vulture(ctx):
    text = ("src/db.py:19: unreachable code after 'return' (100% confidence)\n"
            "src/db.py:7: unused function 'use' (60% confidence)\n"
            "src/db.py:1: unused import 'os' (90% confidence)\n"
            "tests/test_db.py:2: unused function 'helper' (60% confidence)\n")
    a, b = parse_vulture(text, ctx)
    assert a.rule_id == "unreachable-code" and a.severity is Severity.MEDIUM
    assert b.rule_id == "unused-function" and b.severity is Severity.INFO


@pytest.mark.skipif(not which("mypy"), reason="mypy non installato")
def test_mypy_finds_cross_file_errors(tmp_path):
    (tmp_path / "b.py").write_text("def price(symbol: str) -> float:\n    return 1.0\n", encoding="utf-8")
    (tmp_path / "a.py").write_text("from b import price\n\ndef call():\n    return price('XAU', 2)\n",
                                   encoding="utf-8")
    out = tmp_path / "r"
    main(["scan", str(tmp_path), "--only", "mypy", "--out", str(out), "--quiet", "--format", "json"])
    data = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert data["tools"][0]["state"] == "ok", data["tools"][0]
    assert any(f["rule_id"] == "call-arg" and f["path"] == "a.py" for f in data["findings"])


def test_mypy_tests_imported_as_package(tmp_path):
    """tests/ senza __init__.py e un test che importa `tests.x`: mypy trova il file due volte."""
    if not which("mypy"):
        pytest.skip("mypy non installato")
    (tmp_path / "src" / "pkg").mkdir(parents=True)
    (tmp_path / "src" / "pkg" / "__init__.py").write_text("def f() -> int:\n    return 1\n", encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_a.py").write_text("X: int = 1\n", encoding="utf-8")
    (tmp_path / "tests" / "test_b.py").write_text(
        "from tests.test_a import X\nfrom pkg import f\n\nY: str = X\nZ: str = f()\n", encoding="utf-8")
    out = tmp_path / "r"
    main(["scan", str(tmp_path), "--only", "mypy", "--out", str(out), "--quiet", "--format", "json"])
    data = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert data["tools"][0]["state"] == "ok", data["tools"][0]
    errori = {(f["path"], f["line"]) for f in data["findings"] if f["tool"] == "mypy"}
    assert {("tests/test_b.py", 4), ("tests/test_b.py", 5)} <= errori  # anche pkg da src/ e' risolto
