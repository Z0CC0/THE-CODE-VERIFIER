from tcv.baseline import compare
from tcv.context import build_context
from tcv.enrich import SourceCache, apply_inline_suppressions, assign_fingerprints, attach_snippets
from tcv.models import Category, Finding, Severity, Status


def F(**kw):
    base = dict(tool="bandit", rule_id="B608", message="m", severity=Severity.MEDIUM,
                category=Category.SECURITY, path="src/q.py", line=3, cwe=["CWE-89"])
    base.update(kw)
    return Finding(**base)


def _project(tmp_path, text):
    (tmp_path / "src").mkdir(exist_ok=True)
    (tmp_path / "src" / "q.py").write_text(text, encoding="utf-8")
    return build_context(tmp_path)


def test_inline_suppression_with_reason(tmp_path):
    ctx = _project(tmp_path, "a\n# tcv: ignore[B608] colonne da elenco fisso\nq = f'x'\n")
    f = F()
    apply_inline_suppressions([f], SourceCache(ctx))
    assert f.status is Status.SUPPRESSED and "elenco fisso" in f.notes[0]


def test_inline_suppression_same_line_and_cwe(tmp_path):
    ctx = _project(tmp_path, "a\nb\nq = f'x'  # tcv: ignore[CWE-89]: valori parametrizzati\n")
    f = F(tool="opengrep", rule_id="x.y.sql")
    apply_inline_suppressions([f], SourceCache(ctx))
    assert f.status is Status.SUPPRESSED


def test_inline_suppression_without_reason_is_ignored(tmp_path):
    ctx = _project(tmp_path, "a\nb\nq = 1  # tcv: ignore[B608]\n")
    f = F()
    apply_inline_suppressions([f], SourceCache(ctx))
    assert f.status is Status.ACTIVE and "senza motivo" in f.notes[0]


def test_inline_suppression_other_rule_not_matched(tmp_path):
    ctx = _project(tmp_path, "a\nb\nq = 1  # tcv: ignore[B101] test\n")
    f = F()
    apply_inline_suppressions([f], SourceCache(ctx))
    assert f.status is Status.ACTIVE


def test_snippet_and_no_snippet_for_secrets(tmp_path):
    ctx = _project(tmp_path, "1\n2\n3\n4\n5\n6\n")
    f = F()
    s = F(category=Category.SECRET, tool="gitleaks")
    attach_snippets([f, s], SourceCache(ctx))
    assert [n for n, _ in f.snippet] == [1, 2, 3, 4, 5]
    assert s.snippet == []


def test_fingerprint_stable_when_lines_shift(tmp_path):
    ctx = _project(tmp_path, "a\nb\nsql = f'SELECT {c}'\n")
    f1 = F(line=3)
    assign_fingerprints([f1], SourceCache(ctx))
    ctx2 = _project(tmp_path, "new\nlines\na\nb\nsql = f'SELECT {c}'\n")
    f2 = F(line=5)
    assign_fingerprints([f2], SourceCache(ctx2))
    assert f1.fingerprint == f2.fingerprint


def test_fingerprint_distinguishes_repeated_lines(tmp_path):
    ctx = _project(tmp_path, "x = eval(a)\nx = eval(a)\n")
    a, b = F(line=1), F(line=2)
    assign_fingerprints([a, b], SourceCache(ctx))
    assert a.fingerprint != b.fingerprint


def test_compare():
    old = {"findings": [
        {"fingerprint": "aaa", "status": "active", "tool": "t", "rule_id": "r", "severity": "high",
         "path": "p", "line": 1, "message": "m"},
        {"fingerprint": "bbb", "status": "active", "tool": "t", "rule_id": "r2", "severity": "low",
         "path": "p", "line": 2, "message": "m"},
        {"fingerprint": "ccc", "status": "suppressed"},
    ]}
    keep, new = F(), F(rule_id="X")
    keep.fingerprint, new.fingerprint = "aaa", "zzz"
    diff = compare([keep, new], old, "old.json")
    assert (keep.baseline, new.baseline) == ("existing", "new")
    assert diff.new == 1 and diff.existing == 1 and [r["rule_id"] for r in diff.resolved] == ["r2"]
