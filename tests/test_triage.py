from tcv.config import Config, Suppression, load_config
from tcv.dedup import deduplicate
from tcv.filters import triage
from tcv.models import Category, Finding, Severity, Status
from tcv.scoring import compute
from tcv.tools.supplychain import check_dockerfile, check_requirements, check_workflow


def F(**kw):
    base = dict(tool="bandit", rule_id="X", message="m", severity=Severity.MEDIUM,
                category=Category.SECURITY, path="src/db.py", line=1)
    base.update(kw)
    return Finding(**base)


def test_assert_in_tests_suppressed(ctx):
    f = F(rule_id="B101", path="tests/test_db.py", severity=Severity.LOW)
    triage([f], ctx, Config())
    assert f.status is Status.SUPPRESSED


def test_assert_outside_tests_kept(ctx):
    f = F(rule_id="B101", path="src/db.py", severity=Severity.LOW)
    triage([f], ctx, Config())
    assert f.status is Status.ACTIVE


def test_framework_mismatch(ctx):
    f = F(tool="opengrep", rule_id="python.sqlalchemy.security.sqlalchemy-execute-raw-query",
          severity=Severity.HIGH, cwe=["CWE-89"])
    triage([f], ctx, Config())
    assert f.status is Status.SUPPRESSED and "sqlalchemy" in f.notes[0]


def test_framework_match_kept(project):
    from tcv.context import build_context
    (project / "src" / "orm.py").write_text("from sqlalchemy import text\n", encoding="utf-8")
    ctx = build_context(project)
    f = F(tool="opengrep", rule_id="python.sqlalchemy.security.sqlalchemy-execute-raw-query")
    triage([f], ctx, Config())
    assert f.status is Status.ACTIVE


def test_weak_hash_downgraded_and_usedforsecurity_suppressed(ctx):
    md5 = F(rule_id="B324", line=6, severity=Severity.HIGH)
    sha1 = F(rule_id="B324", line=9, severity=Severity.HIGH)
    triage([md5, sha1], ctx, Config())
    assert md5.status is Status.ACTIVE and md5.severity is Severity.LOW
    assert md5.original_severity is Severity.HIGH
    assert sha1.status is Status.SUPPRESSED


def test_security_in_tests_downgraded(ctx):
    f = F(rule_id="B602", path="tests/test_db.py", severity=Severity.HIGH)
    triage([f], ctx, Config())
    assert f.severity is Severity.MEDIUM


def test_config_suppression(ctx):
    cfg = Config(suppressions=[Suppression(rule="B608", reason="allow-list", path="src/*.py")])
    f = F(rule_id="B608")
    g = F(rule_id="B608", path="other/x.py")
    triage([f, g], ctx, cfg)
    assert f.status is Status.SUPPRESSED and g.status is Status.ACTIVE


def test_load_config(project):
    (project / ".tcv.toml").write_text(
        '[scan]\nexclude=["vendor/"]\ndisable=["Ruff"]\n'
        '[semgrep]\nconfig=["p/python"]\n'
        '[[suppress]]\nrule="B608"\nreason="ok"\n', encoding="utf-8")
    cfg = load_config(project)
    assert cfg.exclude == ["vendor/"] and cfg.disable == ["ruff"]
    assert cfg.semgrep_config == ["p/python"] and cfg.suppressions[0].rule == "B608"


def test_dedup_merges_same_cwe_keeps_highest():
    a = F(tool="bandit", rule_id="B602", cwe=["CWE-78"], severity=Severity.MEDIUM)
    b = F(tool="opengrep", rule_id="shell-true", cwe=["CWE-78"], severity=Severity.HIGH)
    c = F(tool="bandit", rule_id="B608", cwe=["CWE-89"])
    out = deduplicate([a, b, c])
    assert len(out) == 2
    merged = next(f for f in out if f.cwe == ["CWE-78"])
    assert merged.tool == "opengrep" and merged.also_reported_by == ["bandit"]


def test_dedup_overlapping_cwe_lists_and_same_rule():
    a = F(tool="opengrep", rule_id="mutable-tag", cwe=["CWE-1357", "CWE-353"], category=Category.SECURITY)
    b = F(tool="supplychain", rule_id="unpinned-action", cwe=["CWE-829", "CWE-1357"],
          category=Category.SUPPLY_CHAIN, severity=Severity.LOW)
    c = F(tool="ruff", rule_id="F401", cwe=[])
    d = F(tool="ruff", rule_id="F401", cwe=[])
    out = deduplicate([a, b, c, d])
    assert len(out) == 2
    assert out[0].tool == "opengrep" and out[0].also_reported_by == ["supplychain"]
    assert "CWE-829" in out[0].cwe


def test_score_ignores_suppressed_and_weights_severity():
    many_low = [F(severity=Severity.LOW) for _ in range(10)]
    noise = [F(severity=Severity.HIGH) for _ in range(1000)]
    for n in noise:
        n.status = Status.SUPPRESSED
    s = compute(many_low + noise)
    assert s.security == 80  # W = 5 -> 100/1.25
    assert compute([]).security == 100
    assert compute([F(severity=Severity.HIGH), F(severity=Severity.HIGH)]).security == 50


def test_style_does_not_hit_security_score():
    s = compute([F(category=Category.BUG, severity=Severity.HIGH)])
    assert s.security == 100 and s.quality < 100


def test_supplychain_checks():
    reqs = check_requirements("requirements.txt", "pandas\nnumpy==1.2\n# c\n-r x.txt\ngit+https://x\nrequests>=2 # c\n")
    assert [f.line for f in reqs] == [1, 6]
    wf = check_workflow("ci.yml", "steps:\n  - uses: actions/checkout@v4\n  - uses: a/b@" + "a" * 40 + "\n  - uses: ./local\n")
    assert len(wf) == 1 and "checkout@v4" in wf[0].message
    df = check_dockerfile("Dockerfile", "FROM python\nFROM node:20\nFROM scratch\nFROM alpine:latest AS x\n")
    assert [f.line for f in df] == [1, 4]
