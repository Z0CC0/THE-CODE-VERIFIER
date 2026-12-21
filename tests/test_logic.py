import json
import textwrap

from tcv.cli import main
from tcv.tools.logic import check_source


def rules(src):
    return [(r, line) for r, line, _, _ in check_source(textwrap.dedent(src))]


def test_discarded_results():
    got = rules("""
        s = " a "
        s.strip()
        s = s.strip()
        s.replace("a", "b")
        sorted([3, 1])
        int("5")
        os.replace(a, b)
        p.replace(dst)
        t.join()
        ",".join(items)
        df.fillna(0)
        df.fillna(0, inplace=True)
    """)
    assert got == [("result-discarded", 3), ("result-discarded", 5), ("result-discarded", 6),
                   ("result-discarded", 11), ("result-discarded", 12)]


def test_float_equality():
    assert rules("if price == 0.1:\n    pass\nif n == 1:\n    pass\nif 0.5 != x:\n    pass\n") == [
        ("float-equality", 1), ("float-equality", 5)]


def test_mutation_while_iterating():
    got = rules("""
        for o in orders:
            if o.done:
                orders.remove(o)
        for o in list(orders):
            orders.remove(o)
        for k in d:
            del d[k]
    """)
    assert got == [("mutated-while-iterating", 4), ("mutated-while-iterating", 8)]
    assert rules("""
        for o in orders:
            if o.done:
                orders.remove(o)
                break
        for k in d:
            if k == wanted:
                del d[k]
                return
    """) == []


def test_tests_runner_end_to_end(tmp_path):
    (tmp_path / "calc.py").write_text(textwrap.dedent("""
        def add(a, b):
            return a + b

        def risky(x):
            if x > 1 and x < 5 or x == 7:
                for i in range(x):
                    if i % 2:
                        x += i
                    elif i % 3:
                        x -= 1
            return x
    """), encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_calc.py").write_text(textwrap.dedent("""
        import sys, pathlib
        sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
        from calc import add

        def test_ok():
            assert add(1, 2) == 3

        def test_bad():
            assert add(1, 2) == 4
    """), encoding="utf-8")
    (tmp_path / ".tcv.toml").write_text("[tests]\nenabled = true\n", encoding="utf-8")
    out = tmp_path / "r"
    main(["scan", str(tmp_path), "--only", "tests", "--out", str(out), "--quiet", "--format", "json"])
    data = json.loads((out / "report.json").read_text(encoding="utf-8"))
    tool = data["tools"][0]
    assert tool["state"] == "ok", tool
    ids = {f["rule_id"] for f in data["findings"]}
    assert "test-failure" in ids
    msgs = " ".join(f["message"] for f in data["findings"])
    assert "test_bad" in msgs
    try:
        import coverage  # noqa: F401
    except ImportError:
        return
    assert "untested-complex-function" in ids and "risky" in msgs


def test_tests_disabled_by_default(project, tmp_path):
    out = tmp_path / "r"
    main(["scan", str(project), "--only", "tests", "--out", str(out), "--quiet", "--format", "json"])
    data = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert data["tools"][0]["state"] == "skipped" and "enabled" in data["tools"][0]["detail"]
