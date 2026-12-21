import json

from tcv.cli import main


def test_tools_json(capsys):
    assert main(["tools", "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert {r["name"] for r in rows} >= {"opengrep", "bandit", "gitleaks", "trivy", "supplychain"}


def test_scan_builtin_only(project, tmp_path):
    out = tmp_path / "report"
    code = main(["scan", str(project), "--only", "supplychain", "--out", str(out), "--quiet"])
    assert code == 0
    data = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert data["tools"][0]["state"] == "ok"
    assert any(f["rule_id"] == "unpinned-requirement" for f in data["findings"])
    html = (out / "report.html").read_text(encoding="utf-8")
    assert "THE CODE VERIFIER" in html and "unpinned" not in html.split("<h2>Risultati")[0]


def test_fail_on(project, tmp_path):
    code = main(["scan", str(project), "--only", "supplychain", "--out", str(tmp_path / "r"),
                 "--quiet", "--fail-on", "low", "--no-html"])
    assert code == 1


def test_unknown_tool(project, tmp_path):
    assert main(["scan", str(project), "--only", "nope", "--out", str(tmp_path / "r"), "--quiet"]) == 2
