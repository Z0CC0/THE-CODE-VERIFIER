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
                 "--quiet", "--fail-on", "low", "--format", "json"])
    assert code == 1


def test_unknown_tool(project, tmp_path):
    assert main(["scan", str(project), "--only", "nope", "--out", str(tmp_path / "r"), "--quiet"]) == 2


def test_all_formats_and_baseline(project, tmp_path):
    out1 = tmp_path / "r1"
    assert main(["scan", str(project), "--only", "supplychain", "--out", str(out1), "--quiet",
                 "--format", "json,html,sarif,md"]) == 0
    for name in ("report.json", "report.html", "report.sarif", "report.md"):
        assert (out1 / name).exists()
    sarif = json.loads((out1 / "report.sarif").read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"]

    # Fix one requirement, add a new problem, shift lines: 1 resolved, 1 new.
    (project / "requirements.txt").write_text("\n\npandas==2.2.0\nnumpy==1.26.4\nflask\n", encoding="utf-8")
    out2 = tmp_path / "r2"
    code = main(["scan", str(project), "--only", "supplychain", "--out", str(out2), "--quiet",
                 "--baseline", str(out1 / "report.json"), "--fail-on", "low", "--only-new"])
    data = json.loads((out2 / "report.json").read_text(encoding="utf-8"))
    assert data["baseline"]["new"] == 1 and data["baseline"]["resolved"] == 1
    assert code == 1


def test_gate_from_config(project, tmp_path):
    (project / ".tcv.toml").write_text('[gate]\nfail_on = "low"\n', encoding="utf-8")
    assert main(["scan", str(project), "--only", "supplychain", "--out", str(tmp_path / "r"),
                 "--quiet"]) == 1


def test_bad_format(project, tmp_path):
    assert main(["scan", str(project), "--format", "docx", "--out", str(tmp_path / "r"), "--quiet"]) == 2


def test_init(tmp_path):
    from tcv.config import load_config
    assert main(["init", str(tmp_path)]) == 0
    assert main(["init", str(tmp_path)]) == 2
    cfg = load_config(tmp_path)
    assert cfg.bundled_rules and cfg.complexity_threshold == 15


def test_timeout_stops_the_children_too(tmp_path):
    """Un programma che lancia un figlio (come gli eseguibili PyInstaller): allo scadere si ferma tutto e TCV
    non resta ad aspettare le uscite tenute aperte dal figlio."""
    import sys
    import time
    from tcv.runner import run
    padre = tmp_path / "padre.py"
    padre.write_text("import subprocess, sys, time\n"
                     "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
                     "time.sleep(60)\n", encoding="utf-8")
    inizio = time.monotonic()
    res = run([sys.executable, str(padre)], timeout=2)
    assert res.timed_out and time.monotonic() - inizio < 30
