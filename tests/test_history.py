import json

from tcv.cli import main
from tcv.history import HISTORY_FILENAME, load, render_dashboard


def test_scans_are_recorded_and_dashboard_built(project, tmp_path):
    out = tmp_path / "r"
    for _ in range(2):
        main(["scan", str(project), "--only", "supplychain", "--out", str(out), "--quiet", "--format", "json"])
    (project / "requirements.txt").write_text("pandas==2.2.0\nnumpy==1.26.4\n", encoding="utf-8")
    main(["scan", str(project), "--only", "supplychain", "--out", str(out), "--quiet",
          "--format", "json,dashboard"])
    entries = load(project)
    assert len(entries) == 3
    assert entries[0]["active"] == 1 and entries[-1]["active"] == 0
    assert entries[-1]["security"] >= entries[0]["security"]
    html = (out / "dashboard.html").read_text(encoding="utf-8")
    assert "<svg" in html and "3 scansioni" in html and "class='good'" in html


def test_no_history_flag(project, tmp_path):
    main(["scan", str(project), "--only", "supplychain", "--out", str(tmp_path / "r"), "--quiet",
          "--format", "json", "--no-history"])
    assert not (project / HISTORY_FILENAME).exists()


def test_dashboard_command_and_empty(project, tmp_path, capsys):
    assert "Nessuna scansione" in render_dashboard("x", [])
    assert main(["dashboard", str(project), "--out", str(tmp_path / "d")]) == 0
    assert (tmp_path / "d" / "dashboard.html").exists()


def test_corrupt_history_lines_are_skipped(project):
    (project / HISTORY_FILENAME).write_text('{"date": "2026-01-01", "security": 1}\nnot json\n', encoding="utf-8")
    assert len(load(project)) == 1
