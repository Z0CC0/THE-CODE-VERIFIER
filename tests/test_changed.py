"""Scansione dei soli file cambiati (--changed, --staged)."""

import json
import subprocess

import pytest

from tcv.cli import main
from tcv.context import git_changed
from tcv.engine import scan, touches_changed
from tcv.models import Category, Finding, Severity, ToolState


def git(root, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args], cwd=root, check=True,
                   capture_output=True)


@pytest.fixture
def repo(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "a.py").write_text("def f(x):\n    return x\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("flask\n", encoding="utf-8")
    (tmp_path / "docs.md").write_text("# doc\n", encoding="utf-8")
    git(tmp_path, "init", "-q", "-b", "main")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-qm", "base")
    return tmp_path


def test_git_changed_modes(repo):
    assert git_changed(repo) == set()
    (repo / "docs.md").write_text("# doc 2\n", encoding="utf-8")
    (repo / "nuovo.py").write_text("x = 1\n", encoding="utf-8")
    assert git_changed(repo) == {"docs.md", "nuovo.py"}  # modifiche e file nuovi
    git(repo, "add", "nuovo.py")
    assert git_changed(repo, staged=True) == {"nuovo.py"}
    git(repo, "checkout", "-q", "-b", "ramo")
    git(repo, "commit", "-qam", "ramo")
    (repo / "requirements.txt").write_text("flask\nrequests\n", encoding="utf-8")
    assert git_changed(repo, "main") == {"docs.md", "nuovo.py", "requirements.txt"}  # dal punto di partenza
    assert git_changed(repo / "app") == set()  # una sottocartella vede solo i suoi file
    with pytest.raises(ValueError, match="sconosciuto"):
        git_changed(repo, "non-esiste")
    with pytest.raises(ValueError, match="non puo' cominciare"):
        git_changed(repo, "--output=x")


def test_not_a_repo(tmp_path):
    with pytest.raises(ValueError, match="non e' dentro un repository Git"):
        git_changed(tmp_path)
    assert main(["scan", str(tmp_path), "--changed", "--out", str(tmp_path / "r"), "--quiet"]) == 2


def test_only_changed_findings_and_skipped_tools(repo):
    (repo / "dev.txt").write_text("x\n", encoding="utf-8")  # niente Python ne' dipendenze cambiate
    res = scan(repo, only=["supplychain", "complexity", "dependencies"], changed="HEAD")
    assert res.active == [] and res.changed == {"base": "HEAD", "files": 1}
    stati = {r.name: (r.state, r.detail) for r in res.runs}
    assert stati["complexity"] == (ToolState.SKIPPED, "nessun file Python tra i file cambiati")
    assert stati["dependencies"] == (ToolState.SKIPPED, "nessun file cambiato che lo riguardi")
    (repo / "requirements.txt").write_text("flask\nrequests\n", encoding="utf-8")
    res = scan(repo, only=["supplychain"], changed="HEAD")
    assert sorted(f.message for f in res.active) == ["Versione non fissata: 'flask' (usare ==)",
                                                     "Versione non fissata: 'requests' (usare ==)"]


def test_staged_cli_and_report(repo, tmp_path, capsys):
    (repo / "requirements.txt").write_text("flask\nrequests\n", encoding="utf-8")
    out = tmp_path / "r"
    assert main(["scan", str(repo), "--staged", "--only", "supplychain", "--out", str(out), "--quiet"]) == 0
    data = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert data["changed"] == {"base": "stage", "files": 0} and data["findings"] == []
    git(repo, "add", "requirements.txt")
    assert main(["scan", str(repo), "--staged", "--only", "supplychain", "--out", str(out), "--format",
                 "json,html,md", "--fail-on", "low"]) == 1
    assert "Solo i file nell'area di stage: 1" in capsys.readouterr().out
    assert "Scansione parziale" in (out / "report.html").read_text(encoding="utf-8")
    assert not (repo / ".tcv-history.jsonl").exists()  # una scansione parziale non entra nello storico


def test_baseline_counts_only_changed_files(repo, tmp_path):
    (repo / "b.txt").write_text("x\n", encoding="utf-8")
    full = tmp_path / "full"
    assert main(["scan", str(repo), "--only", "supplychain", "--out", str(full), "--quiet", "--no-history"]) == 0
    part = tmp_path / "part"
    main(["scan", str(repo), "--only", "supplychain", "--out", str(part), "--quiet", "--changed",
          "--baseline", str(full / "report.json")])
    data = json.loads((part / "report.json").read_text(encoding="utf-8"))
    assert data["baseline"]["resolved"] == 0  # requirements.txt non e' cambiato: non risulta "risolto"


def test_trace_through_changed_file_counts():
    f = Finding(tool="flow", rule_id="r", message="m", severity=Severity.HIGH, category=Category.SECURITY,
                path="lib/sink.py", line=3, trace=[["app/input.py", 2, "input()"], ["lib/sink.py", 3, "eval"]])
    assert touches_changed(f, {"app/input.py"}) and not touches_changed(f, {"altro.py"})
