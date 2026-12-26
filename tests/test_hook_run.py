"""`tcv hook run`: la stessa verifica per l'hook installato da `tcv hook install` e per il framework pre-commit.

Prima: .pre-commit-hooks.yaml lanciava `tcv scan` senza lo strumento `secrets`, senza --staged e senza
TCV_REGOLE_INCLUSE; gitleaks `detect` leggeva solo i commit, non l'area di stage (un segreto appena aggiunto
passava); lo script installato lanciava `python -m tcv` senza il PYTHONPATH di tcv.cmd (da tcv.cmd: «No module named
tcv» e ogni commit bloccato) e dalla radice del repository (un `tcv/` li' sarebbe stato importato al posto di TCV);
quando bloccava diceva solo «commit bloccato» e scriveva anche il PDF e il TXT.
"""

from __future__ import annotations

import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

from tcv import hooks
from tcv.cli import main
from tcv.models import ToolState
from tcv.tools import all_tools

ROOT = Path(__file__).resolve().parents[1]
TOKEN = "ghp_" + "Zq8xK2mN4pR7sT1vW3yB5dF6hJ9kL0aC2eG4"  # costruito a pezzi: nessuno scanner lo trova qui
MAILGUN = "key-" + "3f8a9b7c6d5e4f3a2b1c0d9e8f7a6b5c"


def _git(root: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c",
                           "commit.gpgsign=false", *args], cwd=root, capture_output=True, text=True)


def _repo(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    assert _git(root, "init", "-q").returncode == 0
    (root / "leggimi.txt").write_text("niente\n", encoding="utf-8")
    _git(root, "add", ".")
    assert _git(root, "commit", "-qm", "inizio").returncode == 0
    return root


def _segreto_nell_area(root: Path) -> None:
    (root / "conf.py").write_text(f'token = "{TOKEN}"\n', encoding="utf-8")
    (root / "fuori.py").write_text(f'altro = "{TOKEN}"\n', encoding="utf-8")  # non nell'area: non conta
    assert _git(root, "add", "conf.py").returncode == 0


def _voce_pre_commit() -> list[str]:
    testo = (ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8")
    return shlex.split(next(r.split(":", 1)[1].strip() for r in testo.splitlines() if r.strip().startswith("entry:")))


def test_le_due_strade_lanciano_lo_stesso_comando():
    voce = _voce_pre_commit()
    assert voce[0] == "tcv" and voce[1:] == hooks.comando_hook("high")
    script = hooks.hook_script("high")
    assert f'-P -m tcv {" ".join(hooks.comando_hook("high"))}' in script
    assert "secrets" in hooks.FAST_TOOLS.split(",") and "gitleaks" in hooks.FAST_TOOLS.split(",")


def test_hook_run_blocca_un_segreto_nell_area_di_stage(tmp_path, capsys):
    repo = _repo(tmp_path / "r")
    _segreto_nell_area(repo)
    assert main(["hook", "run", str(repo)]) == 1
    out = capsys.readouterr().out
    # con gitleaks installato lo trova anche lui (un risultato solo, con il nome della sua regola)
    assert "commit bloccato" in out and re.search(r"conf\.py:1  high  (secrets/github-token|gitleaks/github-pat)", out)
    assert "fuori.py" not in out and TOKEN not in out
    cartella = repo / ".git" / "tcv-hook"
    assert sorted(p.name for p in cartella.iterdir()) == ["report.json"]  # niente PDF ne' TXT


def test_hook_run_come_lo_lancia_pre_commit(tmp_path, capsys, monkeypatch):
    """La voce di .pre-commit-hooks.yaml, dalla radice del repository (come fa pre-commit)."""
    repo = _repo(tmp_path / "r")
    _segreto_nell_area(repo)
    monkeypatch.chdir(repo)
    assert main(_voce_pre_commit()[1:]) == 1
    assert "conf.py:1" in capsys.readouterr().out
    _git(repo, "reset", "-q", "conf.py")
    assert main(_voce_pre_commit()[1:]) == 0  # niente nell'area: il commit passa


def test_hook_vero_con_git_commit(tmp_path):
    """Lo script installato, eseguito da git (su Windows con la sh di Git). Nella radice del repository c'e' un
    finto pacchetto `tcv/`: con -P non viene importato (se partisse lascerebbe un file e farebbe passare il
    commit)."""
    repo = _repo(tmp_path / "r")
    finto = repo / "tcv"
    finto.mkdir()
    (finto / "__init__.py").write_text("open('PRESO-IL-FINTO', 'w').write('x')\n", encoding="utf-8")
    (finto / "__main__.py").write_text("import sys\nsys.exit(0)\n", encoding="utf-8")
    assert main(["hook", "install", str(repo)]) == 0
    _segreto_nell_area(repo)
    res = _git(repo, "commit", "-qm", "con un segreto")
    uscita = res.stdout + res.stderr
    assert res.returncode != 0 and "commit bloccato" in uscita and "conf.py:1" in uscita, uscita
    assert not (repo / "PRESO-IL-FINTO").exists()
    _git(repo, "reset", "-q", "conf.py")
    (repo / "leggimi.txt").write_text("cambiato\n", encoding="utf-8")
    _git(repo, "add", "leggimi.txt")
    res = _git(repo, "commit", "-qm", "pulito")
    assert res.returncode == 0, res.stdout + res.stderr


def test_hook_con_python_che_non_parte(tmp_path):
    repo = _repo(tmp_path / "r")
    script = hooks.hook_script("high").replace(Path(sys.executable).as_posix(), "C:/non-esiste/python.exe")
    (repo / ".git" / "hooks" / "pre-commit").write_bytes(script.encode("utf-8"))
    (repo / ".git" / "hooks" / "pre-commit").chmod(0o755)
    (repo / "leggimi.txt").write_text("cambiato\n", encoding="utf-8")
    _git(repo, "add", "leggimi.txt")
    res = _git(repo, "commit", "-qm", "x")
    uscita = res.stdout + res.stderr
    assert res.returncode != 0 and "TCV non parte: rilanciare tcv hook install" in uscita, uscita
    assert "commit bloccato" not in uscita


def test_install_prova_che_tcv_parta(tmp_path, monkeypatch, capsys):
    repo = _repo(tmp_path / "r")
    (repo / "tcv").mkdir()
    (repo / "tcv" / "__init__.py").write_text("raise SystemExit(5)\n", encoding="utf-8")
    assert hooks.prova_avvio(repo) is None  # con -P il tcv/ del repository non conta
    monkeypatch.setattr(hooks, "prova_avvio", lambda cartella: "No module named tcv")
    assert main(["hook", "install", str(repo)]) == 2
    assert "No module named tcv" in capsys.readouterr().err
    assert not (repo / ".git" / "hooks" / "pre-commit").exists()


def test_lo_script_esporta_pythonpath():
    script = hooks.hook_script("medium")
    sorgenti = Path(hooks.cartella_pacchetto()).as_posix()
    assert f'PYTHONPATH="{sorgenti}' in script and "export PYTHONPATH" in script
    assert (Path(hooks.cartella_pacchetto()) / "tcv" / "__init__.py").is_file()
    assert "--fail-on medium" in script  # lo legge lo stato delle impostazioni (settings)


def test_gitleaks_vero_legge_l_area_di_stage(tmp_path, strumenti_veri):
    gitleaks = next(t for t in all_tools() if t.name == "gitleaks")
    if gitleaks.availability()[0] is not ToolState.OK:
        pytest.skip("gitleaks non installato")
    from tcv.engine import scan
    repo = _repo(tmp_path / "r")
    (repo / "conf.py").write_text(f'mailgun = "{MAILGUN}"\n', encoding="utf-8")
    _git(repo, "add", "conf.py")
    result = scan(repo, only=["gitleaks"], staged=True, cache=False)
    run = next(r for r in result.runs if r.name == "gitleaks")
    assert run.state is ToolState.OK and "stage" in run.detail, run.detail
    assert [(f.rule_id, f.path) for f in result.findings] == [("mailgun-private-api-token", "conf.py")]
