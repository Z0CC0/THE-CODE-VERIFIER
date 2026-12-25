"""TCV non esegue codice del progetto che controlla, neanche per sbaglio (1.1.2).

Ogni collaudo costruisce il suo progetto finto in tmp_path: i programmi finti del progetto, se partono, scrivono un
file "segno". Su Windows la shell di Claude imposta NoDefaultCurrentDirectoryInExePath, che nasconde il buco della
cartella corrente: qui si toglie.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from tcv.config import Config
from tcv.context import build_context
from tcv.models import ToolState
from tcv.runner import ProcResult

WIN = sys.platform == "win32"
REPO = Path(__file__).resolve().parent.parent
GIT = shutil.which("git")
SH = shutil.which("sh")
CMD = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "cmd.exe")


def _finto(cartella: Path, nome: str, segno: Path) -> Path:
    """Un programma finto `nome` in `cartella` (su Windows nome.bat, se nome non ha estensione) che, se parte,
    aggiunge una riga con i suoi argomenti a `segno`."""
    cartella.mkdir(parents=True, exist_ok=True)
    if WIN:
        file = cartella / (nome if Path(nome).suffix else f"{nome}.bat")
        file.write_text(f'@echo off\r\necho partito %* >> "{segno}"\r\nexit /b 0\r\n', encoding="utf-8")
    else:
        file = cartella / nome
        file.write_text(f'#!/bin/sh\necho partito "$@" >> "{segno}"\nexit 0\n', encoding="utf-8")
        file.chmod(0o755)
    return file


@pytest.fixture
def dentro_al_progetto(tmp_path, monkeypatch):
    """TCV lanciato da dentro il progetto, con la ricerca dei programmi che guarda anche la cartella corrente:
    su Windows e' il comportamento normale, altrove succede con "." nel PATH."""
    progetto = tmp_path / "progetto"
    progetto.mkdir()
    monkeypatch.delenv("NoDefaultCurrentDirectoryInExePath", raising=False)
    if not WIN:
        monkeypatch.setenv("PATH", "." + os.pathsep + os.environ.get("PATH", ""))
    monkeypatch.chdir(progetto)
    return progetto


def _ambiente_senza_protezioni() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k.upper() not in ("NODEFAULTCURRENTDIRECTORYINEXEPATH", "TCV_PYTHON")}
    env.pop("PYTHONPATH", None)
    return env


# ====================================================================== 1. cartella corrente
def test_which_non_trova_i_programmi_della_cartella_corrente(dentro_al_progetto, tmp_path):
    from tcv import runner

    _finto(dentro_al_progetto, "tcvfinto", tmp_path / "segno.txt")
    assert runner.which("tcvfinto") is None
    altrove = tmp_path / "altrove"
    _finto(altrove, "tcvfinto", tmp_path / "segno.txt")
    assert runner.cerca("tcvfinto", [str(altrove), ".", ""]) is not None  # le cartelle assolute valgono
    assert runner.cerca("tcvfinto", [".", ""]) is None


@pytest.mark.skipif(GIT is None, reason="serve git")
def test_il_git_del_progetto_non_parte(dentro_al_progetto, tmp_path):
    from tcv.tools import secrets

    segno = tmp_path / "segno-git.txt"
    (dentro_al_progetto / ".git").mkdir()
    (dentro_al_progetto / "a.py").write_text("x = 1\n", encoding="utf-8")
    _finto(dentro_al_progetto, "git", segno)
    secrets._in_git(build_context(dentro_al_progetto))  # chiede a git i file salvati
    assert not segno.exists()


@pytest.mark.skipif(not WIN, reason="la variabile vale solo su Windows")
def test_cli_spegne_la_ricerca_nella_cartella_corrente_anche_per_i_figli(monkeypatch):
    from tcv.cli import main

    monkeypatch.delenv("NoDefaultCurrentDirectoryInExePath", raising=False)
    with pytest.raises(SystemExit):
        main(["--version"])
    assert os.environ.get("NoDefaultCurrentDirectoryInExePath") == "1"


@pytest.mark.skipif(not WIN, reason="tcv.cmd e' per Windows")
def test_tcv_cmd_non_lancia_il_python_del_progetto(tmp_path):
    progetto = tmp_path / "progetto"
    segno = tmp_path / "segno-python.txt"
    _finto(progetto, "python", segno)
    subprocess.run([CMD, "/c", str(REPO / "tcv.cmd"), "--version"], cwd=progetto, env=_ambiente_senza_protezioni(),
                   capture_output=True, timeout=120, check=False)
    assert not segno.exists()


@pytest.mark.skipif(not WIN, reason="tcv.cmd e' per Windows")
def test_tcv_cmd_non_importa_moduli_della_cartella_corrente(tmp_path):
    """python -m mette la cartella corrente in sys.path: un pacchetto tcv (o un json.py) del progetto verrebbe
    importato al posto di quello vero. tcv.cmd usa -P."""
    progetto = tmp_path / "progetto"
    segno = tmp_path / "segno-modulo.txt"
    (progetto / "tcv").mkdir(parents=True)
    (progetto / "tcv" / "__init__.py").write_text("", encoding="utf-8")
    (progetto / "tcv" / "cli.py").write_text(f"open({str(segno)!r}, 'w').write('importato')\n", encoding="utf-8")
    env = _ambiente_senza_protezioni()
    env["TCV_PYTHON"] = sys.executable
    res = subprocess.run([CMD, "/c", str(REPO / "tcv.cmd"), "--version"], cwd=progetto, env=env,
                         capture_output=True, text=True, timeout=120, check=False)
    assert not segno.exists()
    assert res.stdout.startswith("tcv ")


@pytest.mark.skipif(not WIN, reason="tcv.cmd e' per Windows")
def test_tcv_cmd_prima_il_venv_poi_tcv_python_e_senza_python_lo_dice(tmp_path):
    lanciatore = tmp_path / "tcv" / "tcv.cmd"
    lanciatore.parent.mkdir()
    shutil.copy(REPO / "tcv.cmd", lanciatore)
    env = _ambiente_senza_protezioni()
    env["TCV_PYTHON"] = str(tmp_path / "non-esiste" / "python.exe")
    res = subprocess.run([CMD, "/c", str(lanciatore), "--version"], cwd=tmp_path, env=env, capture_output=True,
                         text=True, timeout=120, check=False)
    assert res.returncode != 0 and "Python 3.11" in res.stderr and "non-esiste" in res.stderr
    # un .venv accanto a tcv.cmd passa davanti a TCV_PYTHON (qui un .exe che non e' Python: deve dirlo)
    finto = lanciatore.parent / ".venv" / "Scripts" / "python.exe"
    finto.parent.mkdir(parents=True)
    shutil.copy(os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "hostname.exe"), finto)
    res = subprocess.run([CMD, "/c", str(lanciatore), "--version"], cwd=tmp_path, env=env, capture_output=True,
                         text=True, timeout=120, check=False)
    assert "Python 3.11" in res.stderr and ".venv" in res.stderr and "non-esiste" not in res.stderr


@pytest.mark.skipif(SH is None or WIN, reason="serve sh (tcv.sh e' per Linux e macOS)")
def test_tcv_sh_prima_il_venv_e_con_meno_p(tmp_path):
    lanciatore = tmp_path / "tcv" / "tcv.sh"
    lanciatore.parent.mkdir()
    shutil.copy(REPO / "tcv.sh", lanciatore)
    segno = tmp_path / "argomenti.txt"
    _finto(lanciatore.parent / ".venv" / "bin", "python", segno)
    env = _ambiente_senza_protezioni()
    env["TCV_PYTHON"] = str(tmp_path / "non-esiste")
    subprocess.run([SH, str(lanciatore), "--version"], cwd=tmp_path, env=env, capture_output=True, timeout=120,
                   check=False)
    assert "-P -m tcv.cli --version" in segno.read_text(encoding="utf-8")
    (lanciatore.parent / ".venv" / "bin" / "python").unlink()
    res = subprocess.run([SH, str(lanciatore), "--version"], cwd=tmp_path, env=env, capture_output=True, text=True,
                         timeout=120, check=False)
    assert res.returncode != 0 and "Python 3.11" in res.stderr


