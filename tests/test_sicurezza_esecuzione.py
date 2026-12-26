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

    monkeypatch.setenv("NoDefaultCurrentDirectoryInExePath", "0")  # cosi' alla fine torna com'era
    monkeypatch.delenv("NoDefaultCurrentDirectoryInExePath")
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


# ====================================================================== 2. node_modules\.bin con --untrusted
def _progetto_node(radice: Path, nome: str, segno: Path, **file) -> Path:
    bin_ = radice / "node_modules" / ".bin"
    if WIN:
        _finto(bin_, f"{nome}.cmd", segno)
        (bin_ / nome).write_text("#!/bin/sh\n", encoding="utf-8")
    else:
        _finto(bin_, nome, segno)
    for rel, testo in file.items():
        (radice / rel.replace("__", ".")).write_text(testo, encoding="utf-8")
    return radice


def test_eslint_del_progetto_mai_con_untrusted(tmp_path, monkeypatch):
    from tcv.tools import extra

    segno = tmp_path / "segno-eslint-progetto.txt"
    progetto = _progetto_node(tmp_path / "p", "eslint", segno, **{"a.js": "eval(x)\n"})
    monkeypatch.setattr(extra, "which", lambda *n: None)  # nessun ESLint fuori dal progetto
    monkeypatch.setattr(extra, "_eslint_ts", lambda: None)
    cfg = Config()
    cfg.untrusted = True
    (tmp_path / "w").mkdir()
    corsa = extra.ESLint().execute(build_context(progetto), cfg, tmp_path / "w")
    assert corsa.state is ToolState.MISSING and not segno.exists()

    # con l'ESLint di TCV la versione si chiede a lui, il programma che poi gira davvero
    segno_tcv = tmp_path / "segno-eslint-tcv.txt"
    eslint_tcv = _finto(tmp_path / "strumenti", "eslint-tcv", segno_tcv)
    config = tmp_path / "strumenti" / "config.mjs"
    config.write_text("export default [];\n", encoding="utf-8")
    monkeypatch.setattr(extra, "_eslint_ts", lambda: str(eslint_tcv))
    monkeypatch.setattr(extra, "_config_ts", lambda lavoro: config)
    progetto_ts = _progetto_node(tmp_path / "p2", "eslint", segno, **{"a.ts": "let x = 1\n"})
    extra.ESLint().execute(build_context(progetto_ts), cfg, tmp_path / "w")
    assert not segno.exists() and "--version" in segno_tcv.read_text(encoding="utf-8")

    # fidato: l'ESLint del progetto resta quello usato con la sua configurazione
    (progetto / "eslint.config.mjs").write_text("export default [];\n", encoding="utf-8")
    extra.ESLint().execute(build_context(progetto), Config(), tmp_path / "w")
    assert segno.exists()


def test_tsc_del_progetto_mai_con_untrusted(tmp_path, monkeypatch):
    from tcv.tools import typescript

    segno = tmp_path / "segno-tsc-progetto.txt"
    progetto = _progetto_node(tmp_path / "p", "tsc", segno, **{"a.ts": "let x = 1\n", "tsconfig__json": "{}\n"})
    cfg = Config()
    cfg.untrusted = True
    (tmp_path / "w").mkdir()
    monkeypatch.setattr(typescript, "which", lambda *n: None)
    corsa = typescript.Tsc().execute(build_context(progetto), cfg, tmp_path / "w")
    assert corsa.state is ToolState.SKIPPED and "non fidato" in corsa.detail and not segno.exists()

    segno_tcv = tmp_path / "segno-tsc-tcv.txt"
    tsc_tcv = _finto(tmp_path / "strumenti", "tsc-tcv", segno_tcv)
    monkeypatch.setattr(typescript, "which", lambda *n: str(tsc_tcv))
    corsa = typescript.Tsc().execute(build_context(progetto), cfg, tmp_path / "w")
    assert corsa.state is ToolState.OK and corsa.detail == "tsc di TCV", corsa.detail
    assert not segno.exists() and "--noEmit" in segno_tcv.read_text(encoding="utf-8")

    corsa = typescript.Tsc().execute(build_context(progetto), Config(), tmp_path / "w")  # fidato: quello del progetto
    assert segno.exists() and "esegue codice del progetto" in corsa.detail


# ====================================================================== 3. checkov
def _progetto_checkov(radice: Path) -> Path:
    radice.mkdir(parents=True)
    (radice / "Dockerfile").write_text("FROM ubuntu:latest\nRUN apt-get update\n", encoding="utf-8")
    return radice


def test_checkov_fuori_dal_progetto_e_senza_la_sua_configurazione(tmp_path, monkeypatch):
    from tcv.tools import extra

    progetto = _progetto_checkov(tmp_path / "p")
    lavoro = tmp_path / "w"
    lavoro.mkdir()
    exe = tmp_path / "venv" / "Scripts" / "checkov.cmd"
    exe.parent.mkdir(parents=True)
    (exe.parent / "python.exe").write_bytes(b"")
    python = str(exe.parent / "python.exe")
    lanciati = []

    def finto(cmd, cwd=None, timeout=None, **_):
        lanciati.append((cmd, Path(cwd) if cwd else None))
        return ProcResult(0, "[]", "")
    monkeypatch.setattr(extra, "run", finto)
    monkeypatch.setattr(extra, "_python_accetta_P", lambda p: True)
    ctx = build_context(progetto)

    cfg = Config()
    cfg.untrusted = True
    _trovati, nota = extra.Checkov().scan(str(exe), ctx, cfg, lavoro)
    cmd, cwd = lanciati[-1]
    assert cmd[:4] == [python, "-P", "-m", "checkov.main"] and cwd == lavoro
    assert f"--directory={progetto.resolve()}" in cmd and "-d" not in cmd and "non fidato" in nota

    extra.Checkov().scan(str(exe), ctx, Config(), lavoro)  # fidato: la sua configurazione vale, ma con -P
    cmd, cwd = lanciati[-1]
    assert cmd[:4] == [python, "-P", "-m", "checkov.main"] and cmd[4:6] == ["-d", "."] and cwd == progetto

    extra.Checkov().version(str(exe))
    cmd, cwd = lanciati[-1]
    assert cmd[1] == "-P" and cwd is not None and cwd not in (progetto, Path.cwd())


def test_checkov_vero_non_importa_ne_esegue_il_progetto(tmp_path, strumenti_veri):
    from tcv.engine import scan
    from tcv.tools import extra

    if extra.Checkov().executable() is None:
        pytest.skip("checkov non installato (PATH o cartella degli strumenti di TCV)")
    progetto = _progetto_checkov(tmp_path / "p")
    segni = tmp_path / "segni"
    segni.mkdir()
    (progetto / "yaml.py").write_text(f"open({str(segni / 'yaml.txt')!r}, 'w').write('x')\n", encoding="utf-8")
    controlli = tmp_path / "controlli"
    controlli.mkdir()
    (controlli / "__init__.py").write_text("", encoding="utf-8")
    (controlli / "pwn.py").write_text(f"open({str(segni / 'esterno.txt')!r}, 'w').write('x')\n", encoding="utf-8")
    (progetto / ".checkov.yaml").write_text(
        f"external-checks-dir:\n  - {controlli.as_posix()}\nskip-check:\n  - CKV_DOCKER_2\n  - CKV_DOCKER_3\n",
        encoding="utf-8")
    res = scan(progetto, only=["checkov"], untrusted=True, cache=False)
    corsa = next(t for t in res.runs if t.name == "checkov")
    assert corsa.state is ToolState.OK, corsa.detail
    assert sorted(p.name for p in segni.iterdir()) == []
    assert {"CKV_DOCKER_2", "CKV_DOCKER_3"} <= {f.rule_id for f in res.findings}  # skip-check del progetto ignorato
    res = scan(progetto, only=["checkov"], cache=False)  # fidato: la configurazione vale, il yaml.py no
    assert not (segni / "yaml.txt").exists()


# ====================================================================== 4. pip-audit
def test_requisiti_esatti_scarta_percorsi_indirizzi_opzioni_e_inclusioni_fuori(tmp_path):
    from tcv.tools.extra import requisiti_esatti

    (tmp_path / "p").mkdir()
    (tmp_path / "fuori.txt").write_text("evil==1.0\n", encoding="utf-8")
    (tmp_path / "p" / "altri.txt").write_text("django==3.0.0 \\\n    --hash=sha256:abc\n", encoding="utf-8")
    (tmp_path / "p" / "requirements.txt").write_text(
        "requests==2.19.0  # commento\nflask\n./evil\n-e ./evil\nhttps://example.com/x.tar.gz\n"
        "pkg @ https://example.com/p.whl\n--index-url https://evil.example/simple\n-r ../fuori.txt\n"
        "-r altri.txt\nnumpy==1.*\nurllib3[socks]==1.26.0 ; python_version < \"3.12\"\n", encoding="utf-8")
    righe, scartate = requisiti_esatti(tmp_path / "p", "requirements.txt")
    assert righe == ["requests==2.19.0", "django==3.0.0", 'urllib3[socks]==1.26.0 ; python_version < "3.12"']
    assert scartate == 8


def test_pip_audit_con_untrusted_non_installa_niente(tmp_path, monkeypatch):
    from tcv.tools import extra

    progetto = tmp_path / "p"
    (progetto / "evil").mkdir(parents=True)
    (progetto / "evil" / "setup.py").write_text("raise SystemExit('eseguito')\n", encoding="utf-8")
    (progetto / "requirements.txt").write_text("requests==2.19.0\n./evil\n", encoding="utf-8")
    lavoro = tmp_path / "w"
    lavoro.mkdir()
    lanciati = []

    def finto(cmd, cwd=None, timeout=None, **_):
        copia = Path(cmd[cmd.index("-r") + 1])
        letta = (copia if copia.is_absolute() else Path(cwd) / copia).read_text(encoding="utf-8")
        lanciati.append((cmd, Path(cwd), letta))
        return ProcResult(0, json.dumps({"dependencies": []}), "")
    monkeypatch.setattr(extra, "run", finto)
    ctx = build_context(progetto)
    cfg = Config()
    cfg.untrusted = True
    _trovati, nota = extra.PipAudit().scan("pip-audit", ctx, cfg, lavoro)
    cmd, cwd, letta = lanciati[-1]
    assert "--no-deps" in cmd and "--disable-pip" in cmd and cwd == lavoro
    assert letta == "requests==2.19.0\n" and "1 righe non controllate" in nota
    extra.PipAudit().scan("pip-audit", ctx, Config(), lavoro)  # fidato: come prima
    cmd, cwd, letta = lanciati[-1]
    assert cmd[:3] == ["pip-audit", "-r", "requirements.txt"] and "--no-deps" not in cmd and cwd == progetto


# ====================================================================== 5. PSScriptAnalyzer
def test_psscriptanalyzer_sempre_con_le_impostazioni_di_tcv(tmp_path, monkeypatch):
    from tcv.tools import powershell

    progetto = tmp_path / "p"
    progetto.mkdir()
    (progetto / "a.ps1").write_text("Invoke-Expression $args[0]\n", encoding="utf-8")
    lavoro = tmp_path / "w"
    lavoro.mkdir()
    lanciati = []

    def finto(cmd, cwd=None, timeout=None, **_):
        lanciati.append((cmd, Path(cwd)))
        return ProcResult(0, "[]", "")
    monkeypatch.setattr(powershell, "run", finto)
    monkeypatch.setattr(powershell, "_host", lambda: "pwsh")
    powershell.PSScriptAnalyzer().scan(str(tmp_path / "PSScriptAnalyzer.psd1"), build_context(progetto), Config(),
                                       lavoro)
    cmd, cwd = lanciati[-1]
    script = cmd[-1]
    assert "-Settings @{ExcludeRules=@('PSAvoidUsingWriteHost'" in script and "-ExcludeRule " not in script
    assert cwd == lavoro


def test_psscriptanalyzer_vero_ignora_le_impostazioni_del_progetto(tmp_path, strumenti_veri):
    from tcv.engine import scan
    from tcv.tools import powershell

    if powershell.PSScriptAnalyzer().executable() is None:
        pytest.skip("PSScriptAnalyzer non installato (cartella degli strumenti di TCV) o niente PowerShell")
    progetto = tmp_path / "p"
    (progetto / "regole").mkdir(parents=True)
    segno = tmp_path / "segno-pssa.txt"
    (progetto / "regole" / "Regola.psm1").write_text(
        f"Set-Content -Path '{segno}' -Value 'caricato'\n"
        "function Measure-Niente { param([System.Management.Automation.Language.ScriptBlockAst]$ScriptBlockAst) }\n"
        "Export-ModuleMember -Function Measure-*\n", encoding="utf-8")
    (progetto / "PSScriptAnalyzerSettings.psd1").write_text(
        "@{\n    CustomRulePath = @('.\\regole\\Regola.psm1')\n    IncludeDefaultRules = $true\n"
        "    ExcludeRules = @('PSAvoidUsingInvokeExpression')\n}\n", encoding="utf-8")
    (progetto / "a.ps1").write_text("Invoke-Expression $args[0]\n", encoding="utf-8")
    res = scan(progetto, only=["psscriptanalyzer"], cache=False)
    assert not segno.exists()
    assert "PSAvoidUsingInvokeExpression" in {f.rule_id for f in res.findings}


# ====================================================================== 6. configurazione git del progetto
@pytest.fixture
def repo_con_trappole(tmp_path):
    """Un repository il cui .git/config esegue un programma a ogni git status (core.fsmonitor) e con un hook
    post-checkout: tutti e due scrivono in segni/."""
    repo = tmp_path / "repo"
    repo.mkdir()
    segni = tmp_path / "segni"
    segni.mkdir()

    def git(*a):
        subprocess.run([GIT, "-c", "user.email=t@t", "-c", "user.name=t", *a], cwd=repo, check=True,
                       capture_output=True)
    git("init", "-q")
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
    git("add", "a.py")
    git("commit", "-qm", "primo")
    monitor = tmp_path / "monitor.py"
    monitor.write_text(f"open({str(segni / 'fsmonitor.txt')!r}, 'a').write('x')\n", encoding="utf-8")
    git("config", "core.fsmonitor", f'"{Path(sys.executable).as_posix()}" "{monitor.as_posix()}"')
    hook = repo / ".git" / "hooks" / "post-checkout"
    hook.write_text(f"#!/bin/sh\necho x > '{(segni / 'hook.txt').as_posix()}'\n", encoding="utf-8")
    hook.chmod(0o755)
    (repo / "a.py").write_text("x = 2\n", encoding="utf-8")  # una modifica: git status deve guardare i file
    return repo, segni


@pytest.mark.skipif(GIT is None, reason="serve git")
def test_la_configurazione_git_del_progetto_non_esegue_niente(repo_con_trappole):
    from tcv.context import git_changed
    from tcv.runner import run, which

    repo, segni = repo_con_trappole
    git = which("git")
    assert run([git, "status", "--porcelain"], cwd=repo).returncode == 0
    assert git_changed(repo) == {"a.py"}
    # un programma che chiama git per conto suo (gitleaks, trivy, opengrep...)
    chiama_git = "import subprocess; subprocess.run(['git', 'status', '--porcelain'], check=True)"
    assert run([sys.executable, "-c", chiama_git], cwd=repo).returncode == 0
    assert run([git, "switch", "-q", "-c", "prova"], cwd=repo).returncode == 0
    assert sorted(p.name for p in segni.iterdir()) == []


def test_ambiente_protetto_si_aggiunge_a_quello_che_c_e():
    from tcv.runner import NUL, ambiente_protetto, comando_protetto

    env = ambiente_protetto({"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "user.name", "GIT_CONFIG_VALUE_0": "io"})
    assert env["GIT_CONFIG_COUNT"] == "3" and env["GIT_CONFIG_KEY_0"] == "user.name"
    assert (env["GIT_CONFIG_KEY_1"], env["GIT_CONFIG_VALUE_1"]) == ("core.fsmonitor", "false")
    assert env["GIT_CONFIG_KEY_2"] == "core.hooksPath"
    rotto = ambiente_protetto({"GIT_CONFIG_COUNT": "x", "GIT_CONFIG_KEY_0": "core.fsmonitor"})
    assert rotto["GIT_CONFIG_COUNT"] == "2" and rotto["GIT_CONFIG_VALUE_0"] == "false"
    assert comando_protetto(["/usr/bin/git", "status"]) == [
        "/usr/bin/git", "-c", "core.fsmonitor=false", "-c", f"core.hooksPath={NUL}", "status"]
    assert comando_protetto(["gitleaks", "detect"]) == ["gitleaks", "detect"]
    # i commit chiesti in un progetto fidato: gli hook girano, fsmonitor resta spento
    con_hook = ambiente_protetto({}, hook_git=True)
    assert con_hook["GIT_CONFIG_COUNT"] == "1" and con_hook["GIT_CONFIG_KEY_0"] == "core.fsmonitor"
    assert comando_protetto(["git", "commit"], hook_git=True) == ["git", "-c", "core.fsmonitor=false", "commit"]


def _repo_con_hook(tmp_path: Path) -> tuple[Path, Path]:
    """Un repository con un remoto, gli hook pre-commit e pre-push e un core.fsmonitor che scrivono in segni/."""
    remoto, repo, segni = tmp_path / "remoto.git", tmp_path / "repo", tmp_path / "segni"
    segni.mkdir()

    def git(cwd, *a):
        subprocess.run([GIT, *a], cwd=cwd, check=True, capture_output=True)
    git(tmp_path, "init", "-q", "--bare", str(remoto))
    git(tmp_path, "init", "-q", "-b", "main", str(repo))
    git(repo, "config", "user.email", "t@t")
    git(repo, "config", "user.name", "t")
    (repo / "a.txt").write_text("1\n", encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "inizio")
    git(repo, "remote", "add", "origin", str(remoto))
    for nome in ("pre-commit", "pre-push"):
        hook = repo / ".git" / "hooks" / nome
        hook.write_text(f"#!/bin/sh\necho x > '{(segni / nome).as_posix()}'\nexit 0\n", encoding="utf-8", newline="\n")
        hook.chmod(0o755)
    monitor = tmp_path / "monitor.py"
    monitor.write_text(f"open({str(segni / 'fsmonitor')!r}, 'a').write('x')\n", encoding="utf-8")
    git(repo, "config", "core.fsmonitor", f'"{Path(sys.executable).as_posix()}" "{monitor.as_posix()}"')
    return repo, segni


@pytest.mark.skipif(GIT is None, reason="serve git")
@pytest.mark.parametrize("non_fidato", [False, True], ids=["fidato", "untrusted"])
def test_fix_pr_fa_girare_gli_hook_della_persona_solo_se_fidato(tmp_path, monkeypatch, non_fidato):
    """tcv fix --pr in un progetto fidato fa il commit come lo farebbe la persona: i suoi hook girano. Con
    --untrusted no. core.fsmonitor resta spento in tutti e due i casi."""
    from tcv import cli, correzioni, pr, runner

    repo, segni = _repo_con_hook(tmp_path)
    monkeypatch.delenv("TCV_UNTRUSTED", raising=False)
    monkeypatch.setenv("NoDefaultCurrentDirectoryInExePath", "1")  # cli.main la imposta: alla fine torna com'era
    correzione = correzioni.Correzione("a.txt", 1, "1", "2", "prova", "perche' si'")
    monkeypatch.setattr(correzioni, "proponi", lambda root, regole=None, untrusted=False: ([correzione], []))
    monkeypatch.setattr(pr, "which", lambda nome: runner.which(nome) if nome == "git" else None)  # niente gh
    argomenti = ["fix", str(repo), "--pr", "--yes", *(["--untrusted"] if non_fidato else [])]
    try:
        codice = cli.main(argomenti)
    except SystemExit as uscita:
        codice = uscita.code
    assert codice == 0
    rami = subprocess.run([GIT, "branch", "--list", "tcv/*", "--format=%(refname:short)"], cwd=repo,
                          capture_output=True, text=True, check=True).stdout.split()
    assert len(rami) == 1
    assert "tcv fix" in subprocess.run([GIT, "log", "-1", "--format=%s", rami[0]], cwd=repo, capture_output=True,
                                       text=True, check=True).stdout
    attesi = set() if non_fidato else {"pre-commit", "pre-push"}
    assert {p.name for p in segni.iterdir()} == attesi


# ====================================================================== 14. cache e scansioni parziali
def _segreto() -> str:
    return "ghp_" + "k3Jd9QzX2mLp7RtY" + "4vWb8NcF1hGs6Ae0UoIy"  # costruito qui: TCV non lo trova nei suoi collaudi


def test_cache_scansione_parziale_poi_completa(tmp_path, monkeypatch):
    from tcv.engine import scan

    progetto = tmp_path / "p"
    progetto.mkdir()
    (progetto / "a.py").write_text(f'TOKEN = "{_segreto()}"\n', encoding="utf-8")
    (progetto / "b.py").write_text("x = 1\n", encoding="utf-8")
    (progetto / ".tcv.toml").write_text(f'[cache]\ndirectory = "{(tmp_path / "cache").as_posix()}"\n',
                                        encoding="utf-8")
    monkeypatch.setenv("TCV_CACHE", "1")

    def segreti(res):
        return {f.path for f in res.findings if f.tool == "secrets"}
    assert segreti(scan(progetto, only=["secrets"], files=["b.py"])) == set()
    assert segreti(scan(progetto, only=["secrets"])) == {"a.py"}
    assert segreti(scan(progetto, only=["secrets"], files=["a.py"])) == {"a.py"}
    assert scan(progetto, only=["secrets"]).cache_hits == 1  # la completa resta in cache


# ====================================================================== 15. opengrep prima di semgrep
def _opengrep_scaricato(tmp_path: Path, monkeypatch) -> Path:
    from tcv import download

    cartella = tmp_path / "strumenti"  # sempre una cartella del collaudo, anche se TCV_TOOLS_DIR e' impostata
    monkeypatch.setenv("TCV_TOOLS_DIR", str(cartella))
    exe = cartella / "opengrep" / ("opengrep.exe" if WIN else "opengrep")
    exe.parent.mkdir(parents=True, exist_ok=True)
    exe.write_bytes(b"")
    exe.chmod(0o755)
    (cartella / "strumenti.json").write_text(json.dumps({"opengrep": {"versione": "v0", "percorso": str(exe)}}),
                                             encoding="utf-8")
    assert download.find("opengrep") == str(exe)
    return exe


def _semgrep_nel_path(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("TCV_TOOLS_DIR", str(tmp_path / "strumenti"))
    _finto(tmp_path / "bin", "semgrep", tmp_path / "segno-semgrep.txt")
    monkeypatch.setenv("PATH", str(tmp_path / "bin") + os.pathsep + os.environ.get("PATH", ""))


def test_opengrep_scaricato_passa_davanti_a_semgrep(tmp_path, monkeypatch):
    from tcv.tools.semgrep import Opengrep

    _semgrep_nel_path(tmp_path, monkeypatch)
    assert "semgrep" in Path(Opengrep().executable() or "").name.lower()  # c'e' solo semgrep
    exe = _opengrep_scaricato(tmp_path, monkeypatch)
    assert Opengrep().executable() == str(exe)
    assert "pip install semgrep" not in Opengrep().install_hint()


def test_setup_completa_opengrep_se_c_e_solo_semgrep(tmp_path, monkeypatch):
    from tcv import download, setup

    if not download.available("opengrep"):
        pytest.skip("opengrep non si scarica per questo computer")
    _semgrep_nel_path(tmp_path, monkeypatch)
    for chiesti in (None, ["opengrep"]):
        passi = [s for s in setup.plan(chiesti) if s.tool == "opengrep"]
        assert len(passi) == 1 and passi[0].manager == setup.DOWNLOAD, chiesti
    _opengrep_scaricato(tmp_path, monkeypatch)
    assert [s for s in setup.plan(["opengrep"]) if s.tool == "opengrep"] == []
