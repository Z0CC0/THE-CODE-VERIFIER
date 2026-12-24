"""Gruppo 6: correzioni di workflow e codice, tcv fix --pr, CI (runner, riutilizzabile, solo i nuovi)."""

import subprocess
from pathlib import Path

from tcv import ci, correzioni, correzioni_codice, correzioni_workflow, pr
from tcv.correzioni import Correzione, _blocchi_job
from tcv.correzioni import testi_nuovi as nuovi_testi

WF = """name: ci
on:
  issues:

jobs:
  saluta:
    runs-on: ubuntu-latest
    steps:
      - name: titolo
        run: echo "Titolo - ${{ github.event.issue.title }}" && echo ${{ github.head_ref }}
      - run: |
          echo ${{ github.event.pull_request.body }}
          echo '${{ github.event.issue.body }}'
      - name: con env
        env:
          A: x
        run: echo ${{ inputs.nome }} ${{ matrix.os }}
  win:
    runs-on: windows-latest
    steps:
      - run: Write-Host "${{ github.event.issue.title }}"
  matrice:
    runs-on: ${{ matrix.os }}
    steps:
      - run: echo ${{ github.event.issue.title }}
  inizio:
    runs-on: ubuntu-latest
    steps:
      - run: ${{ inputs.comando }} --pulito
"""


def _applica(tmp_path: Path, rel: str, testo: str, out: list) -> str:
    (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / rel).write_bytes(testo.encode("utf-8"))
    return nuovi_testi(tmp_path, out)[rel]


def test_template_injection(tmp_path):
    note: list[str] = []
    rel = ".github/workflows/ci.yml"
    out = correzioni_workflow.iniezioni(rel, WF.splitlines(), Correzione, note, _blocchi_job)
    nuovo = _applica(tmp_path, rel, WF, out)
    assert 'run: echo "Titolo - ${ISSUE_TITLE}" && echo "${HEAD_REF}"' in nuovo
    assert "          ISSUE_TITLE: ${{ github.event.issue.title }}" in nuovo
    assert "          NOME: ${{ inputs.nome }}\n          A: x" in nuovo      # env esistente: si aggiunge li'
    assert 'echo "${NOME}" ${{ matrix.os }}' in nuovo                      # matrix non e' pericoloso
    assert 'Write-Host "${env:ISSUE_TITLE}"' in nuovo                      # PowerShell su Windows
    assert "echo ${{ github.event.pull_request.body }}" in nuovo          # passo con apici singoli: intatto
    assert any("apici singoli" in n for n in note) and any("matrice" in n for n in note)
    assert "      - run: ${COMANDO} --pulito" in nuovo
    import yaml
    yaml.safe_load(nuovo)


def test_permessi_minimi(tmp_path):
    note: list[str] = []
    rel = ".github/workflows/ci.yml"
    out = correzioni_workflow.permessi(rel, WF.splitlines(), Correzione, note, _blocchi_job)
    nuovo = _applica(tmp_path, rel, WF, out)
    assert "\npermissions:\n  contents: read\n\njobs:" in nuovo
    rilascio = WF.replace("      - name: titolo\n", "      - uses: softprops/action-gh-release@v2\n      - name: titolo\n")
    out = correzioni_workflow.permessi(rel, rilascio.splitlines(), Correzione, note, _blocchi_job)
    assert "contents: write" in out[0].dopo
    in_cima = "jobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo 1\n"
    out = correzioni_workflow.permessi(rel, in_cima.splitlines(), Correzione, note, _blocchi_job)
    assert _applica(tmp_path, rel, in_cima, out).startswith("permissions:\n  contents: read\n\njobs:\n  t:")
    con_permessi = WF.replace("jobs:", "permissions: read-all\n\njobs:")
    assert correzioni_workflow.permessi(rel, con_permessi.splitlines(), Correzione, note, _blocchi_job) == []
    script = WF.replace("      - name: titolo\n", "      - uses: actions/github-script@v7\n      - name: titolo\n")
    assert correzioni_workflow.permessi(rel, script.splitlines(), Correzione, note, _blocchi_job) == []
    assert any("github-script" in n for n in note)


PY = '''import hashlib
import subprocess
import requests
import yaml

r = requests.get("https://x", headers={})
s = requests.post(
    "https://y",
    data=1,
)
t = requests.get(u, timeout=5)
d = yaml.load(open("a.yml"))
e = yaml.load(open("b.yml"), Loader=yaml.FullLoader)
f = yaml.safe_load(open("c.yml"))
subprocess.run("git status", shell=True, check=True)
subprocess.run("dir", shell=True)
subprocess.run("ls | wc", shell=True)
cache_key = hashlib.md5(b"x").hexdigest()
pw = hashlib.md5(password).hexdigest()
'''


def test_correzioni_del_codice(tmp_path):
    note: list[str] = []
    out = correzioni_codice.codice("app.py", PY, Correzione, note, lambda r: True)
    nuovo = _applica(tmp_path, "app.py", PY, out)
    assert 'requests.get("https://x", headers={}, timeout=30)' in nuovo
    assert '    data=1,\n    timeout=30,\n)' in nuovo
    assert "requests.get(u, timeout=5)" in nuovo
    assert 'd = yaml.safe_load(open("a.yml"))' in nuovo and "Loader=yaml.FullLoader" in nuovo
    assert 'subprocess.run(["git", "status"], check=True)' in nuovo
    assert 'subprocess.run("dir", shell=True)' in nuovo and 'subprocess.run("ls | wc", shell=True)' in nuovo
    assert 'hashlib.md5(b"x", usedforsecurity=False)' in nuovo
    assert "hashlib.md5(password).hexdigest()" in nuovo
    assert any("FullLoader" in n for n in note) and any("sha256" in n for n in note)
    compile(nuovo, "app.py", "exec")


def test_file_sensibili(tmp_path):
    (tmp_path / ".env").write_text("SECRET=1\n", encoding="utf-8")
    (tmp_path / ".env.example").write_text("SECRET=\n", encoding="utf-8")
    (tmp_path / "cert.pem").write_text("-----BEGIN CERTIFICATE-----\n", encoding="utf-8")
    (tmp_path / "k.pem").write_text("-----BEGIN " + "PRIVATE KEY-----\n", encoding="utf-8")  # spezzata: e' finta
    note: list[str] = []
    out = correzioni_codice.sensibili(tmp_path, [".env", ".env.example", "cert.pem", "k.pem"], Correzione, note)
    assert sorted(c.comando[-1] for c in out if c.comando) == [".env", "k.pem"]
    assert nuovi_testi(tmp_path, out)[".gitignore"].endswith(".env\n*.pem\n")
    assert any("storia di git" in n for n in note)


def test_file_sensibili_solo_su_richiesta(tmp_path):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    (tmp_path / ".env").write_text("SECRET=1\n", encoding="utf-8")
    subprocess.run(["git", "add", "-A"], cwd=tmp_path, check=True)
    tutte, _ = correzioni.proponi(tmp_path, regole=None)
    assert not any(c.regola == "file-sensibili" for c in tutte)
    chieste, _ = correzioni.proponi(tmp_path, regole={"file-sensibili"})
    assert any(c.regola == "file-sensibili" for c in chieste)


def _git(cwd, *args):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


def test_fix_pr(tmp_path):
    remoto, repo = tmp_path / "remoto.git", tmp_path / "repo"
    _git(tmp_path, "init", "-q", "--bare", str(remoto))
    _git(tmp_path, "init", "-q", "-b", "main", str(repo))
    _git(repo, "config", "user.email", "t@t")
    _git(repo, "config", "user.name", "t")
    (repo / "a.txt").write_text("1\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "inizio")
    _git(repo, "remote", "add", "origin", str(remoto))
    assert pr.controlla(repo) == "main"
    ramo = pr.nuovo_ramo(repo)
    (repo / "a.txt").write_text("2\n", encoding="utf-8")
    c = Correzione("a.txt", 1, "1", "2", "prova", "perche' si'")
    titolo, corpo = pr.testi([c], [])
    esiti = pr.concludi(repo, ramo, "main", titolo, corpo, gh="")
    assert any("inviato" in e for e in esiti)
    assert subprocess.run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=repo, capture_output=True,
                          text=True).stdout.strip() == "main"
    log = subprocess.run(["git", "log", "-1", "--format=%B", ramo], cwd=repo, capture_output=True, text=True).stdout
    assert "tcv fix" in log and "Co-Authored-By" not in log
    (repo / "a.txt").write_text("3\n", encoding="utf-8")
    try:
        pr.controlla(repo)
        raise AssertionError("doveva fermarsi")
    except pr.ErrorePR as exc:
        assert "non salvate" in str(exc)
    assert pr.indirizzo_confronto("git@github.com:Z0CC0/x.git", "r") == "https://github.com/Z0CC0/x/compare/r?expand=1"


def test_ci_runner_e_riutilizzabile():
    assert "runs-on: [self-hosted, windows]" in ci.testo("a" * 40, "", "self-hosted,windows")
    assert "runs-on: ubuntu-latest" in ci.testo("a" * 40)
    t = ci.testo_riutilizzabile("a" * 40, "critical", "self-hosted")
    assert "tcv-riutilizzabile.yml@" + "a" * 40 in t and "runner: '\"self-hosted\"'" in t
    import pytest
    with pytest.raises(ValueError):
        ci.runs_on("self-hosted;rm -rf /")
    radice = Path(__file__).resolve().parents[1]
    wf = (radice / ".github" / "workflows" / "tcv-riutilizzabile.yml").read_text(encoding="utf-8")
    from tcv import __version__
    assert f"Z0CC0/THE-CODE-VERIFIER@v{__version__}" in wf


def test_solo_i_nuovi_nel_commento(tmp_path):
    from tcv.cli import main
    import json
    (tmp_path / "a.py").write_text("import subprocess\nsubprocess.call(x, shell=True)\n", encoding="utf-8")
    base = tmp_path / "base"
    assert main(["scan", str(tmp_path), "--only", "logic", "--files", "a.py", "--out", str(base), "--format",
                 "json", "--no-history", "--quiet"]) in (0, 1)
    rep = json.loads((base / "report.json").read_text(encoding="utf-8"))
    assert rep["changed"]["files"] == 1
    out = tmp_path / "pr"
    assert main(["scan", str(tmp_path), "--only", "logic", "--out", str(out), "--format", "json,pr", "--no-history",
                 "--quiet", "--baseline", str(base / "report.json")]) in (0, 1)
    assert "Problemi nuovi in questa modifica: 0" in (out / "report-pr.md").read_text(encoding="utf-8")
