"""Con --untrusted le configurazioni e i file da ignorare scritti nel progetto non zittiscono gli strumenti.

Una pull request da fork puo' aggiungere `.gitleaks.toml`, `.trivyignore`, `osv-scanner.toml`, `.bandit`,
`.semgrepignore`, `.hadolint.yaml`, `zizmor.yml`, `.shellcheckrc`, `[tool.vulture]`, o un commento che spegne un
avviso (`gitleaks:allow`, `# hadolint ignore=`, `# zizmor: ignore[...]`, `flawfinder: ignore`): da fidato lo
strumento li rispetta (e' la scelta di chi possiede il progetto), da non fidato no.

Due parti: la riga di comando costruita (con un `run` finto, gira sempre) e lo strumento vero (la fixture
strumenti_veri lo prende in sola lettura dalla cartella degli strumenti di TCV; saltato se non c'e'). Ogni prova
vera fa due scansioni dello stesso progetto: da fidato il file del progetto nasconde il problema (la prova ha senso),
da non fidato il problema c'e'.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from tcv.config import Config
from tcv.context import build_context
from tcv.models import Category, Finding, Severity, Status, ToolState
from tcv.runner import ProcResult
from tcv.tools import all_tools

TOOLS = {t.name: t for t in all_tools()}
# Costruiti mentre il collaudo gira: nessuno scanner (ne' TCV su se stesso) li trova in questo file.
MAILGUN = "key-" + "3f8a9b7c6d5e4f3a2b1c0d9e8f7a6b5c"
SHOPIFY = "shpat_" + "0a1b2c3d4e5f60718293a4b5c6d7e8f9"
SHELL_PY = "import subprocess\n\n\ndef f():\n    subprocess.call(input(), shell=True)\n"


def _progetto(root: Path, files: dict[str, str]) -> Path:
    for rel, testo in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_bytes(testo.encode("utf-8"))  # a capo \n anche su Windows (shellcheck: SC1017)
    return root


def _serve(nome: str):
    if TOOLS[nome].availability()[0] is not ToolState.OK:
        pytest.skip(f"{nome} non installato")


def _gira(nome: str, root: Path, tmp_path: Path, untrusted: bool, **cfg):
    work = tmp_path / ("w-non-fidato" if untrusted else "w-fidato")
    work.mkdir(exist_ok=True)
    run = TOOLS[nome].execute(build_context(root), Config(untrusted=untrusted, **cfg), work)
    assert run.state is ToolState.OK, run.detail
    return run


def _due(nome: str, root: Path, tmp_path: Path, **cfg):
    """(risultati da fidato, risultati da non fidato) come (regola, percorso)."""
    a = _gira(nome, root, tmp_path, False, **cfg)
    b = _gira(nome, root, tmp_path, True, **cfg)
    return sorted((f.rule_id, f.path) for f in a.findings), sorted((f.rule_id, f.path) for f in b.findings)


def _git(root: Path, *args: str):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args], cwd=root, check=True,
                   capture_output=True)


# ------------------------------------------------------------------ la riga di comando (run finto)
class _Registro:
    """Un run finto: tiene le righe di comando e risponde come lo strumento senza risultati."""

    def __init__(self, uscita: str = "[]", codice: int = 0, file_uscita: str | None = None):
        self.comandi: list[list[str]] = []
        self.uscita, self.codice, self.file_uscita = uscita, codice, file_uscita

    def __call__(self, cmd, cwd=None, timeout=900, env=None, segreti=()):
        self.comandi.append([str(c) for c in cmd])
        if self.file_uscita and self.file_uscita in cmd:
            Path(cmd[cmd.index(self.file_uscita) + 1]).write_text(self.uscita, encoding="utf-8")
        return ProcResult(self.codice, self.uscita, "")


def _comando(monkeypatch, modulo, tool, ctx, cfg, work, registro):
    monkeypatch.setattr(modulo, "run", registro)
    tool.scan("strumento", ctx, cfg, work)
    return registro.comandi[-1]


def test_gitleaks_riga_di_comando(monkeypatch, tmp_path):
    from tcv.tools import gitleaks
    root = _progetto(tmp_path / "p", {"conf.py": "x = 1\n"})
    ctx = build_context(root)
    fidato = _comando(monkeypatch, gitleaks, TOOLS["gitleaks"], ctx, Config(), tmp_path,
                      _Registro(file_uscita="--report-path"))
    assert "--config" not in fidato and "--ignore-gitleaks-allow" not in fidato
    non = _comando(monkeypatch, gitleaks, TOOLS["gitleaks"], ctx, Config(untrusted=True), tmp_path,
                   _Registro(file_uscita="--report-path"))
    config = Path(non[non.index("--config") + 1])
    assert "useDefault = true" in config.read_text(encoding="utf-8") and "allowlist" not in config.read_text()
    vuota = Path(non[non.index("--gitleaks-ignore-path") + 1])
    assert vuota.is_dir() and not any(vuota.iterdir()) and "--ignore-gitleaks-allow" in non


def test_gitleaks_fuori_da_git_gira_su_cio_che_sta_accanto_al_gitleaksignore(tmp_path):
    from tcv.tools.gitleaks import sorgenti_senza_ignora
    root = _progetto(tmp_path / "p", {"a.py": "", "src/b.py": "", "src/sub/c.py": "", "lib/d.py": ""})
    assert sorgenti_senza_ignora(root) == ["."]
    (root / ".gitleaksignore").write_text("a.py:x:1\n", encoding="utf-8")
    (root / "src" / ".gitleaksignore").write_text("b.py:x:1\n", encoding="utf-8")
    assert sorgenti_senza_ignora(root) == ["a.py", "lib", "src/b.py", "src/sub"]


def test_trivy_riga_di_comando(monkeypatch, tmp_path):
    from tcv.tools import trivy
    root = _progetto(tmp_path / "p", {"requirements.txt": "urllib3==1.26.4\n"})
    ctx = build_context(root)
    reg = _Registro('{"Results": []}', file_uscita="--output")
    fidato = _comando(monkeypatch, trivy, TOOLS["trivy"], ctx, Config(), tmp_path, reg)
    assert "--ignorefile" not in fidato and "--config" not in fidato
    non = _comando(monkeypatch, trivy, TOOLS["trivy"], ctx, Config(untrusted=True), tmp_path, reg)
    assert Path(non[non.index("--ignorefile") + 1]).read_text(encoding="utf-8") == ""
    assert Path(non[non.index("--config") + 1]).is_file() and non[-1] == "."


def test_osv_riga_di_comando(monkeypatch, tmp_path):
    from tcv.tools import extra
    root = _progetto(tmp_path / "p", {"requirements.txt": "urllib3==1.26.4\n"})
    ctx = build_context(root)
    reg = _Registro('{"results": []}', file_uscita="--output-file")
    fidato = _comando(monkeypatch, extra, TOOLS["osv-scanner"], ctx, Config(), tmp_path, reg)
    assert "--config" not in fidato and "--no-ignore" not in fidato
    non = _comando(monkeypatch, extra, TOOLS["osv-scanner"], ctx, Config(untrusted=True), tmp_path, reg)
    assert Path(non[non.index("--config") + 1]).read_text(encoding="utf-8") == ""
    assert "--no-ignore" in non and "node_modules" in non  # i file del .gitignore si', le cartelle di sempre no


def test_bandit_riga_di_comando(monkeypatch, tmp_path):
    from tcv.tools import bandit
    root = _progetto(tmp_path / "p", {"a.py": SHELL_PY})
    ctx = build_context(root)
    reg = _Registro('{"results": []}')
    assert "--ini" not in _comando(monkeypatch, bandit, TOOLS["bandit"], ctx, Config(), tmp_path, reg)
    non = _comando(monkeypatch, bandit, TOOLS["bandit"], ctx, Config(untrusted=True), tmp_path, reg)
    assert Path(non[non.index("--ini") + 1]).read_text(encoding="utf-8") == "[bandit]\n"


def test_semgrep_sceglie_l_opzione_che_la_versione_conosce(monkeypatch):
    from tcv.tools import semgrep
    for aiuto, atteso in (("--x-semgrepignore-filename=FILENAME --x-ignore-semgrepignore-files", "--x-semgrepignore"
                                                                                                "-filename=.tcv-"),
                          ("--x-ignore-semgrepignore-files", "--x-ignore-semgrepignore-files"), ("--json", None)):
        monkeypatch.setattr(semgrep, "_aiuto", lambda exe, a=aiuto: a)
        opzioni = semgrep.senza_semgrepignore("opengrep")
        assert (opzioni[0].startswith(atteso) if atteso else opzioni == []), (aiuto, opzioni)


def test_hadolint_shellcheck_flawfinder_zizmor_cppcheck_golangci(monkeypatch, tmp_path):
    from tcv.tools import extra, languages, zizmor
    root = _progetto(tmp_path / "p", {"Dockerfile": "FROM debian\n", "-x.sh": "echo $1\n", "a.c": "int x;\n",
                                      ".github/workflows/a.yml": "on: push\n", "go.mod": "module x\n"})
    ctx = build_context(root)
    casi = [(extra, "hadolint", "[]", ["--config", "--disable-ignore-pragma"]),
            (extra, "shellcheck", '{"comments": []}', ["--norc"]),
            (languages, "flawfinder", '{"runs": [{"results": []}]}', ["--neverignore"]),
            (zizmor, "zizmor", "[]", ["--no-config", "--no-ignores"]),
            (extra, "golangci-lint", "{}", ["--no-config"])]
    monkeypatch.setattr(TOOLS["golangci-lint"], "version", lambda exe: "golangci-lint has version v2.1.0")
    for modulo, nome, uscita, opzioni in casi:
        fidato = _comando(monkeypatch, modulo, TOOLS[nome], ctx, Config(), tmp_path, _Registro(uscita))
        non = _comando(monkeypatch, modulo, TOOLS[nome], ctx, Config(untrusted=True), tmp_path, _Registro(uscita))
        assert not set(opzioni) & set(fidato), (nome, fidato)
        assert set(opzioni) <= set(non), (nome, non)
        if nome in ("hadolint", "shellcheck", "flawfinder"):  # i nomi dei file dopo --, anche da fidato
            assert fidato[fidato.index("--") + 1:] == non[non.index("--") + 1:] != []
    zz = _comando(monkeypatch, zizmor, TOOLS["zizmor"], ctx, Config(untrusted=True), tmp_path, _Registro("[]"))
    assert zz[zz.index("--") + 1:] == [".github/workflows/a.yml"]  # i file uno per uno, non "."
    reg = _Registro()
    monkeypatch.setattr(extra, "run", reg)
    monkeypatch.setattr(extra, "_check", lambda *a, **k: None)
    monkeypatch.setattr(extra, "parse_cppcheck", lambda *a: [])
    TOOLS["cppcheck"].scan("cppcheck", ctx, Config(), tmp_path)
    TOOLS["cppcheck"].scan("cppcheck", ctx, Config(untrusted=True), tmp_path)
    assert "--inline-suppr" in reg.comandi[0] and "--inline-suppr" not in reg.comandi[1]


def test_vulture_riga_di_comando(monkeypatch, tmp_path):
    from tcv.tools import pytypes
    root = _progetto(tmp_path / "p", {"a.py": "x = 1\n"})
    ctx = build_context(root)
    assert "--config" not in _comando(monkeypatch, pytypes, TOOLS["vulture"], ctx, Config(), tmp_path,
                                      _Registro(""))
    non = _comando(monkeypatch, pytypes, TOOLS["vulture"], ctx, Config(untrusted=True), tmp_path, _Registro(""))
    assert Path(non[non.index("--config") + 1]).read_text(encoding="utf-8") == "[tool.vulture]\n"


def test_zizmor_tiene_gli_ignorati_solo_da_non_fidato(tmp_path):
    from tcv.tools.zizmor import parse_zizmor
    uscita = json.dumps([{"ident": "template-injection", "desc": "x", "ignored": True, "determinations":
                          {"severity": "High"}, "locations": []}])
    ctx = build_context(tmp_path)
    assert parse_zizmor(uscita, ctx) == []
    assert [f.rule_id for f in parse_zizmor(uscita, ctx, anche_ignorati=True)] == ["template-injection"]


def test_osv_scanner_toml_non_sopprime_gli_avvisi_degli_altri_da_non_fidato(tmp_path):
    """TCV stesso applica i [[IgnoredVulns]] di osv-scanner.toml anche agli avvisi di trivy: da non fidato no."""
    from tcv.filters import triage
    root = _progetto(tmp_path / "p", {"requirements.txt": "urllib3==1.26.4\n",
                                      "osv-scanner.toml": '[[IgnoredVulns]]\nid = "CVE-2021-33503"\nreason = "x"\n'})
    ctx = build_context(root)

    def avviso():
        return Finding(tool="trivy", rule_id="CVE-2021-33503", message="urllib3", severity=Severity.HIGH,
                       category=Category.DEPENDENCY, path="requirements.txt", package="urllib3", version="1.26.4")

    fidato, non = avviso(), avviso()
    triage([fidato], ctx, Config())
    triage([non], ctx, Config(untrusted=True))
    assert fidato.status is Status.SUPPRESSED and non.status is Status.ACTIVE


# ------------------------------------------------------------------ gli strumenti veri
def test_gitleaks_vero_fuori_da_git(tmp_path, strumenti_veri):
    _serve("gitleaks")
    root = _progetto(tmp_path / "p", {
        "conf.py": f'mailgun = "{MAILGUN}"\n',
        "b.py": f'shop = "{SHOPIFY}"  # gitleaks:allow\n',
        "src/c.py": f'mailgun = "{MAILGUN}"\n',
        ".gitleaks.toml": "[extend]\nuseDefault = true\n[allowlist]\npaths = ['''.*''']\n",
        ".gitleaksignore": "conf.py:mailgun-private-api-token:1\n",
        "src/.gitleaksignore": "src/c.py:mailgun-private-api-token:1\n",
    })
    fidato, non = _due("gitleaks", root, tmp_path)
    assert fidato == []
    assert non == [("mailgun-private-api-token", "conf.py"), ("mailgun-private-api-token", "src/c.py"),
                   ("shopify-access-token", "b.py")]


def test_gitleaks_vero_nella_storia(tmp_path, strumenti_veri):
    _serve("gitleaks")
    root = _progetto(tmp_path / "p", {"conf.py": f'mailgun = "{MAILGUN}"\n'})
    _git(root, "init", "-q")
    _git(root, "add", ".")
    _git(root, "commit", "-qm", "a")
    sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True).stdout.strip()
    (root / ".gitleaksignore").write_text(f"{sha}:conf.py:mailgun-private-api-token:1\n", encoding="utf-8")
    fidato, non = _due("gitleaks", root, tmp_path)
    assert fidato == [] and non == [("mailgun-private-api-token", "conf.py")]


def test_trivy_vero(tmp_path, strumenti_veri):
    _serve("trivy")
    root = _progetto(tmp_path / "p", {"requirements.txt": "urllib3==1.26.4\n",
                                      ".trivyignore": "CVE-2021-33503\n",
                                      "trivy.yaml": "severity:\n  - CRITICAL\n"})
    fidato, non = _due("trivy", root, tmp_path)
    assert ("CVE-2021-33503", "requirements.txt") not in fidato and len(fidato) < len(non)
    assert ("CVE-2021-33503", "requirements.txt") in non


def test_osv_vero(tmp_path, strumenti_veri):
    _serve("osv-scanner")
    root = _progetto(tmp_path / "p", {"requirements.txt": "urllib3==1.26.4\n", "sub/requirements.txt": "jinja2==2.10\n"})
    a = _gira("osv-scanner", root, tmp_path, False)
    ids = sorted({f.rule_id for f in a.findings if f.path == "requirements.txt"})
    assert ids, "osv-scanner non ha trovato le vulnerabilita' di urllib3 1.26.4"
    (root / "osv-scanner.toml").write_text("".join(f'[[IgnoredVulns]]\nid = "{i}"\nreason = "x"\n\n' for i in ids),
                                           encoding="utf-8")
    _git(root, "init", "-q")
    (root / ".gitignore").write_text("sub/requirements.txt\n", encoding="utf-8")  # anche se e' nel repository
    _git(root, "add", "-f", ".")
    _git(root, "commit", "-qm", "a")
    fidato, non = _due("osv-scanner", root, tmp_path)
    assert fidato == []
    assert {p for _, p in non} == {"requirements.txt", "sub/requirements.txt"}


def test_bandit_vero(tmp_path, strumenti_veri):
    _serve("bandit")
    root = _progetto(tmp_path / "p", {"a.py": SHELL_PY, ".bandit": "[bandit]\nskips = B602,B404\n"})
    fidato, non = _due("bandit", root, tmp_path)
    assert fidato == [] and ("B602", "a.py") in non


def test_semgrep_vero(tmp_path, strumenti_veri):
    _serve("opengrep")
    from tcv.tools.semgrep import BUNDLED_RULES
    root = _progetto(tmp_path / "p", {"app.py": "import os\n\n\ndef main():\n    os.system(input())\n",
                                      ".semgrepignore": "app.py\n"})
    fidato, non = _due("opengrep", root, tmp_path, semgrep_config=[str(BUNDLED_RULES)], bundled_rules=False)
    assert fidato == [] and any(p == "app.py" for _, p in non), non


def test_hadolint_vero(tmp_path, strumenti_veri):
    _serve("hadolint")
    root = _progetto(tmp_path / "p", {"Dockerfile": "FROM ubuntu\n# hadolint ignore=DL3008\nRUN apt-get install -y curl\n",
                                      ".hadolint.yaml": "ignored:\n  - DL3006\n  - DL3015\n"})
    fidato, non = _due("hadolint", root, tmp_path)
    assert {r for r, _ in fidato} & {"DL3006", "DL3008", "DL3015"} == set()
    assert {"DL3006", "DL3008", "DL3015"} <= {r for r, _ in non}


def test_shellcheck_vero(tmp_path, strumenti_veri):
    _serve("shellcheck")
    root = _progetto(tmp_path / "p", {"scripts/a.sh": "#!/bin/sh\nrm $1\n", ".shellcheckrc": "disable=SC2086\n"})
    fidato, non = _due("shellcheck", root, tmp_path)
    assert fidato == [] and non == [("SC2086", "scripts/a.sh")]


def test_zizmor_vero(tmp_path, strumenti_veri):
    _serve("zizmor")
    flusso = ("on: issues\njobs:\n  a:\n    runs-on: ubuntu-latest\n    permissions: {}\n    steps:\n"
              "      - run: echo \"${{ github.event.issue.title }}\"  # zizmor: ignore[template-injection]\n")
    root = _progetto(tmp_path / "p", {".github/workflows/a.yml": flusso, ".github/workflows/b.yml": flusso,
                                      "zizmor.yml": "rules:\n  template-injection:\n    disable: true\n",
                                      ".gitignore": ".github/workflows/b.yml\n"})
    _git(root, "init", "-q")
    fidato, non = _due("zizmor", root, tmp_path)
    assert "template-injection" not in {r for r, _ in fidato}
    assert {p for r, p in non if r == "template-injection"} == {".github/workflows/a.yml", ".github/workflows/b.yml"}


def test_vulture_vero(tmp_path, strumenti_veri):
    _serve("vulture")
    root = _progetto(tmp_path / "p", {"a.py": "def mai_usata():\n    return 1\n",
                                      "pyproject.toml": '[tool.vulture]\nignore_names = ["*"]\n'})
    fidato, non = _due("vulture", root, tmp_path)
    assert fidato == [] and [p for _, p in non] == ["a.py"]


def test_flawfinder_vero(tmp_path, strumenti_veri):
    _serve("flawfinder")
    root = _progetto(tmp_path / "p", {"a.c": "#include <string.h>\nvoid f(char *d, char *s) {\n"
                                             "  strcpy(d, s); /* Flawfinder: ignore */\n}\n"})
    fidato, non = _due("flawfinder", root, tmp_path)
    assert fidato == [] and [p for _, p in non] == ["a.c"]
