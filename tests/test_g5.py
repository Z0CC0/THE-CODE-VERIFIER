"""Gruppo 5: dipendenze."""

import json

from tcv.models import Category, Severity
from tests.test_triage import F, _ctx_with

PNPM = """lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      ws:
        specifier: ^8.0.0
        version: 8.1.0
    devDependencies:
      zip-local:
        specifier: ^0.3.5
        version: 0.3.5
      electron:
        specifier: ^33.0.0
        version: 33.4.11

snapshots:

  electron@33.4.11:
    dependencies:
      extract-zip: 2.0.1

  extract-zip@2.0.1: {}

  jszip@2.7.0: {}

  ws@8.1.0: {}

  zip-local@0.3.5:
    dependencies:
      jszip: 2.7.0
"""


def test_one_package_version_is_one_problem():
    from tcv.scoring import compute
    trenta = [F(tool="osv-scanner", rule_id=f"GHSA-{i}", category=Category.DEPENDENCY, severity=Severity.HIGH,
                path="package-lock.json", package="tar", version="6.2.1") for i in range(30)]
    s = compute(trenta)
    assert s.security_weight == 10 + min(29 * 10 * 0.1, 10)  # il piu' grave piu' un decimo degli altri, al massimo il doppio
    altra = F(tool="osv-scanner", rule_id="GHSA-x", category=Category.DEPENDENCY, severity=Severity.HIGH,
              path="package-lock.json", package="ws", version="8.1.0")
    assert compute([*trenta, altra]).security_weight == 30


def test_dev_only_and_never_imported(tmp_path):
    from tcv.config import Config
    from tcv.filters import triage
    ctx = _ctx_with(tmp_path, {"pnpm-lock.yaml": PNPM, "package.json": "{}", "src/a.js": "console.log(1)\n", "main.cjs": "const { app } = require('electron')\n",
                               "requirements.txt": "requests==2.0\nflask==1.0\n", "app.py": "import flask\n"})

    def dip(pkg, ver, path="pnpm-lock.yaml"):
        return F(tool="osv-scanner", rule_id="GHSA-" + pkg, category=Category.DEPENDENCY, severity=Severity.HIGH,
                 path=path, package=pkg, version=ver)
    jszip, electron, ws = dip("jszip", "2.7.0"), dip("electron", "33.4.11"), dip("ws", "8.1.0")
    requests, flask = dip("requests", "2.0", "requirements.txt"), dip("flask", "1.0", "requirements.txt")
    triage([jszip, electron, ws, requests, flask], ctx, Config())
    assert jszip.severity is Severity.MEDIUM and "sviluppo" in jszip.notes[0]
    assert electron.severity is Severity.HIGH            # electron e' il programma, anche se e' tra le dev
    assert ws.severity is Severity.MEDIUM and "mai importata" in ws.notes[0]
    assert requests.severity is Severity.MEDIUM and flask.severity is Severity.HIGH


def test_osv_call_analysis(ctx):
    from tcv.tools.extra import parse_osv
    dati = {"results": [{"source": {"path": str(ctx.root / "go.mod")}, "packages": [{
        "package": {"name": "golang.org/x/net", "version": "0.1.0", "ecosystem": "Go"},
        "vulnerabilities": [{"id": "GO-2023-1", "summary": "x", "affected": []}],
        "groups": [{"ids": ["GO-2023-1"], "max_severity": "7.5",
                    "experimentalAnalysis": {"GO-2023-1": {"called": False}}}]}]}]}
    out = parse_osv(json.dumps(dati), ctx)
    assert out[0].severity is Severity.LOW and "mai chiamata" in out[0].notes[-1]


def test_semver_ranges():
    from tcv.semver import soddisfa
    casi = [("3.8.0", "^3.1.0", True), ("2.7.0", "^3.1.0", False), ("0.3.6", "^0.3.5", True),
            ("0.4.0", "^0.3.5", False), ("1.3.0", "~1.2.3", False), ("1.9.9", ">=1.2.3 <2", True),
            ("1.3.0", "1.2.x", False), ("2.0.0", "1.x || 2.x", True), ("2.4.0", "1.2.3 - 2.3.4", False),
            ("1.0.0-beta.1", "^1.0.0", False), ("0.0.4", "^0.0.3", False)]
    assert [(v, r) for v, r, ok in casi if soddisfa(v, r) != ok] == []


def test_direct_dependency_that_fixes():
    from tcv.correzioni_dipendenze import diretta_che_risolve
    registro = {"versions": {"1.0.0": {"dependencies": {"jszip": "^2.6.0"}},
                             "1.1.0": {"dependencies": {"jszip": "^2.7.0"}},
                             "2.0.0": {"dependencies": {"jszip": "^3.1.0"}},
                             "3.0.0-beta.1": {"dependencies": {}}}}
    fetch = lambda url: registro  # noqa: E731
    assert diretta_che_risolve("zip-x", "1.0.0", "jszip", "3.8.0", fetch) == \
        "zip-x 2.0.0 usa jszip ^3.1.0, che comprende la 3.8.0"
    assert "non ha versioni dopo" in diretta_che_risolve("zip-x", "2.0.0", "jszip", "4.0.0", fetch)


def test_rust_lock_and_unsafe():
    from tcv.tools.rust import analizza_lock, analizza_rs
    lock = ('[[package]]\nname = "app"\nversion = "0.1.0"\n\n'
            '[[package]]\nname = "a"\nversion = "1.0.0"\nsource = "git+https://github.com/x/a?rev=1#abc"\n\n'
            '[[package]]\nname = "b"\nversion = "1.0.0"\nsource = "registry+x"\n\n'
            '[[package]]\nname = "b"\nversion = "2.0.0"\nsource = "registry+x"\n')
    assert sorted(f.rule_id for f in analizza_lock("Cargo.lock", lock)) == ["rust-crate-doppi", "rust-dipendenza-git"]
    out = analizza_rs("src/m.rs", "fn a() {}\nunsafe fn b() {}\nfn c() { unsafe { x() } }\n")
    assert [(f.rule_id, f.line, f.severity) for f in out] == [("rust-unsafe", 2, Severity.INFO)]
    assert "2 punti unsafe" in out[0].message and analizza_rs("a.rs", "fn a() {}\n") == []


def test_dependabot_and_workflow_installs(tmp_path):
    from tcv import ci, correzioni
    voci = ci.ecosistemi(["package.json", "web/package.json", "requirements.txt", "Cargo.toml",
                          ".github/workflows/ci.yml", "app/App.csproj", "Dockerfile"])
    assert voci == [("cargo", "/"), ("docker", "/"), ("github-actions", "/"), ("npm", "/"), ("npm", "/web"),
                    ("nuget", "/app"), ("pip", "/")]
    assert 'package-ecosystem: "npm"' in ci.testo_dependabot(voci)

    class Finti(correzioni.Risolutori):
        def ultima_versione(self, eco, nome):
            return {"eslint": "10.17.0", "ruff": "0.12.3"}.get(nome)
    righe = ["      - run: npm install -g eslint prettier@3.0.0", "      - run: pip install ruff -r req.txt",
             "      - run: pip install ruff", '      - run: pip install "${{ x }}"', "      - run: npm i -g ignoto"]
    note: list[str] = []
    out = correzioni._installazioni("wf.yml", righe, Finti(tmp_path), note)
    assert [(c.riga, c.dopo.strip()) for c in out] == [(1, "- run: npm install -g eslint@10.17.0 prettier@3.0.0"),
                                                      (3, "- run: pip install ruff==0.12.3")]
    assert any("ignoto" in n for n in note)


def test_recent_versions_and_install_scripts(tmp_path, monkeypatch):
    from datetime import datetime, timezone
    from tcv import depsdev
    from tcv.deps import Dependency
    from tcv.tools import dependencies
    adesso = datetime(2026, 12, 24, tzinfo=timezone.utc)
    monkeypatch.setattr(depsdev, "informazioni", lambda pacchetti, rete=True: {
        "npm|nuovo|1.0.0": {"published": "2026-12-22T00:00:00Z", "deprecated": False, "provenance": True},
        "npm|vecchio|1.0.0": {"published": "2020-01-01T00:00:00Z", "deprecated": True, "provenance": False}})
    deps = [Dependency("nuovo", "1.0.0", "npm", "package-lock.json"),
            Dependency("vecchio", "1.0.0", "npm", "package-lock.json")]
    out, nota = dependencies._da_depsdev(deps, adesso, False)
    assert sorted(f.rule_id for f in out) == ["deprecated-package", "versione-recente"] and "1 su 2" in nota
    ctx = _ctx_with(tmp_path, {"package-lock.json": json.dumps({"packages": {
        "": {}, "node_modules/esbuild": {"version": "0.20.0", "hasInstallScript": True},
        "node_modules/a": {"version": "1.0.0"}}})})
    assert [(f.rule_id, f.package) for f in dependencies._script_di_installazione(ctx)] == [
        ("script-di-installazione", "esbuild")]
