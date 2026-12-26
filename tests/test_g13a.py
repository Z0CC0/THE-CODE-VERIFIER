"""Gruppo 13 A: dipendenze e catena di fornitura (EPSS e KEV, salute da deps.dev, lockfile alterati, tempo d'attesa,
gruppi per pacchetto, accettazione del rischio, raggiungibilita' Rust e Go, contesto, VEX). Nessuna rete: le
risposte dei servizi sono finte."""

import json

import pytest

from tcv.config import Config, Suppression
from tcv.context import build_context
from tcv.models import Category, Finding, Severity
from tests.test_g5 import PNPM
from tests.test_triage import F, _ctx_with


def _dip(rule="CVE-2024-0001", sev=Severity.HIGH, pkg="lodash", ver="4.17.20", path="package-lock.json", **kw):
    return F(tool="osv-scanner", rule_id=rule, category=Category.DEPENDENCY, severity=sev, path=path, package=pkg,
             version=ver, **kw)


def _risultato(cartella, findings):
    """Un risultato vero di una scansione veloce, con i risultati dati al posto di quelli trovati."""
    from tcv import engine
    (cartella / "a.py").write_text("x = 1\n", encoding="utf-8")
    r = engine.scan(cartella, only=["secrets"], cfg=Config(), cache=False)
    r.findings = findings
    return r


# ---------------------------------------------------------------- 1. EPSS e KEV
@pytest.fixture
def finti(monkeypatch, tmp_path):
    """minacce._get finta: conta le chiamate, risponde con un catalogo KEV e i valori EPSS dati."""
    from tcv import minacce
    monkeypatch.setenv("TCV_CACHE_DIR", str(tmp_path / "cache"))
    chiamate = []
    kev = {"vulnerabilities": [{"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10",
                                "knownRansomwareCampaignUse": "Known"},
                               {"cveID": "CVE-2023-1111", "dateAdded": "2023-05-01",
                                "knownRansomwareCampaignUse": "Unknown"}]}
    epss = {"CVE-2021-44228": 0.97, "CVE-2024-0002": 0.34, "CVE-2024-0003": 0.002}

    def get(url, massimo=0):
        chiamate.append(url)
        if url == minacce.URL_KEV:
            return kev
        return {"data": [{"cve": c, "epss": str(p)} for c, p in epss.items() if c in url]}
    monkeypatch.setattr(minacce, "_get", get)
    return chiamate


def test_kev_alza_la_gravita_e_scrive_la_nota(finti):
    from tcv import minacce
    log4j = _dip("GHSA-jfh8", Severity.MEDIUM, pkg="log4j-core", ver="2.14.1", aliases=["CVE-2021-44228"])
    avvisi = minacce.applica([log4j])
    assert avvisi == []
    assert log4j.kev == "2021-12-10" and log4j.epss == pytest.approx(0.97)
    assert log4j.severity is Severity.HIGH and log4j.original_severity is Severity.MEDIUM
    testo = " ".join(log4j.notes)
    assert "catalogo CISA KEV" in testo and "ransomware" in testo and "97%" in testo


def test_kev_tiene_i_gradini_tolti_per_il_contesto(finti):
    from tcv import minacce
    f = _dip("CVE-2023-1111", Severity.MEDIUM)
    f.downgrade("serve solo allo sviluppo")          # medium -> low
    minacce.applica([f])
    assert f.severity is Severity.MEDIUM            # high meno il gradino tolto
    assert "ransomware" not in " ".join(f.notes)


def test_epss_alto_basso_e_cache(finti):
    from tcv import minacce
    from tcv.scoring import priority
    alto, basso, ignota = _dip("CVE-2024-0002"), _dip("CVE-2024-0003"), _dip("CVE-2024-0009")
    minacce.applica([alto, basso, ignota])
    assert alto.epss == pytest.approx(0.34) and "34%" in alto.notes[-1]
    assert basso.epss == pytest.approx(0.002) and basso.severity is Severity.HIGH and not basso.notes
    assert ignota.epss is None
    rif = _dip("CVE-2024-0009")
    assert priority(alto) > priority(rif) > priority(basso)
    n = len(finti)
    minacce.applica([_dip("CVE-2024-0002"), _dip("CVE-2024-0009")])  # tutto dalla cache, anche la sconosciuta
    assert len(finti) == n


def test_minacce_solo_cve_e_senza_rete(finti, monkeypatch):
    from tcv import minacce
    ghsa = _dip("GHSA-xxxx")
    assert minacce.applica([ghsa]) == [] and finti == []      # niente CVE: nessuna richiesta
    monkeypatch.setattr(minacce, "_get", lambda *a, **k: (_ for _ in ()).throw(OSError("giu'")))
    f = _dip("CVE-2030-0001")
    assert "KEV non raggiunto" in minacce.applica([f])[0] and f.epss is None


def test_percentuale_con_la_virgola():
    from tcv.minacce import percentuale
    assert (percentuale(0.034), percentuale(0.34), percentuale(1.0)) == ("3,4%", "34%", "100%")


def test_untrusted_spegne_online_delle_dipendenze(tmp_path):
    from tcv.config import load_config
    (tmp_path / ".tcv.toml").write_text("[dependencies]\nonline = true\n", encoding="utf-8")
    assert load_config(tmp_path).deps_online is True
    assert load_config(tmp_path, untrusted=True).deps_online is False


def test_engine_chiede_minacce_solo_online(tmp_path, monkeypatch):
    from tcv import engine, minacce
    chiamate = []
    def finta(fs, rete=True):
        chiamate.append(len(fs))
        return []
    monkeypatch.setattr(minacce, "applica", finta)
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    engine.scan(tmp_path, only=["secrets"], cfg=Config(), cache=False)
    assert chiamate == []
    engine.scan(tmp_path, only=["secrets"], cfg=Config(deps_online=True), cache=False)
    assert chiamate == [0]


def test_epss_e_kev_nei_report_e_nella_vista(tmp_path):
    from tcv import leggi
    from tcv.cli import write_outputs
    from tcv.report import render_html, render_markdown
    f = _dip(kev="2021-12-10", epss=0.5)
    f.fingerprint = "abc123"
    r = _risultato(tmp_path, [f])
    assert "gia' sfruttata" in render_html(r) and "EPSS 50%" in render_html(r)
    assert "CISA KEV" in render_markdown(r)
    write_outputs(r, tmp_path / "tcv-report", ["json"])
    leggi.apri(tmp_path)
    riga = leggi.sql("select epss, kev from risultati")[0]
    assert riga == {"epss": 0.5, "kev": "2021-12-10"}


# ---------------------------------------------------------------- 2. sviluppo + blocco -> info
def test_solo_sviluppo_e_blocco_scende_a_info(tmp_path):
    from tcv.filters import solo_blocco, triage
    ctx = _ctx_with(tmp_path, {"pnpm-lock.yaml": PNPM, "package.json": "{}", "src/a.js": "require('ws')\n"})
    redos = _dip("GHSA-r", pkg="jszip", ver="2.7.0", path="pnpm-lock.yaml", cwe=["CWE-1333"])
    vettore = _dip("GHSA-v", pkg="jszip", ver="2.7.0", path="pnpm-lock.yaml",
                   cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H")
    traversal = _dip("GHSA-t", pkg="jszip", ver="2.7.0", path="pnpm-lock.yaml", cwe=["CWE-22"])
    prod = _dip("GHSA-p", pkg="ws", ver="8.1.0", path="pnpm-lock.yaml", cwe=["CWE-400"])
    triage([redos, vettore, traversal, prod], ctx, Config())
    assert redos.severity is Severity.INFO and "blocco o rallentamento" in redos.notes[0]
    assert vettore.severity is Severity.INFO
    assert traversal.severity is Severity.MEDIUM          # un gradino solo: non e' un blocco
    assert prod.severity is Severity.HIGH                 # nel programma: resta
    assert solo_blocco(_dip(cwe=["CWE-400", "CWE-79"])) is None
    assert solo_blocco(_dip(cvss="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N"))


# ---------------------------------------------------------------- osv: CWE e CVSS, Rust e Go
def _osv(ctx, lock, pacchetto, versione, eco, vulns, gruppi=None):
    return json.dumps({"results": [{"source": {"path": str(ctx.root / lock)}, "packages": [{
        "package": {"name": pacchetto, "version": versione, "ecosystem": eco},
        "vulnerabilities": vulns, "groups": gruppi or [{"ids": [v["id"]], "max_severity": "7.5"} for v in vulns]}]}]})


def test_osv_legge_cwe_cvss_e_alias_del_gruppo(tmp_path):
    from tcv.tools.extra import parse_osv
    ctx = _ctx_with(tmp_path, {"package-lock.json": "{}"})
    v = {"id": "GHSA-1", "summary": "x", "affected": [], "database_specific": {"cwe_ids": ["CWE-1333"]},
         "severity": [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N"}, {"type": "CVSS_V3", "score": "CVSS:3.1/AV:L"}]}
    (f,) = parse_osv(_osv(ctx, "package-lock.json", "x", "1.0.0", "npm", [v],
                          [{"ids": ["GHSA-1"], "aliases": ["CVE-2024-5"], "max_severity": "5"}]), ctx)
    assert f.cwe == ["CWE-1333"] and f.cvss == "CVSS:3.1/AV:L" and "CVE-2024-5" in f.aliases


def test_rust_funzione_colpita_mai_nominata(tmp_path):
    from tcv.tools.extra import parse_osv
    ctx = _ctx_with(tmp_path, {"Cargo.toml": '[dependencies]\nmio = "0.8"\n[target.x.dependencies]\nzz = "1"\n',
                               "Cargo.lock": "", "src/main.rs": "fn main() { mio::Poll::new(); }\n"})
    v = {"id": "RUSTSEC-1", "summary": "x", "affected": [{"package": {"name": "mio"}, "ecosystem_specific": {
        "affects": {"functions": ["mio::net::NamedPipe::connect"]}}}]}
    (f,) = parse_osv(_osv(ctx, "Cargo.lock", "mio", "0.8.0", "crates.io", [v]), ctx)
    assert f.severity is Severity.MEDIUM and "stima" in f.notes[-1]
    (tmp_path / "src/main.rs").write_text("fn main() { pipe.connect(); }\n", encoding="utf-8")
    ctx = build_context(tmp_path)
    (g,) = parse_osv(_osv(ctx, "Cargo.lock", "mio", "0.8.0", "crates.io", [v]), ctx)
    assert g.severity is Severity.HIGH                    # nominata: resta
    v2 = {"id": "RUSTSEC-1", "summary": "x", "affected": [{"package": {"name": "tokio"}, "ecosystem_specific": {
        "affects": {"functions": ["mio::net::NamedPipe::connect"]}}}]}
    (tmp_path / "src/main.rs").write_text("fn main() {}\n", encoding="utf-8")
    ctx = build_context(tmp_path)
    (h,) = parse_osv(_osv(ctx, "Cargo.lock", "tokio", "1.0.0", "crates.io", [v2]), ctx)
    assert h.severity is Severity.HIGH                    # indiretta: nessuna stima


def test_go_pacchetto_colpito_mai_importato(tmp_path):
    from tcv.tools.extra import parse_osv
    ctx = _ctx_with(tmp_path, {"go.mod": "module m\nrequire (\n  golang.org/x/net v0.1.0\n  a.b/c v1.0.0 // indirect\n)\n",
                               "main.go": 'package main\nimport "golang.org/x/net/http2"\n'})
    v = {"id": "GO-1", "summary": "x", "affected": [{"package": {"name": "golang.org/x/net"}, "ecosystem_specific": {
        "imports": [{"path": "golang.org/x/net/html", "symbols": ["Parse"]}]}}]}
    (f,) = parse_osv(_osv(ctx, "go.mod", "golang.org/x/net", "0.1.0", "Go", [v]), ctx)
    assert f.severity is Severity.MEDIUM and ".go" in f.notes[-1]
    (tmp_path / "main.go").write_text('package main\nimport "golang.org/x/net/html"\n', encoding="utf-8")
    ctx = build_context(tmp_path)
    (g,) = parse_osv(_osv(ctx, "go.mod", "golang.org/x/net", "0.1.0", "Go", [v]), ctx)
    assert g.severity is Severity.HIGH


# ---------------------------------------------------------------- 3. salute da deps.dev
def test_stato_pypi_quarantena_e_archiviato():
    from tcv.deps import Dependency
    from tcv.tools.dependencies import _stato_pypi
    d = Dependency("pacco", "1.0", "pypi", "requirements.txt")
    q = _stato_pypi(d, {"status": "quarantined"})
    assert q is not None
    assert q.rule_id == "pacchetto-in-quarantena" and q.severity is Severity.CRITICAL and q.cwe == ["CWE-506"]
    a = _stato_pypi(d, {"status": "archived", "status_reason": "finito"})
    assert a is not None
    assert a.rule_id == "progetto-archiviato" and a.severity is Severity.MEDIUM and "finito" in a.message
    assert _stato_pypi(d, {"status": "active"}) is None


def test_salute_scorecard_e_nomi_simili(monkeypatch):
    from tcv import depsdev
    from tcv.deps import Dependency
    from tcv.tools.dependencies import _salute
    monkeypatch.setattr(depsdev, "progetti", lambda ids, rete=True: {
        "github.com/a/vecchio": {"punteggio": 2.1, "mantenuto": 3}, "github.com/a/sano": {"punteggio": 7, "mantenuto": 10}})
    monkeypatch.setattr(depsdev, "simili", lambda eco, nome, rete=True: {
        "scaricamenti": 100, "simili": [["lodash", 876_000_000]]} if nome == "loadash" else {})
    deps = [Dependency(n, "1.0.0", "npm", "package-lock.json") for n in ("vecchio", "sano", "loadash", "indiretto")]
    voci = {depsdev.chiave("npm", d.name, "1.0.0"): {"project": f"github.com/a/{d.name}"} for d in deps}
    out = _salute(deps, voci, {("npm", "vecchio"), ("npm", "sano"), ("npm", "loadash")}, set())
    assert sorted((f.rule_id, f.package) for f in out) == [("nome-simile", "loadash"), ("poco-mantenuto", "vecchio")]
    simile = next(f for f in out if f.rule_id == "nome-simile")
    assert "lodash" in simile.message and simile.severity is Severity.MEDIUM


def test_depsdev_simili_tollera_i_404(monkeypatch, tmp_path):
    import urllib.error

    from tcv import depsdev
    monkeypatch.setenv("TCV_CACHE_DIR", str(tmp_path))

    def get(percorso):
        if "similarlyNamedPackages" in percorso:
            return {"packages": [{"packageKey": {"system": "NPM", "name": "lodash"}}]}
        if "lodash" in percorso:
            return {"downloads30Days": "900000"}
        raise urllib.error.URLError(f"404 {percorso}")
    monkeypatch.setattr(depsdev, "_get", get)
    s = depsdev.simili("npm", "loadash")
    assert s["simili"] == [["lodash", 900000]] and s["scaricamenti"] is None


# ---------------------------------------------------------------- 4. lockfile alterati e indici
def test_package_lock_fuori_registro_e_senza_integrita(tmp_path):
    from tcv.tools.supplychain import controlla_lockfile
    buone = {f"node_modules/p{i}": {"version": "1.0.0", "resolved": f"https://registry.npmjs.org/p{i}/-/p{i}-1.0.0.tgz",
                                     "integrity": "sha512-AAAA"} for i in range(8)}
    lock = {"lockfileVersion": 3, "packages": {"": {}, **buone,
            "node_modules/cattivo": {"version": "1.0.0", "resolved": "http://evil.example/cattivo.tgz"},
            "node_modules/altro": {"version": "1.0.0", "resolved": "https://npm.altro.example/altro.tgz",
                                   "integrity": "sha512-BBBB"},
            "node_modules/nudo": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/nudo/-/nudo-1.0.0.tgz"},
            "node_modules/locale": {"resolved": "file:../locale", "link": True}}}
    ctx = _ctx_with(tmp_path, {"package-lock.json": json.dumps(lock, indent=2)})
    fs = {(f.rule_id, f.severity) for f in controlla_lockfile(ctx)}
    assert fs == {("lockfile-fuori-registro", Severity.HIGH), ("lockfile-fuori-registro", Severity.MEDIUM),
                  ("lockfile-senza-integrita", Severity.MEDIUM)}


def test_pnpm_yarn_uv_poetry(tmp_path):
    from tcv.tools.supplychain import controlla_lockfile
    pnpm = ("lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: sha512-AAAA}\n\n"
            "  gifenc@https://codeload.github.com/x/gifenc/tar.gz/abc:\n"
            "    resolution: {tarball: https://codeload.github.com/x/gifenc/tar.gz/abc}\n    version: 1.0.3\n")
    yarn = ('lodash@^4.17.0:\n  version "4.17.21"\n  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz"\n'
            '  integrity sha512-AAAA\n\nstrano@^1.0.0:\n  version "1.0.0"\n  resolved "http://x.example/strano.tgz"\n')
    uv = ('version = 1\n[[package]]\nname = "ok"\nsource = { registry = "https://pypi.org/simple" }\n'
          '[[package]]\nname = "interno"\nsource = { registry = "https://pypi.azienda.example/simple" }\n'
          '[[package]]\nname = "dagit"\nsource = { git = "https://github.com/a/b?rev=abc#abc" }\n')
    poetry = ('[[package]]\nname = "p"\nversion = "1"\n[package.source]\ntype = "legacy"\n'
              'url = "http://indice.example/simple"\nreference = "x"\n')
    ctx = _ctx_with(tmp_path, {"pnpm-lock.yaml": pnpm, "yarn.lock": yarn, "uv.lock": uv, "poetry.lock": poetry,
                               "tests/fixtures/package-lock.json": '{"packages": {"node_modules/z": '
                                                                   '{"resolved": "http://z.example/z.tgz"}}}'})
    fs = sorted((f.path, f.severity.value) for f in controlla_lockfile(ctx))
    assert fs == [("pnpm-lock.yaml", "low"), ("poetry.lock", "high"), ("uv.lock", "low"), ("uv.lock", "medium"),
                  ("yarn.lock", "high")]                  # il lockfile dei collaudi non conta


def test_indici_extra_e_non_ufficiali(tmp_path):
    from tcv.tools.supplychain import controlla_indici
    ctx = _ctx_with(tmp_path, {
        "requirements.txt": "--extra-index-url https://pkg.azienda.example/simple\nrequests==2.32.0\n",
        "requirements-dev.txt": "-i https://pypi.org/simple\n",
        "pip.conf": "[global]\nindex-url = http://specchio.example/simple\n",
        "Dockerfile": "RUN pip install --index-url https://specchio.example/simple flask\n",
        ".github/workflows/ci.yml": "env:\n  PIP_EXTRA_INDEX_URL: ${{ secrets.INDICE }}\n"})
    fs = sorted((f.path, f.rule_id, f.severity.value) for f in controlla_indici(ctx))
    assert fs == [(".github/workflows/ci.yml", "indice-extra", "medium"),
                  ("Dockerfile", "indice-non-ufficiale", "low"),
                  ("pip.conf", "indice-non-ufficiale", "high"),
                  ("requirements.txt", "indice-extra", "medium")]


# ---------------------------------------------------------------- 5. dipendenze-senza-attesa
def test_attesa_segnala_e_tace(tmp_path):
    from tcv.tools.supplychain import controlla_attesa
    ctx = _ctx_with(tmp_path, {
        "a/package-lock.json": "{}", "b/package-lock.json": "{}", "b/.npmrc": "min-release-age=7\n",
        "c/pnpm-lock.yaml": "", "c/package.json": '{"packageManager": "pnpm@10.18.0"}',
        "d/pnpm-lock.yaml": "", "d/package.json": '{"packageManager": "pnpm@11.1.0"}',
        "e/pnpm-lock.yaml": "", "e/pnpm-workspace.yaml": "minimumReleaseAge: 1440\n",
        "f/uv.lock": "", "f/pyproject.toml": "[project]\nname='x'\n",
        "g/uv.lock": "", "g/pyproject.toml": "[tool.uv]\nexclude-newer = '7 days'\n",
        "h/bun.lock": "", "h/bunfig.toml": "[install]\nminimumReleaseAge = 604800\n",
        ".github/dependabot.yml": "version: 2\nupdates:\n  - package-ecosystem: npm\n    directory: /\n"
                                 "    cooldown:\n      default-days: 7\n  - package-ecosystem: pip\n    directory: /\n"})
    fs = sorted((f.path, f.severity.value) for f in controlla_attesa(ctx))
    assert fs == [(".github/dependabot.yml", "low"), ("a/package-lock.json", "low"), ("c/pnpm-lock.yaml", "low"),
                  ("d/pnpm-lock.yaml", "info"), ("f/pyproject.toml", "low")]
    assert all(f.rule_id == "dipendenze-senza-attesa" for f in controlla_attesa(ctx))


def test_fix_aggiunge_l_attesa(tmp_path):
    from tcv import correzioni
    (tmp_path / "web").mkdir()
    for rel, testo in {"package-lock.json": "{}", "web/pnpm-lock.yaml": "",
                       "web/pnpm-workspace.yaml": "packages:\n  - app\n", "uv.lock": "",
                       "pyproject.toml": "[project]\nname = 'x'\n\n[tool.uv]\ndev-dependencies = []\n",
                       ".github/dependabot.yml": "version: 2\nupdates:\n  - package-ecosystem: npm\n    directory: /\n"
                       }.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(testo, encoding="utf-8")
    cs, _ = correzioni.proponi(tmp_path, regole={"dipendenze-senza-attesa"})
    nuovi = correzioni.testi_nuovi(tmp_path, cs)
    assert nuovi[".npmrc"] == "min-release-age=7\n"
    assert "minimumReleaseAge: 10080" in nuovi["web/pnpm-workspace.yaml"]
    assert nuovi["pyproject.toml"].index('exclude-newer = "7 days"') > nuovi["pyproject.toml"].index("[tool.uv]")
    assert "    cooldown:\n      default-days: 7\n" in nuovi[".github/dependabot.yml"].replace("\r\n", "\n")
    correzioni.applica(tmp_path, cs)
    from tcv.tools.supplychain import controlla_attesa
    assert controlla_attesa(build_context(tmp_path)) == []


def test_eccezione_pnpm_per_le_correzioni_appena_uscite():
    from datetime import datetime, timedelta, timezone

    from tcv.correzioni import Correzione
    from tcv.correzioni_dipendenze import eccezioni_attesa
    righe = ["packages:", "  - app", "minimumReleaseAge: 10080"]
    adesso = datetime.now(timezone.utc)
    uscita = {"giovane": adesso - timedelta(days=1), "vecchio": adesso - timedelta(days=30)}
    note: list[str] = []
    voci: list[tuple[str, str, str, list[str]]] = [("giovane", "1.0.0", "1.0.1", []), ("vecchio", "2.0.0", "2.0.1", [])]
    (c,) = eccezioni_attesa("pnpm-workspace.yaml", righe, voci, Correzione, note,
                            pubblicata=lambda p, v: uscita[p])
    assert c.dopo == 'minimumReleaseAgeExclude:\n  - "giovane@1.0.1"' and "giovane@1.0.1" in note[0]
    assert eccezioni_attesa("pnpm-workspace.yaml", ["packages: []"], voci, Correzione, [],
                            pubblicata=lambda p, v: uscita[p]) == []


def test_dependabot_di_tcv_ha_il_cooldown(tmp_path):
    from tcv import ci
    testo = ci.testo_dependabot([("npm", "/")])
    assert "cooldown:" in testo and "default-days: 7" in testo


# ---------------------------------------------------------------- 6. un gruppo per pacchetto
def test_gruppi_per_pacchetto_e_report():
    from tcv.correzioni_dipendenze import gruppi
    from tcv.report import gruppi_markdown
    fs = [_dip("GHSA-1", fixed_in="4.17.21"), _dip("GHSA-2", Severity.CRITICAL, fixed_in="4.18.0"),
          _dip("GHSA-3", Severity.LOW, fixed_in="4.17.21"), _dip("GHSA-4", pkg="ws", ver="8.1.0")]
    g = gruppi(fs)
    assert g[0]["pacchetto"] == "lodash" and g[0]["avvisi"] == 3 and g[0]["obiettivo"] == "4.18.0"
    assert g[0]["gravita"] == "critical" and "li chiude tutti" in g[0]["frase"]
    md = "\n".join(gruppi_markdown(fs))
    assert "lodash 4.17.20" in md and "4.18.0" in md and "ws" not in md   # un avviso solo: niente gruppo


def test_risultati_list_raggruppa():
    from tcv.comandi import _per_pacchetto
    cose = [{**_dip(f"GHSA-{i}", fixed_in="4.18.0").to_dict(), "id": f"id{i}"} for i in range(3)]
    cose.append({**F(tool="bandit", rule_id="B101", category=Category.QUALITY, severity=Severity.LOW,
                     path="a.py").to_dict(), "id": "altro"})
    out = _per_pacchetto(cose)
    assert len(out) == 2 and out[0]["avvisi"] == 3 and "4.18.0" in out[0]["message"] and out[1]["id"] == "altro"


# ---------------------------------------------------------------- 7. accettazione del rischio
def test_ignoredvulns_di_osv_scanner(tmp_path):
    from tcv.filters import triage
    ctx = _ctx_with(tmp_path, {"package-lock.json": "{}", "osv-scanner.toml":
                               '[[IgnoredVulns]]\nid = "CVE-2024-1"\neffectiveUntil = 2999-01-01\nreason = "mai usata"\n'
                               '[[IgnoredVulns]]\nid = "GHSA-vecchia"\nignoreUntil = 2001-01-01\nreason = "x"\n'})
    a = _dip("GHSA-a", aliases=["CVE-2024-1"])
    a.tool = "trivy"
    b, c = _dip("GHSA-vecchia"), _dip("GHSA-c", path="sotto/package-lock.json")
    c.aliases = ["CVE-2024-1"]
    triage([a, b, c], ctx, Config())
    assert a.status.value == "suppressed" and "mai usata" in a.notes[-1] and "2999-01-01" in a.notes[-1]
    assert b.status.value == "active" and "scaduta" in b.notes[0]
    assert c.status.value == "active"                     # altra cartella: non vale


def test_soppressione_fino_alla_correzione(tmp_path):
    from tcv.config import load_config
    from tcv.filters import apply_config_suppressions
    (tmp_path / ".tcv.toml").write_text('[[suppress]]\nrule = "GHSA-x"\nreason = "nessuna correzione"\n'
                                        "fino_alla_correzione = true\n", encoding="utf-8")
    cfg = load_config(tmp_path)
    assert cfg.suppressions[0].fino_alla_correzione is True
    senza, con = _dip("GHSA-x"), _dip("GHSA-x", fixed_in="4.18.0")
    apply_config_suppressions([senza, con], cfg, tmp_path)
    assert senza.status.value == "suppressed" and "fino alla versione corretta" in senza.notes[-1]
    assert con.status.value == "active" and "4.18.0" in con.notes[-1]


# ---------------------------------------------------------------- 9. contesto
def test_contesto_locale_abbassa_gli_attacchi_dalla_rete(tmp_path):
    from tcv.config import load_config
    from tcv.filters import explain_exposure
    (tmp_path / ".tcv.toml").write_text('[contesto]\nesposto = "locale"\n', encoding="utf-8")
    cfg = load_config(tmp_path)
    rete = _dip(cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    locale = _dip(cvss="CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    basso = _dip(sev=Severity.LOW, cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    explain_exposure([rete, locale, basso], cfg)
    assert rete.severity is Severity.MEDIUM and "rete" in rete.notes[0]
    assert locale.severity is Severity.HIGH and basso.severity is Severity.LOW
    explain_exposure([x := _dip(cvss="CVSS:3.1/AV:N")], Config())
    assert x.severity is Severity.HIGH
    (tmp_path / ".tcv.toml").write_text('[contesto]\nesposto = "luna"\n', encoding="utf-8")
    with pytest.raises(ValueError):
        load_config(tmp_path)


# ---------------------------------------------------------------- 10. VEX
def test_vex_dichiara_solo_cio_che_non_tocca(tmp_path):
    from tcv.vex import documento, purl
    mai = _dip("GHSA-m", aliases=["CVE-2024-7"], pkg="@scope/pacco", ver="1.0.0")
    mai.notes.append("Gravita' ridotta: osv-scanner: la funzione vulnerabile non viene mai chiamata")
    falso = _dip("GHSA-f", pkg="Django_Rest", ver="3.0", path="requirements.txt",
                 review={"verdict": "false_positive", "reason": "solo nei collaudi"})
    stima = _dip("GHSA-s")
    stima.notes.append("Gravita' ridotta: nessun file .rs nomina le funzioni colpite: e' una stima")
    d = documento([mai, falso, stima], quando="2026-12-24T00:00:00Z")
    assert d["@context"].startswith("https://openvex.dev/ns/")
    nomi = {s["vulnerability"]["name"]: s for s in d["statements"]}
    assert set(nomi) == {"CVE-2024-7", "GHSA-f"}
    assert nomi["CVE-2024-7"]["products"] == [{"@id": "pkg:npm/%40scope/pacco@1.0.0"}]
    assert nomi["CVE-2024-7"]["justification"] == "vulnerable_code_not_in_execute_path"
    assert nomi["GHSA-f"]["status"] == "not_affected" and "collaudi" in nomi["GHSA-f"]["impact_statement"]
    assert purl(falso) == "pkg:pypi/django-rest@3.0"
    assert purl(_dip(path="go.mod", pkg="golang.org/x/net", ver="v0.1.0")) == "pkg:golang/golang.org/x/net@v0.1.0"


def test_vex_come_formato_di_uscita(tmp_path):
    from tcv.cli import FILE_NAMES, write_outputs
    r = _risultato(tmp_path, [])
    write_outputs(r, tmp_path / "out", ["vex"])
    dati = json.loads((tmp_path / "out" / FILE_NAMES["vex"]).read_text(encoding="utf-8"))
    assert dati["statements"] == [] and dati["author"] == "THE CODE VERIFIER"


def test_finding_conserva_i_campi_nuovi():
    f = _dip(cvss="CVSS:3.1/AV:N", epss=0.2, kev="2024-01-01")
    g = Finding.from_dict(f.to_dict())
    assert (g.cvss, g.epss, g.kev) == ("CVSS:3.1/AV:N", 0.2, "2024-01-01")


def test_dedup_tiene_epss_e_kev():
    from tcv.dedup import deduplicate
    a = _dip("GHSA-1", aliases=["CVE-2024-1"], epss=0.3)
    b = _dip("CVE-2024-1", kev="2024-02-02")
    b.tool = "trivy"
    (u,) = deduplicate([a, b])
    assert u.epss == pytest.approx(0.3) and u.kev == "2024-02-02"


def test_suppression_ha_i_campi_nuovi():
    s = Suppression(rule="x", reason="y")
    assert s.fino_alla_correzione is False and s.origine == ".tcv.toml"


# ---------------------------------------------------------------- 11. controllo prima di installare
@pytest.fixture
def servizi_finti(monkeypatch):
    from tcv import controllo, depsdev
    risposte: dict = {"osv": [], "info": {}, "simili": {}, "progetti": {}}
    monkeypatch.setattr(controllo, "_osv", lambda eco, nome, ver: risposte["osv"])
    monkeypatch.setattr(depsdev, "informazioni", lambda pacchetti, rete=True: {
        depsdev.chiave(*pacchetti[0]): risposte["info"]} if risposte["info"] else {})
    monkeypatch.setattr(depsdev, "simili", lambda eco, nome, rete=True: risposte["simili"])
    monkeypatch.setattr(depsdev, "progetti", lambda ids, rete=True: risposte["progetti"])
    monkeypatch.setattr(depsdev, "_get", lambda percorso: {"versions": [
        {"versionKey": {"version": "0.9"}}, {"versionKey": {"version": "1.0"}, "isDefault": True}]})
    return risposte


def test_controllo_legge_la_richiesta():
    from tcv.controllo import PacchettoNonValido, leggi
    assert leggi("npm:@scope/pacco@1.2.3") == ("npm", "@scope/pacco", "1.2.3")
    assert leggi("pip:requests") == ("pypi", "requests", None)
    assert leggi("go:golang.org/x/net@v0.1.0") == ("golang", "golang.org/x/net", "v0.1.0")
    for cattiva in ("lodash@1", "cobol:x@1", "npm:", "npm:a b@1", "npm:x@1;rm"):
        with pytest.raises(PacchettoNonValido):
            leggi(cattiva)


def test_controllo_verdetti(servizi_finti):
    from datetime import datetime, timedelta, timezone

    from tcv.controllo import controlla, testo
    vecchia = (datetime.now(timezone.utc) - timedelta(days=400)).isoformat()
    servizi_finti["info"] = {"published": vecchia, "project": "github.com/a/b"}
    servizi_finti["progetti"] = {"github.com/a/b": {"punteggio": 8.0, "mantenuto": 10}}
    r = controlla("npm:buono@1.0")
    assert r["verdetto"] == "ok" and r["motivi"] == [] and r["scorecard"] == pytest.approx(8.0)
    servizi_finti["osv"] = [{"id": "GHSA-1", "summary": "x"}]
    servizi_finti["info"]["published"] = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
    r = controlla("npm:giovane")
    assert r["versione"] == "1.0" and r["verdetto"] == "attenzione" and len(r["motivi"]) == 2
    assert "1 vulnerabilita' nota" in r["motivi"][0] and "2 giorni" in r["motivi"][1]
    servizi_finti["osv"] = [{"id": "MAL-2025-1", "summary": "malware"}]
    r = controlla("npm:cattivo@1.0")
    assert r["verdetto"] == "no" and "malevolo" in r["motivi"][0] and "NON installare" in testo(r)
    servizi_finti["osv"] = []
    servizi_finti["info"] = {"status": "quarantined"}
    assert controlla("pypi:sospetto@1.0")["verdetto"] == "no"
    servizi_finti["info"] = {}
    servizi_finti["simili"] = {"scaricamenti": 10, "simili": [["lodash", 900_000]]}
    r = controlla("npm:loadash@1.0.0")
    assert r["verdetto"] == "attenzione" and r["simili"] == ["lodash"]
    assert any("non conosce" in m for m in r["motivi"])


def test_controllo_come_comando(servizi_finti, tmp_path):
    from tcv.comandi import ErroreComando, REGISTRO, Contesto
    c = REGISTRO["dependencies.check"]
    assert c.read and c.example == {"package": "npm:lodash@4.17.21"}
    ctx = Contesto(dati=tmp_path, stato={})
    out = c.run(ctx, {"pacchetto": "npm:buono@2.0"})
    assert out["data"]["versione"] == "2.0" and out["text"].startswith("npm:buono@2.0")
    with pytest.raises(ErroreComando, match="package: given \"buono\", accepted: ecosistema:nome@versione"):
        c.run(ctx, {"pacchetto": "buono"})


def test_controllo_osv_non_raggiunto(servizi_finti, monkeypatch):
    from tcv import controllo
    monkeypatch.setattr(controllo, "_osv", lambda *a: (_ for _ in ()).throw(OSError("giu'")))
    r = controllo.controlla("npm:x@1.0")
    assert r["osv"] is False and any("OSV non raggiunto" in n for n in r["note"])


def test_soppressioni_aggiungi_fino_alla_correzione(tmp_path):
    from tcv.comandi import carica, commit, esegui
    ctx = carica(tmp_path)
    esegui(ctx, "suppressions.add", {"regola": "GHSA-x", "motivo": "nessuna correzione",
                                          "fino_alla_correzione": True})
    esegui(ctx, "suppressions.add", {"regola": "B608", "motivo": "colonne fisse"})
    assert commit(ctx)
    toml = (tmp_path / ".tcv.toml").read_text(encoding="utf-8")
    assert toml.splitlines().count("fino_alla_correzione = true") == 1
    s = carica(tmp_path).stato["impostazioni"]["soppressioni"]
    assert [x["fino_alla_correzione"] for x in s] == [True, False]
