"""`tcv fix` con GitHub e Docker Hub finti: nessuna rete."""

import pytest

from tcv import correzioni
from tcv.cli import main
from tcv.comandi import ErroreComando, carica, commit, esegui

SHA = "fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09"
DIGEST = "sha256:" + "d3" * 32


class Finti(correzioni.Risolutori):
    def __init__(self, root):
        super().__init__(root)
        self.chiesti = []

    def sha_del_tag(self, repo, tag):
        self.chiesti.append((repo, tag))
        return SHA if repo == "actions/checkout" else None

    def versione_installata(self, pacchetto):
        return {"flask": "3.1.0", "requests": "2.32.3"}.get(pacchetto.lower())

    def digest_immagine(self, image):
        return DIGEST if not image.startswith("ghcr.io") else None

    def vulnerabilita(self):
        return list(getattr(self, "vulnerabili", []))


@pytest.fixture
def progetto(tmp_path, monkeypatch):
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / ".github" / "workflows" / "ci.yml").write_text(
        "jobs:\n  t:\n    steps:\n      - uses: actions/checkout@v5\n      - uses: actions/checkout@v5  # gia' commentato\n"
        f"      - uses: actions/setup-python@{SHA}\n      - uses: ignoto/azione@v1\n      - uses: ./locale\n",
        encoding="utf-8")
    (tmp_path / "requirements.txt").write_bytes(b"flask\r\nrequests[socks] ; python_version >= '3.11'  # rete\r\n"
                                                b"numpy==1.26.4\r\nmistero\r\n")
    (tmp_path / "Dockerfile").write_text("FROM python AS build\nFROM build\nFROM ghcr.io/x/y\nFROM node:22-slim\n",
                                         encoding="utf-8")
    (tmp_path / "docker-compose.yml").write_text("services:\n  db:\n    image: postgres\n", encoding="utf-8")
    finti = Finti(tmp_path)
    monkeypatch.setattr(correzioni, "Risolutori", lambda root: finti)
    return tmp_path


def test_proposals_and_notes(progetto):
    prop, note = correzioni.proponi(progetto)
    dopo = {(c.file, c.riga): c.dopo for c in prop if not c.dopo_la_riga}  # le aggiunte del checkout a parte
    assert dopo[(".github/workflows/ci.yml", 4)] == f"      - uses: actions/checkout@{SHA} # v5"
    assert dopo[(".github/workflows/ci.yml", 5)] == f"      - uses: actions/checkout@{SHA}  # gia' commentato"
    assert dopo[("requirements.txt", 1)] == "flask==3.1.0"
    assert dopo[("requirements.txt", 2)] == "requests[socks]==2.32.3 ; python_version >= '3.11'  # rete"
    assert dopo[("Dockerfile", 1)] == f"FROM python:latest@{DIGEST} AS build"
    assert ("Dockerfile", 4) not in dopo  # un tag e' gia' una versione
    assert dopo[("docker-compose.yml", 3)] == f"    image: postgres:latest@{DIGEST}"
    assert ("Dockerfile", 2) not in dopo  # uno stadio dello stesso file
    assert any("ignoto/azione@v1" in n for n in note) and any("mistero" in n for n in note)
    assert any("ghcr.io/x/y" in n for n in note)


def test_apply_keeps_line_endings_and_skips_changed_lines(progetto):
    prop, _ = correzioni.proponi(progetto)
    (progetto / "Dockerfile").write_text("FROM python:3.13\n", encoding="utf-8")  # cambiato nel frattempo
    scritti = correzioni.applica(progetto, prop)
    assert "Dockerfile" not in scritti
    req = (progetto / "requirements.txt").read_bytes()
    assert req.startswith(b"flask==3.1.0\r\nrequests[socks]==2.32.3") and b"mistero\r\n" in req


def test_cli_dry_run_then_yes(progetto, capsys):
    prima = (progetto / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert main(["fix", str(progetto), "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert f"+      - uses: actions/checkout@{SHA} # v5" in out and "correzioni in 4 file" in out
    assert (progetto / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8") == prima
    assert main(["fix", str(progetto), "--yes", "--only", "unpinned-action"]) == 0
    assert "Modificati: .github/workflows/ci.yml" in capsys.readouterr().out
    assert "flask\r\n" in (progetto / "requirements.txt").read_bytes().decode()


def test_commands(progetto, monkeypatch):
    ctx = carica(progetto)
    lista = esegui(ctx, "correzioni.list", {"regole": "unpinned-requirement"})
    assert [d["riga"] for d in lista["data"]] == [1, 2] and "non corretto:" in lista["text"]
    primo = lista["data"][0]["id"]
    res = esegui(ctx, "correzioni.applica", {"correzioni": primo})
    assert res["text"] == "applicate 1 correzioni in 1 file non_corretti=3"
    assert (progetto / "requirements.txt").read_bytes().startswith(b"flask\r\n")  # non prima del commit
    commit(ctx)
    assert (progetto / "requirements.txt").read_bytes().startswith(b"flask==3.1.0\r\nrequests[socks] ;")
    with pytest.raises(ErroreComando, match='correzioni: given "nope", accepted: tutte, '):
        esegui(carica(progetto), "correzioni.applica", {"correzioni": "nope"})
    with pytest.raises(ErroreComando, match="regole: given \"x\""):
        esegui(carica(progetto), "correzioni.list", {"regole": "x"})


def test_composite_action_is_checked(tmp_path):
    from tcv.context import build_context
    from tcv.tools.supplychain import SupplyChain
    (tmp_path / "action.yml").write_text("runs:\n  steps:\n    - uses: actions/setup-python@v6\n", encoding="utf-8")
    findings, _ = SupplyChain().scan(None, build_context(tmp_path), None, tmp_path)
    assert [(f.rule_id, f.path, f.line) for f in findings] == [("unpinned-action", "action.yml", 3)]


# ------------------------------------------------ dipendenze vulnerabili (0.4.6)
def _dip(pkg, ver, fixed, path, sev=None, rid="GHSA-x"):
    from tcv.models import Category, Finding, Severity
    return Finding(tool="osv-scanner", rule_id=rid, message=f"{pkg} {ver}: x", severity=sev or Severity.HIGH,
                   category=Category.DEPENDENCY, path=path, package=pkg, version=ver, fixed_in=fixed)


def test_versions_and_lines():
    from tcv.correzioni_dipendenze import base_del_ramo, numeri, ramo
    assert numeri("v1.2.3-rc1") == (1, 2, 3) and numeri("11.0.10") > numeri("11.0.8")
    assert ramo("8.22.0") == (8,) and ramo("0.4.46") == (0, 4) and base_del_ramo("0.4.46") == "0.4.0"


def test_dependency_fixes(tmp_path, monkeypatch, capsys):
    (tmp_path / "requirements.txt").write_bytes(b"flask==3.1.0\nrequests>=2\n")
    web = tmp_path / "web"
    web.mkdir()
    (web / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n", encoding="utf-8")
    (web / "pnpm-workspace.yaml").write_bytes(b"packages:\r\n  - packages/*\r\noverrides:\r\n"
                                              b'    "@types/x": "1.0.0"\r\n')
    npm = tmp_path / "npm"
    npm.mkdir()
    (npm / "package-lock.json").write_text("{}\n", encoding="utf-8")
    (npm / "package.json").write_bytes(b'{\n    "name": "n",\n    "version": "1.0.0"\n}\n')
    (tmp_path / "Cargo.lock").write_text("# lock\n", encoding="utf-8")
    finti = Finti(tmp_path)
    finti.vulnerabili = [
        _dip("flask", "3.1.0", "3.1.1", "requirements.txt"),
        _dip("requests", "2.31.0", "2.32.4", "requirements.txt"),
        _dip("ws", "8.22.0", "8.23.0", "web/pnpm-lock.yaml"),
        _dip("ws", "8.22.0", "8.23.1", "web/pnpm-lock.yaml", rid="GHSA-y"),
        _dip("css-what", "7.0.0", "8.1.0", "web/pnpm-lock.yaml"),
        _dip("semver", "7.7.1", "7.8.6", "npm/package-lock.json"),
        _dip("chrono", "0.4.45", "0.4.47", "Cargo.lock"),
        _dip("bincode", "2.0.1", None, "Cargo.lock"),
    ]
    monkeypatch.setattr(correzioni, "Risolutori", lambda root: finti)
    proposte, note = correzioni.proponi(tmp_path, regole={"vulnerable-dependency"})
    testi = correzioni.testi_nuovi(tmp_path, proposte)
    assert testi["requirements.txt"] == "flask==3.1.1\nrequests>=2\n"
    assert testi["web/pnpm-workspace.yaml"] == ('packages:\r\n  - packages/*\r\noverrides:\r\n'
                                                '    "ws@>=8.0.0 <8.23.1": "^8.23.1"\r\n    "@types/x": "1.0.0"\r\n')
    assert '"semver@>=7.0.0 <7.8.6": "^7.8.6"' in testi["npm/package.json"]
    assert testi["npm/package.json"].startswith('{\n    "name": "n"')
    comandi = [(c.cartella, c.comando) for c in proposte if c.comando]
    assert ("web", ["pnpm", "install", "--lockfile-only", "--ignore-scripts"]) in comandi
    assert ("npm", ["npm", "install", "--package-lock-only", "--ignore-scripts"]) in comandi
    assert ("", ["cargo", "update", "-p", "chrono@0.4.45", "--precise", "0.4.47"]) in comandi
    testo_note = "\n".join(note)
    assert "css-what 7.0.0 -> 8.1.0: cambia la versione principale" in testo_note
    assert "requests 2.31.0: non e' fissata con ==" in testo_note
    assert "bincode 2.0.1: nessuna versione corretta" in testo_note
    d = correzioni.diff(tmp_path, proposte)
    assert "+flask==3.1.1" in d and "$ cargo update -p chrono@0.4.45 --precise 0.4.47" in d
    # tcv fix --yes: i file si scrivono, i comandi senza il loro programma si dicono
    monkeypatch.setattr(correzioni, "which", lambda name: None)
    assert main(["fix", str(tmp_path), "--yes", "--only", "vulnerable-dependency"]) == 0
    out = capsys.readouterr().out
    assert "Comando: da lanciare a mano (manca pnpm): pnpm install --lockfile-only --ignore-scripts" in out
    assert (tmp_path / "requirements.txt").read_text(encoding="utf-8").startswith("flask==3.1.1")
    assert b'"ws@>=8.0.0 <8.23.1": "^8.23.1"\r\n' in (web / "pnpm-workspace.yaml").read_bytes()


def test_osv_fixed_version_and_unmaintained(ctx):
    import json as _json
    from tcv.models import Severity
    from tcv.tools.extra import parse_osv
    rec = {"id": "GHSA-a", "summary": "DoS", "affected": [{"package": {"name": "ws"}, "ranges": [
        {"type": "SEMVER", "events": [{"introduced": "8.0.0"}, {"fixed": "8.23.0"}]},
        {"type": "SEMVER", "events": [{"introduced": "7.0.0"}, {"fixed": "7.5.10"}]}]}]}
    old = {"id": "RUSTSEC-1", "summary": "unmaintained",  # come RUSTSEC: l'informazione sta in affected[]
           "affected": [{"package": {"name": "bincode"}, "ranges": [{"events": [{"introduced": "0"}]}],
                         "database_specific": {"informational": "unmaintained"}}]}
    data = {"results": [{"source": {"path": str(ctx.root / "pnpm-lock.yaml")}, "packages": [
        {"package": {"name": "ws", "version": "8.22.0"}, "vulnerabilities": [rec],
         "groups": [{"ids": ["GHSA-a"], "max_severity": "7.5"}]},
        {"package": {"name": "bincode", "version": "2.0.1"}, "vulnerabilities": [old],
         "groups": [{"ids": ["RUSTSEC-1"], "max_severity": ""}]}]}]}
    ws, bincode = parse_osv(_json.dumps(data), ctx)
    assert ws.fixed_in == "8.23.0" and ws.version == "8.22.0" and ws.message.endswith("(corretto in 8.23.0)")
    assert bincode.fixed_in is None and bincode.severity is Severity.LOW and "non e' una vulnerabilita'" in bincode.notes[0]


def test_action_line_after_blank_line_and_owner_severity(tmp_path):
    """Una riga vuota prima di uses: non sposta la riga; le azioni di terzi pesano piu' di quelle di GitHub."""
    from tcv.context import build_context
    from tcv.models import Severity
    from tcv.tools.supplychain import SupplyChain
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "ci.yml").write_text("jobs:\n  a:\n    steps:\n\n      - uses: actions/checkout@v5\n\n"
                               "      - uses: pnpm/action-setup@v4\n      - name: x\n        uses: ./locale\n",
                               encoding="utf-8")
    findings, _ = SupplyChain().scan(None, build_context(tmp_path), None, tmp_path)
    assert [(f.line, f.severity) for f in findings] == [(5, Severity.LOW), (7, Severity.MEDIUM)]


def test_checkout_token_only_where_git_is_not_used(tmp_path):
    from tcv import correzioni
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "ci.yml").write_bytes(
        b"jobs:\n  test:\n    steps:\n      - uses: actions/checkout@v5\n      - run: pytest\n"
        b"  docs:\n    steps:\n      - uses: actions/checkout@v5\n        with:\n          fetch-depth: 0\n"
        b"  push:\n    steps:\n      - uses: actions/checkout@v5\n      - run: git push origin HEAD\n"
        b"  gia:\n    steps:\n      - uses: actions/checkout@v5\n        with:\n          persist-credentials: false\n")
    proposte, note = correzioni.proponi(tmp_path, regole={"checkout-token"})
    assert [(c.riga, c.dopo) for c in proposte] == [
        (4, "        with:\n          persist-credentials: false"), (9, "          persist-credentials: false")]
    assert any("il job usa git" in n and ":13:" in n for n in note)
    nuovo = correzioni.testi_nuovi(tmp_path, proposte)[".github/workflows/ci.yml"]
    assert nuovo.splitlines()[3:6] == ["      - uses: actions/checkout@v5", "        with:",
                                       "          persist-credentials: false"]
    assert nuovo.splitlines()[10:13] == ["        with:", "          persist-credentials: false",
                                         "          fetch-depth: 0"]
