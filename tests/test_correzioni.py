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
    dopo = {(c.file, c.riga): c.dopo for c in prop}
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
    lista = esegui(ctx, "correzioni.elenco", {"regole": "unpinned-requirement"})
    assert [d["riga"] for d in lista["dati"]] == [1, 2] and "non corretto:" in lista["testo"]
    primo = lista["dati"][0]["id"]
    res = esegui(ctx, "correzioni.applica", {"correzioni": primo})
    assert res["testo"] == "applicate 1 correzioni in 1 file non_corretti=3"
    assert (progetto / "requirements.txt").read_bytes().startswith(b"flask\r\n")  # non prima del commit
    commit(ctx)
    assert (progetto / "requirements.txt").read_bytes().startswith(b"flask==3.1.0\r\nrequests[socks] ;")
    with pytest.raises(ErroreComando, match='correzioni: dato "nope", va bene: tutte, '):
        esegui(carica(progetto), "correzioni.applica", {"correzioni": "nope"})
    with pytest.raises(ErroreComando, match="regole: dato \"x\""):
        esegui(carica(progetto), "correzioni.elenco", {"regole": "x"})


def test_composite_action_is_checked(tmp_path):
    from tcv.context import build_context
    from tcv.tools.supplychain import SupplyChain
    (tmp_path / "action.yml").write_text("runs:\n  steps:\n    - uses: actions/setup-python@v6\n", encoding="utf-8")
    findings, _ = SupplyChain().scan(None, build_context(tmp_path), None, tmp_path)
    assert [(f.rule_id, f.path, f.line) for f in findings] == [("unpinned-action", "action.yml", 3)]
