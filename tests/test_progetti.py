"""Tutti i progetti in un posto: elenco, verifica di tutti, cruscotto."""

import json
from pathlib import Path
import subprocess
import sys

import pytest

from tcv import progetti
from tcv.cli import main
from tcv.comandi import ErroreComando, carica, commit, esegui


@pytest.fixture(autouse=True)
def _altrove(tmp_path, monkeypatch):
    """I sottocomandi `tcv progetti` usano la cartella corrente come --data: mai quella del repository."""
    monkeypatch.chdir(tmp_path)


@pytest.fixture
def due(tmp_path):
    out = []
    for nome, req in (("alfa", "flask\n"), ("beta", "flask==3.1.0\n")):
        d = tmp_path / nome
        d.mkdir()
        (d / "requirements.txt").write_text(req, encoding="utf-8")
        (d / "app.py").write_text("import os\nos.system(input())\n", encoding="utf-8")
        out.append(d)
    return out


def test_add_list_remove(due, tmp_path):
    ctx = carica(tmp_path)
    res = esegui(ctx, "progetti.aggiungi", {"sorgente": str(due[0])})
    assert res["text"].startswith('aggiunto ') and res["text"].endswith(f'"alfa" {due[0]}')
    esegui(ctx, "progetti.aggiungi", {"sorgente": "github:Z0CC0/THE-QUANT", "non_fidato": True})
    with pytest.raises(ErroreComando, match="un progetto non ancora nell'elenco"):
        esegui(ctx, "progetti.aggiungi", {"sorgente": str(due[0])})
    if sys.platform.startswith("win"):  # stessa cartella scritta con altre maiuscole
        with pytest.raises(ErroreComando, match="un progetto non ancora nell'elenco"):
            esegui(ctx, "progetti.aggiungi", {"sorgente": str(due[0]).upper()})
    with pytest.raises(ErroreComando, match="una cartella che esiste o github:proprietario/nome"):
        esegui(ctx, "progetti.aggiungi", {"sorgente": "github:solo-un-nome"})
    assert not progetti.file_elenco().exists()
    commit(ctx)
    data = json.loads(progetti.file_elenco().read_text(encoding="utf-8"))
    assert data["schema"] == 1 and [p["nome"] for p in data["progetti"]] == ["alfa", "THE-QUANT"]
    quant = data["progetti"][1]
    assert quant["non_fidato"] and quant["percorso"].replace("\\", "/").endswith("cloni/Z0CC0__THE-QUANT")
    ctx = carica(due[1])  # l'elenco e' lo stesso da qualunque cartella
    assert esegui(ctx, "progetti.list", {})["text"].splitlines()[0].split("  ")[1] == "alfa"
    esegui(ctx, "progetti.togli", {"progetto": "the-quant"})
    commit(ctx)
    assert [p["nome"] for p in progetti.carica()[0]] == ["alfa"]


def test_verify_all_and_dashboard(due, tmp_path, capsys):
    for d in due:
        assert main(["progetti", "aggiungi", str(d)]) == 0
    capsys.readouterr()
    assert main(["progetti", "verifica"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("verificati 2 progetti alfa=") and "Cruscotto:" in out
    elenco = {x["percorso"]: x for x in progetti.carica()[0]}
    for d in due:
        dove = progetti.dati(elenco[str(d.resolve())])
        assert dove != d and dove.parent == progetti.cartella() / "report"   # niente scritto nel progetto
        assert (dove / "tcv-report" / "report.html").exists() and (dove / ".tcv-history.jsonl").exists()
        assert not (d / "tcv-report").exists() and not (d / ".tcv-history.jsonl").exists()
    html = (progetti.cartella() / "cruscotto.html").read_text(encoding="utf-8")
    assert "Content-Security-Policy" in html and "<b>alfa</b>" in html and "<b>beta</b>" in html
    righe = esegui(carica(tmp_path), "progetti.list", {})["data"]
    assert {r["nome"] for r in righe} == {"alfa", "beta"} and all(r["sicurezza"] is not None for r in righe)
    assert [r["sicurezza"] for r in righe] == sorted(r["sicurezza"] for r in righe)  # dal piu' a rischio
    assert all(r["copertura"] for r in righe) and "Copertura" in html
    assert main(["progetti", "verifica", "beta"]) == 0
    assert "verificati 1 progetti beta=" in capsys.readouterr().out
    assert len((progetti.dati(elenco[str(due[1].resolve())]) / ".tcv-history.jsonl").read_text(
        encoding="utf-8").splitlines()) == 2


def test_github_clone_and_update(tmp_path, monkeypatch):
    sorgente = tmp_path / "remoto"
    sorgente.mkdir()
    (sorgente / "a.py").write_text("x = 1\n", encoding="utf-8")
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com"]
    subprocess.run([*git, "init", "-q", "-b", "main", str(sorgente)], check=True)
    subprocess.run([*git, "-C", str(sorgente), "add", "."], check=True)
    subprocess.run([*git, "-C", str(sorgente), "commit", "-qm", "x"], check=True)
    pr = progetti.nuovo("github:prova/remoto")
    reale = progetti.run

    def finto(cmd, **kw):  # github.com -> la cartella locale
        return reale([str(sorgente) if str(c).startswith("https://github.com/") else c for c in cmd], **kw)

    monkeypatch.setattr(progetti, "run", finto)
    assert progetti.aggiorna_clone(pr) == "clonato"
    (sorgente / "b.py").write_text("y = 2\n", encoding="utf-8")
    subprocess.run([*git, "-C", str(sorgente), "add", "."], check=True)
    subprocess.run([*git, "-C", str(sorgente), "commit", "-qm", "y"], check=True)
    assert progetti.aggiorna_clone(pr) == "aggiornato"
    assert (progetti.cartella() / "cloni" / "prova__remoto" / "b.py").exists()


def test_newer_list_is_not_touched(tmp_path):
    progetti.file_elenco().parent.mkdir(parents=True, exist_ok=True)
    progetti.file_elenco().write_text('{"schema": 9, "progetti": []}', encoding="utf-8")
    ctx = carica(tmp_path)
    assert str(progetti.file_elenco()) in ctx.saltati
    with pytest.raises(ErroreComando, match="written by a newer version; left untouched"):
        esegui(ctx, "progetti.aggiungi", {"sorgente": str(tmp_path)})


def test_score_100_without_tools_is_flagged():
    assert progetti.copertura({"verificato": None}) == "-"
    assert progetti.copertura({"verificato": "x", "linguaggi": []}) == "nessun codice riconosciuto"
    assert progetti.copertura({"verificato": "x", "linguaggi": ["rust"], "installabili": ["clippy"]}) == "mancano: clippy"
    assert progetti.copertura({"verificato": "x", "linguaggi": ["python"], "mancanti": [], "strumenti": 9}) == "9 strumenti"
    assert progetti.copertura({"verificato": "x", "linguaggi": ["c", "swift"], "senza_strumenti": ["swift"],
                               "installabili": ["cppcheck"]}) == "non analizzati: swift; mancano: cppcheck"
    assert progetti.ordine({"sicurezza": None}) < progetti.ordine({"sicurezza": 0})


def test_dashboard_details_first_problems_and_commands(due, tmp_path):
    for d in due:
        assert main(["progetti", "aggiungi", str(d)]) == 0
    assert main(["progetti", "verifica"]) == 0
    pr = next(x for x in progetti.carica()[0] if x["percorso"] == str(due[0].resolve()))
    r = progetti.riassunto(progetti.dati(pr), due[0])
    assert len(r["primi"]) <= 3 and all({"gravita", "file", "riga", "messaggio"} <= set(x) for x in r["primi"])
    assert r["primi"] and r["comandi"] and r["risolti"] == 0 and r["cambio_sicurezza"] is None
    html = (progetti.cartella() / "cruscotto.html").read_text(encoding="utf-8")
    assert html.count("<details open>") == 2 and "Da guardare per primi" in html and "Per sistemare" in html
    gh = {"sorgente": "github:Z0CC0/X", "percorso": str(due[0])}
    adattato = progetti.per_progetto(gh, r)
    assert adattato["comandi"][0] == "tcv verifica <la tua copia di X> --no-installa"
    assert all(str(due[0]) not in c for c in adattato["comandi"])


def test_missing_tools_split_by_what_this_computer_can_install(monkeypatch):
    """Il cruscotto propone tcv setup solo per cio' che si installa qui; il resto con il modo di farlo."""
    from tcv import setup
    passi = [setup.Step("gitleaks", "scarica", "github.com/x", ["scarica", "gitleaks"]),
             setup.Step("swiftlint", None, None, None, "serve la toolchain di Swift")]
    monkeypatch.setattr(setup, "plan", lambda nomi=None: [s for s in passi if not nomi or s.tool in nomi])
    assert setup.come_installare(["gitleaks", "swiftlint", "pysa"]) == (
        ["gitleaks"], {"swiftlint": "serve la toolchain di Swift"})
    r = {"verificato": "x", "linguaggi": ["swift"], "installabili": ["gitleaks"],
         "a_mano": {"swiftlint": "serve la toolchain di Swift"}, "falliti": ["mypy"]}
    assert progetti.copertura(r) == "mancano: gitleaks; qui non si installano: swiftlint; non riusciti: mypy"
    comandi = progetti._comandi(Path("p"), r)
    assert comandi[0] == "tcv setup --only gitleaks"
    assert comandi[1] == "swiftlint: qui non si installa da solo; serve la toolchain di Swift"
    assert comandi[2].startswith("non riusciti nell'ultima verifica: mypy")


def test_direct_dependencies_to_upgrade_by_hand():
    def f(pkg, ver, fixed, nota, sev="high"):
        return {"category": "dependency", "package": pkg, "version": ver, "fixed_in": fixed, "severity": sev,
                "notes": [nota]}
    attivi = [f("jszip", "2.7.0", "3.8.0", "Catena: arriva da zip-local@0.3.5 (...): si sistema aggiornando zip-local"),
              f("jszip", "2.7.0", "3.8.0", "Catena: arriva da zip-local@0.3.5 (...): si sistema aggiornando zip-local",
                "medium"),
              f("ws", "8.1.0", "8.23.0", "Catena: arriva da x@1.0.0 (...): si sistema aggiornando x"),  # tcv fix
              f("lodash", "3.0.0", "4.17.21", "Catena: lodash@3.0.0 e' una dipendenza diretta del progetto", "low")]
    assert progetti._da_aggiornare(attivi) == [
        {"aggiorna": "zip-local", "porta": ["jszip 2.7.0"], "gravita": "high"},
        {"aggiorna": "lodash", "porta": ["lodash 3.0.0"], "gravita": "low"}]
    comandi = progetti._comandi(Path("p"), {"aggiornare_a_mano": progetti._da_aggiornare(attivi)})
    assert comandi[0].startswith("aggiornare a mano zip-local: porta jszip 2.7.0 (high)")


def test_clone_keeps_repository_line_endings(tmp_path, monkeypatch):
    """Su Windows core.autocrlf mette gli a capo CRLF negli script: le copie di TCV tengono quelli del repository."""
    import shutil
    import subprocess
    if not shutil.which("git"):
        pytest.skip("serve git")
    origine = tmp_path / "origine"
    origine.mkdir()
    (origine / "a.sh").write_bytes(b"#!/bin/sh\necho ciao\n")
    g = ["git", "-c", "user.name=t", "-c", "user.email=t@t"]
    subprocess.run([*g, "init", "-q"], cwd=origine, check=True)
    subprocess.run([*g, "add", "-A"], cwd=origine, check=True)
    subprocess.run([*g, "commit", "-q", "-m", "x"], cwd=origine, check=True)
    copia = tmp_path / "copia"
    subprocess.run(["git", "-c", "core.autocrlf=true", "clone", "-q", str(origine), str(copia)], check=True)
    subprocess.run(["git", "config", "core.autocrlf", "true"], cwd=copia, check=True)
    (copia / "a.sh").write_bytes(b"#!/bin/sh\r\necho ciao\r\n")  # come lo lascerebbe autocrlf
    subprocess.run(["git", "update-index", "--refresh", "-q"], cwd=copia)
    monkeypatch.setattr(progetti, "GITHUB", __import__("re").compile(r"^github:(?P<repo>.+)$"))
    real_run = progetti.run

    def finto(cmd, **kw):  # la rete non c'e': fetch e reset finiscono su HEAD
        if cmd[1:2] == ["fetch"]:
            return real_run(["git", "status"], **kw)
        if cmd[1:3] == ["reset", "--quiet"] and cmd[-1] == "FETCH_HEAD":
            return real_run([*cmd[:-1], "HEAD"], **kw)
        return real_run(cmd, **kw)
    monkeypatch.setattr(progetti, "run", finto)
    assert progetti.aggiorna_clone({"sorgente": "github:x/y", "percorso": str(copia)}) == "aggiornato"
    assert (copia / "a.sh").read_bytes() == b"#!/bin/sh\necho ciao\n"
