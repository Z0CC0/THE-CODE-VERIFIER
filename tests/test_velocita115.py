"""1.1.5, velocita': la cache che funziona davvero (punto 64), le scansioni parziali che lavorano solo sui file dati
(punto 65), le cartelle di cache stabili per clippy e mypy (punto 66)."""

import json
import subprocess

import pytest

from tcv import context
from tcv.cli import main
from tcv.context import build_context
from tcv.engine import fuori_analisi, scan

INTERNI = "secrets,complexity,logic"  # strumenti interni con cache: girano ovunque, senza programmi esterni


def git(root, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args], cwd=root, check=True,
                   capture_output=True)


def _progetto(tmp_path):
    progetto = tmp_path / "p"
    progetto.mkdir()
    (progetto / "a.py").write_text("def f(x):\n    if x:\n        return 1\n    return 2\n", encoding="utf-8")
    (progetto / ".tcv.toml").write_text(f'[cache]\ndirectory = "{(tmp_path / "cache").as_posix()}"\n',
                                        encoding="utf-8")
    return progetto


def _scansione(progetto, out, *altro) -> dict:
    assert main(["scan", str(progetto), "--only", INTERNI, "--out", str(out), "--quiet", *altro]) == 0
    return json.loads((out / "report.json").read_text(encoding="utf-8"))


# ====================================================================== 64. la cache al secondo giro
def test_la_seconda_scansione_usa_la_cache_anche_se_lo_storico_cresce(tmp_path, monkeypatch):
    monkeypatch.setenv("TCV_CACHE", "1")
    progetto = _progetto(tmp_path)
    out = tmp_path / "r"
    assert _scansione(progetto, out)["summary"]["cache_hits"] == 0
    assert _scansione(progetto, out)["summary"]["cache_hits"] == 3  # lo storico ha una riga in piu': non conta
    assert len((progetto / ".tcv-history.jsonl").read_text(encoding="utf-8").splitlines()) == 2
    # gli altri file di stato che TCV scrive nel progetto non contano neanche loro
    (progetto / "events.jsonl").write_text('{"n": 1}\n', encoding="utf-8")
    (progetto / ".tcv-reviews.json").write_text('{"version": 1, "reviews": []}\n', encoding="utf-8")
    assert _scansione(progetto, out)["summary"]["cache_hits"] == 3
    # la configurazione si': cambiarla puo' cambiare i risultati
    with (progetto / ".tcv.toml").open("a", encoding="utf-8") as fh:
        fh.write("# un commento\n")
    assert _scansione(progetto, out)["summary"]["cache_hits"] == 0
    # e il codice, ovviamente
    assert _scansione(progetto, out)["summary"]["cache_hits"] == 3
    (progetto / "a.py").write_text("x = 1\n", encoding="utf-8")
    assert _scansione(progetto, out)["summary"]["cache_hits"] == 0


def test_i_file_di_stato_non_sono_file_del_progetto(tmp_path):
    for nome in (".tcv-history.jsonl", ".tcv-reviews.json", "events.jsonl", "eventi.jsonl", ".tcv.toml", "a.py"):
        (tmp_path / nome).write_text("{}\n", encoding="utf-8")
    (tmp_path / "sotto").mkdir()
    (tmp_path / "sotto" / ".tcv-history.jsonl").write_text("{}\n", encoding="utf-8")  # un sottoprogetto analizzato
    (tmp_path / "sotto" / "events.jsonl").write_text("{}\n", encoding="utf-8")  # un nome comune: dati del progetto
    assert sorted(build_context(tmp_path).files) == [".tcv.toml", "a.py", "sotto/events.jsonl"]
    di_stato = context.di_stato
    assert di_stato(".tcv-reviews.json") and di_stato("x/.tcv-history.jsonl") and not di_stato("x/events.jsonl")
    # un risultato in un file di stato (da uno strumento che guarda la cartella da se') non conta
    assert fuori_analisi(".tcv-history.jsonl", []) and not fuori_analisi("sotto/events.jsonl", [])


def test_changed_non_conta_lo_storico_fra_le_modifiche(tmp_path):
    progetto = _progetto(tmp_path)
    git(progetto, "init", "-q", "-b", "main")
    git(progetto, "add", ".")
    git(progetto, "commit", "-qm", "base")
    _scansione(progetto, tmp_path / "r")  # scrive .tcv-history.jsonl, che git vede come file nuovo
    assert (progetto / ".tcv-history.jsonl").is_file()
    res = scan(progetto, only=["secrets"], changed="HEAD")
    assert res.changed == {"base": "HEAD", "files": 0} and res.context.changed == set()
