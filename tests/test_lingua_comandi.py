"""Il sistema dei comandi in inglese: testi per persone tradotti, nomi e chiavi uguali."""

from __future__ import annotations

import json

from tcv import lingua
from tcv.cli import main
from tcv.comandi import REGISTRO


def _esegui(capsys, *argv):
    codice = main(list(argv))
    out = capsys.readouterr()
    return codice, out.out, out.err


def test_describe_inglese(capsys, tmp_path):
    codice, out, _ = _esegui(capsys, "--lang", "en", "describe", "verdetti.aggiungi", "--data", str(tmp_path))
    assert codice in (0, None)
    assert out.startswith("verdetti.aggiungi: decides whether a finding is a real problem")
    assert "why (required)" in out
    assert "example: tcv exec verdetti.aggiungi" in out


def test_describe_italiano_invariato(capsys, tmp_path):
    _, out, _ = _esegui(capsys, "describe", "verdetti.aggiungi", "--data", str(tmp_path))
    assert out.startswith("verdetti.aggiungi: decide se un risultato e' un problema reale")
    assert "perché (obbligatorio)" in out


def test_describe_json_stesse_chiavi(capsys, tmp_path):
    _, it, _ = _esegui(capsys, "describe", "scansioni.esegui", "--json", "--data", str(tmp_path))
    _, en, _ = _esegui(capsys, "--lang", "en", "describe", "scansioni.esegui", "--json", "--data", str(tmp_path))
    a, b = json.loads(it), json.loads(en)
    assert list(a) == list(b) and list(a["params"]) == list(b["params"])
    assert a["id"] == b["id"] and a["example"] == b["example"]
    assert a["summary"] != b["summary"] and b["summary"].startswith("analyses the project")
    assert b["notes"].startswith("Runs the installed tools")


def test_commands_inglese(capsys, tmp_path):
    _, out, _ = _esegui(capsys, "--lang", "en", "commands", "--data", str(tmp_path))
    assert "verdetti.list  the review verdicts saved in the project" in out
    assert "use the window" in out


def test_status_inglese_righe_fisse(capsys, tmp_path):
    _, it, _ = _esegui(capsys, "status", "--data", str(tmp_path))
    _, en, _ = _esegui(capsys, "--lang", "en", "status", "--data", str(tmp_path))
    assert it == en  # le righe di status sono fisse (regola 18)


def test_errore_inglese(capsys):
    codice, out, err = _esegui(capsys, "--lang", "en", "frob")
    assert codice != 0
    assert "unknown verb «frob»" in out + err


def test_errore_parametro_inglese(capsys, tmp_path, monkeypatch):
    monkeypatch.setenv("TCV_LANG", "en")
    _, out, err = _esegui(capsys, "exec", "settings.cambia", "timeout=5", "--data", str(tmp_path))
    assert "settings.cambia: timeout: given 5, accepted: from 10 to 86400" in out + err
    monkeypatch.delenv("TCV_LANG")
    _, out, err = _esegui(capsys, "exec", "settings.cambia", "timeout=5", "--data", str(tmp_path))
    assert "accepted: da 10 a 86400" in out + err


def test_ogni_comando_ha_sommario_inglese():
    lingua.imposta("en")
    from tcv.lingua import catalogo
    senza = [c.id for c in REGISTRO.values() if isinstance(c.summary, str) and c.summary not in catalogo("en")]
    assert not senza, senza


def test_chiedi_istruzioni_in_inglese():
    from tcv import chiedi
    assert chiedi.sistema() == chiedi.SISTEMA
    lingua.imposta("en")
    assert "inglese" in chiedi.sistema() and chiedi.sistema() != chiedi.SISTEMA
