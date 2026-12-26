"""Collaudi della 1.1.6 sui comandi e sulle due lingue (gruppo 6 della lista di lavoro, punti 72-82)."""

import json

import pytest

from tcv.comandi_cli import main as cli
from tests.test_comandi import USO, _io, dati  # noqa: F401  (dati e' la fixture dei dati di prova)


# 72. cifre che non sono 0-9: un errore per l'AI, mai una traccia Python
@pytest.mark.parametrize("argv, dove, opzione, valore", [
    (["risultati.list", "--limit", "²"], "risultati.list", "--limit", "²"),
    (["events", "--limit", "٣"], "events", "--limit", "٣"),      # una cifra araba: isdigit() e int() la accettano
    (["events", "--after", "³"], "events", "--after", "³"),
    (["inspect", "risultati", "--limit", "1²"], "inspect", "--limit", "1²"),
])
def test_72_limit_e_after_solo_cifre_ascii(dati, capsys, argv, dove, opzione, valore):
    assert cli(argv) == 1
    err = _io(capsys)[1]
    assert "Traceback" not in err
    assert err.strip() == f'{dove}: {opzione}: given "{valore}", accepted: an integer from 0 up'


def test_72_inspect_e_parametri_solo_cifre_ascii(dati, capsys):
    assert cli(["inspect", "risultati.²"]) == 1
    err = _io(capsys)[1]
    assert "Traceback" not in err and err.strip() == 'inspect: risultati.²: no "²" here; there is: positions 0 to 2'
    assert cli(["settings.cambia", "timeout=٣٠٠", "--dry-run"]) == 1
    assert _io(capsys)[1].strip() == 'settings.cambia: timeout: given "٣٠٠", accepted: integer'
    assert cli(["scansioni.dast", "indirizzo=http://localhost:3000", "minuti=²", "--dry-run"]) == 1
    assert _io(capsys)[1].strip() == 'scansioni.dast: minuti: given "²", accepted: integer'


def test_72_cifre():
    from tcv.letture import cifre
    assert cifre("0") and cifre("0123456789")
    assert not any(cifre(x) for x in ("", "²", "1²", "٣", "１", "-1", "+1", "1.0", " 1", None, 3))


# 81. dettagli della SPEC che check.py non controlla
def test_81_lang_sbagliata_nel_sistema_dei_comandi_e_E8(capsys):
    from tcv.cli import main
    assert main(["--lang", "xx", "status"]) == 1
    err = _io(capsys)[1].strip()
    assert err.startswith("tcv: --lang xx: ") and err.endswith(f"; {USO}")
    assert main(["risultati.list", "--lang=xx", "--json"]) == 1
    assert json.loads(_io(capsys)[1])["error"].endswith(f"; {USO}")
    assert main(["--lang", "xx", "tools"]) == 2  # i sottocomandi classici restano come argparse


def test_81_py_non_accetta_json(dati, capsys, tmp_path):
    (tmp_path / "q.py").write_text("print(1)\n", encoding="utf-8")
    assert cli(["py", "q.py", "--json"]) == 1
    assert json.loads(_io(capsys)[1])["error"] == f"tcv: --json does not apply to py; {USO}"
    assert cli(["py", "q.py", "--data", str(dati)]) == 0 and _io(capsys)[0] == "1\n"


def _script(tmp_path, testo: str):
    (tmp_path / "s.jsonl").write_bytes(testo.encode("utf-8"))
    return ["run", str(tmp_path / "s.jsonl"), "--dry-run"]


def test_81_run_righe_solo_su_a_capo(dati, capsys, tmp_path):
    riga = json.dumps({"id": "verdetti.list"})
    # U+2028, U+0085, \x0c non dividono le righe e non si tolgono: la riga 1 non e' JSON (regola 106)
    for sep in ("\u2028", "\x85", "\x0c"):
        assert cli(_script(tmp_path, riga + sep + riga + "\n")) == 1
        assert _io(capsys)[1].strip() == f"line 1: tcv: la riga non e' JSON; {USO}"
    # spazi, tab e \r intorno si tolgono; \r\n vale come a capo
    assert cli(_script(tmp_path, " \t" + riga + " \r\n\r\n# c\r\n" + riga + "\r\n")) == 0
    assert _io(capsys)[0].count("ok verdetti.list: ") == 2
    assert cli(_script(tmp_path, "\u2028# commento\n")) == 1  # non e' un commento: comincia con U+2028
    assert _io(capsys)[1].startswith("line 1: tcv: la riga non e' JSON;")


@pytest.mark.parametrize("riga, cosa", [
    ('[1]', 'ogni riga e\' {"id": ..., "params": {...}}'),
    ('{"id": 5}', "«id» manca o non e' un testo"),
    ('{"params": {}}', "«id» manca o non e' un testo"),
    ('{"id": null}', "«id» manca o non e' un testo"),
    ('{"id": 5, "x": 1}', "chiave sconosciuta «x»"),       # prima la chiave sconosciuta, poi l'id (regola 106)
    ('{"id": "verdetti.list", "params": null}', "«params» deve essere un oggetto"),
    ('{"id": "verdetti.list", "params": {"verdetto": NaN}}', "la riga non e' JSON"),
    ('{"id": "verdetti.list", "params": {"n": 99999999999999999999}}', "la riga non e' JSON"),
    ('{"id": "verdetti.list", "params": {"n": 1e400}}', "la riga non e' JSON"),
    ('{"id": "verdetti.list", "params": {"n": "\\ud800"}}', "la riga non e' JSON"),
    ('{"id": "verdetti.list", "params": ' + "[" * 100 + "]" * 100 + "}", "la riga non e' JSON"),
])
def test_81_run_controlli_della_riga(dati, capsys, tmp_path, riga, cosa):
    assert cli(_script(tmp_path, riga + "\n")) == 1
    assert _io(capsys)[1].strip() == f"line 1: tcv: {cosa}; {USO}"


def test_81_numeri_enormi(dati, capsys, tmp_path):
    assert cli(["risultati.list", "--limit", "99999999999999999999"]) == 1
    assert _io(capsys)[1].strip() == 'risultati.list: --limit: given "99999999999999999999", accepted: an integer from 0 up'
    assert cli(["events", "--after", "9223372036854775808"]) == 1
    assert cli(["events", "--after", "9223372036854775807"]) == 0
    _io(capsys)
    assert cli(["settings.cambia", "timeout=99999999999999999999", "--dry-run"]) == 1
    assert _io(capsys)[1].strip() == 'settings.cambia: timeout: given "99999999999999999999", accepted: integer'
    assert cli(["settings.cambia", "--params", '{"timeout": 99999999999999999999}', "--dry-run"]) == 1
    assert _io(capsys)[1].strip() == f"tcv: --params non e' JSON; {USO}"
    (tmp_path / "p.json").write_text('{"timeout": NaN}', encoding="utf-8")
    assert cli(["settings.cambia", "--params-file", str(tmp_path / "p.json"), "--dry-run"]) == 1
    assert _io(capsys)[1].strip() == f"tcv: --params-file non contiene JSON; {USO}"
    assert cli(["settings.cambia", "escludi=[1e999]", "--dry-run"]) == 1  # una lista dal terminale: JSON rigoroso
    assert _io(capsys)[1].strip() == 'settings.cambia: escludi: given "[1e999]", accepted: list'


def test_81_argomenti_vuoti(dati, capsys):
    casi = [(["status", ""], '«status» non vuole argomenti, dato ""'),
            (["verdetti.list", ""], 'argomento senza «=»: ""'),
            (["verdetti.list", "a b"], 'argomento senza «=»: "a b"'),
            (["verdetti.list", "=x"], "nome vuoto prima di «=»: =x"),
            (["verdetti.list", "a..b=x"], "nome vuoto prima di «=»: a..b=x"),
            (["verdetti.list", ".a=x"], "nome vuoto prima di «=»: .a=x"),
            (["run", ""], 'il file "" non si apre')]
    for argv, cosa in casi:
        assert cli(argv) == 1, argv
        assert _io(capsys)[1].strip() == f"tcv: {cosa}; {USO}", argv


# 80. nomi della versione 7 rimasti
def test_80_niente_nomi_v7_nell_aiuto_e_nelle_pagine(capsys):
    from pathlib import Path

    from tcv import comandi
    from tcv.cli import main
    radice = Path(__file__).resolve().parents[1]
    assert "tcv stato" not in (radice / "CLAUDE.md").read_text(encoding="utf-8")
    with pytest.raises(SystemExit):
        main(["--help"])
    assert "tcv stato" not in _io(capsys)[0]
    from tcv.tools.guida import Guida
    assert "stato" not in Guida.description
    # i nomi della v8 (2.4, regola 26), con quelli di prima ancora importabili
    assert comandi.CommandError is comandi.ErroreComando and comandi.NOT_COMMANDS is comandi.NON_COMANDI
