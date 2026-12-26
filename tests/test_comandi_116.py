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
