"""Le correzioni (tcv fix e correzioni con l'AI) in inglese; l'italiano resta com'era."""

from __future__ import annotations

import pytest

from tcv import correzioni_ai, correzioni_codice, correzioni_dipendenze, lingua
from tcv.correzioni import Correzione


def _codice(testo: str) -> tuple[list, list[str]]:
    note: list[str] = []
    out = correzioni_codice.codice("a.py", testo, Correzione, note, lambda r: True)
    return out, note


def test_motivo_e_nota_in_inglese():
    testo = "import requests\nrequests.get(url)\nrequests.get(url, **k)\n"
    out, note = _codice(testo)
    assert out[0].motivo.startswith("senza timeout")
    assert any("da controllare a mano" in n for n in note)
    lingua.imposta("en")
    out_en, note_en = _codice(testo)
    assert out_en[0].motivo == "without a timeout the request waits forever for a server that does not answer"
    assert note_en == ["a.py:3: requests with **arguments: check the timeout by hand"]
    assert out_en[0].id == out[0].id  # l'id non dipende dalla lingua


def test_to_dict_file_intero():
    c = Correzione("x.json", 0, "a", "b", "r", "m")
    assert c.to_dict()["prima"] == "(file intero)"
    lingua.imposta("en")
    assert c.to_dict()["prima"] == "(whole file)"


def test_applica_modifiche_errori():
    with pytest.raises(ValueError, match="compare 2 volte"):
        correzioni_ai.applica_modifiche("x\nx\n", [{"vecchio": "x", "nuovo": "y"}])
    lingua.imposta("en")
    with pytest.raises(ValueError, match="appears 2 times"):
        correzioni_ai.applica_modifiche("x\nx\n", [{"vecchio": "x", "nuovo": "y"}])
    with pytest.raises(ValueError, match="no edits"):
        correzioni_ai.applica_modifiche("x", [])


def test_guardia_in_inglese():
    prima = "def a():\n    return 1\n\ndef b():\n    return 2\n"
    dopo = "def a():\n    return 1\n"
    assert correzioni_ai.guardia("m.py", prima, dopo).startswith("elimina b")
    lingua.imposta("en")
    assert correzioni_ai.guardia("m.py", prima, dopo) == "deletes b (functions or classes that were there)"


def test_frase_del_gruppo():
    it = correzioni_dipendenze._frase_gruppo("lodash", "4.0.0", 2, "4.17.21", 0)
    assert it == "lodash 4.0.0: 2 avvisi, aggiornare a 4.17.21 li chiude tutti"
    lingua.imposta("en")
    assert correzioni_dipendenze._frase_gruppo("lodash", "4.0.0", 2, "4.17.21", 0) == \
        "lodash 4.0.0: 2 advisories, upgrading to 4.17.21 fixes them all"
    assert correzioni_dipendenze._frase_gruppo("x", "1.0", 1, None, 1) == \
        "x 1.0: 1 advisory, no fixed version published"


def test_diretta_che_risolve_in_inglese():
    def fetch(url):
        return {"versions": {"1.0.0": {}, "1.1.0": {"dependencies": {}}}}
    lingua.imposta("en")
    assert correzioni_dipendenze.diretta_che_risolve("zip-x", "1.0.0", "jszip", "3.8.0", fetch) == \
        "zip-x 1.1.0 no longer uses jszip"
