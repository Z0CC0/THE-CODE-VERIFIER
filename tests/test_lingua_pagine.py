"""Pagine delle regole, spiegazione di un risultato e percorso dei dati in inglese."""

from __future__ import annotations

from tcv import lingua, pagine, percorsi
from tcv.spiega import spiegazione

_VOCE = {"titolo": "Titolo italiano", "significa": "Significa.", "perche": "Perche'.", "correggi": "Correggi.",
         "linguaggio": "python", "sbagliato": "x = 1", "corretto": "x = 2", "anche": ["ruff/S1"]}


def _pagina(**extra):
    return pagine._in_lingua(pagine._pagina("prova", "R1", {**_VOCE, **extra}), lingua.inglese())


def test_pagina_italiana_invariata():
    testo = pagine.testo(_pagina())
    assert testo.startswith("prova/R1: Titolo italiano\n\nCosa significa\nSignifica.")
    assert "Esempio sbagliato" in testo and "Vale anche per: ruff/S1" in testo
    assert "<h4>Perch&eacute; &egrave; un problema</h4>" in pagine.html(_pagina())


def test_pagina_inglese_con_campi_en():
    lingua.imposta("en")
    p = _pagina(titolo_en="English title", significa_en="Means.", perche_en="Because.", correggi_en="Fix.")
    testo = pagine.testo(p)
    assert testo.startswith("prova/R1: English title\n\nWhat it means\nMeans.\n\nWhy it is a problem\nBecause.")
    assert "How to fix it\nFix." in testo and "Wrong example" in testo and "Also applies to: ruff/S1" in testo
    html = pagine.html(p)
    assert "<h4>What it means</h4>" in html and "<b>Correct</b>" in html


def test_pagina_inglese_senza_campi_en_resta_italiana():
    lingua.imposta("en")
    p = _pagina()
    assert p["titolo"] == "Titolo italiano" and p["significa"] == "Significa."
    assert "What it means\nSignifica." in pagine.testo(p)


def test_tutte_nella_lingua_in_uso():
    it = pagine.tutte()
    assert all("_en" not in p for p in it.values())
    lingua.imposta("en")
    en = pagine.tutte()
    assert list(en) == list(it)
    for pid, p in en.items():
        crudo = pagine._caricate()[0][pid]["_en"]
        assert p["titolo"] == (crudo["titolo"] or it[pid]["titolo"])


_TRACE = [["src/app.py", 10, "entra: richiesta web (request.args)"], ["src/app.py", 12, "passa a carica()"],
          ["src/db.py", 30, "passa a esegui()"], ["src/db.py", 41, "usati qui"]]


def test_percorso_italiano_invariato():
    assert percorsi.spiega(_TRACE, "external-to-sql") == (
        "L'input arriva da una richiesta web (request.args) in src/app.py alla riga 10, passa a carica() alla riga "
        "12, passa a esegui() in src/db.py alla riga 30 e finisce nel testo di una query SQL alla riga 41.")


def test_percorso_inglese():
    lingua.imposta("en")
    assert percorsi.spiega(_TRACE, "external-to-sql") == (
        "The input comes from a web request (request.args) in src/app.py at line 10, goes to carica() at line 12, "
        "goes to esegui() in src/db.py at line 30 and ends up in the text of an SQL query at line 41.")


_RISULTATO = {"fingerprint": "abc", "tool": "nessuno", "rule_id": "X1", "severity": "high", "category": "security",
              "path": "a.py", "line": 3, "message": "messaggio dello strumento", "status": "suppressed",
              "package": "lib", "version": "1.0", "fixed_in": "1.2", "trace": _TRACE[:2] + _TRACE[-1:]}


def test_spiegazione_italiana_invariata():
    testo = spiegazione(_RISULTATO)["testo"]
    assert "gravita' alta, un possibile problema di sicurezza nel codice; nessuno/X1 in a.py:3" in testo
    assert "Libreria: lib 1.0, corretta in 1.2." in testo and "Aggiornare lib almeno alla 1.2." in testo
    assert "L'input arriva da qui: src/app.py:10" in testo


def test_spiegazione_inglese():
    lingua.imposta("en")
    s = spiegazione(_RISULTATO)
    assert set(s) == {"id", "titolo", "testo", "regola", "percorso", "significa", "messaggio_strumento"}  # + 1.1.7
    testo = s["testo"]
    assert "severity high, a possible security problem in the code; nessuno/X1 in a.py:3" in testo
    assert "(suppressed: does not count in the score)" in testo
    assert "Library: lib 1.0, fixed in 1.2." in testo and "Upgrade lib to at least 1.2." in testo
    assert "What happens" in testo and "How to fix it" in testo and "The data path" in testo
    assert "The input comes from here: src/app.py:10" in testo and "and ends up here: src/db.py:41" in testo
