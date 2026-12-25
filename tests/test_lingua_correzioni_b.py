"""L'inglese nei messaggi di correzioni di sicurezza e degli strumenti, automazione, progetti e prove dinamiche."""

from __future__ import annotations

import pytest

from tcv import automazione, dinamica, lingua, progetti
from tcv.correzioni_strumenti import _prova_conti


def test_dinamica_errori_in_inglese():
    with pytest.raises(dinamica.ErroreDinamica, match="serve un indirizzo"):
        dinamica.controlla_indirizzo("ftp://x")
    lingua.imposta("en")
    with pytest.raises(dinamica.ErroreDinamica, match="a full http:// or https:// address is needed"):
        dinamica.controlla_indirizzo("ftp://x")
    with pytest.raises(dinamica.ErroreDinamica, match="input: testo"):
        dinamica.controlla_fuzz("mod:funz", 10, "altro", [])


def test_progetti_copertura_e_comandi():
    r = {"verificato": "x", "linguaggi": ["python"], "senza_strumenti": ["go"], "correggibili": 1}
    assert progetti.copertura(r) == "non analizzati: go"
    assert "1 correzione sicura" in progetti._comandi(progetti.Path("p"), r)[0]
    lingua.imposta("en")
    assert progetti.copertura(r) == "not analysed: go"
    assert progetti.copertura({"verificato": "x", "linguaggi": []}) == "no recognised code"
    assert progetti._comandi(progetti.Path("p"), r)[0].endswith("(then --yes: 1 safe fix)")
    assert "2 safe fixes" in progetti._comandi(progetti.Path("p"), {**r, "correggibili": 2})[0]


def test_automazione_notifica_plurali():
    snap = {"progetti": {"a": {"nome": "A", "sicurezza": 90}}}
    x = {"gravita": "high", "file": "f.py", "riga": 1, "messaggio": "m", "strumento": "s", "regola": "r",
         "impronta": "abcdef0123", "novita": "tornato"}
    it = automazione.testo_notifica({"a": [x]}, snap)
    assert it.startswith("THE CODE VERIFIER: 1 problema grave nuovo")
    assert "(sicurezza 90)" in it and "[tornato]" in it
    lingua.imposta("en")
    en = automazione.testo_notifica({"a": [x, x]}, snap)
    assert en.startswith("THE CODE VERIFIER: 2 new serious problems")
    assert "(security 90)" in en and "[back]" in en


def test_automazione_documento_html_lang():
    doc = automazione.Documento("t")
    assert "lang='it'" in doc.html()
    lingua.imposta("en")
    assert "lang='en'" in doc.html()


def test_correzioni_strumenti_motivi():
    from collections import Counter
    assert _prova_conti(Counter(), None, None) == "lo strumento non riverifica la copia"
    lingua.imposta("en")
    assert _prova_conti(Counter(), None, None) == "the tool does not re-check the copy"
    assert _prova_conti(Counter({"X": 1}), Counter({"X": 1}), "X") == "X remains (1 -> 1)"


def test_correzioni_sicurezza_nota_tiene_la_regola(tmp_path):
    """In inglese la nota comincia ancora con l'id della regola e il motivo della correzione e' in inglese."""
    from tcv import correzioni_sicurezza as cs
    from tcv.correzioni import Correzione

    testo = "import requests\nrequests.get('https://x', verify=False)\n"
    note_it: list[str] = []
    cs.python(tmp_path, "a.py", testo, Correzione, note_it, lambda r: True, [])
    lingua.imposta("en")
    note: list[str] = []
    cs.python(tmp_path, "a.py", testo, Correzione, note, lambda r: True, [])
    assert any("il certificato del server non si controlla" in n for n in note_it)
    assert any(n.startswith("a.py:2: certificato-non-controllato (bandit B501): verify=False, the server's") for n in note)
    testo = "breakpoint()\nx = 1\n"
    correzioni = cs.python(tmp_path, "b.py", testo, Correzione, [], lambda r: True, [])
    assert correzioni and correzioni[0].motivo.startswith("ruff T100: breakpoint() stops the program")


def _avviso(nota: str) -> dict:
    return {"category": "dependency", "package": "b", "version": "1.0.0", "fixed_in": "2.0.0", "severity": "high",
            "notes": [nota]}


@pytest.mark.parametrize("codice", ["it", "en"])
def test_da_aggiornare_riconosce_la_catena_in_ogni_lingua(codice):
    """La nota «Catena» si scrive nella lingua della scansione e si legge in qualunque lingua."""
    from tcv.catene import spiega_catena
    from tcv.lingua import tr

    lingua.imposta(codice)
    indiretta = tr("Catena: {catena}", catena=spiega_catena(["a@1.0.0", "b@1.0.0"]))
    diretta = tr("Catena: {catena}", catena=spiega_catena(["b@1.0.0"]))
    for lettura in ("it", "en"):
        lingua.imposta(lettura)
        assert progetti._da_aggiornare([_avviso(indiretta)])[0]["aggiorna"] == "a"
        assert progetti._da_aggiornare([_avviso(diretta)])[0]["aggiorna"] == "b"
    if codice == "en":
        assert indiretta.startswith("Chain: ")
    assert progetti._da_aggiornare([_avviso("altra nota")]) == []
