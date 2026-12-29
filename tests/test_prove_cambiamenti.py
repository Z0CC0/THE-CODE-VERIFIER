"""Un elenco scritto nel codice vale come controllo solo se nessuno ci aggiunge niente (tcv.prove.cambiamenti).

Quelli in JavaScript passano da test_prove_js.py, con gli altri casi."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from casi_prove_cambiamenti import (
    ALTRO_CONTROLLO,
    CAMBIANO,
    CAMBIANO_ALTROVE,
    LEGGONO,
    LEGGONO_ALTROVE,
    STESSO_CONTROLLO,
    insieme,
    mappa,
)
from test_prove_python import motivo


@pytest.mark.parametrize("nome", CAMBIANO)
def test_un_elenco_che_qualcuno_allarga_non_prova_niente(nome):
    assert motivo("sql", CAMBIANO[nome]) is None


@pytest.mark.parametrize("nome", LEGGONO)
def test_un_elenco_solo_letto_vale(nome):
    assert "elenco fisso" in motivo("sql", LEGGONO[nome])


@pytest.mark.parametrize("nome", CAMBIANO_ALTROVE)
def test_un_elenco_allargato_da_un_altro_file_non_prova_niente(nome):
    codice, altri = CAMBIANO_ALTROVE[nome]
    assert motivo("sql", codice, **altri) is None


@pytest.mark.parametrize("nome", LEGGONO_ALTROVE)
def test_un_elenco_letto_da_un_altro_file_vale(nome):
    codice, altri = LEGGONO_ALTROVE[nome]
    assert "elenco fisso" in motivo("sql", codice, **altri)


def test_i_casi_di_partenza_sono_riconosciuti():
    """Senza nessuno che cambia l'elenco lo stesso codice e' a posto: nei casi sopra conta solo il pezzo aggiunto."""
    assert "AMMESSI" in motivo("sql", insieme("")) and "MAPPA" in motivo("sql", mappa(""))


@pytest.mark.parametrize("nome", ALTRO_CONTROLLO)
def test_un_controllo_che_qualcuno_sostituisce_non_prova_niente(nome):
    assert motivo("sql", ALTRO_CONTROLLO[nome]) is None


@pytest.mark.parametrize("nome", STESSO_CONTROLLO)
def test_lo_stesso_controllo_senza_sostituzioni_vale(nome):
    assert motivo("sql", STESSO_CONTROLLO[nome]) is not None
