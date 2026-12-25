"""La lingua dei messaggi: come si sceglie, il catalogo inglese, l'italiano che resta com'era."""

from __future__ import annotations

import json
import re
import string

import pytest

from tcv import lingua
from tcv.cli import main
from tcv.lingua import tr


# ------------------------------------------------------------------ come si sceglie
def test_predefinita_italiano():
    assert lingua.lingua() == "it"
    assert lingua.fonte() == "default"


def test_ordine_opzione_ambiente_config(monkeypatch):
    lingua.imposta_da_config("en")
    assert (lingua.lingua(), lingua.fonte()) == ("en", "config")
    monkeypatch.setenv("TCV_LANG", "it")
    assert (lingua.lingua(), lingua.fonte()) == ("it", "env")
    lingua.imposta("en")
    assert (lingua.lingua(), lingua.fonte()) == ("en", "option")
    monkeypatch.setenv("TCV_LANG", "EN")
    lingua.imposta("it")
    assert lingua.lingua() == "it"


def test_valori_sbagliati_ignorati(monkeypatch):
    monkeypatch.setenv("TCV_LANG", "fr")
    lingua.imposta_da_config("de")
    assert lingua.lingua() == "it"


def test_da_argv_toglie_lang():
    assert lingua.da_argv(["scan", "--lang", "en", "x"]) == ["scan", "x"]
    assert lingua.lingua() == "en"
    assert lingua.da_argv(["--lang=it", "tools"]) == ["tools"]
    assert lingua.lingua() == "it"
    assert lingua.da_argv(["run", "--", "--lang", "en"]) == ["run", "--", "--lang", "en"]
    with pytest.raises(ValueError):
        lingua.da_argv(["--lang", "fr"])
    with pytest.raises(ValueError):
        lingua.da_argv(["--lang"])


def test_config_del_progetto(tmp_path, monkeypatch):
    from tcv.config import load_config

    (tmp_path / ".tcv.toml").write_text('[generale]\nlingua = "en"\n', encoding="utf-8")
    cfg = load_config(tmp_path, env={})
    assert not cfg.warnings
    assert lingua.lingua() == "en"
    lingua.imposta_da_config(None)
    (tmp_path / ".tcv.toml").write_text('[generale]\nlingua = "xx"\n', encoding="utf-8")
    cfg = load_config(tmp_path, env={})
    assert any("[generale].lingua" in w for w in cfg.warnings)
    assert lingua.lingua() == "it"


def test_config_nella_cartella_corrente(tmp_path, monkeypatch, capsys):
    (tmp_path / ".tcv.toml").write_text('[generale]\nlingua = "en"\n', encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit):
        main(["--help"])
    assert "language of the messages" in capsys.readouterr().out


def test_lang_sbagliata_errore_di_uso(capsys):
    assert main(["--lang", "fr", "tools"]) == 2
    assert "fr" in capsys.readouterr().err


# ------------------------------------------------------------------ tr()
def test_tr_italiano_invariato():
    assert tr("lingua dei messaggi: it (predefinita) o en; anche TCV_LANG o [generale] lingua nel .tcv.toml") \
        .startswith("lingua dei messaggi")
    assert tr("testo che non e' nel catalogo {x}", x=1) == "testo che non e' nel catalogo 1"
    assert tr("graffe {non} toccate senza argomenti") == "graffe {non} toccate senza argomenti"


def test_tr_inglese():
    lingua.imposta("en")
    assert tr("--lang vuole un valore: it o en") == "--lang needs a value: it or en"
    assert tr("testo che non e' nel catalogo") == "testo che non e' nel catalogo"


# ------------------------------------------------------------------ il catalogo
def _segnaposto(testo: str) -> set[str]:
    try:
        return {campo for _, campo, _, _ in string.Formatter().parse(testo) if campo is not None}
    except ValueError:
        return {"<non valido>"}


def test_catalogo_json_valido():
    from importlib import resources

    cartella = resources.files("tcv") / "lingue" / "en"
    for f in cartella.iterdir():
        if f.name.endswith(".json"):
            dati = json.loads(f.read_text(encoding="utf-8"))
            assert isinstance(dati, dict), f.name
            assert all(isinstance(k, str) and isinstance(v, str) and v for k, v in dati.items()), f.name


def test_catalogo_stessi_segnaposto():
    sbagliate = [k for k, v in lingua.catalogo("en").items() if _segnaposto(k) != _segnaposto(v)]
    assert not sbagliate, sbagliate[:10]


def test_nessuna_chiave_vecchia():
    """Ogni voce del catalogo e' ancora un testo del codice (un tr() o N_() con quel testo)."""
    nel_codice = lingua.chiavi_del_sorgente()
    vecchie = [k for k in lingua.catalogo("en") if k not in nel_codice]
    assert not vecchie, f"{len(vecchie)} voci del catalogo non piu' nel codice: {vecchie[:10]}"


def test_nessuna_chiave_mancante():
    """Ogni testo segnato da tradurre nel codice ha la sua traduzione inglese."""
    catalogo = lingua.catalogo("en")
    mancanti = {k: v for k, v in lingua.chiavi_del_sorgente().items() if k not in catalogo}
    assert not mancanti, f"{len(mancanti)} testi senza traduzione: {list(mancanti.items())[:10]}"


# ------------------------------------------------------------------ dalla riga di comando
def test_aiuto_in_inglese(capsys):
    with pytest.raises(SystemExit):
        main(["--lang", "en", "--help"])
    out = capsys.readouterr().out
    assert "language of the messages" in out


def test_aiuto_italiano_invariato(capsys):
    with pytest.raises(SystemExit):
        main(["--help"])
    out = capsys.readouterr().out
    assert "lingua dei messaggi" in out
    assert not re.search(r"\blanguage of the messages\b", out)


def test_ogni_pagina_delle_regole_ha_l_inglese():
    from tcv import pagine

    senza = [pid for pid, p in pagine._caricate()[0].items() if not all(p["_en"].values())]
    assert not senza, senza[:10]
    lingua.imposta("en")
    assert pagine.cerca("B608")[0]["titolo"] != pagine._caricate()[0]["bandit/B608"]["titolo"]
