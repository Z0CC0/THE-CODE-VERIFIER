"""La preferenza della lingua della persona (preferences.json nella cartella di TCV) e "auto": la lingua del
sistema. L'ordine resta: --lang, TCV_LANG, [generale] lingua del .tcv.toml, la preferenza, il sistema. Nello stesso
file la vista esperta della finestra (expert)."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from tcv import lingua
from tcv.comandi import ErroreComando, carica, commit, esegui

ROOT = Path(__file__).resolve().parents[1]


def _cambia(tmp_path, valore):
    ctx = carica(tmp_path)
    r = esegui(ctx, "preferences.change", {"language": valore})
    commit(ctx)
    return r


def test_auto_segue_il_sistema(monkeypatch):
    assert lingua.preferenza() == "auto" and lingua.lingua() == "it" and lingua.fonte() == "default"
    monkeypatch.setenv("TCV_SYSTEM_LANG", "en")
    assert lingua.lingua() == "en" and lingua.lingua_di_sistema() == "en"


def test_codice_di_sistema(monkeypatch):
    monkeypatch.delenv("TCV_SYSTEM_LANG")
    lingua.azzera()
    monkeypatch.setattr(lingua, "_codice_di_sistema", lambda: "it_IT")
    assert lingua.lingua_di_sistema() == "it"
    lingua.azzera()
    monkeypatch.setattr(lingua, "_codice_di_sistema", lambda: "de_DE")
    assert lingua.lingua_di_sistema() == "en"
    lingua.azzera()
    monkeypatch.setattr(lingua, "_codice_di_sistema", lambda: "")
    assert lingua.lingua_di_sistema() == "en"


def test_preferences_change_scrive_e_vale_subito(tmp_path):
    r = _cambia(tmp_path, "en")
    assert r["text"] == "cambiate preferenze language=en"
    file = lingua.file_preferenze()
    assert file.parent == Path(os.environ["TCV_HOME"])
    assert json.loads(file.read_text(encoding="utf-8")) == {"schema": 1, "language": "en"}
    assert lingua.lingua() == "en" and lingua.fonte() == "preference"
    lingua.azzera()  # un processo nuovo la rilegge dal file
    assert lingua.preferenza() == "en"
    r = esegui(carica(tmp_path), "preferences.read", {})
    assert r["data"] == {"language": "en", "in_use": "en", "source": "preference", "system": "it",
                         "expert": False, "window": None, "file": str(file)}
    assert r["text"].startswith("chosen language: en; in use: en (from the saved preference)")
    assert r["text"].endswith("; expert view: no")


def test_vista_esperta(tmp_path):
    assert esegui(carica(tmp_path), "preferences.read", {})["data"]["expert"] is False
    ctx = carica(tmp_path)
    r = esegui(ctx, "preferences.change", {"expert": True})
    commit(ctx)
    assert r["text"] == "cambiate preferenze expert=true" and r["data"]["expert"] is True
    assert json.loads(lingua.file_preferenze().read_text(encoding="utf-8")) == {"schema": 1, "expert": True}
    r = esegui(carica(tmp_path), "preferences.read", {})
    assert r["data"]["expert"] is True and r["text"].endswith("; vista esperta: si'")
    # la lingua cambiata dopo non tocca la vista esperta, e le due insieme si scrivono in una volta
    _cambia(tmp_path, "en")
    assert json.loads(lingua.file_preferenze().read_text(encoding="utf-8")) == {"schema": 1, "expert": True,
                                                                                "language": "en"}
    ctx = carica(tmp_path)
    r = esegui(ctx, "preferences.change", {"language": "auto", "expert": False})
    commit(ctx)
    assert r["text"] == "changed preferences language=auto expert=false"
    assert lingua.preferenza() == "auto"
    with pytest.raises(ErroreComando, match=r'^preferences.change: expert: given "forse", accepted: boolean'):
        esegui(carica(tmp_path), "preferences.change", {"expert": "forse"})


def test_ordine_delle_scelte(tmp_path, monkeypatch):
    _cambia(tmp_path, "en")
    lingua.imposta_da_config("it")  # [generale] lingua conta piu' della preferenza
    assert lingua.lingua() == "it" and lingua.fonte() == "config"
    lingua.imposta_da_config(None)
    monkeypatch.setenv("TCV_LANG", "it")
    assert lingua.lingua() == "it" and lingua.fonte() == "env"
    monkeypatch.delenv("TCV_LANG")
    lingua.imposta("it")
    assert lingua.fonte() == "option"


def test_auto_torna_al_sistema(tmp_path):
    _cambia(tmp_path, "en")
    _cambia(tmp_path, "auto")
    assert lingua.preferenza() == "auto" and lingua.lingua() == "it" and lingua.fonte() == "default"


def test_valori_sbagliati_e_niente_da_cambiare(tmp_path):
    with pytest.raises(ErroreComando, match=r'^preferences.change: language: given "fr", accepted: auto, it, en$'):
        esegui(carica(tmp_path), "preferences.change", {"language": "fr"})
    with pytest.raises(ErroreComando,
                       match=r"^preferences.change: given nothing to change, accepted: language, expert, window$"):
        esegui(carica(tmp_path), "preferences.change", {})


def test_misura_della_finestra(tmp_path):
    """La finestra ricorda misura, posizione e «ingrandita» (finestra/src/schermo.rs): preferences.change window=...
    alla chiusura, preferences.read (e `tcv finestra`, in TCV_FINESTRA_GEOMETRIA) alla prossima apertura."""
    assert esegui(carica(tmp_path), "preferences.read", {})["data"]["window"] is None
    posto = {"x": -1500, "y": 31, "width": 1600, "height": 970, "maximized": True}
    ctx = carica(tmp_path)
    r = esegui(ctx, "preferences.change", {"window": posto})
    commit(ctx)
    assert r["text"] == 'cambiate preferenze window={"x":-1500,"y":31,"width":1600,"height":970,"maximized":true}'
    assert r["data"]["window"] == posto
    assert json.loads(lingua.file_preferenze().read_text(encoding="utf-8")) == {"schema": 1, "window": posto}
    assert esegui(carica(tmp_path), "preferences.read", {})["data"]["window"] == posto
    # senza maximized vale false; la lingua cambiata dopo non tocca la finestra
    ctx = carica(tmp_path)
    esegui(ctx, "preferences.change", {"window": {"x": 0, "y": 0, "width": 1180, "height": 680}})
    commit(ctx)
    _cambia(tmp_path, "it")
    letto = esegui(carica(tmp_path), "preferences.read", {})["data"]["window"]
    assert letto == {"x": 0, "y": 0, "width": 1180, "height": 680, "maximized": False}
    from tcv import finestra
    assert json.loads(finestra.ambiente()["TCV_FINESTRA_GEOMETRIA"]) == letto


def test_misura_della_finestra_dal_terminale(tmp_path):
    """Da terminale con nome.chiave=valore: i numeri e il vero/falso arrivano come testo e tornano numeri."""
    ctx = carica(tmp_path)
    esegui(ctx, "preferences.change", {"window": {"x": "160", "y": "-20", "width": "1600", "height": "970",
                                                  "maximized": "false"}}, da_terminale=True)
    commit(ctx)
    assert esegui(carica(tmp_path), "preferences.read", {})["data"]["window"] == {
        "x": 160, "y": -20, "width": 1600, "height": 970, "maximized": False}


@pytest.mark.parametrize("finestra, motivo", [
    ("1600x970", "not an object"),
    ({"x": 1, "y": 2, "width": 1600}, "missing height"),
    ({"x": 1, "y": 2, "width": 1600, "height": 970, "colore": "rosso"}, "unknown keys colore"),
    ({"x": 1.5, "y": 2, "width": 1600, "height": 970}, "x is 1.5"),
    ({"x": 1, "y": 2, "width": 40, "height": 970}, "width is 40"),
    ({"x": 1, "y": 2, "width": 1600, "height": 970, "maximized": "forse"}, 'maximized is "forse"'),
])
def test_misura_della_finestra_sbagliata(tmp_path, finestra, motivo):
    import re
    atteso = (r"^preferences.change: window: given .* \(" + re.escape(motivo)
              + r"\), accepted: an object with x, y, width, height")
    if not isinstance(finestra, dict):  # il controllo comune dei tipi (regola 10) viene prima
        atteso = r'^preferences.change: window: given "1600x970", accepted: object$'
    with pytest.raises(ErroreComando, match=atteso):
        esegui(carica(tmp_path), "preferences.change", {"window": finestra})
    assert not lingua.file_preferenze().exists()  # niente scritto
    # una finestra rovinata a mano nel file non si legge (null), e il resto delle preferenze vale
    file = lingua.file_preferenze()
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(json.dumps({"schema": 1, "expert": True, "window": finestra}), encoding="utf-8")
    lingua.azzera()
    letto = esegui(carica(tmp_path), "preferences.read", {})["data"]
    assert letto["window"] is None and letto["expert"] is True


def test_file_di_una_versione_piu_nuova(tmp_path):
    file = lingua.file_preferenze()
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(json.dumps({"schema": 2, "language": "en"}), encoding="utf-8")
    lingua.azzera()
    assert lingua.preferenza() == "auto"  # non si usa
    with pytest.raises(ErroreComando, match="newer version"):
        esegui(carica(tmp_path), "preferences.change", {"language": "it"})
    assert json.loads(file.read_text(encoding="utf-8"))["schema"] == 2  # e non si tocca


def test_file_rotto_ignorato(tmp_path):
    file = lingua.file_preferenze()
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text("{non json", encoding="utf-8")
    lingua.azzera()
    assert lingua.preferenza() == "auto" and lingua.lingua() == "it"
    _cambia(tmp_path, "en")
    assert json.loads(file.read_text(encoding="utf-8"))["language"] == "en"


def test_da_terminale_in_inglese(tmp_path):
    """La preferenza vale per ogni comando lanciato dopo, anche l'aiuto della riga di comando."""
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "TCV_DATA": str(tmp_path)}
    env.pop("TCV_LANG", None)
    cmd = [sys.executable, "-m", "tcv.cli", "exec", "preferences.change", "language=en"]
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", env=env, cwd=tmp_path)
    assert r.returncode == 0, r.stderr
    r = subprocess.run([sys.executable, "-m", "tcv.cli", "exec", "prompt.list"], capture_output=True, text=True,
                       encoding="utf-8", env=env, cwd=tmp_path)
    assert r.stdout.startswith("results  Explain the results"), r.stdout[:200]
    r = subprocess.run([sys.executable, "-m", "tcv.cli", "exec", "prompt.list", "--lang", "it"],
                       capture_output=True, text=True, encoding="utf-8", env=env, cwd=tmp_path)
    assert r.stdout.startswith("results  Spiegami i risultati")


# ---------------------------------------------------------------- the starting language: English, unless TCV was in use
@pytest.fixture
def senza_sistema_finto(monkeypatch):
    monkeypatch.delenv("TCV_SYSTEM_LANG")
    monkeypatch.setattr(lingua, "_codice_di_sistema", lambda: "it_IT")
    lingua.azzera()
    casa = Path(os.environ["TCV_HOME"])
    return casa


def test_chi_scarica_tcv_lo_trova_in_inglese(senza_sistema_finto):
    assert lingua.mai_usato() and lingua.preferenza() == lingua.lingua() == "en" and lingua.fonte() == "default"
    assert not lingua.file_preferenze().exists()  # leggere non scrive niente


def test_chi_usava_gia_tcv_ritrova_la_lingua_di_prima(senza_sistema_finto):
    senza_sistema_finto.mkdir(parents=True, exist_ok=True)
    (senza_sistema_finto / "preferences.json").write_text('{"schema": 1, "window": {}}', encoding="utf-8")
    lingua.azzera()
    assert not lingua.mai_usato() and lingua.preferenza() == "auto" and lingua.lingua() == "it"
    lingua.ricorda_prima_volta()
    assert "language" not in lingua.leggi_preferenze()[0]


def test_solo_la_cache_basta_a_dire_che_tcv_era_gia_usato(senza_sistema_finto, monkeypatch, tmp_path):
    monkeypatch.setenv("TCV_CACHE_DIR", str(tmp_path / "c"))
    (tmp_path / "c" / "x").mkdir(parents=True)
    assert not lingua.mai_usato() and lingua.lingua() == "it"


def test_auto_scelta_a_mano_segue_il_sistema(senza_sistema_finto, tmp_path):
    _cambia(tmp_path, "auto")
    lingua.azzera()
    assert lingua.preferenza() == "auto" and lingua.lingua() == "it" and lingua.fonte() == "default"


def test_il_primo_comando_che_scrive_segna_l_inglese(senza_sistema_finto, tmp_path):
    ctx = carica(tmp_path)  # la finestra che ricorda dove sta: non deve far credere a un TCV di prima
    esegui(ctx, "preferences.change", {"window": {"x": 0, "y": 0, "width": 1200, "height": 800}})
    commit(ctx)
    assert json.loads(lingua.file_preferenze().read_text(encoding="utf-8"))["language"] == "en"
    lingua.azzera()
    assert lingua.lingua() == "en"


def _tcv(casa, *argomenti):
    env = {k: v for k, v in os.environ.items() if not k.startswith("TCV_")}
    env.update(TCV_HOME=str(casa), PYTHONPATH=str(ROOT / "src"), PYTHONUTF8="1")
    return subprocess.run([sys.executable, "-m", "tcv", *argomenti], capture_output=True, text=True, encoding="utf-8",
                          env=env, cwd=casa.parent, check=False)


def test_dal_terminale_la_prima_volta(tmp_path):
    casa = tmp_path / "casa"
    letta = json.loads(_tcv(casa, "exec", "preferences.read", "--json").stdout)["data"]
    assert (letta["language"], letta["in_use"], letta["source"]) == ("en", "en", "default") and not casa.exists()
    assert _tcv(casa, "progetti", "elenco").returncode == 0  # un comando qualunque: da qui TCV e' «usato»
    assert json.loads((casa / "preferences.json").read_text(encoding="utf-8")) == {"schema": 1, "language": "en"}
