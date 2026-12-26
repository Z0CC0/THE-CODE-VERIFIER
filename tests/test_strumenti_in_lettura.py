"""1.1.6, punto 85: i collaudi trovano gli strumenti veri in sola lettura e non ci scrivono mai.

La cartella degli strumenti dei collaudi e' sempre una provvisoria (conftest); con la fixture strumenti_veri
TCV_TOOLS_READONLY_DIR punta a quella vera (STRUMENTI_VERI): download.find e le cartelle di setup ci cercano dopo
quella di lavoro, ma il manifesto, gli scaricamenti, npm, gli ambienti virtuali e la prova di tcv dottore scrivono solo
nella cartella di lavoro.
"""

import json
import os
from pathlib import Path

import conftest

from tcv import download, luoghi, setup


def _strumenti_finti(radice: Path) -> Path:
    """Una cartella di strumenti come quella vera: un programma scaricato (manifesto con percorso relativo), un
    ambiente virtuale (checkov) e una cartella npm (eslint, con typescript-eslint)."""
    (radice / "gitleaks").mkdir(parents=True)
    (radice / "gitleaks" / "gitleaks.exe").write_bytes(b"MZ")
    (radice / download.MANIFEST).write_text(json.dumps({"gitleaks": {"versione": "v8", "percorso":
                                                                     "gitleaks/gitleaks.exe"}}), encoding="utf-8")
    for cartella, nome in (("checkov/venv/Scripts", "checkov.exe"), ("checkov/venv/bin", "checkov"),
                           ("eslint/node/node_modules/.bin", "eslint.cmd"), ("eslint/node/node_modules/.bin", "eslint")):
        (radice / cartella).mkdir(parents=True, exist_ok=True)
        (radice / cartella / nome).write_bytes(b"#!/bin/sh\n")
        os.chmod(radice / cartella / nome, 0o755)
    (radice / "eslint" / "node" / "node_modules" / "typescript-eslint").mkdir()
    return radice


def _foto(cartella: Path) -> list:
    return sorted((p.relative_to(cartella).as_posix(), p.stat().st_size, p.stat().st_mtime_ns)
                  for p in cartella.rglob("*"))


def test_find_cerca_anche_nella_cartella_solo_da_leggere(tmp_path, monkeypatch):
    vera = _strumenti_finti(tmp_path / "vera")
    assert download.find("gitleaks") is None and download.find("checkov") is None  # la cartella di lavoro e' vuota
    monkeypatch.setenv("TCV_TOOLS_READONLY_DIR", str(vera))
    assert luoghi.strumenti_in_lettura() == vera
    assert download.find("gitleaks") == str(vera / "gitleaks" / "gitleaks.exe")
    assert Path(download.find("checkov")).parent.parent == vera / "checkov" / "venv"
    assert Path(download.find("eslint")).parent == vera / "eslint" / "node" / "node_modules" / ".bin"
    assert download.find("python") is None and download.find("niente") is None
    assert download.installed() == {}  # cio' che TCV aggiorna e toglie e' solo nella cartella di lavoro
    # quella di lavoro vince: lo strumento installato li' passa davanti a quello solo da leggere
    lavoro = download.tools_dir()
    (lavoro / "gitleaks").mkdir(parents=True)
    (lavoro / "gitleaks" / "gitleaks.exe").write_bytes(b"MZ-nuovo")
    download._scrivi_manifest({"gitleaks": {"versione": "v9", "percorso": str(lavoro / "gitleaks" / "gitleaks.exe")}})
    assert download.find("gitleaks") == str(lavoro / "gitleaks" / "gitleaks.exe")
    # la stessa cartella nelle due variabili: niente seconda ricerca
    monkeypatch.setenv("TCV_TOOLS_READONLY_DIR", str(lavoro))
    assert luoghi.strumenti_in_lettura() is None


def test_le_cartelle_npm_e_venv_si_leggono_da_li_ma_si_scrivono_qui(tmp_path, monkeypatch):
    vera = _strumenti_finti(tmp_path / "vera")
    monkeypatch.setenv("TCV_TOOLS_READONLY_DIR", str(vera))
    lavoro = download.tools_dir()
    assert setup.node_dir("eslint") == vera / "eslint" / "node"            # leggere: typescript-eslint c'e'
    assert setup.venv_dir("checkov") == vera / "checkov" / "venv"
    assert setup.node_dir("eslint", scrivi=True) == lavoro / "eslint" / "node"
    assert setup.venv_dir("checkov", scrivi=True) == lavoro / "checkov" / "venv"
    assert setup.node_dir("jscpd") == lavoro / "jscpd" / "node"            # non c'e' da nessuna parte: quella di lavoro
    from tcv.tools import extra
    assert extra._eslint_ts() is not None  # l'ESLint con typescript-eslint della cartella vera

    prima = _foto(vera)
    comandi = []
    assert setup._npm_aparte("eslint", "eslint", lambda cmd: comandi.append(cmd) or 0).startswith("installato")
    assert setup._pip_aparte("checkov", "checkov", lambda cmd: comandi.append(cmd) or 0).startswith("installato")
    assert (lavoro / "eslint" / "node" / "package.json").is_file()
    assert all(str(vera) not in " ".join(map(str, c)) for c in comandi), comandi
    for nome in ("eslint", "checkov"):  # il comando che tcv setup lancerebbe installa nella cartella di lavoro
        passo = setup.metodo(nome)
        assert passo and str(vera) not in " ".join(passo[2]) and str(lavoro) in " ".join(passo[2]), passo
    assert not download.remove("gitleaks")  # quello della cartella vera non e' di TCV da togliere
    assert _foto(vera) == prima


def test_con_strumenti_veri_ogni_scrittura_va_nella_cartella_provvisoria(strumenti_veri, capsys):
    """La fixture: la cartella degli strumenti resta quella provvisoria, la vera si legge soltanto; il manifesto, uno
    strumento messo al suo posto e la prova di scrittura di tcv dottore finiscono nella provvisoria."""
    lavoro = download.tools_dir()
    assert strumenti_veri == conftest.STRUMENTI_VERI and luoghi.strumenti_in_lettura() == strumenti_veri
    assert os.path.normcase(str(lavoro.resolve())) != os.path.normcase(str(strumenti_veri.resolve()))
    assert os.environ["PYTHONDONTWRITEBYTECODE"] == "1"
    prima = conftest._impronta_cartella(strumenti_veri)
    staging = lavoro / ".gitleaks-prova"
    staging.mkdir(parents=True)
    (staging / ("gitleaks.exe" if os.name == "nt" else "gitleaks")).write_bytes(b"MZ")
    info = download.place("gitleaks", {"versione": "v0-prova", "file": "gitleaks.zip"}, staging)
    assert Path(info["percorso"]).is_relative_to(lavoro)
    assert json.loads((lavoro / download.MANIFEST).read_text(encoding="utf-8"))["gitleaks"]["versione"] == "v0-prova"
    from tcv import cli
    cli.main(["dottore"])
    assert f"{lavoro}  [" in capsys.readouterr().out
    assert conftest._impronta_cartella(strumenti_veri) == prima


def test_la_cartella_vera_e_quella_dell_ambiente_ma_i_collaudi_non_la_usano_mai(tmp_path, monkeypatch):
    """TCV_TOOLS_DIR della persona o della CI diventa la cartella da leggere: i collaudi della 1.1.5 lanciati con
    TCV_TOOLS_DIR sulla cartella vera ci scrivevano (manifesto, cppcheck, ESLint, dottore)."""
    assert os.environ["TCV_TOOLS_DIR"] != str(conftest.STRUMENTI_VERI)  # la provvisoria di conftest
    assert "TCV_TOOLS_READONLY_DIR" not in os.environ                   # senza la fixture niente strumenti veri
    monkeypatch.setenv("TCV_TOOLS_DIR", str(tmp_path / "della-ci"))
    assert conftest._cartella_vera_degli_strumenti() == tmp_path / "della-ci"
    monkeypatch.delenv("TCV_TOOLS_DIR")
    monkeypatch.setenv("TCV_HOME", str(tmp_path / "casa"))
    assert conftest._cartella_vera_degli_strumenti() == tmp_path / "casa" / "strumenti"
    monkeypatch.delenv("TCV_HOME")
    assert conftest._cartella_vera_degli_strumenti() == luoghi._dati_di_sistema() / "strumenti"
