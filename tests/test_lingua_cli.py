"""L'inglese nella riga di comando classica, nella configurazione, in setup, hook, finestra e download."""

from __future__ import annotations

import tomllib

import pytest

from tcv import config, lingua, setup
from tcv.cli import main


def _aiuto(capsys, argv):
    with pytest.raises(SystemExit):
        main(argv)
    return capsys.readouterr().out


def test_aiuto_scan_in_inglese(capsys):
    out = _aiuto(capsys, ["--lang", "en", "scan", "--help"])
    assert "run only these tools" in out and "exit with code 1 if there are security findings" in out
    assert "esegui solo questi strumenti" not in out


def test_aiuto_scan_italiano_invariato(capsys):
    out = _aiuto(capsys, ["scan", "--help"])
    assert "esegui solo questi strumenti" in out and "run only these tools" not in out


def test_aiuto_principale_con_ambiente(capsys, monkeypatch):
    monkeypatch.setenv("TCV_LANG", "en")
    out = _aiuto(capsys, ["--help"])
    assert "static analysis with context-based noise filtering" in out
    assert "show the installed tools" in out


def test_tools_in_inglese(capsys):
    assert main(["--lang", "en", "tools"]) == 0
    out = capsys.readouterr().out
    assert " - system: " in out and " - sistema: " not in out


def test_tools_italiano(capsys):
    assert main(["tools"]) == 0
    assert " - sistema: " in capsys.readouterr().out


def test_init_esistente_errore_inglese(tmp_path, capsys):
    (tmp_path / ".tcv.toml").write_text("", encoding="utf-8")
    assert main(["--lang", "en", "init", str(tmp_path)]) == 2
    assert "already exists (use --force" in capsys.readouterr().err


def test_config_avvisi_in_inglese(tmp_path, capsys):
    (tmp_path / ".tcv.toml").write_text("[scna]\nexclude = []\n", encoding="utf-8")
    main(["--lang", "en", "config", str(tmp_path)])
    out = capsys.readouterr().out
    assert "unknown section [scna], ignored (did you mean 'scan'?)" in out
    assert "Environment variables (they override the file)" in out


def test_avvisi_plugin_esclusi_in_ogni_lingua():
    dati = {"plugin": [{"nome": "x", "comando": ["x"], "formato": "sarif", "ignota": 1}]}
    assert not any("[plugin]." in w for w in config._avvisi_chiavi(dati))
    lingua.imposta("en")
    assert not any("[plugin]." in w for w in config._avvisi_chiavi(dati))


def test_errori_di_config_in_inglese():
    lingua.imposta("en")
    with pytest.raises(ValueError, match="must be an integer between 1 and 1000"):
        config._from_dict({"complexity": {"threshold": 0}})


def test_modello_init_nelle_due_lingue():
    it = config.TEMPLATE
    assert it.startswith("# Configurazione di THE CODE VERIFIER")
    lingua.imposta("en")
    en = config.TEMPLATE
    assert en.startswith("# THE CODE VERIFIER configuration")
    assert tomllib.loads(it) == tomllib.loads(en)


def test_esiti_di_setup():
    assert setup.esito("installato") == "installato"
    lingua.imposta("en")
    assert setup.esito("installato") == "installed"
    assert setup.esito("errore (codice 2)") == "error (exit code 2)"
    assert setup.esito("errore: rete: no") == "error: rete: no"
    assert setup.esito("altro") == "altro"


def test_hook_in_inglese():
    from tcv.hooks import MARKER, hook_script
    it = hook_script("high", "bandit")
    assert "commit bloccato" in it
    lingua.imposta("en")
    en = hook_script("high", "bandit")
    assert MARKER in en and "commit blocked" in en and "commit bloccato" not in en


def test_finestra_passa_la_lingua():
    from tcv import finestra
    env = finestra.ambiente()  # senza --lang ne' TCV_LANG: parte nella lingua in uso, poi segue la preferenza
    assert "TCV_LANG" not in env and env["TCV_FINESTRA_LINGUA"] == "it"
    lingua.imposta("en")  # come `tcv --lang en finestra`: la lingua resta quella
    env = finestra.ambiente()
    assert env["TCV_LANG"] == "en" and env["TCV_FINESTRA_LINGUA"] == "en"


def test_errore_download_in_inglese():
    from tcv import download
    lingua.imposta("en")
    with pytest.raises(download.DownloadError, match="is not one of the tools TCV can download"):
        download.fetch("non-esiste")


def test_riga_strumento_dalla_cache_nelle_due_lingue():
    from tcv.cli import _riga_strumento
    from tcv.lingua import tr
    from tcv.models import ToolState
    from tcv.tools.base import ToolRun

    def riga():
        return _riga_strumento(ToolRun("ruff", ToolState.OK, tr("dalla cache"), []))

    assert riga().endswith("risultati  (dalla cache)")
    lingua.imposta("en")
    assert riga().endswith("findings  (from cache)")
