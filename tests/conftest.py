import textwrap
from pathlib import Path

import pytest

from tcv.context import build_context


@pytest.fixture
def project(tmp_path: Path):
    """A small project resembling the false positives seen in real reports."""
    (tmp_path / "src").mkdir()
    (tmp_path / "tests").mkdir()
    (tmp_path / "src" / "db.py").write_text(textwrap.dedent("""
        import sqlite3
        import hashlib

        def name(data):
            return hashlib.md5(data).hexdigest()

        def safe(data):
            return hashlib.sha1(data, usedforsecurity=False).hexdigest()
    """), encoding="utf-8")
    (tmp_path / "tests" / "test_db.py").write_text("def test_x():\n    assert 1\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("pandas\nnumpy==1.26.4\n# comment\n-r other.txt\n", encoding="utf-8")
    return tmp_path


@pytest.fixture
def ctx(project):
    return build_context(project)


@pytest.fixture(autouse=True)
def _niente_scaricamenti(tmp_path_factory, monkeypatch):
    """Nessun collaudo scarica programmi veri o scrive nella cartella degli strumenti dell'utente.
    La CI che prova lo scaricamento vero imposta TCV_TOOLS_DIR e TCV_DOWNLOAD_TESTS=1."""
    import os

    monkeypatch.setenv("TCV_CACHE", "0")  # i collaudi che provano la cache la accendono loro
    monkeypatch.setenv("TCV_HOME", str(tmp_path_factory.mktemp("tcv-home")))
    from tcv import download
    if not os.environ.get("TCV_TOOLS_DIR"):
        monkeypatch.setenv("TCV_TOOLS_DIR", str(tmp_path_factory.mktemp("strumenti")))
    monkeypatch.setenv("TCV_PROGETTI_DIR", str(tmp_path_factory.mktemp("progetti")))  # mai l'elenco vero
    monkeypatch.setenv("TCV_SKILLS_DIR", str(tmp_path_factory.mktemp("skills")))  # mai le skill vere
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path_factory.mktemp("claude")))  # mai la .claude vera
    monkeypatch.delenv("CLAUDE_PROJECT_DIR", raising=False)  # i collaudi lanciati da Claude Code: non il progetto vero
    # Un collaudo che toglie TCV_HOME non deve mai spostare i dati veri da AppData al profilo (luoghi.base() lo fa
    # al primo uso su Windows): lo spostamento lo provano solo i collaudi con profilo e AppData finti (test_dati_113).
    from tcv import luoghi
    monkeypatch.setattr(luoghi, "_sposta_una_volta", lambda nuova: None)
    if not os.environ.get("TCV_DOWNLOAD_TESTS"):
        def vietato(url, accept=""):
            raise download.DownloadError(f"collaudo: rete vietata ({url})")
        monkeypatch.setattr(download, "_get", vietato)


@pytest.fixture(autouse=True)
def _lingua_italiana(monkeypatch):
    """Ogni collaudo parte in italiano: niente TCV_LANG dell'utente, niente lingua rimasta da un collaudo prima."""
    from tcv import lingua

    monkeypatch.delenv("TCV_LANG", raising=False)
    monkeypatch.setenv("TCV_SYSTEM_LANG", "it")  # "auto" vale italiano qualunque sia la lingua del computer
    lingua.imposta(None)
    lingua.imposta_da_config(None)
    lingua.azzera()  # niente preferenza letta da un collaudo prima (TCV_HOME cambia a ogni collaudo)
    yield
    lingua.imposta(None)
    lingua.imposta_da_config(None)
    lingua.azzera()
