import os
import textwrap
from pathlib import Path

import pytest

from tcv.context import build_context

collect_ignore = ["misura"]   # i casi della misura sono codice da analizzare, non collaudi


def _cartella_vera_degli_strumenti() -> Path:
    """La cartella degli strumenti della persona (o della CI), letta all'avvio, prima che i collaudi cambino
    l'ambiente: TCV_TOOLS_DIR se impostata, altrimenti quella di TCV_HOME, altrimenti quella del sistema."""
    from tcv import luoghi
    if os.environ.get("TCV_TOOLS_DIR"):
        return Path(os.environ["TCV_TOOLS_DIR"]).expanduser()
    if os.environ.get("TCV_HOME"):
        return Path(os.environ["TCV_HOME"]).expanduser() / "strumenti"
    return luoghi._dati_di_sistema() / "strumenti"  # senza luoghi.base(): niente spostamento dei dati vecchi


STRUMENTI_VERI = _cartella_vera_degli_strumenti()


def _impronta_cartella(cartella: Path) -> list | None:
    """Nomi, misure e date dei primi due livelli: cambiano se qualcuno ci scrive un file, ne toglie uno o riscrive
    strumenti.json (la data di una cartella cambia quando le si aggiunge o toglie qualcosa)."""
    if not cartella.is_dir():
        return None
    voci = []
    for livello in ("*", "*/*"):
        for p in sorted(cartella.glob(livello)):
            try:
                s = p.stat()
            except OSError:
                continue
            voci.append((p.relative_to(cartella).as_posix(), 0 if p.is_dir() else s.st_size, s.st_mtime_ns))
    return voci


@pytest.fixture(scope="session", autouse=True)
def _strumenti_veri_intatti():
    """Nessun collaudo scrive nella cartella vera degli strumenti: se alla fine e' cambiata, la sessione fallisce."""
    prima = _impronta_cartella(STRUMENTI_VERI)
    yield
    dopo = _impronta_cartella(STRUMENTI_VERI)
    if dopo != prima:
        cambiate = sorted(set(map(tuple, dopo or [])) ^ set(map(tuple, prima or [])))[:10]
        pytest.fail(f"un collaudo ha scritto nella cartella vera degli strumenti {STRUMENTI_VERI}: {cambiate}")


@pytest.fixture
def strumenti_veri(monkeypatch):
    """Gli strumenti veri (STRUMENTI_VERI) in sola lettura, per i collaudi che li lanciano: TCV li trova dopo la
    cartella di lavoro (TCV_TOOLS_READONLY_DIR), ma ogni scrittura nella cartella degli strumenti (manifesto, npm,
    ambienti virtuali, la prova di tcv dottore) resta in quella provvisoria del collaudo. Se lo strumento non c'e', il
    collaudo salta mentre gira (mai con skipif alla raccolta, quando l'ambiente non e' ancora quello del collaudo)."""
    monkeypatch.setenv("TCV_TOOLS_READONLY_DIR", str(STRUMENTI_VERI))
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")  # neanche i .pyc negli ambienti degli strumenti (checkov)
    return STRUMENTI_VERI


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
    """Nessun collaudo scarica programmi veri o scrive nella cartella degli strumenti dell'utente: la cartella degli
    strumenti e' sempre una provvisoria, anche con TCV_TOOLS_DIR impostata (quella diventa STRUMENTI_VERI, che i
    collaudi con la fixture strumenti_veri leggono soltanto). La CI che prova lo scaricamento vero imposta
    TCV_TOOLS_DIR (dove `tcv setup` ha scaricato) e TCV_DOWNLOAD_TESTS=1 (rete permessa)."""
    monkeypatch.setenv("TCV_CACHE", "0")  # i collaudi che provano la cache la accendono loro
    monkeypatch.setenv("TCV_HOME", str(tmp_path_factory.mktemp("tcv-home")))
    from tcv import download
    monkeypatch.setenv("TCV_TOOLS_DIR", str(tmp_path_factory.mktemp("strumenti")))
    monkeypatch.delenv("TCV_TOOLS_READONLY_DIR", raising=False)  # gli strumenti veri solo con strumenti_veri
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
