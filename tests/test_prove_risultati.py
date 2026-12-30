"""Dalle prove ai risultati: cosa cambia nel report quando il dato e' gia' reso sicuro, e cosa resta com'e'."""

import json
import textwrap

import pytest

from tcv.cache import ResultCache
from tcv.config import Config
from tcv.context import build_context
from tcv.filters import triage
from tcv.models import Category, Finding, Severity, Status
from tcv.prove import python, risultati
from tcv.tools import semgrep

APP = textwrap.dedent("""\
    import os
    import sqlite3
    from flask import Flask, request

    app = Flask(__name__)
    ORDINI = ("nome", "data")


    @app.get("/elenco")
    def elenco():
        ordine = request.args.get("ordine", "nome")
        if ordine not in ORDINI:
            return "no", 400
        return str(sqlite3.connect("a.db").execute("select * from t order by " + ordine).fetchall())


    @app.get("/cerca")
    def cerca():
        nome = request.args.get("nome", "")
        return str(sqlite3.connect("a.db").execute("select * from t where nome = '" + nome + "'").fetchall())


    @app.get("/apri")
    def apri():
        nome = os.path.basename(request.args["nome"])
        os.system("cat " + nome)
        return "ok"
    """)
RIGHE = {n: i for i, r in enumerate(APP.splitlines(), 1) for n in ("order by", "where nome", "os.system") if n in r}


@pytest.fixture
def progetto(tmp_path):
    (tmp_path / "app.py").write_text(APP, encoding="utf-8")
    return build_context(tmp_path)


def _risultato(dove, **altro):
    return Finding(**{"tool": "bandit", "rule_id": "B608", "message": "m", "severity": Severity.HIGH, "path": "app.py",
                      "category": Category.SECURITY, "line": RIGHE[dove], "cwe": ["CWE-89"], **altro})


def _dopo(progetto, *trovati):
    triage(list(trovati), progetto, Config())
    return trovati[0]


def test_un_dato_controllato_fa_scendere_il_risultato_e_dice_quale_controllo_e_a_quale_riga(progetto):
    f = _dopo(progetto, _risultato("order by"))
    assert f.severity is Severity.INFO and f.original_severity is Severity.HIGH
    assert f.status is Status.ACTIVE   # resta nel report
    nota = next(n for n in f.notes if "TCV ha guardato questa operazione" in n)
    assert "controllato sull'elenco fisso ORDINI" in nota and "(riga 12)" in nota
    assert "ORDINI" in f.notes_en[nota] and "line 12" in f.notes_en[nota] and "elenco fisso" not in f.notes_en[nota]


@pytest.mark.parametrize(("dove", "altro"), [
    ("where nome", {}),
    # basename protegge un percorso, non un comando
    ("os.system", {"rule_id": "B605", "cwe": ["CWE-78"]}),
    # la riga del controllo buono, ma un pericolo che le prove non conoscono
    ("order by", {"tool": "opengrep", "rule_id": "regola.altro", "cwe": ["CWE-1004"]}),
    # uno strumento che non parla di quell'operazione
    ("order by", {"tool": "trivy", "rule_id": "CVE-1"}),
])
def test_senza_un_motivo_preciso_il_risultato_resta_com_e(progetto, dove, altro):
    f = _dopo(progetto, _risultato(dove, **altro))
    assert f.severity.rank > Severity.INFO.rank
    assert not any("TCV ha guardato" in n for n in f.notes)


def test_un_errore_delle_prove_lascia_il_risultato_com_e(progetto, monkeypatch):
    def rotto(*_):
        raise RuntimeError("un codice mai visto")
    monkeypatch.setattr(python.ProvePython, "motivo", rotto)
    assert _dopo(progetto, _risultato("order by")).severity.rank > Severity.INFO.rank


def test_troppi_passi_e_il_risultato_resta_com_e(progetto, monkeypatch):
    monkeypatch.setattr(python, "MAX_PASSI", 5)
    assert _dopo(progetto, _risultato("order by")).severity.rank > Severity.INFO.rank


def _di_opengrep(progetto, riga, da, a):
    dati = {"results": [{"check_id": "sql.injection", "path": str(progetto.root / "app.py"),
                         "start": {"line": riga, "col": da}, "end": {"line": riga, "col": a},
                         "extra": {"message": "m", "severity": "ERROR", "metadata": {"cwe": ["CWE-89: SQL"], "category": "security"}}}]}
    return semgrep.parse(json.dumps(dati), progetto)[0]


def test_la_regione_arriva_dallo_strumento_non_si_scrive_nel_report_e_resta_nella_cache(progetto, tmp_path):
    f = _di_opengrep(progetto, RIGHE["order by"], 5, 90)[0]
    assert f.regione == (RIGHE["order by"], 5, RIGHE["order by"], 90)
    assert "regione" not in f.to_dict()
    cache = ResultCache(tmp_path / "cache", 24, "impronta")
    cache.put("chiave", [f], "")
    ripreso = cache.get("chiave")[0][0]
    assert ripreso.regione == f.regione
    assert _dopo(progetto, ripreso).severity is Severity.INFO


def test_ogni_pericolo_guardato_ha_la_sua_regola():
    assert risultati.tipo_di(Finding(tool="bandit", rule_id="B307", message="", severity=Severity.HIGH,
                                     category=Category.SECURITY, cwe=["CWE-78"])) == "code"   # eval: il CWE di bandit dice altro
    assert risultati.tipo_di(Finding(tool="opengrep", rule_id="x.express-sqli", message="", severity=Severity.HIGH,
                                     category=Category.SECURITY, cwe=["CWE-915"])) == "sql"
    assert risultati.tipo_di(Finding(tool="web", rule_id="cors", message="", severity=Severity.HIGH,
                                     category=Category.SECURITY, cwe=["CWE-79"])) is None


SHELL = {
    "la chiamata": "import subprocess\n\n\ndef apri(nome):\n    subprocess.check_call('cat ' + nome, shell=True)\n",
    "un nome che non si riconosce": "try:\n    import subprocess\nexcept ImportError:\n    subprocess = None\n\n\n"
                                    "def apri(nome):\n    subprocess.check_call('cat ' + nome, shell=True)\n",
    "shell in una variabile": "import avvio\n\n\ndef apri(nome):\n    usa = True\n    avvio.lancia('cat ' + nome, shell=usa)\n",
}


@pytest.mark.parametrize("nome", SHELL)
def test_la_zona_che_indica_solo_shell_true_non_e_il_dato(tmp_path, nome):
    """Opengrep per shell=True indica solo la parola True: e' scritta nel codice, ma il comando no."""
    (tmp_path / "pacco" / "utili").mkdir(parents=True)
    for vuoto in ("pacco/__init__.py", "pacco/utili/__init__.py"):
        (tmp_path / vuoto).write_text("", encoding="utf-8")
    (tmp_path / "pacco/utili/subprocess.py").write_text("def check_call(*a, **k):\n    return 0\n", encoding="utf-8")
    (tmp_path / "pacco/apri.py").write_text(SHELL[nome], encoding="utf-8")
    righe = SHELL[nome].splitlines()
    riga = next(i for i, r in enumerate(righe, 1) if "shell=" in r)
    da = righe[riga - 1].index("shell=") + len("shell=") + 1
    a = righe[riga - 1].index(")", da) + 1
    f = Finding(tool="opengrep", rule_id="subprocess-shell-true", message="m", severity=Severity.HIGH, path="pacco/apri.py",
                category=Category.SECURITY, line=riga, cwe=["CWE-78"], regione=(riga, da, riga, a))
    assert _dopo(build_context(tmp_path), f).severity is Severity.HIGH


@pytest.mark.parametrize(("chiamata", "sicura"), [
    ('t.extractall("dati", filter="data")', True),
    ('t.extractall("dati", filter=tarfile.data_filter)', True),
    ('t.extractall("dati")', False),
    ('t.extractall("dati", filter="fully_trusted")', False),
    ('t.extractall("dati", filter="tar")', False),
    ('t.extractall("dati", filter=scelto)', False),
    ('t.extractall("dati", **opzioni)', False),
    ('t.extractall("dati", filter="data"); t.extractall("altro")', False),   # uno solo dei due e' protetto
    ('t.extractall("dati")  # filter="data"', False),
])
def test_un_archivio_aperto_col_filtro_data_non_e_un_problema_grave(tmp_path, chiamata, sicura):
    """TCV consiglia filter="data": chi lo segue non deve ritrovarsi lo stesso avviso grave."""
    (tmp_path / "app.py").write_text("import tarfile\n\n\ndef apri(file, scelto=None, **opzioni):\n"
                                     f"    with tarfile.open(file) as t:\n        {chiamata}\n", encoding="utf-8")
    f = Finding(tool="opengrep", rule_id="python.tarfile-extractall-traversal", message="m", severity=Severity.HIGH,
                path="app.py", category=Category.SECURITY, line=5, cwe=["CWE-22"],
                regione=(5, 5, 6, 9 + len(chiamata.split("  #")[0])))
    f = _dopo(build_context(tmp_path), f)
    assert (f.severity is Severity.INFO) is sicura
    assert any("che escono dalla cartella" in n and "(riga 6)" in n for n in f.notes) is sicura
