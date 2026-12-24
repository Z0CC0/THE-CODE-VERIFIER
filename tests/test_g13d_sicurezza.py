"""Gruppo 13, D: correzioni di sicurezza e di difetti nel codice Python e JavaScript (punti 2-7), prima e dopo.
Le regole del gruppo B (confronto-non-costante, numero-nan) arrivano da risultati finti nel report."""

import json
import textwrap

import pytest

from tcv import correzioni, correzioni_sicurezza
from tcv.comandi import carica, commit, esegui


def _progetto(root, codice, nome="a.py", risultati=(), file=None):
    (root / nome).parent.mkdir(parents=True, exist_ok=True)
    (root / nome).write_bytes(textwrap.dedent(codice).lstrip("\n").encode("utf-8"))  # a capo \n anche su Windows
    for rel, testo in (file or {}).items():
        (root / rel).write_bytes(testo.encode("utf-8"))
    if risultati:
        (root / "tcv-report").mkdir(exist_ok=True)
        (root / "tcv-report" / "report.json").write_text(json.dumps({"findings": [
            {"tool": strumento, "rule_id": regola, "path": nome, "line": riga, "status": "active", "review": None}
            for strumento, regola, riga in risultati]}), encoding="utf-8")
    return root


def _correggi(root, *regole, nome="a.py"):
    """(correzioni proposte, note, testo dopo averle applicate tutte)."""
    prop, note = correzioni.proponi(root, regole=set(regole))
    dopo = correzioni.testi_nuovi(root, prop).get(nome)
    return prop, note, dopo


# ------------------------------------------------------------------ 2. confronto a tempo costante
def test_confronto_costante_python_solo_sulle_righe_segnalate(tmp_path):
    _progetto(tmp_path, """
        import hmac


        def verifica(firma, attesa, a, b):
            if firma == attesa:
                return a == b
            return firma != attesa
    """, risultati=[("logic", "confronto-non-costante", 5), ("logic", "confronto-non-costante", 7)])
    prop, _, dopo = _correggi(tmp_path, "confronto-non-costante")
    assert {c.riga for c in prop} == {5, 7} and not any(c.sicura for c in prop)
    assert "    if hmac.compare_digest(firma, attesa):\n" in dopo
    assert "        return a == b\n" in dopo  # riga non segnalata: resta
    assert "    return not hmac.compare_digest(firma, attesa)\n" in dopo


def test_confronto_costante_aggiunge_l_import_e_le_parentesi(tmp_path):
    _progetto(tmp_path, '''
        """Firme."""
        import os


        def f(firma, attesa):
            return controlla(firma != attesa) or os.sep
    ''', risultati=[("logic", "confronto-non-costante", 6)])
    prop, _, dopo = _correggi(tmp_path, "confronto-non-costante")
    assert len(prop) == 1 and prop[0].riga == 0  # import in cima e confronto: una correzione sola, mai a meta'
    assert dopo == ('"""Firme."""\nimport os\nimport hmac\n\n\ndef f(firma, attesa):\n'
                    "    return controlla(not hmac.compare_digest(firma, attesa)) or os.sep\n")


def test_confronto_costante_niente_senza_risultato_o_con_due_confronti(tmp_path):
    _progetto(tmp_path, "def f(a, b, c, d):\n    return a == b and c == d\n\n\ndef g(x, y):\n    return x == y\n",
              risultati=[("logic", "confronto-non-costante", 2)])
    prop, note, _ = _correggi(tmp_path, "confronto-non-costante")
    assert prop == [] and any("piu' confronti sulla riga" in n for n in note)


def test_confronto_costante_javascript(tmp_path):
    _progetto(tmp_path, """
        const crypto = require("crypto");
        function v(firma, attesa, req) {
          if (firma === attesa) return true;
          return req.headers['x-firma'] !== attesa;
        }
    """, nome="a.js", risultati=[("eslint", "confronto-non-costante", 3), ("eslint", "confronto-non-costante", 4)])
    prop, _, dopo = _correggi(tmp_path, "confronto-non-costante", nome="a.js")
    assert len(prop) == 2 and not any(c.sicura for c in prop)
    righe = dopo.splitlines()
    assert righe[2] == ('  if (typeof firma === "string" && typeof attesa === "string" && Buffer.byteLength(firma) === '
                        'Buffer.byteLength(attesa) && crypto.timingSafeEqual(Buffer.from(firma), Buffer.from(attesa))) '
                        'return true;')
    assert righe[3].startswith("  return !(typeof req.headers['x-firma'] === \"string\"") and righe[3].endswith(");")


def test_confronto_costante_javascript_senza_crypto_o_con_import(tmp_path):
    _progetto(tmp_path, "function v(a, b) {\n  return a === b;\n}\n", nome="a.ts",
              risultati=[("eslint", "confronto-non-costante", 2)])
    prop, note, _ = _correggi(tmp_path, "confronto-non-costante", nome="a.ts")
    assert prop == [] and any("non usa il modulo crypto" in n for n in note)
    _progetto(tmp_path, 'import { timingSafeEqual } from "node:crypto";\nexport const v = (a, b) => a === b;\n',
              nome="b.ts", risultati=[("eslint", "confronto-non-costante", 2)])
    prop, _, dopo = _correggi(tmp_path, "confronto-non-costante", nome="b.ts")
    assert "&& timingSafeEqual(Buffer.from(a), Buffer.from(b)))" in dopo


# ------------------------------------------------------------------ 3. archivi tar
TAR = """
    import tarfile
    import zipfile


    def estrai(percorso, cartella):
        with tarfile.open(percorso) as t:
            t.extractall(cartella)
        tarfile.open(percorso).extractall(path=cartella)
        zipfile.ZipFile(percorso).extractall(cartella)
        with tarfile.open(percorso) as t:
            t.extractall(cartella, filter="tar")
"""


@pytest.mark.parametrize("pyproject,avviso", [
    ('[project]\nrequires-python = ">=3.12"\n', None),
    ('[project]\nrequires-python = ">=3.11.4"\n', None),
    ('[project]\nrequires-python = ">=3.10"\n', "ATTENZIONE"),
    (None, "non dichiarata"),
])
def test_tar_con_filtro_e_versione_di_python(tmp_path, pyproject, avviso):
    _progetto(tmp_path, TAR, file={"pyproject.toml": pyproject} if pyproject else None)
    prop, _, dopo = _correggi(tmp_path, "tar-senza-filtro")
    assert sorted(c.riga for c in prop) == [7, 8] and not any(c.sicura for c in prop)
    assert '        t.extractall(cartella, filter="data")\n' in dopo
    assert '    tarfile.open(percorso).extractall(path=cartella, filter="data")\n' in dopo
    assert "zipfile.ZipFile(percorso).extractall(cartella)\n" in dopo  # non e' un tar
    assert 't.extractall(cartella, filter="tar")' in dopo  # filtro scelto: resta
    if avviso:
        assert all(avviso in c.motivo for c in prop)
    else:
        assert not any("ATTENZIONE" in c.motivo or "non dichiarata" in c.motivo for c in prop)


def test_versione_minima_di_python(tmp_path):
    v = correzioni_sicurezza.versione_python_minima
    (tmp_path / "setup.cfg").write_text("[options]\npython_requires = >=3.9.17\n", encoding="utf-8")
    assert v(tmp_path) == (3, 9, 17) and correzioni_sicurezza.filtro_disponibile((3, 9, 17)) is True
    assert correzioni_sicurezza.filtro_disponibile((3, 9, 16)) is False
    (tmp_path / "pyproject.toml").write_text('[tool.poetry.dependencies]\npython = "^3.13"\n', encoding="utf-8")
    assert v(tmp_path) == (3, 13, 0)


@pytest.mark.parametrize("commento,corretta", [
    ("  # tcv: ignore[B202] membri controllati sopra", False),
    ("  # nosec B202", False),
    ("  # noqa: S202", False),
    ("  # noqa", False),
    ("  # noqa: E501", True),
    ("  # tcv: ignore[B310, external-to-code]", True),
    ("  # tcv: ignore[B310, tar-senza-filtro]", False),
])
def test_le_righe_gia_decise_non_si_toccano(tmp_path, commento, corretta):
    _progetto(tmp_path, f"import tarfile\nwith tarfile.open('a') as t:\n    t.extractall('d'){commento}\n")
    prop, _, _ = _correggi(tmp_path, "tar-senza-filtro")
    assert bool(prop) is corretta


# ------------------------------------------------------------------ 4. sicurezza Python
def test_random_per_segreti_solo_dove_crittografia_vede_un_segreto(tmp_path):
    _progetto(tmp_path, """
        import random
        import secrets


        def nuovo_token():
            return "".join(random.choice("abcdef") for _ in range(32))


        def password_temporanea():
            pwd = random.randint(0, 10**6)
            return pwd


        def mescola(carte):
            random.shuffle(carte)
            return random.choice(carte)
    """)
    prop, _, dopo = _correggi(tmp_path, "random-per-segreti")
    assert sorted(c.riga for c in prop) == [6, 10] and not any(c.sicura for c in prop)
    assert 'return "".join(secrets.choice("abcdef") for _ in range(32))' in dopo
    assert "pwd = random.SystemRandom().randint(0, 10**6)" in dopo
    assert "random.shuffle(carte)\n    return random.choice(carte)" in dopo  # un mazzo di carte non e' un segreto


def test_mktemp(tmp_path):
    _progetto(tmp_path, """
        import tempfile
        from tempfile import mktemp

        a = tempfile.mktemp()
        b = tempfile.mktemp(".txt", dir="/tmp")
        c = mktemp()
    """)
    prop, _, dopo = _correggi(tmp_path, "mktemp")
    assert len(prop) == 3 and not any(c.sicura for c in prop)
    assert "a = tempfile.NamedTemporaryFile(delete=False).name\n" in dopo
    assert 'b = tempfile.NamedTemporaryFile(delete=False, suffix=".txt", dir="/tmp").name\n' in dopo
    assert "c = tempfile.NamedTemporaryFile(delete=False).name\n" in dopo
    _progetto(tmp_path, "from tempfile import mktemp\nx = mktemp()\n", nome="b.py")
    prop, note, _ = _correggi(tmp_path, "mktemp", nome="b.py")
    assert not [c for c in prop if c.file == "b.py"] and any("b.py:2: mktemp" in n for n in note)


def test_jinja2_autoescape(tmp_path):
    _progetto(tmp_path, """
        from jinja2 import Environment, FileSystemLoader

        e = Environment(loader=FileSystemLoader("modelli"))
        f = Environment(autoescape=False)
    """)
    prop, note, dopo = _correggi(tmp_path, "jinja2-autoescape")
    assert len(prop) == 1 and not prop[0].sicura
    assert dopo.startswith("from jinja2 import Environment, FileSystemLoader, select_autoescape\n")
    assert 'e = Environment(loader=FileSystemLoader("modelli"), autoescape=select_autoescape())\n' in dopo
    assert "f = Environment(autoescape=False)\n" in dopo and any("scritto apposta" in n for n in note)


def test_cookie_di_sessione(tmp_path):
    _progetto(tmp_path, """
        def risposta(resp, sid):
            resp.set_cookie("session_id", sid)
            resp.set_cookie("sessionid", sid, secure=True)
            resp.set_cookie("tema", "scuro")
            resp.set_cookie(
                "auth_token",
                sid,
            )
    """)
    prop, _, dopo = _correggi(tmp_path, "cookie-insicuro")
    assert len(prop) == 3 and not any(c.sicura for c in prop)
    assert 'resp.set_cookie("session_id", sid, secure=True, httponly=True, samesite="Lax")' in dopo
    assert 'resp.set_cookie("sessionid", sid, secure=True, httponly=True, samesite="Lax")' in dopo
    assert 'resp.set_cookie("tema", "scuro")\n' in dopo  # non e' un cookie di sessione
    assert '        sid,\n        secure=True, httponly=True, samesite="Lax",\n    )' in dopo


def test_jwt_con_la_firma(tmp_path):
    _progetto(tmp_path, """
        import jwt


        def leggi(t, chiave):
            a = jwt.decode(t, chiave, algorithms=["HS256"], options={"verify_signature": False})
            b = jwt.decode(t, options={"verify_signature": False})
            c = jwt.decode(t, chiave, algorithms=["HS256"], options={"verify_signature": False, "verify_exp": True})
            return a, b, c
    """)
    prop, note, dopo = _correggi(tmp_path, "jwt-senza-firma")
    assert sorted(c.riga for c in prop) == [5, 7]
    assert 'a = jwt.decode(t, chiave, algorithms=["HS256"])\n' in dopo
    assert 'c = jwt.decode(t, chiave, algorithms=["HS256"], options={"verify_exp": True})\n' in dopo
    assert 'b = jwt.decode(t, options={"verify_signature": False})' in dopo
    assert any("a.py:6: jwt-senza-firma: per verificare la firma servono la chiave" in n for n in note)


def test_send_file_solo_dove_flow_segnala(tmp_path):
    codice = """
        from flask import send_file


        def scarica(nome):
            return send_file(f"files/{nome}")


        def logo():
            return send_file(f"static/{LOGO}")


        def allegato(nome):
            return send_file(os.path.join("allegati", nome), as_attachment=True)


        def altro(p):
            return send_file(p)
    """
    _progetto(tmp_path, "import os\n" + textwrap.dedent(codice).lstrip("\n"),
              risultati=[("flow", "external-to-path", r) for r in (6, 14, 18)])
    prop, note, dopo = _correggi(tmp_path, "send-file-percorso")
    assert len(prop) == 1 and not prop[0].sicura  # due chiamate e un import: una correzione sola
    assert "from flask import send_file, send_from_directory\n" in dopo
    assert "    return send_from_directory('files', nome)\n" in dopo
    assert "    return send_from_directory('allegati', nome, as_attachment=True)\n" in dopo
    assert 'return send_file(f"static/{LOGO}")' in dopo  # nessun dato esterno: resta
    assert any("a.py:18: send-file-percorso: percorso non nella forma" in n for n in note)


def test_verify_false_solo_elencato(tmp_path):
    _progetto(tmp_path, 'import requests\nr = requests.get("https://192.168.1.2", verify=False, timeout=5)\n')
    prop, note, _ = _correggi(tmp_path, "certificato-non-controllato")
    assert prop == [] and any("a.py:2: certificato-non-controllato" in n for n in note)


# ------------------------------------------------------------------ 5. difetti che ruff vede ma non corregge
def test_debugger_tolto_anche_l_import_che_resta_inutile(tmp_path):
    _progetto(tmp_path, """
        import pdb
        import os


        def f():
            breakpoint()
            x = os.sep
            return x


        def g():
            pdb.set_trace()


        if os.name == "nt":
            breakpoint()
    """)
    prop, _, dopo = _correggi(tmp_path, "debugger-dimenticato")
    assert len(prop) == 1 and prop[0].sicura
    assert dopo == ("import os\n\n\ndef f():\n    x = os.sep\n    return x\n\n\ndef g():\n    pass\n\n\n"
                    'if os.name == "nt":\n    pass\n')


def test_debugger_sulla_riga_con_altro_codice(tmp_path):
    _progetto(tmp_path, "import pdb\n\n\ndef f():\n    x = 1; pdb.set_trace()\n    return pdb\n")
    prop, note, _ = _correggi(tmp_path, "debugger-dimenticato")
    assert prop == [] and any("divide la riga" in n for n in note)


def test_dataclass_con_default_factory(tmp_path):
    _progetto(tmp_path, """
        from dataclasses import InitVar, dataclass
        from typing import ClassVar


        @dataclass
        class Conto:
            ordini: list = []
            prezzi: dict = {}
            livelli: list = [1, 2]
            visti: set = set()
            tutti: ClassVar[list] = []
            iniziale: InitVar[list] = []
    """)
    prop, _, dopo = _correggi(tmp_path, "dataclass-mutabile")
    assert len(prop) == 1 and prop[0].sicura
    assert dopo.startswith("from dataclasses import InitVar, dataclass, field\n")
    for riga in ("ordini: list = field(default_factory=list)", "prezzi: dict = field(default_factory=dict)",
                 "livelli: list = field(default_factory=lambda: [1, 2])", "visti: set = field(default_factory=set)",
                 "tutti: ClassVar[list] = []", "iniziale: InitVar[list] = []"):
        assert riga in dopo


def test_dataclass_con_il_modulo_importato(tmp_path):
    _progetto(tmp_path, "import dataclasses\n\n\n@dataclasses.dataclass\nclass A:\n    x: list = []\n")
    prop, _, dopo = _correggi(tmp_path, "dataclass-mutabile")
    assert prop[0].riga == 6 and "    x: list = dataclasses.field(default_factory=list)\n" in dopo


def test_lock_creato_una_volta(tmp_path):
    _progetto(tmp_path, """
        import threading


        def scrivi():
            with threading.Lock():
                pass


        class Registro:
            def aggiungi(self):
                with threading.RLock():
                    pass
    """)
    prop, _, dopo = _correggi(tmp_path, "lock-inutile")
    assert len(prop) == 1 and not prop[0].sicura
    assert dopo.startswith("import threading\n_lock_scrivi = threading.Lock()  # uno solo per tutte le chiamate")
    assert "_lock_aggiungi = threading.RLock()" in dopo
    assert "    with _lock_scrivi:\n" in dopo and "        with _lock_aggiungi:\n" in dopo


def test_confronto_con_nan(tmp_path):
    _progetto(tmp_path, """
        import math

        import numpy as np


        def f(x):
            if x == np.nan:
                return 1
            if x != math.nan:
                return 2
            return x == float("nan")
    """)
    prop, _, dopo = _correggi(tmp_path, "confronto-nan")
    assert len(prop) == 3 and not any(c.sicura for c in prop)
    assert "    if np.isnan(x):\n" in dopo and "    if not math.isnan(x):\n" in dopo
    assert "    return math.isnan(x)\n" in dopo


# ------------------------------------------------------------------ 6. SQL parametrizzato
def test_sql_sqlite_con_segnaposto(tmp_path):
    _progetto(tmp_path, """
        import sqlite3


        def cerca(conn, nome, eta, tabella):
            conn.execute("SELECT * FROM utenti WHERE nome = '" + nome + "'")
            conn.execute(f"SELECT * FROM utenti WHERE nome = '{nome}' AND eta = '{eta}'")
            conn.execute(f"SELECT * FROM {tabella}")
            conn.execute("SELECT * FROM utenti WHERE nome = '%s'" % nome)
    """)
    prop, note, dopo = _correggi(tmp_path, "sql-concatenato")
    assert sorted(c.riga for c in prop) == [5, 6, 8] and not any(c.sicura for c in prop)
    assert 'conn.execute("SELECT * FROM utenti WHERE nome = ?", (nome,))' in dopo
    assert 'conn.execute("SELECT * FROM utenti WHERE nome = ? AND eta = ?", (nome, eta))' in dopo
    assert 'conn.execute(f"SELECT * FROM {tabella}")' in dopo  # nome di tabella: non si tocca
    assert any("a.py:7: sql-concatenato" in n for n in note)


def test_sql_psycopg_e_sqlalchemy(tmp_path):
    _progetto(tmp_path, "import psycopg2\n\n\ndef f(cur, n):\n    cur.execute(f\"DELETE FROM t WHERE n = '{n}'\")\n")
    _, _, dopo = _correggi(tmp_path, "sql-concatenato")
    assert "cur.execute(\"DELETE FROM t WHERE n = %s\", (n,))" in dopo
    _progetto(tmp_path, "from sqlalchemy import text\n\n\ndef f(s, nome):\n"
                        "    s.execute(text(f\"SELECT * FROM u WHERE nome = '{nome}'\"))\n", nome="b.py")
    _, _, dopo = _correggi(tmp_path, "sql-concatenato", nome="b.py")
    assert 's.execute(text("SELECT * FROM u WHERE nome = :nome"), {"nome": nome})' in dopo


def test_sql_nota_saltata_sulle_righe_decise(tmp_path):
    _progetto(tmp_path, "import sqlite3\n\n\ndef f(cx, t):\n"
                        "    cx.execute(f\"SELECT * FROM {t}\")  # nosec B608 nome di tabella da un elenco fisso\n"
                        "    cx.execute(f\"DELETE FROM {t}\")\n")
    prop, note, _ = _correggi(tmp_path, "sql-concatenato")
    assert prop == [] and [n.split(": ")[0] for n in note] == ["a.py:6"]


def test_sql_senza_driver_riconosciuto(tmp_path):
    _progetto(tmp_path, "def f(cur, n):\n    cur.execute(f\"SELECT * FROM t WHERE n = '{n}'\")\n")
    prop, note, _ = _correggi(tmp_path, "sql-concatenato")
    assert prop == [] and any("driver del database non riconosciuto" in n for n in note)


# ------------------------------------------------------------------ 7. NaN dai dati esterni
def test_numero_nan_float_e_pydantic_2(tmp_path):
    _progetto(tmp_path, """
        from pydantic import BaseModel, Field


        class Ordine(BaseModel):
            prezzo: float
            quantita: float = 1.0
            stop: float = Field(0.0, ge=0)
            nota: str = ""


        def leggi(v):
            x = float(v)
            return x
    """, risultati=[("logic", "numero-nan", r) for r in (5, 6, 7, 8, 12)])
    prop, note, _ = _correggi(tmp_path, "numero-nan")
    assert not any(c.sicura for c in prop)
    dopo = {c.riga: c.dopo for c in prop if c.riga}
    assert dopo[5] == "    prezzo: float = Field(allow_inf_nan=False)"
    assert dopo[6] == "    quantita: float = Field(1.0, allow_inf_nan=False)"
    assert dopo[7] == "    stop: float = Field(0.0, ge=0, allow_inf_nan=False)"
    intero = next(c for c in prop if c.riga == 0)  # float() con import math in cima: una correzione sola
    assert intero.dopo.startswith("from pydantic import BaseModel, Field\nimport math\n") and "    if not math.isfinite(x):\n" in intero.dopo
    assert 'raise ValueError(f"numero non valido: {x!r}")' in intero.dopo
    assert any("a.py:8: numero-nan: campo di tipo str" in n for n in note)


def test_numero_nan_pydantic_1(tmp_path):
    _progetto(tmp_path, "from pydantic import BaseModel\n\n\nclass M(BaseModel):\n    qty: float\n",
              risultati=[("logic", "numero-nan", 5)], file={"requirements.txt": "pydantic==1.10.13\n"})
    _, _, dopo = _correggi(tmp_path, "numero-nan")
    assert dopo == "from pydantic import BaseModel, confloat\n\n\nclass M(BaseModel):\n    qty: confloat(allow_inf_nan=False)\n"


# ------------------------------------------------------------------ uso: applicare e scegliere
def test_tutte_applica_solo_le_sicure_le_altre_per_id(tmp_path):
    _progetto(tmp_path, "import tarfile\n\n\ndef f(p):\n    breakpoint()\n    with tarfile.open(p) as t:\n"
                        "        t.extractall('d')\n")
    regole = "debugger-dimenticato,tar-senza-filtro"
    ctx = carica(tmp_path)
    res = esegui(ctx, "correzioni.applica", {"correzioni": "tutte", "regole": regole})
    assert "applicate 1 correzioni" in res["text"] and "da_scegliere=1" in res["text"]
    assert [c["regola"] for c in res["data"]["da_scegliere"]] == ["tar-senza-filtro"]
    commit(ctx)
    testo = (tmp_path / "a.py").read_text(encoding="utf-8")
    assert "breakpoint" not in testo and "t.extractall('d')\n" in testo
    tar = esegui(carica(tmp_path), "correzioni.list", {"regole": "tar-senza-filtro"})["data"][0]
    assert not correzioni.proponi(tmp_path, regole={"tar-senza-filtro"})[0][0].sicura
    ctx = carica(tmp_path)
    esegui(ctx, "correzioni.applica", {"correzioni": tar["id"], "regole": "tar-senza-filtro"})
    commit(ctx)
    assert "t.extractall('d', filter=\"data\")" in (tmp_path / "a.py").read_text(encoding="utf-8")


def test_un_caso_imprevisto_non_ferma_le_altre(tmp_path, monkeypatch):
    _progetto(tmp_path, "import tarfile\nimport pdb\npdb.set_trace()\ntarfile.open('a').extractall('d')\n")

    def rotta(f):
        raise IndexError("prova")
    monkeypatch.setattr(correzioni_sicurezza, "_tar", rotta)
    prop, note, _ = _correggi(tmp_path, "tar-senza-filtro", "debugger-dimenticato")
    assert [c.regola for c in prop] == ["debugger-dimenticato"]
    assert any("tar-senza-filtro: caso non previsto (IndexError)" in n for n in note)


def test_file_senza_parole_chiave_non_si_legge(tmp_path, monkeypatch):
    def vietato(*a, **k):
        raise AssertionError("ast.parse non serviva")
    monkeypatch.setattr(correzioni_sicurezza, "_File", vietato)
    tutte = set(correzioni_sicurezza.REGOLE)
    assert correzioni_sicurezza.python(tmp_path, "a.py", "x = 1\n", correzioni.Correzione, [], lambda r: r in tutte,
                                       []) == []
    # un file che non si legge non rompe niente
    monkeypatch.undo()
    assert correzioni_sicurezza.python(tmp_path, "a.py", "def f(:\n    breakpoint()\n", correzioni.Correzione, [],
                                       lambda r: True, []) == []


def test_due_correzioni_con_lo_stesso_import_diventano_una(tmp_path):
    _progetto(tmp_path, """
        from pydantic import BaseModel


        class Ordine(BaseModel):
            prezzo: float
            quantita: float = 1.0


        def leggi(v, w):
            x = float(v)
            y = float(w)
            return x + y
    """, risultati=[("logic", "numero-nan", r) for r in (5, 6, 10, 11)])
    prop, _, dopo = _correggi(tmp_path, "numero-nan")
    assert len(prop) == 1 and prop[0].riga == 0
    assert dopo.startswith("from pydantic import BaseModel, Field\nimport math\n")
    assert dopo.count("import math") == 1 and dopo.count("Field\n") == 1
    assert "    prezzo: float = Field(allow_inf_nan=False)\n    quantita: float = Field(1.0, allow_inf_nan=False)\n" in dopo
    assert dopo.count("if not math.isfinite(") == 2


def test_unisci_import_attaccato_a_un_cambio():
    base = "import os\nx = os.sep == a\n\n\ndef f():\n    return b == c\n"
    a = "import os\nimport hmac\nx = hmac.compare_digest(os.sep, a)\n\n\ndef f():\n    return b == c\n"
    b = "import os\nimport hmac\nx = os.sep == a\n\n\ndef f():\n    return hmac.compare_digest(b, c)\n"
    assert correzioni_sicurezza._unisci(base, a, b) == (
        "import os\nimport hmac\nx = hmac.compare_digest(os.sep, a)\n\n\ndef f():\n    return hmac.compare_digest(b, c)\n")
    assert correzioni_sicurezza._unisci(base, a, base.replace("os.sep == a", "a == os.sep")) is None


def test_javascript_righe_gia_decise(tmp_path):
    _progetto(tmp_path, """
        const crypto = require("crypto");
        const a = (x, y) => x === y; // eslint-disable-line
        // eslint-disable-next-line security/detect-possible-timing-attacks
        const b = (x, y) => x === y;
        const c = (x, y) => x === y; // eslint-disable-line no-console
        const d = (x, y) => x === y; // tcv: ignore[confronto-non-costante]
    """, nome="a.js", risultati=[("eslint", "confronto-non-costante", r) for r in (2, 4, 5, 6)])
    prop, _, _ = _correggi(tmp_path, "confronto-non-costante", nome="a.js")
    assert [c.riga for c in prop] == [5]
