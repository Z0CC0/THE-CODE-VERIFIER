"""Pulizia della 1.1.6, punto 88: le funzioni piu' complesse fuori da flow_js, fissate prima di dividerle.

Ogni collaudo fa girare una funzione su molti casi costruiti (anche quelli che i collaudi di prima non toccavano:
JSON rotto, rete che manca, adattatore che si rompe...) e confronta l'impronta di cio' che esce con quella presa sul
codice di prima della divisione. Se una sola impronta cambia, il comportamento e' cambiato.

Per rifare le impronte (solo sul codice vecchio): python tests/test_pulizia116_divise.py
"""

import hashlib
import io
import itertools
import json
import random
import textwrap
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace

from tcv import aggiornamenti, download, precisione, setup
from tcv.config import Config
from tcv.context import build_context
from tcv.filters import explain_python_patterns
from tcv.models import Category, Finding, Severity, Status, ToolState
from tcv.tools import guida
from tcv.tools.ascolto import Ascolti
from tcv.tools.base import Tool, ToolFailure
from tcv.tools.languages import parse_spotbugs


def _impronta(cose) -> str:
    return hashlib.sha1(json.dumps(cose, ensure_ascii=False, sort_keys=True, default=str).encode()).hexdigest()[:16]


# ------------------------------------------------------------------ guida._commands_json
class _Terminale:
    """Risponde a «commands --json» con un testo dato."""

    def __init__(self, uscita: str):
        self.uscita, self.nome = uscita, "prova"
        self.lanciatore = Path("prova.cmd")

    def __call__(self, *argomenti, dati=True):
        return 0, self.uscita, ""


def _comandi_a_caso(rnd: random.Random, versione: int | None) -> list[dict]:
    v = guida.TESTI[versione or 8]
    aree = ["impostazioni", "settings", "calcoli", "lavori", "note", "righe", "x"]
    azioni = ["leggi", "elenco", "read", "list", "esegui", "Male", v["read"], v["list"]]
    tipi = ["string", "integer", "lavoro", "calcolo", "nota", "riga", "altro", None]
    lista = []
    for _ in range(rnd.randint(1, 7)):
        area = rnd.choice(aree)
        x: dict = {"id": f"{area}.{rnd.choice(azioni)}"}
        for chiave in sorted(v["chiavi"] - {"id"}):
            if rnd.random() > 0.1:
                x[chiave] = None
        if rnd.random() > 0.2:
            parametri = {}
            for n in rnd.sample(["a", "b", "c"], rnd.randint(0, 3)):
                parametri[n] = rnd.choice([{v["required"]: rnd.random() > 0.4, v["type"]: rnd.choice(tipi)}, "testo"])
            x[v["params"]] = parametri
            esempio = {n: 1 for n in parametri if rnd.random() > 0.3}
            x[v["example"]] = esempio if rnd.random() > 0.1 else "no"
        x[v["irreversible"]] = rnd.random() > 0.7
        lista.append(x)
    return lista


def _casi_commands_json() -> list[tuple[str, list[str], int | None]]:
    rnd = random.Random(1160)
    casi: list[tuple[str, list[str], int | None]] = [
        ("non e' JSON", ["a.b  x"], 8), ("[]", ["a.b  x"], 7), ('{"id": "a.b"}', [], None), ("", [], 8)]
    for i in range(500):
        versione = [7, 8, None][i % 3]
        lista = _comandi_a_caso(rnd, versione)
        testo = json.dumps(lista, indent=2 if rnd.random() < 0.1 else None)
        irr = guida.TESTI[versione or 8]["irreversible"]
        righe = [("!" if x.get(irr) and rnd.random() > 0.1 else "") + f"{x['id']}  sommario" for x in lista]
        casi.append((testo, righe, versione))
    return casi


def _esiti_commands_json() -> list:
    esiti = []
    for testo, righe, versione in _casi_commands_json():
        t = _Terminale(testo)
        k = guida.Controlli(t)
        lista = guida._commands_json(t, k, righe, versione)
        esiti.append([None if lista is None else len(lista), k.fatti,
                      [(p.rule_id, p.message, p.severity.value, p.path) for p in k.problemi]])
    return esiti


# ------------------------------------------------------------------ Ascolti._avvii_python
_SORGENTI_ASCOLTO = {
    "lista.py": "import subprocess\nsubprocess.run(['uvicorn', 'app:app', '--host', '0.0.0.0'])\n"
                "subprocess.run(('gunicorn', '-b', '127.0.0.1:8000', 'web:app', 5))\n",
    "testo.py": "import os\nos.system('uvicorn app:app --port 80')\nos.system('hypercorn web:app --bind 0.0.0.0:1')\n",
    "app.py": "from fastapi import FastAPI\napp = FastAPI()\n",
    "web.py": "from flask import Flask\napp = Flask(__name__)\n",
    "posizione.py": "import uvicorn\nfrom app import app\nuvicorn.Config(app, '0.0.0.0')\nuvicorn.Config(app)\n"
                    "uvicorn.Config(app, '127.0.0.1', 80)\nuvicorn.config.Config('app:app', host=h)\n",
    "cameriera.py": "import waitress\nfrom web import app\nwaitress.serve(app)\nwaitress.serve(app, listen='*:8080')\n"
                    "waitress.serve(app, host='127.0.0.1')\nwaitress.serve(app, listen=indirizzo)\n",
    "unix.py": "import uvicorn\nuvicorn.run('app:app', uds='/tmp/x.sock')\nuvicorn.run(app='app:app')\n"
               "uvicorn.run('app:app', host='0.0.0.0', uds=None)\n",
    "aio.py": "from aiohttp import web\nimport hypercorn.asyncio\nweb.run_app(fa())\nhypercorn.asyncio.serve(app, c)\n",
    "rotto.py": "import uvicorn\nuvicorn.run(app, host='0.0.0.0'\n",
    "flask_run.py": "from flask import Flask\nfrom flask_socketio import SocketIO\napp = Flask(__name__)\n"
                    "sio = SocketIO(app)\napp.run()\napp.run('0.0.0.0')\napp.run(host=ospite)\nsio.run(app)\n"
                    "sio.run(app, host='0.0.0.0')\nsio.run(app='flask_run:app')\naltro.run()\n",
    "importata.py": "from flask_run import app\napp.run(host='127.0.0.1')\n",
    "nulla.py": "x = ['a', 1, 'b c']\ny = 'senza spazi'\n",
}


def _esiti_ascolto() -> list:
    ascolti = Ascolti(Path("."), [], dict(_SORGENTI_ASCOLTO))
    avvii = [[a.file, a.riga, a.bersagli, a.host, a.locale] for a in ascolti.avvii]
    info = {rel: None if i is None else [sorted(i.definiti), sorted(i.da_dove.items()), sorted(i.chiamati.items()),
                                         sorted(i.importati)] for rel, i in sorted(ascolti._info.items())}
    return [avvii, info]


# ------------------------------------------------------------------ setup._aggiorna e setup.comando
def _voce(p: str) -> SimpleNamespace:
    return SimpleNamespace(pacchetto=p, installata="1.0", ultima="2.0", comando=f"tcv setup --aggiorna --only {p}")


def _finti_aggiorna(monkeypatch, caso: dict, chiamate: list) -> None:
    def registra_impronte(only, scrivi):
        chiamate.append(["registra_impronte", only, scrivi])
        return dict(caso["impronte"])

    def nuovi_github():
        if caso["nuovi"] == "rete":
            raise OSError("rete assente")
        return dict(caso["nuovi"])

    def install(tool):
        chiamate.append(["install", tool])
        if tool in caso["rompe"]:
            raise download.DownloadError(f"{tool} rotto")
        return {"versione": "v9"}

    def esegui(passi, assume_yes=False, dry_run=False):
        chiamate.append(["execute", [list(p) for p in passi], assume_yes, dry_run])
        return {p[1]: ("errore: npm" if p[1] in caso["rompe"] else "aggiornato") for p in passi}

    def chiedi(domanda):
        chiamate.append(["ask", domanda])
        return caso["si"]

    monkeypatch.setattr(download, "registra_impronte", registra_impronte)
    monkeypatch.setattr(download, "verifica_integrita", lambda: dict(caso["integrita"]))
    monkeypatch.setattr(download, "aggiornamenti", nuovi_github)
    monkeypatch.setattr(download, "install", install)
    monkeypatch.setattr(aggiornamenti, "da_aggiornare", lambda rete, solo: [rete, solo])
    monkeypatch.setattr(aggiornamenti, "per_strumento",
                        lambda voci: {t: [_voce(t)] for t in caso["pacchetti"] if not voci[1] or t in voci[1]})
    monkeypatch.setattr(setup, "passo_aggiornamento", lambda t: None if t.startswith("z") else ("passo", t))
    monkeypatch.setattr(setup, "execute", esegui)
    monkeypatch.setattr(setup, "_ask", chiedi)


def _casi_aggiorna():
    impronte = [{}, {"a": "uguale alla release"},
                {"a": "uguale alla release", "b": "diverso dalla release", "c": "dal file installato", "d": "boh"}]
    integrita = [{}, {"e": "alterato", "f": "ok", "a": "alterato"}]
    nuovi = [{}, {"g": ("1.0", "1.1"), "e": ("2", "3")}, "rete"]
    pacchetti = [[], ["p", "zq"], ["p"]]
    for imp, integ, nuo, pac, only, dry, yes, si, rompe in itertools.product(
            impronte, integrita, nuovi, pacchetti, [None, ["a", "e", "p"]], [False, True], [False, True],
            [False, True], [(), ("g", "p")]):
        if yes and si:
            continue  # con --yes non si chiede
        yield {"impronte": imp, "integrita": integ, "nuovi": nuo, "pacchetti": pac, "only": only, "dry": dry,
               "yes": yes, "si": si, "rompe": rompe}


def _esiti_aggiorna(monkeypatch) -> list:
    esiti = []
    for caso in _casi_aggiorna():
        chiamate: list = []
        _finti_aggiorna(monkeypatch, caso, chiamate)
        uscita, errori = io.StringIO(), io.StringIO()
        with redirect_stdout(uscita), redirect_stderr(errori):
            codice = setup._aggiorna(SimpleNamespace(dry_run=caso["dry"], yes=caso["yes"]), caso["only"])
        esiti.append([codice, uscita.getvalue(), errori.getvalue(), chiamate])
    return esiti


def _finti_comando(monkeypatch, caso: dict, chiamate: list) -> None:
    def quali(args, only):
        if caso["quali"] == "errore":
            raise ValueError("tcv setup: x non e' una cartella")
        return caso["quali"]

    def esegui(passi, assume_yes=False, dry_run=False):
        chiamate.append(["execute", [p.tool for p in passi], assume_yes, dry_run])
        return {p.tool: caso["esiti"].get(p.tool, "installato") for p in passi}

    def chiedi(domanda):
        chiamate.append(["ask", domanda])
        return caso["si"]

    monkeypatch.setattr(setup, "_quali", quali)
    monkeypatch.setattr(setup, "plan", lambda nomi: chiamate.append(["plan", nomi]) or list(caso["passi"]))
    monkeypatch.setattr(setup, "peso_mb", lambda s: caso["pesi"].get(s.tool))
    monkeypatch.setattr(setup, "current_os", lambda: "windows")
    monkeypatch.setattr(setup, "righe_versioni_nuove", lambda rete: list(caso["versioni"]))
    monkeypatch.setattr(setup, "execute", esegui)
    monkeypatch.setattr(setup, "_ask", chiedi)
    monkeypatch.setattr(setup, "_aggiorna", lambda args, only: chiamate.append(["aggiorna", only]) or 7)


def _casi_comando():
    auto1 = setup.Step("ruff", "pip", "ruff", ["pip", "install", "ruff"])
    auto2 = setup.Step("eslint", "npm", "eslint", ["npm", "i", "eslint"])
    manuale = setup.Step("swift", None, None, None, "installare Xcode")
    passi = [[], [auto1], [auto1, auto2], [manuale], [auto1, manuale]]
    for aggiorna, quali, ps, pesi, versioni, yes, dry, si, esiti in itertools.product(
            [False, True], [(["ruff"], "a C:/p"), (None, ""), ([], "a C:/q"), "errore"], passi,
            [{}, {"ruff": 12.5}, {"ruff": 3.0, "eslint": 40.0}], [[], ["ruff 1 -> 2 (tcv setup --aggiorna)"]],
            [False, True], [False, True], [False, True], [{}, {"ruff": "errore: pip"}, {"ruff": "gia' presente"}]):
        if aggiorna and (quali != "errore" or ps or pesi or versioni or yes or dry or si or esiti):
            continue  # con --aggiorna si passa subito ad _aggiorna: basta un caso
        yield {"aggiorna": aggiorna, "quali": quali, "passi": ps, "pesi": pesi, "versioni": versioni, "yes": yes,
               "dry": dry, "si": si, "esiti": esiti}


def _esiti_comando(monkeypatch) -> list:
    esiti = []
    for caso in _casi_comando():
        chiamate: list = []
        _finti_comando(monkeypatch, caso, chiamate)
        uscita, errori = io.StringIO(), io.StringIO()
        args = SimpleNamespace(aggiorna=caso["aggiorna"], yes=caso["yes"], dry_run=caso["dry"])
        with redirect_stdout(uscita), redirect_stderr(errori):
            codice = setup.comando(args, ["ruff"])
        esiti.append([codice, uscita.getvalue(), errori.getvalue(), chiamate])
    return esiti


# ------------------------------------------------------------------ languages.parse_spotbugs
_SPOTBUGS = """<BugCollection>
  <BugInstance type="SQL_INJECTION" priority="1" category="SECURITY">
    <ShortMessage>SQL corta</ShortMessage><LongMessage>SQL lunga</LongMessage>
    <SourceLine start="12" sourcepath="it/x/Dao.java"/><SourceLine start="99" sourcepath="altro/Y.java"/>
  </BugInstance>
  <BugInstance type="NP_NULL" priority="2" category="CORRECTNESS">
    <Method><SourceLine start="7" sourcepath="Z.java"/></Method>
  </BugInstance>
  <BugInstance type="IS2_INCONSISTENT" priority="3" category="MT_CORRECTNESS">
    <ShortMessage>  solo corta  </ShortMessage>
  </BugInstance>
  <BugInstance type="DM_DEFAULT" priority="2" category="I18N">
    <LongMessage>lunga</LongMessage><SourceLine start="0" sourcepath="W.java"/>
  </BugInstance>
  <BugInstance type="MALICIOUS" category="malicious_code"><SourceLine start="x"/></BugInstance>
  <BugInstance><ShortMessage/></BugInstance>
  <BugPattern type="SQL_INJECTION" cweid="89"/><BugPattern type="NP_NULL" cweid="0"/>
  <BugPattern type="DM_DEFAULT" cweid="abc"/>
</BugCollection>"""


def _esiti_spotbugs(tmp_path) -> list:
    (tmp_path / "it" / "x").mkdir(parents=True)
    (tmp_path / "it" / "x" / "Dao.java").write_text("class Dao {}\n", encoding="utf-8")
    ctx = build_context(tmp_path)
    return [[f.rule_id, f.message, f.severity.value, f.category.value, f.path, f.line, f.cwe]
            for f in parse_spotbugs(_SPOTBUGS, ctx)]


# ------------------------------------------------------------------ Tool.execute
class _Finto(Tool):
    name = "finto"
    description = "strumento finto per i collaudi"
    languages = ("python",)

    def __init__(self, caso: dict):
        self.caso = caso
        self.runs_project_code = caso.get("esegue", False)
        self.solo_progetto_intero = caso.get("intero", False)
        self.cacheable = caso.get("cache_ok", True)

    def applicable(self, ctx):
        return self.caso.get("applicabile", (True, ""))

    def relevant(self, ctx):
        return self.caso.get("rilevante", True)

    def availability(self):
        return self.caso.get("disponibile", (ToolState.OK, ""))

    def executable(self):
        return self.caso.get("exe", "finto.exe")

    def version(self, exe):
        return "finto 1.2.3"

    def install_hint(self):
        return "pip install finto"

    def scan(self, exe, ctx, cfg, workdir):
        errore = self.caso.get("errore")
        if errore is not None:
            raise errore
        return [Finding(tool="finto", rule_id="R1", message="m", severity=Severity.LOW, category=Category.BUG,
                        path="a.py", line=1)], "fatto"


class _Cache:
    def __init__(self, colpo):
        self.colpo, self.messi = colpo, []

    def key(self, *parti):
        return json.dumps(parti, default=str, sort_keys=True)

    def get(self, key):
        return self.colpo

    def put(self, key, findings, detail):
        self.messi.append([key, len(findings), detail])


def _casi_execute():
    yield {"spento": True}
    yield {"untrusted": True, "esegue": True}
    yield {"untrusted": True}
    yield {"applicabile": (False, "niente file Python")}
    yield {"applicabile": (False, "niente file Python"), "changed": ["a.py"]}
    yield {"applicabile": (False, "nessun file cambiato"), "changed": ["a.py"]}
    yield {"applicabile": (False, "no changed files"), "changed": ["a.py"]}
    yield {"applicabile": (False, ""), "changed": ["a.py"]}
    yield {"rilevante": False, "changed": ["a.py"]}
    yield {"rilevante": False}
    yield {"intero": True, "changed": ["a.py"]}
    yield {"intero": True, "changed": ["a.py"], "richiesti": ["finto"]}
    yield {"intero": True, "changed": ["a.py"], "gate": ["finto"]}
    yield {"intero": True}
    yield {"disponibile": (ToolState.SKIPPED, "non su questo sistema")}
    yield {"exe": None}
    for errore in (None, ToolFailure("uscito con 2"), ValueError("opzione x"), RuntimeError("baco")):
        for cache in (None, "vuota", "colpo"):
            yield {"errore": errore, "cache": cache}
            yield {"errore": errore, "cache": cache, "cache_ok": False}


def _esiti_execute(tmp_path, monkeypatch) -> list:
    from tcv.tools import base
    monkeypatch.setattr(base, "versione_ricordata", lambda strumento, exe: "finto 1.2.3 (ricordata)")
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    esiti = []
    for caso in _casi_execute():
        ctx = build_context(tmp_path)
        ctx.changed = caso.get("changed")
        cfg = Config()
        cfg.disable = {"finto"} if caso.get("spento") else set()
        cfg.untrusted = caso.get("untrusted", False)
        cfg.richiesti = caso.get("richiesti")
        cfg.gate_require = caso.get("gate", [])
        cache = None if caso.get("cache") is None else _Cache(
            ([], "vecchio") if caso["cache"] == "colpo" else None)
        run = _Finto(caso).execute(ctx, cfg, tmp_path, cache)
        esiti.append([run.name, run.state.value, run.detail, [f.rule_id for f in run.findings], run.version,
                      run.duration_s >= 0, cache.messi if cache else None])
    return esiti


# ------------------------------------------------------------------ precisione.segna_codice_morto
def _f(**kw) -> Finding:
    base = {"tool": "bandit", "rule_id": "B605", "message": "comando", "severity": Severity.HIGH,
            "category": Category.SECURITY, "path": "a.py", "line": 4}
    return Finding(**{**base, **kw})


def _morte(nome: str, riga: int, path: str = "a.py", tipo: str = "function") -> Finding:
    return _f(tool="vulture", rule_id="unused-function", category=Category.QUALITY, severity=Severity.INFO,
              path=path, line=riga, message=f"unused {tipo} '{nome}' (60% confidence)")


def _esiti_codice_morto(tmp_path) -> list:
    (tmp_path / "a.py").write_text(textwrap.dedent("""\
        import os

        def vecchia(x):
            os.system(x)
            return x

        @app.route('/')
        def pagina(x):
            os.system(x)

        def chiamata(x):
            os.system(x)

        class Morta:
            def metodo(self):
                os.system('x')

        async def asincrona():
            os.system('y')

        def due_volte(): pass
        due_volte
        """), encoding="utf-8")
    (tmp_path / "b.py").write_text("from a import chiamata\n", encoding="utf-8")
    (tmp_path / "rotto.py").write_text("def x(:\n", encoding="utf-8")
    (tmp_path / "cartella.py").mkdir()  # non si legge: testo vuoto
    ctx = build_context(tmp_path)
    ctx.files = [*ctx.files, "cartella.py", "manca.py"]
    morte = [_morte("vecchia", 3), _morte("pagina", 8), _morte("chiamata", 11), _morte("Morta", 14, tipo="class"),
             _morte("metodo", 15, tipo="method"), _morte("asincrona", 18), _morte("due_volte", 21),
             _morte("x", 1, "rotto.py"), _morte("y", 1, "cartella.py"), _morte("z", 1, "manca.py"),
             _morte("riga_sbagliata", 2), _f(tool="vulture", message="unused variable 'k'", line=3),
             _f(tool="vulture", message="unused function 'q'", line=None), _morte("vecchia", 3, path=None)]
    difetti = [_f(line=n) for n in (4, 5, 6, 9, 12, 16, 19, 21, 30)]
    difetti += [_f(line=4, category=c) for c in (Category.SECRET, Category.DEPENDENCY, Category.SUPPLY_CHAIN,
                                                    Category.BUG)]
    difetti += [_f(line=4, status=Status.SUPPRESSED), _f(line=4, path=None), _f(line=None), _f(tool="vulture")]
    tutti = morte + difetti
    precisione.segna_codice_morto(tutti, ctx)
    senza = [_f(line=4)]
    precisione.segna_codice_morto(senza, ctx)  # nessuna funzione morta: niente da fare
    return [[f.tool, f.line, f.codice_morto, f.notes] for f in tutti + senza]


# ------------------------------------------------------------------ filters.explain_python_patterns
def _esiti_spiega(tmp_path) -> list:
    (tmp_path / "tipi.py").write_text(
        "from __future__ import annotations\ndef f(x: Serie) -> Serie:\n    return x\ny: Altro = 1\n", encoding="utf-8")
    (tmp_path / "virgolette.py").write_text("def g(x: 'Riga') -> 'Riga':\n    return Riga\n", encoding="utf-8")
    (tmp_path / "pydantic_.py").write_text("from pydantic import BaseModel\nclass M(BaseModel):\n    x: 'Z'\n",
                                           encoding="utf-8")
    (tmp_path / "sql.py").write_text("T = ('a', 'b')\nfor t in T:\n    cur.execute(f'select * from {t}')\n"
                                     "cur.execute('select ' + q)\n", encoding="utf-8")
    (tmp_path / "imp.py").write_text("import importlib\nimportlib.import_module(f'{__name__}.x')\n"
                                     "importlib.import_module(nome)\n", encoding="utf-8")
    (tmp_path / "cli.py").write_text("import sys\nopen(sys.argv[1])\nopen(sys.argv[2])\n", encoding="utf-8")
    (tmp_path / "srv.py").write_text("from flask import request\nopen(request.args['f'])\n", encoding="utf-8")
    (tmp_path / "x.js").write_text("x\n", encoding="utf-8")
    ctx = build_context(tmp_path)
    casi = []
    for sev in (Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO):
        casi += [
            _f(tool="ruff", rule_id="F821", message="Undefined name `Serie`", path="tipi.py", line=2, severity=sev),
            _f(tool="ruff", rule_id="F821", message="Undefined name `Altro`", path="tipi.py", line=4, severity=sev),
            _f(tool="mypy", rule_id="name-defined", message='Name "Riga" is not defined', path="virgolette.py",
               line=1, severity=sev),
            _f(tool="mypy", rule_id="name-defined", message='Name "Riga" is not defined', path="virgolette.py",
               line=2, severity=sev),
            _f(tool="pyright", rule_id="reportUndefinedVariable", message='"Z" is not defined', path="pydantic_.py",
               line=3, severity=sev),
            _f(tool="ruff", rule_id="F821", message="nome senza virgolette", path="tipi.py", line=2, severity=sev),
            _f(tool="ruff", rule_id="F821", message="Undefined name `Serie`", path="tipi.py", line=None,
               severity=sev),
            _f(rule_id="B608", path="sql.py", line=3, severity=sev),
            _f(rule_id="B608", path="sql.py", line=4, severity=sev),
            _f(tool="opengrep", rule_id="python.lang.security.formatted-sql-query", path="sql.py", line=3,
               severity=sev),
            _f(rule_id="B314", path="sql.py", line=1, severity=sev),
            _f(tool="opengrep", rule_id="python.use-defused-xml-parse", path="sql.py", line=1, severity=sev),
            _f(tool="opengrep", rule_id="python.non-literal-import", path="imp.py", line=2, severity=sev),
            _f(tool="opengrep", rule_id="python.non-literal-import", path="imp.py", line=3, severity=sev),
            _f(tool="opengrep", rule_id="python.non-literal-import", path="imp.py", line=99, severity=sev),
            _f(tool="tcv", rule_id="tcv-python-external-to-path", path="cli.py", line=2, severity=sev),
            _f(tool="tcv", rule_id="tcv-python-external-to-path", path="cli.py", line=3, severity=sev,
               trace=[["cli.py", 2, "sys.argv[2]"]]),
            _f(tool="tcv", rule_id="external-to-path", path="cli.py", line=3, severity=sev,
               trace=[["cli.py", 2, "lettura(dati)"]]),
            _f(tool="tcv", rule_id="external-to-path", path="cli.py", line=3, severity=sev, trace=[["corto"]]),
            _f(tool="tcv", rule_id="external-to-path", path="srv.py", line=2, severity=sev),
            _f(rule_id="B608", path="x.js", line=1, severity=sev),
            _f(rule_id="B608", path=None, line=1, severity=sev),
            _f(rule_id="B608", path="sql.py", line=3, severity=sev, status=Status.SUPPRESSED),
            _f(rule_id="B999", path="sql.py", line=3, severity=sev),
        ]
    explain_python_patterns(casi, ctx)
    return [[f.rule_id, f.path, f.line, f.severity.value, f.original_severity and f.original_severity.value,
             f.notes] for f in casi]


# ------------------------------------------------------------------ precisione.calcola_fiducia
def _esiti_fiducia() -> list:
    from tcv.lingua import tr
    rnd = random.Random(1161)
    casi = []
    for _ in range(3000):
        f = _f(rule_id=rnd.choice(["B404", "python.x.B603", "generic-api-key", "B605", "x.y.detect-object-injection"]),
               category=rnd.choice([Category.SECURITY, Category.DEPENDENCY, Category.BUG]),
               package=rnd.choice([None, "requests"]), confidence=rnd.choice([None, "HIGH", "low", "medium", ""]),
               also_reported_by=rnd.sample(["opengrep", "ruff", "bandit"], rnd.randint(0, 3)),
               trace=rnd.choice([[], [["a.py", 1, "x"]]]),
               status=rnd.choice([Status.ACTIVE] * 5 + [Status.SUPPRESSED]),
               severity=rnd.choice([Severity.HIGH, Severity.LOW]),
               original_severity=rnd.choice([None, Severity.CRITICAL, Severity.LOW]),
               notes=rnd.choice([[], ["Probabile falso positivo: x"], [tr("Probabile falso positivo") + " y"],
                                 ["altro"]]))
        f.review = rnd.choice([None, {}, {"verdict": "confirmed"}, {"verdict": "uncertain"}, {"verdict": "x"}])
        casi.append(f)
    precisione.calcola_fiducia(casi)
    return [[f.fiducia, f.notes] for f in casi]


# ------------------------------------------------------------------ redos._caratteri
_REGEX = [r"a+", r"[^a]+", r".*", r"\w+", r"\W*", r"\d{2,}", r"\D+", r"\s+\S+", r"[a-z0-9_]+", r"[^\w\s]+",
          r"(?:ab)+", r"(a)+", r"(?:a|b)+", r"[\d.]+", r"[^\d-]+", r"(?:x)*?", r"\b\w+\b", r"^a$", r"[\s\S]+",
          r"(?:(?:a))+", r"a{0,1000}", r"[A-Fa-f]+", r"[^\n]+", r"(ab|cd)*", r"\\.", r"[à-é]+", r"\t+"]


def _esiti_caratteri() -> list:
    from re import _parser as sre_parse

    from tcv.tools import redos
    esiti = []

    def visita(voci):
        for op, av in voci:
            r = redos._caratteri(op, av)
            esiti.append([str(op), None if r is None else "".join(sorted(r))])
            if op is sre_parse.SUBPATTERN:
                visita(av[3])
            elif op in redos._RIPETIZIONI:
                visita(av[2])
            elif op is sre_parse.BRANCH:
                for ramo in av[1]:
                    visita(ramo)
    for regex in _REGEX:
        visita(sre_parse.parse(regex))
    for categoria in (*redos._CATEGORIE, sre_parse.CATEGORY_LINEBREAK):  # una categoria fuori da [...]
        visita([(sre_parse.CATEGORY, categoria)])
    return esiti


# ------------------------------------------------------------------ filters._nome_solo_in_annotazioni
_TESTI_ANNOTAZIONI = [
    ("from __future__ import annotations\ndef f(x: Serie, *a: Serie, k: int = Serie, **kw: Serie) -> Serie:\n"
     "    return Serie\ny: Serie = Serie\nz: 'Serie'\n"),
    ("def g(x: 'Serie') -> 'list[Serie]':\n    return x\nw: 'Serie' = 1\nv: 'Serie(' = 2\nu: Serie = 3\n"
     "def h(a: 'Serie', b=Serie): pass\n"),
    "class C:\n    def m(self, /, p: 'Serie', *, q: 'int') -> None: ...\n    x: \"Serie | None\"\n",
    "from __future__ import division\nx: Serie = 1\n",
    "def rotto(:\n",
    "lambda_: 'Serie' = lambda s: s\nasync def a(x: 'Serie'):\n    await x\n",
]


def _esiti_annotazioni() -> list:
    from tcv.filters import _nome_solo_in_annotazioni
    esiti = []
    for testo in _TESTI_ANNOTAZIONI:
        for riga in range(1, testo.count("\n") + 2):
            for nome in ("Serie", "int", "list", "x"):
                esiti.append([riga, nome, _nome_solo_in_annotazioni(testo, riga, nome)])
    return esiti


# ------------------------------------------------------------------ plugin.dichiarazione
def _esiti_dichiarazione() -> list:
    from tcv import plugin
    buona = {"nome": "todo-check", "comando": ["{python}", "{plugin}/c.py", "{cartella}"], "descrizione": "d"}
    cambi: list = [{}, {"nome": "Todo"}, {"nome": ""}, {"nome": 3}, {"altra": 1, "zeta": 2}, {"comando": []},
                   {"comando": "x"}, {"comando": [1]}, {"formato": "JSON"}, {"formato": "xml"}, {"uscita": "FILE"},
                   {"uscita": "file", "comando": ["p", "{uscita}"]}, {"uscita": "rete"}, {"categoria": "secret"},
                   {"categoria": "Bug"}, {"gravita": "low"}, {"gravita": "grave"}, {"timeout": True},
                   {"timeout": 0}, {"timeout": 86400}, {"timeout": 86401}, {"timeout": "5"}, {"codici_ok": []},
                   {"codici_ok": [0, True]}, {"codici_ok": "0"}, {"codici_ok": [0, 2, 3]},
                   {"esegue_codice_del_progetto": 1}, {"esegue_codice_del_progetto": True}, {"cache": "si"},
                   {"cache": True}, {"quando": ["*.py"]}, {"quando": "x"}, {"installa": "pip install x"},
                   {"descrizione": 5}, {"comando": ["p", "{cartella}"]}]
    esiti = []
    for cambio in cambi:
        for del_progetto in (False, True):
            dati = {**buona, **cambio}
            try:
                d = plugin.dichiarazione(dati, "plugin.toml", Path("c"), del_progetto)
                esiti.append(["ok", {k: str(v) for k, v in sorted(vars(d).items())}])
            except ValueError as exc:
                esiti.append(["errore", str(exc)])
    esiti.append(["non tabella", _errore(lambda: plugin.dichiarazione([], "x.toml"))])
    return esiti


def _errore(fa) -> str:
    try:
        return str(fa())
    except ValueError as exc:
        return str(exc)


def _nuova(cartelle) -> Path:
    c = next(cartelle)
    c.mkdir()
    return c


# ------------------------------------------------------------------ le impronte
IMPRONTE = {
    "commands_json": "bfb5c8d0b3348e8a",
    "ascolto": "aa3f906c552d45b1",
    "aggiorna": "b755e27439b32b0d",
    "comando": "7e2ccd4cd3a41023",
    "spotbugs": "496d985911d2b9ce",
    "execute": "b1c5b358d0f0a910",
    "codice_morto": "41798b2488d83a50",
    "spiega": "d594ed7e2a0fa1b9",
    "fiducia": "bcfaf4ece401757e",
    "caratteri": "84ef59fa2103cb3c",
    "annotazioni": "50fdf2089abefa30",
    "dichiarazione": "0f969b0913fe2f1e",
}


def test_guida_commands_json_come_prima():
    assert _impronta(_esiti_commands_json()) == IMPRONTE["commands_json"]


def test_ascolto_avvii_python_come_prima():
    assert _impronta(_esiti_ascolto()) == IMPRONTE["ascolto"]


def test_setup_aggiorna_come_prima(monkeypatch):
    assert _impronta(_esiti_aggiorna(monkeypatch)) == IMPRONTE["aggiorna"]


def test_setup_comando_come_prima(monkeypatch):
    assert _impronta(_esiti_comando(monkeypatch)) == IMPRONTE["comando"]


def test_parse_spotbugs_come_prima(tmp_path):
    assert _impronta(_esiti_spotbugs(tmp_path)) == IMPRONTE["spotbugs"]


def test_tool_execute_come_prima(tmp_path, monkeypatch):
    assert _impronta(_esiti_execute(tmp_path, monkeypatch)) == IMPRONTE["execute"]


def test_segna_codice_morto_come_prima(tmp_path):
    assert _impronta(_esiti_codice_morto(tmp_path)) == IMPRONTE["codice_morto"]


def test_explain_python_patterns_come_prima(tmp_path):
    assert _impronta(_esiti_spiega(tmp_path)) == IMPRONTE["spiega"]


def test_calcola_fiducia_come_prima():
    assert _impronta(_esiti_fiducia()) == IMPRONTE["fiducia"]


def test_redos_caratteri_come_prima():
    assert _impronta(_esiti_caratteri()) == IMPRONTE["caratteri"]


def test_nome_solo_in_annotazioni_come_prima():
    assert _impronta(_esiti_annotazioni()) == IMPRONTE["annotazioni"]


def test_plugin_dichiarazione_come_prima():
    assert _impronta(_esiti_dichiarazione()) == IMPRONTE["dichiarazione"]


if __name__ == "__main__":  # stampa le impronte di adesso (da copiare in IMPRONTE solo sul codice vecchio)
    import tempfile

    import pytest
    with tempfile.TemporaryDirectory() as d, pytest.MonkeyPatch.context() as mp:
        cartelle = iter(Path(d, str(i)) for i in range(10))
        for nome, fa in (("commands_json", _esiti_commands_json), ("ascolto", _esiti_ascolto),
                         ("aggiorna", lambda: _esiti_aggiorna(mp)), ("comando", lambda: _esiti_comando(mp)),
                         ("spotbugs", lambda: _esiti_spotbugs(_nuova(cartelle))),
                         ("execute", lambda: _esiti_execute(_nuova(cartelle), mp)),
                         ("codice_morto", lambda: _esiti_codice_morto(_nuova(cartelle))),
                         ("spiega", lambda: _esiti_spiega(_nuova(cartelle))), ("fiducia", _esiti_fiducia),
                         ("caratteri", _esiti_caratteri), ("annotazioni", _esiti_annotazioni),
                         ("dichiarazione", _esiti_dichiarazione)):
            print(f'    "{nome}": "{_impronta(fa())}",')
