"""1.1.4, meno falsi allarmi: gravita', conteggi del riassunto e strumenti Python (punti 41-63 della lista).

La misura non si perde: un risultato vero cambia gravita' o categoria, sparisce solo quando e' falso. Ogni collaudo
costruisce il suo caso in tmp_path (o in memoria) e fallisce senza la correzione del suo punto.
"""

import json
import textwrap
from pathlib import Path

import pytest

from tcv import sintesi
from tcv.comandi import carica, esegui
from tcv.config import Config
from tcv.context import build_context
from tcv.filters import triage
from tcv.models import Category, Finding, Severity, Status


def F(**kw):
    base = dict(tool="bandit", rule_id="X", message="m", severity=Severity.MEDIUM,
                category=Category.SECURITY, path="a.py", line=1)
    base.update(kw)
    return Finding(**base)


def _progetto(tmp_path: Path, file: dict[str, str]) -> Path:
    for rel, testo in file.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(testo), encoding="utf-8")
    return tmp_path


def _d(fp, tool, rule, sev, cat="bug", path="src/a.py", line=1):
    """Un risultato come sta in report.json."""
    return {"tool": tool, "rule_id": rule, "message": f"{rule} in {path}", "severity": sev, "category": cat,
            "path": path, "line": line, "cwe": [], "confidence": None, "status": "active", "notes": [],
            "also_reported_by": [], "original_severity": None, "package": None, "fixed_in": None, "aliases": [],
            "snippet": [], "trace": [], "fingerprint": fp, "baseline": None, "review": None}


# ---------------------------------------------------------------- 41. info fuori dai quattro numeri
def test_41_info_non_entra_nei_quattro_numeri(tmp_path, monkeypatch):
    d = tmp_path / "progetto"
    (d / "tcv-report").mkdir(parents=True)
    findings = [_d("a1" * 10, "bandit", "B602", "high", cat="security"),
                _d("a2" * 10, "bandit", "B404", "info", cat="security", line=2),
                _d("a3" * 10, "vulture", "unused-function", "info", cat="quality", line=3),
                _d("a4" * 10, "ruff", "F401", "low", line=4)]
    report = {"schema": 1, "version": "0", "started": "2026-12-26T09:00:00+00:00", "root": str(d),
              "scores": {"security": 50, "quality": 90}, "findings": findings, "tools": []}
    (d / "tcv-report" / "report.json").write_text(json.dumps(report), encoding="utf-8")
    monkeypatch.setenv("TCV_DATA", str(d))
    assert not sintesi.conta(findings[1]) and sintesi.conta(findings[0]) and sintesi.conta(findings[3])
    dati = esegui(carica(d), "summary.read", {})["data"]
    numeri = {b["key"]: b["count"] for b in dati["buckets"]}
    assert numeri == {"security": 1, "bugs": 1, "deps": 0, "complexity": 0} and dati["active"] == 2
    assert dati["all_active"] == 4  # restano fra gli attivi del report
    # findings.list: senza counted ci sono tutti, con counted gli stessi numeri del riassunto
    assert len(esegui(carica(d), "findings.list", {})["data"]) == 4
    assert len(esegui(carica(d), "findings.list", {"counted": True})["data"]) == 2


# ---------------------------------------------------------------- 42. mypy senza configurazione: indizi, non errori
def test_42_mypy_senza_configurazione_passa_a_info(tmp_path):
    ctx = build_context(_progetto(tmp_path, {"a.py": "x = 1\n"}))
    medio = F(tool="mypy", rule_id="arg-type", category=Category.BUG, severity=Severity.MEDIUM)
    basso = F(tool="mypy", rule_id="no-redef", category=Category.BUG, severity=Severity.LOW, line=2)
    triage([medio, basso], ctx, Config())
    assert medio.severity is Severity.INFO and basso.severity is Severity.INFO
    assert medio.original_severity is Severity.MEDIUM and basso.original_severity is Severity.LOW
    assert "non configura mypy" in medio.notes[-1] and "non configura mypy" in basso.notes[-1]
    # con la configurazione di mypy restano come sono
    (tmp_path / "setup.cfg").write_text("[mypy]\nstrict = True\n", encoding="utf-8")
    medio = F(tool="mypy", rule_id="arg-type", category=Category.BUG, severity=Severity.MEDIUM)
    basso = F(tool="mypy", rule_id="no-redef", category=Category.BUG, severity=Severity.LOW, line=2)
    triage([medio, basso], build_context(tmp_path), Config())
    assert medio.severity is Severity.MEDIUM and basso.severity is Severity.LOW and not medio.notes


# ---------------------------------------------------------------- 51. mypy var-annotated chiede un'annotazione
def test_51_mypy_var_annotated_e_info(tmp_path):
    from tcv.tools.pytypes import parse_mypy
    ctx = build_context(_progetto(tmp_path, {"a.py": "x = []\n"}))
    righe = [{"file": "a.py", "line": 1, "severity": "error", "code": "var-annotated",
              "message": 'Need type annotation for "x"', "hint": 'Hint: "x: list[<type>] = ..."'},
             {"file": "a.py", "line": 2, "severity": "error", "code": "arg-type", "message": "boh"}]
    chiede, vero = parse_mypy("\n".join(json.dumps(r) for r in righe), ctx)
    assert chiede.severity is Severity.INFO and chiede.category is Category.QUALITY
    assert vero.severity is Severity.MEDIUM and vero.category is Category.BUG


# ---------------------------------------------------------------- 47. vulture e le funzioni chiamate dal framework
def _comando_vulture(monkeypatch, root: Path, cfg: Config, work: Path) -> list[str]:
    from tcv import runner
    from tcv.tools import pytypes
    visti = []

    def finto(cmd, cwd=None, timeout=None, env=None, **_):
        visti.append(cmd)
        return runner.ProcResult(0, "", "")
    monkeypatch.setattr(pytypes, "run", finto)
    pytypes.Vulture().scan("vulture", build_context(root), cfg, work)
    return visti[-1]


def test_47_vulture_ignora_i_decoratori_dei_framework(monkeypatch, tmp_path):
    root = _progetto(tmp_path / "p", {"a.py": "x = 1\n",
                                       "pyproject.toml": '[tool.vulture]\nignore_decorators = ["@mio.registra"]\n'})
    (tmp_path / "w").mkdir()
    cmd = _comando_vulture(monkeypatch, root, Config(), tmp_path / "w")
    decoratori = cmd[cmd.index("--ignore-decorators") + 1].split(",")
    assert {"@app.*", "@router.*", "@*.get", "@*.post", "@property", "@pytest.fixture"} <= set(decoratori)
    assert "@mio.registra" in decoratori  # quelli del progetto restano (la riga di comando li sostituirebbe)
    non = _comando_vulture(monkeypatch, root, Config(untrusted=True), tmp_path / "w")
    assert "@mio.registra" not in non[non.index("--ignore-decorators") + 1].split(",")


def test_47_vulture_vero_non_da_per_morte_le_route(tmp_path):
    from tcv.tools import pytypes
    if pytypes.Vulture().availability()[0].value != "ok":
        pytest.skip("vulture non installato")
    root = _progetto(tmp_path / "p", {"app.py": """\
        import pytest
        from fastapi import APIRouter, FastAPI

        app = FastAPI()
        router = APIRouter()


        @app.get("/stato")
        def stato():
            return {"ok": True}


        @router.post("/lavori")
        async def nuovo_lavoro():
            return {}


        class Conto:
            @property
            def saldo(self):
                return 1


        print(Conto)


        @pytest.fixture
        def cartella():
            return 1


        def mai_chiamata():
            return 2
        """})
    (tmp_path / "w").mkdir()
    trovati, _ = pytypes.Vulture().scan(pytypes.Vulture().executable(), build_context(root), Config(), tmp_path / "w")
    assert [f.message.split("'")[1] for f in trovati] == ["mai_chiamata"]


# ---------------------------------------------------------------- 48. ruff B008 sui parametri di FastAPI
_FASTAPI = """\
    import time
    from fastapi import Depends, FastAPI, Header

    app = FastAPI()


    def utente():
        return 1


    @app.get("/x")
    def x(u=Depends(utente), lingua: str = Header("it"), quando=time.time()):
        return u
    """


def _comandi_ruff(monkeypatch, root: Path, cfg: Config) -> list[list[str]]:
    from tcv import runner
    from tcv.tools import ruff
    visti = []

    def finto(cmd, cwd=None, timeout=None, env=None, **_):
        visti.append(cmd)
        return runner.ProcResult(0, "[]", "")
    monkeypatch.setattr(ruff, "run", finto)
    ruff.Ruff().scan("ruff", build_context(root), cfg, root)
    return visti


def _immutabili(cmd: list[str]) -> str | None:
    return next((cmd[i + 1] for i, x in enumerate(cmd[:-1]) if x == "--config" and "immutable" in cmd[i + 1]), None)


def test_48_ruff_sa_che_i_parametri_di_fastapi_non_sono_chiamate(monkeypatch, tmp_path):
    root = _progetto(tmp_path / "senza", {"app.py": _FASTAPI})
    for cmd in _comandi_ruff(monkeypatch, root, Config()):
        assert '"fastapi.Depends"' in _immutabili(cmd) and '"fastapi.params.Depends"' in _immutabili(cmd)
    assert all(_immutabili(c) for c in _comandi_ruff(monkeypatch, root, Config(untrusted=True)))
    # una configurazione di ruff che non ne parla: si aggiunge la lista di TCV
    altra = _progetto(tmp_path / "altra", {"app.py": _FASTAPI, "ruff.toml": "line-length = 100\n"})
    assert all(_immutabili(c) for c in _comandi_ruff(monkeypatch, altra, Config()))
    # il progetto ha la sua lista (o estende un'altra configurazione): si usa la sua
    sua = _progetto(tmp_path / "sua", {"app.py": _FASTAPI, "pyproject.toml": (
        '[tool.ruff.lint.flake8-bugbear]\nextend-immutable-calls = ["mio.Dipende"]\n')})
    assert not any(_immutabili(c) for c in _comandi_ruff(monkeypatch, sua, Config()))
    estende = _progetto(tmp_path / "estende", {"app.py": _FASTAPI, ".ruff.toml": 'extend = "../base.toml"\n'})
    assert not any(_immutabili(c) for c in _comandi_ruff(monkeypatch, estende, Config()))
    # da non fidato la configurazione del progetto non conta (--isolated): la lista di TCV c'e' sempre
    assert all(_immutabili(c) for c in _comandi_ruff(monkeypatch, sua, Config(untrusted=True)))


def test_48_ruff_vero_niente_b008_su_depends(tmp_path):
    from tcv.tools import ruff
    if ruff.Ruff().availability()[0].value != "ok":
        pytest.skip("ruff non installato")
    root = _progetto(tmp_path / "p", {"app.py": _FASTAPI})
    trovati, _ = ruff.Ruff().scan(ruff.Ruff().executable(), build_context(root), Config(), tmp_path)
    b008 = [f for f in trovati if f.rule_id == "B008"]
    assert len(b008) == 1 and "time.time" in b008[0].message


# ---------------------------------------------------------------- 52. float == 0.0: guardia contro la divisione per zero
def test_52_confronto_con_zero_non_e_float_equality():
    from tcv.tools.logic import check_source
    codice = textwrap.dedent("""\
        def media(somma, n, peso):
            if n == 0.0 or peso != 0.:
                return 0.0
            if -0.0 == somma:
                return 1
            if somma == 0.1:
                return 2
            return somma / n if 1.5 != n else 3
        """)
    righe = sorted(r[1] for r in check_source(codice) if r[0] == "float-equality")
    assert righe == [6, 8]


# ---------------------------------------------------------------- 53. B608: segnaposto che arrivano con i pezzi della query
def test_53_b608_segnaposto_da_una_tupla_o_da_un_elenco(tmp_path):
    root = _progetto(tmp_path, {"db.py": """\
        def filtro(alias):
            return f"({alias}.macchina = ?)", ["pc1"]


        def chiavi(cx):
            di_chi, nomi = filtro("e")
            q = "SELECT e.chiave FROM esecuzione e WHERE e.ok" + (f" AND {di_chi}" if di_chi else "")
            return cx.execute(q, tuple(nomi)).fetchall()


        def elenco(cx, simbolo, minimo):
            dove, val = ["1 = 1"], []
            if simbolo:
                dove.append("e.simbolo = ?")
                val.append(simbolo)
            if minimo:
                dove.append(f"e.n >= {'?'}")
                val.append(minimo)
            q = f"SELECT * FROM esecuzione e WHERE {' AND '.join(dove)}"
            return cx.execute(q, val).fetchall()


        def libera(cx, richiesta):
            tabella, colonne = richiesta.args["t"], richiesta.args["c"]
            return cx.execute(f"SELECT {colonne} FROM {tabella}").fetchall()


        def campi(cx, nomi):
            scelti = []
            for n in nomi:
                scelti.append(n)
            return cx.execute(f"SELECT {', '.join(scelti)} FROM t").fetchall()
        """})
    ctx = build_context(root)
    tupla, lista, libera, nomi = (F(rule_id="B608", path="db.py", line=n) for n in (7, 19, 25, 32))
    triage([tupla, lista, libera, nomi], ctx, Config())
    # i segnaposto valgono un gradino; poi le prove vedono che il testo della query e' scritto tutto nel codice
    for f in (tupla, lista):
        assert any("parametri" in n for n in f.notes)
        assert f.severity is Severity.INFO and "scritto tutto nel codice" in f.notes[-1]
    # niente segnaposto: i nomi presi da fuori e un elenco senza ? restano come sono
    assert libera.severity is Severity.MEDIUM and nomi.severity is Severity.MEDIUM


# ---------------------------------------------------------------- 54. chiave privata: serve il corpo, non la sola intestazione
_INTESTAZIONE = "-----BEGIN RSA " + "PRIVATE KEY-----"
_CORPO = "MIIEowIBAAKCAQEA" + "q8Zr3Lp0Xv7Nw2Ty5Ub9Kc4" * 3  # finto, costruito a pezzi


def test_54_chiave_privata_solo_con_il_corpo(tmp_path):
    from tcv.tools.secrets import Secrets
    root = _progetto(tmp_path, {
        "solo_intestazione.py": f'TESTATA = "{_INTESTAZIONE}"\nassert TESTATA.startswith("-----")\n',
        "corpo_corto.py": f'X = "{_INTESTAZIONE}\\nMIIEow\\n-----END RSA PRIVATE KEY-----"\n',
        "chiave.pem": f"{_INTESTAZIONE}\n{_CORPO}\n{_CORPO}\n-----END RSA PRIVATE KEY-----\n",
        "in_una_riga.py": f'K = "{_INTESTAZIONE}\\n{_CORPO}\\n-----END RSA PRIVATE KEY-----"\n',
        "cifrata.key": f"{_INTESTAZIONE}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0A1B\n\n{_CORPO}\n",
    })
    trovati, _ = Secrets().scan(None, build_context(root), Config(), tmp_path)
    chiavi = sorted(f.path for f in trovati if f.rule_id == "private-key")
    assert chiavi == ["chiave.pem", "cifrata.key", "in_una_riga.py"]
    # una riga con la sola intestazione e un altro segreto: l'altro segreto si trova lo stesso
    from tcv.tools.secrets import check_line
    token = 'tok = "ghp_' + "Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2Rr1Qq0Pp9Oo8" + '"'
    assert check_line(f"{_INTESTAZIONE} {token}", dopo="")[0] == "github-token"
    assert check_line(_INTESTAZIONE, dopo="") is None
    assert check_line(_INTESTAZIONE)[0] == "private-key"  # senza il seguito (estratti, binari): come prima


def test_54_anche_dentro_gli_archivi():
    import io
    import zipfile
    from tcv.tools.archivi import analizza
    dati = io.BytesIO()
    with zipfile.ZipFile(dati, "w") as z:
        z.writestr("test_chiavi.py", f'TESTATA = "{_INTESTAZIONE}"\n')
        z.writestr("vera.pem", f"{_INTESTAZIONE}\n{_CORPO}\n-----END RSA PRIVATE KEY-----\n")
    trovati, _ = analizza("a.zip", dati.getvalue())
    segreti = [f.message for f in trovati if f.rule_id == "archivio-segreto"]
    assert len(segreti) == 1 and "vera.pem" in segreti[0]


# ---------------------------------------------------------------- 55. la complessita' non e' mai grave
def test_55_complessita_al_massimo_medium(tmp_path):
    from tcv.tools.complexity import Complexity, severity_for
    assert severity_for(16, 15) is Severity.LOW and severity_for(30, 15) is Severity.MEDIUM
    assert severity_for(45, 15) is Severity.MEDIUM and severity_for(200, 15) is Severity.MEDIUM
    rami = "\n".join(f"    if x == {i}:\n        y += {i}" for i in range(50))
    root = _progetto(tmp_path, {"lunga.py": f"def lunga(x):\n    y = 0\n{rami}\n    return y\n"})
    (trovato,), _ = Complexity().scan(None, build_context(root), Config(), tmp_path)
    assert trovato.severity is Severity.MEDIUM and "complessita' 51" in trovato.message  # la misura resta


# ---------------------------------------------------------------- 56. grave solo con fiducia almeno media
def _gravi_finti(rel: str) -> list[Finding]:
    return [
        F(tool="finto", rule_id="spawn-shell-true", severity=Severity.HIGH, path=rel, line=1, confidence="low"),
        F(tool="finto", rule_id="detect-child-process", severity=Severity.CRITICAL, path=rel, line=2,
          confidence="low"),
        F(tool="finto", rule_id="vero", severity=Severity.HIGH, path=rel, line=3, confidence="medium"),
        F(tool="finto", rule_id="token", severity=Severity.HIGH, category=Category.SECRET, path=rel, line=4,
          confidence="low"),
        F(tool="finto", rule_id="CVE-1", severity=Severity.CRITICAL, category=Category.DEPENDENCY, path=rel,
          line=5, confidence="low"),
        F(tool="finto", rule_id="scelta", severity=Severity.HIGH, path=rel, line=6, confidence="low"),
        F(tool="finto", rule_id="complexity", severity=Severity.HIGH, category=Category.QUALITY, path=rel, line=7,
          confidence="high"),
    ]


def test_56_grave_solo_con_fiducia_almeno_media(tmp_path, monkeypatch):
    from tcv import engine
    from tcv.tools.base import Tool

    class Finto(Tool):
        name = "finto"
        builtin = True

        def scan(self, exe, ctx, cfg, workdir):
            return _gravi_finti("a.py"), ""

    root = _progetto(tmp_path / "p", {"a.py": "\n".join(f"x{i} = {i}" for i in range(9)) + "\n",
                                       ".tcv.toml": '[severita]\n"finto/scelta" = "high"\n'})
    monkeypatch.setattr(engine, "select_tools", lambda only, skip: [Finto()])
    r = engine.scan(root, cache=False)
    per_regola = {f.rule_id: f for f in r.findings}
    assert per_regola["spawn-shell-true"].fiducia == "bassa"
    assert per_regola["spawn-shell-true"].severity is Severity.MEDIUM
    assert per_regola["detect-child-process"].severity is Severity.MEDIUM
    assert "fiducia" in per_regola["spawn-shell-true"].notes[-1].lower()
    assert per_regola["vero"].severity is Severity.HIGH and per_regola["vero"].fiducia == "media"
    # segreti, vulnerabilita' note delle dipendenze e la gravita' scelta in [severita] restano gravi
    assert per_regola["token"].severity is Severity.HIGH
    assert per_regola["CVE-1"].severity is Severity.CRITICAL
    assert per_regola["scelta"].severity is Severity.HIGH
    # la complessita' di qualunque strumento non e' mai grave (punto 55)
    assert per_regola["complexity"].severity is Severity.MEDIUM


# ---------------------------------------------------------------- 57. F821 su un nome solo in un'annotazione tra virgolette
_ANNOTAZIONI = {
    "oracolo.py": """\
        def costruisci(n: int, spinta: float = 0.0) -> "Serie":
            return [n]


        def specchia(s: "list[Serie]") -> "Serie":
            return s


        def avvia():
            return sys.argv
        """,
    "rimandate.py": """\
        from __future__ import annotations


        def prendi(x: Serie) -> Serie:
            return x


        def usa(x: "Serie"):
            return Serie(x)
        """,
    "modelli.py": """\
        from pydantic import BaseModel


        class Conto(BaseModel):
            saldo: "Serie"
        """,
}


def _f821(path, line, nome):
    return F(tool="ruff", rule_id="F821", category=Category.BUG, severity=Severity.HIGH, path=path, line=line,
             message=f"Undefined name `{nome}`")


def test_57_f821_in_un_annotazione_tra_virgolette_e_low(tmp_path):
    ctx = build_context(_progetto(tmp_path, {**_ANNOTAZIONI, "mypy.ini": "[mypy]\n"}))  # mypy configurato
    trovati = [_f821("oracolo.py", 1, "Serie"), _f821("oracolo.py", 5, "Serie"), _f821("oracolo.py", 10, "sys"),
               _f821("rimandate.py", 4, "Serie"), _f821("rimandate.py", 9, "Serie"), _f821("modelli.py", 5, "Serie"),
               F(tool="mypy", rule_id="name-defined", category=Category.BUG, severity=Severity.MEDIUM,
                 path="oracolo.py", line=1, message='Name "Serie" is not defined')]
    triage(trovati, ctx, Config())
    gravita = [f.severity for f in trovati]
    assert gravita == [Severity.LOW, Severity.LOW, Severity.HIGH, Severity.LOW, Severity.HIGH, Severity.HIGH,
                       Severity.LOW]
    assert "annotazione" in trovati[0].notes[-1]
    # pydantic (e FastAPI, Typer...) valuta le annotazioni quando il programma gira: li' resta grave


def test_57_con_ruff_vero_il_difetto_vero_viene_per_primo(tmp_path):
    from tcv.scoring import by_priority
    from tcv.tools import ruff
    if ruff.Ruff().availability()[0].value != "ok":
        pytest.skip("ruff non installato")
    root = _progetto(tmp_path / "p", {"oracolo.py": _ANNOTAZIONI["oracolo.py"]})
    trovati, _ = ruff.Ruff().scan(ruff.Ruff().executable(), build_context(root), Config(), tmp_path)
    trovati = triage([f for f in trovati if f.rule_id == "F821"], build_context(root), Config())
    ordine = [(f.line, f.severity) for f in by_priority(trovati)]
    assert ordine[0] == (10, Severity.HIGH) and all(s is Severity.LOW for _, s in ordine[1:]) and len(ordine) >= 3


# ---------------------------------------------------------------- 58. flussi web verso un server che ascolta solo qui
_ROUTE = textwrap.dedent("""\
    from pathlib import Path
    from fastapi import FastAPI
    import uvicorn

    app = FastAPI()


    @app.post("/apri")
    def apri(nome: str):
        return Path(nome).read_text()
    """)


def _flussi(tmp_path: Path, file: dict[str, str], cfg: Config | None = None):
    from tcv.tools.flow import Flow
    root = _progetto(tmp_path, file)
    trovati, _ = Flow().scan(None, build_context(root), cfg or Config(), tmp_path)
    return {f.path: f for f in trovati if f.rule_id == "external-to-path"}


def test_58_server_solo_su_127_scende_di_un_livello(tmp_path):
    locale = _flussi(tmp_path / "a", {"api.py": _ROUTE + '\n\nif __name__ == "__main__":\n'
                                                       '    uvicorn.run(app, host="127.0.0.1", port=8731)\n'})
    f = locale["api.py"]
    assert f.severity is Severity.MEDIUM and f.original_severity is Severity.HIGH
    assert "127.0.0.1" in f.notes[-1] and "api.py:" in f.notes[-1]
    # tutta la rete, host non scritto in modo leggibile, nessun avvio trovato: niente cambia
    for caso, avvio in (("b", 'uvicorn.run(app, host="0.0.0.0")'), ("c", "uvicorn.run(app, host=leggi_host())"),
                        ("d", "")):
        f = _flussi(tmp_path / caso, {"api.py": _ROUTE + "\n" + avvio + "\n"})["api.py"]
        assert f.severity is Severity.HIGH and f.original_severity is None, caso


def test_58_avvio_da_un_altro_file_o_da_uno_script(tmp_path):
    # uvicorn engine.api:app senza --host ascolta su 127.0.0.1 (il valore predefinito di uvicorn)
    script = _flussi(tmp_path / "a", {"engine/__init__.py": "", "engine/api.py": _ROUTE,
                                       "avvia.cmd": "@echo off\npython -m uvicorn engine.api:app --port 8731\n",
                                       ".claude/launch.json": '{"runtimeArgs": ["-m", "uvicorn", "engine.api:app",\n'
                                                              '  "--port", "8731"]}\n'})
    assert script["engine/api.py"].severity is Severity.MEDIUM
    # lo stesso modulo avviato anche su tutta la rete da un Dockerfile: niente cambia
    doppio = _flussi(tmp_path / "b", {"engine/__init__.py": "", "engine/api.py": _ROUTE,
                                       "avvia.cmd": "python -m uvicorn engine.api:app --port 8731\n",
                                       "Dockerfile": 'CMD ["uvicorn", "engine.api:app", "--host", "0.0.0.0"]\n'})
    assert doppio["engine/api.py"].severity is Severity.HIGH
    # avviato da un altro file che lo importa
    importato = _flussi(tmp_path / "c", {"web/__init__.py": "", "web/rotte.py": _ROUTE,
                                          "main.py": "import uvicorn\nfrom web.rotte import app\n\n"
                                                     "uvicorn.run(app, host='localhost')\n"})
    assert importato["web/rotte.py"].severity is Severity.MEDIUM
    # un altro server su tutta la rete, ma con un'app sua: non conta per questo
    altro = _flussi(tmp_path / "d", {"api.py": _ROUTE + '\nuvicorn.run(app, host="127.0.0.1")\n',
                                      "rete.py": "import uvicorn\nfrom fastapi import FastAPI\n\n\n"
                                                 "def crea_app():\n    return FastAPI()\n\n\n"
                                                 'uvicorn.run(crea_app(), host="0.0.0.0")\n'})
    assert altro["api.py"].severity is Severity.MEDIUM


def test_58_dichiarato_in_tcv_toml(tmp_path):
    f = _flussi(tmp_path / "a", {"api.py": _ROUTE}, Config(esposto="locale"))["api.py"]
    assert f.severity is Severity.MEDIUM and ".tcv.toml" in f.notes[-1]
    f = _flussi(tmp_path / "b", {"api.py": _ROUTE + '\nuvicorn.run(app, host="127.0.0.1")\n'},
                Config(esposto="internet"))["api.py"]
    assert f.severity is Severity.HIGH  # dichiarato su internet: l'host scritto nel codice non basta


_FLASK = textwrap.dedent("""\
    from flask import Flask, request

    app = Flask(__name__)


    @app.route("/apri")
    def apri():
        return open(request.args["nome"]).read()
    """)


def test_58_flask_e_collaudi(tmp_path):
    # app.run() di Flask senza host ascolta su 127.0.0.1
    f = _flussi(tmp_path / "a", {"web.py": _FLASK + '\n\nif __name__ == "__main__":\n    app.run(port=5000)\n'})
    assert f["web.py"].severity is Severity.MEDIUM
    f = _flussi(tmp_path / "b", {"web.py": _FLASK + '\napp.run("0.0.0.0", 5000)\n'})
    assert f["web.py"].severity is Severity.HIGH
    # un collaudo che avvia il server di prova su 127.0.0.1 non dice dove gira il programma vero
    f = _flussi(tmp_path / "c", {"web.py": _FLASK, "tests/test_web.py": "from web import app\n\n\n"
                                                                     "def test_avvio():\n    app.run(port=5001)\n"})
    assert f["web.py"].severity is Severity.HIGH


# ---------------------------------------------------------------- 60. B604 su una funzione che non avvia processi
_SHELL = {
    "pkg/__init__.py": "",
    "pkg/lingua.py": """\
        def tr(testo, **fmt):
            return testo.format(**fmt) if fmt else testo
        """,
    "pkg/lancia.py": """\
        import subprocess


        def esegui(comando, shell=False):
            return subprocess.run(comando, shell=shell)


        def passa(comando, **opzioni):
            return esegui(comando, **opzioni)


        def gira(comando, shell=False):
            return chissa(comando, shell=shell)
        """,
    "pkg/uso.py": """\
        from .lingua import tr
        from .lancia import esegui, gira, passa
        from esterno import avvia


        def messaggi(shell):
            a = tr("shell {shell}", shell=shell or "non nota")
            b = esegui("ls", shell=True)
            c = passa("ls", shell=True)
            d = avvia("ls", shell=True)
            e = gira("ls", shell=True)
            f = scrivi("x", shell=True)
            return a, b, c, d, e, f


        def scrivi(testo, shell=False):
            print(testo, shell)
        """,
}


def test_60_b604_su_una_funzione_del_progetto_che_non_avvia_processi(tmp_path):
    ctx = build_context(_progetto(tmp_path, _SHELL))
    trovati = [F(tool="bandit", rule_id="B604", severity=Severity.MEDIUM, path="pkg/uso.py", line=n,
                 confidence="low", message="Function call with shell=True parameter identified")
               for n in range(7, 13)]
    triage(trovati, ctx, Config())
    stati = [f.status.value for f in trovati]
    # tr e scrivi non avviano processi: falso. esegui e passa (che inoltra le opzioni) li avviano, avvia viene da
    # fuori, gira passa shell a una funzione che non si trova: restano
    assert stati == ["suppressed", "active", "active", "active", "active", "suppressed"]
    assert "tr" in trovati[0].notes[-1] and "pkg/lingua.py" in trovati[0].notes[-1]


def test_60_con_bandit_vero(tmp_path):
    from tcv.tools.bandit import Bandit
    b = Bandit()
    if b.availability()[0].value != "ok":
        pytest.skip("bandit non installato")
    root = _progetto(tmp_path / "p", _SHELL)
    trovati, _ = b.scan(b.executable(), build_context(root), Config(), tmp_path)
    b604 = [f for f in trovati if f.rule_id == "B604"]
    assert b604
    triage(b604, build_context(root), Config())
    soppressi = {f.line for f in b604 if f.status.value == "suppressed"}
    assert soppressi and soppressi <= {7, 12}


# ---------------------------------------------------------------- 63. B904 e F541: stile, non difetti
def test_63_b904_e_f541_sono_stile(tmp_path):
    import json as _json
    from tcv.tools.ruff import parse
    ctx = build_context(_progetto(tmp_path, {"a.py": "x = 1\n"}))
    righe = [{"code": c, "message": m, "filename": str(tmp_path / "a.py"), "location": {"row": 1}}
             for c, m in (("B904", "Within an `except` clause, raise exceptions with `raise ... from err`"),
                          ("F541", "f-string without any placeholders"),
                          ("B006", "Do not use mutable data structures for argument defaults"))]
    b904, f541, b006 = parse(_json.dumps(righe), ctx)
    for f in (b904, f541):
        assert f.severity is Severity.INFO and f.category is Category.QUALITY
    assert "traceback" in b904.message and "raise ... from err" in b904.message
    assert b006.severity is Severity.LOW and b006.category is Category.BUG


def test_57_a_parita_di_priorita_viene_prima_il_piu_grave():
    # un medium con tutte le spinte (sicurezza, percorso, fiducia alta, due strumenti) vale quanto un high nudo:
    # a parita' l'ordine lo decide la gravita', non il nome del file (prima i THE-QUANT: pickle 841 davanti a F821 1235)
    from tcv.scoring import by_priority, priority
    medio = F(tool="opengrep", rule_id="avoid-pickle", severity=Severity.MEDIUM, path="engine/ricerca.py", line=841,
              trace=[["a.py", 1, "entra"]], also_reported_by=["bandit", "flow"])
    medio.fiducia = "alta"
    alto = F(tool="ruff", rule_id="F821", category=Category.BUG, severity=Severity.HIGH, path="engine/ricerca.py",
             line=1235)
    alto.fiducia = "media"
    assert priority(medio) == priority(alto)
    assert [f.rule_id for f in by_priority([medio, alto])] == ["F821", "avoid-pickle"]
