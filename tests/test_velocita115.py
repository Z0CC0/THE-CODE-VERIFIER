"""1.1.5, velocita': la cache che funziona davvero (punto 64), le scansioni parziali che lavorano solo sui file dati
(punto 65), le cartelle di cache stabili per clippy e mypy (punto 66)."""

import json
import subprocess

import pytest

from tcv import context
from tcv.cli import main
from tcv.context import build_context
from tcv.engine import fuori_analisi, scan

INTERNI = "secrets,complexity,logic"  # strumenti interni con cache: girano ovunque, senza programmi esterni


def git(root, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args], cwd=root, check=True,
                   capture_output=True)


def _progetto(tmp_path):
    progetto = tmp_path / "p"
    progetto.mkdir()
    (progetto / "a.py").write_text("def f(x):\n    if x:\n        return 1\n    return 2\n", encoding="utf-8")
    (progetto / ".tcv.toml").write_text(f'[cache]\ndirectory = "{(tmp_path / "cache").as_posix()}"\n',
                                        encoding="utf-8")
    return progetto


def _scansione(progetto, out, *altro) -> dict:
    assert main(["scan", str(progetto), "--only", INTERNI, "--out", str(out), "--quiet", *altro]) == 0
    return json.loads((out / "report.json").read_text(encoding="utf-8"))


# ====================================================================== 64. la cache al secondo giro
def test_la_seconda_scansione_usa_la_cache_anche_se_lo_storico_cresce(tmp_path, monkeypatch):
    monkeypatch.setenv("TCV_CACHE", "1")
    progetto = _progetto(tmp_path)
    out = tmp_path / "r"
    assert _scansione(progetto, out)["summary"]["cache_hits"] == 0
    assert _scansione(progetto, out)["summary"]["cache_hits"] == 3  # lo storico ha una riga in piu': non conta
    assert len((progetto / ".tcv-history.jsonl").read_text(encoding="utf-8").splitlines()) == 2
    # gli altri file di stato che TCV scrive nel progetto non contano neanche loro
    (progetto / "events.jsonl").write_text('{"n": 1}\n', encoding="utf-8")
    (progetto / ".tcv-reviews.json").write_text('{"version": 1, "reviews": []}\n', encoding="utf-8")
    assert _scansione(progetto, out)["summary"]["cache_hits"] == 3
    # la configurazione si': cambiarla puo' cambiare i risultati
    with (progetto / ".tcv.toml").open("a", encoding="utf-8") as fh:
        fh.write("# un commento\n")
    assert _scansione(progetto, out)["summary"]["cache_hits"] == 0
    # e il codice, ovviamente
    assert _scansione(progetto, out)["summary"]["cache_hits"] == 3
    (progetto / "a.py").write_text("x = 1\n", encoding="utf-8")
    assert _scansione(progetto, out)["summary"]["cache_hits"] == 0


def test_i_file_di_stato_non_sono_file_del_progetto(tmp_path):
    for nome in (".tcv-history.jsonl", ".tcv-reviews.json", "events.jsonl", "eventi.jsonl", ".tcv.toml", "a.py"):
        (tmp_path / nome).write_text("{}\n", encoding="utf-8")
    (tmp_path / "sotto").mkdir()
    (tmp_path / "sotto" / ".tcv-history.jsonl").write_text("{}\n", encoding="utf-8")  # un sottoprogetto analizzato
    (tmp_path / "sotto" / "events.jsonl").write_text("{}\n", encoding="utf-8")  # un nome comune: dati del progetto
    assert sorted(build_context(tmp_path).files) == [".tcv.toml", "a.py", "sotto/events.jsonl"]
    di_stato = context.di_stato
    assert di_stato(".tcv-reviews.json") and di_stato("x/.tcv-history.jsonl") and not di_stato("x/events.jsonl")
    # un risultato in un file di stato (da uno strumento che guarda la cartella da se') non conta
    assert fuori_analisi(".tcv-history.jsonl", []) and not fuori_analisi("sotto/events.jsonl", [])


def test_changed_non_conta_lo_storico_fra_le_modifiche(tmp_path):
    progetto = _progetto(tmp_path)
    git(progetto, "init", "-q", "-b", "main")
    git(progetto, "add", ".")
    git(progetto, "commit", "-qm", "base")
    _scansione(progetto, tmp_path / "r")  # scrive .tcv-history.jsonl, che git vede come file nuovo
    assert (progetto / ".tcv-history.jsonl").is_file()
    res = scan(progetto, only=["secrets"], changed="HEAD")
    assert res.changed == {"base": "HEAD", "files": 0} and res.context.changed == set()


# ====================================================================== 65. scansioni parziali: solo i file dati
def _ctx(root, *file):
    ctx = build_context(root)
    ctx.limit_to(set(file), "elenco")
    return ctx


def _spia(monkeypatch, modulo):
    """I comandi che lo strumento lancia (e li lancia davvero)."""
    comandi = []
    vero = modulo.run

    def run(cmd, *a, **k):
        comandi.append([str(c) for c in cmd])
        return vero(cmd, *a, **k)
    monkeypatch.setattr(modulo, "run", run)
    return comandi


def _segreto() -> str:
    return "ghp_" + "k3Jd9QzX2mLp7RtY" + "4vWb8NcF1hGs6Ae0UoIy"  # costruito qui: TCV non lo trova nei suoi collaudi


def test_elenco_parziale(tmp_path, monkeypatch):
    from tcv.tools import base
    for nome in ("a.py", "b.js", "c.PY"):
        (tmp_path / nome).write_text("x = 1\n", encoding="utf-8")
    ctx = build_context(tmp_path)
    assert base.elenco_parziale(ctx) is None  # scansione completa: la cartella intera, come prima
    ctx.limit_to({"a.py", "c.PY", "non-esiste.py"}, "elenco")
    assert base.elenco_parziale(ctx, (".py",)) == ["a.py", "c.PY"] and base.elenco_parziale(ctx, (".js",)) == []
    monkeypatch.setattr(base, "MAX_ELENCO_CARATTERI", 5)
    assert base.elenco_parziale(ctx) is None  # troppo lungo per la riga di comando: tutto, come prima
    assert base.come_argomenti(["-rf.py", "a/b.py"]) == ["./-rf.py", "./a/b.py"]  # mai un'opzione


def test_strumenti_di_tutto_il_progetto_solo_se_chiesti(tmp_path):
    from tcv.config import Config
    from tcv.tools import all_tools
    from tcv.tools.base import Tool

    class Intero(Tool):
        name = "intero"
        builtin = True
        solo_progetto_intero = True

        def scan(self, exe, ctx, cfg, workdir):
            return [], "girato"
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    cfg = Config()
    assert Intero().execute(build_context(tmp_path), cfg, tmp_path).detail == "girato"
    saltato = Intero().execute(_ctx(tmp_path, "a.py"), cfg, tmp_path)
    assert saltato.state.value == "skipped" and "--only intero" in saltato.detail
    cfg.richiesti = {"intero"}
    assert Intero().execute(_ctx(tmp_path, "a.py"), cfg, tmp_path).detail == "girato"
    obbligatorio = Config(gate_require=["intero"])  # [gate] require: deve girare, anche nelle parziali
    assert Intero().execute(_ctx(tmp_path, "a.py"), obbligatorio, tmp_path).detail == "girato"
    assert {t.name for t in all_tools() if t.solo_progetto_intero} == {"guida", "jscpd", "mypy", "pyright", "pysa",
                                                                         "tsc", "vulture"}


@pytest.mark.skipif(not __import__("tcv.runner").runner.which("bandit"), reason="bandit non installato")
def test_bandit_solo_sui_file_dati(tmp_path, monkeypatch):
    from tcv.config import Config
    from tcv.runner import which
    from tcv.tools import bandit
    for nome in ("a.py", "b.py"):
        (tmp_path / nome).write_text("import subprocess\nsubprocess.call('ls', shell=True)\n", encoding="utf-8")
    comandi = _spia(monkeypatch, bandit)
    trovati, _ = bandit.Bandit().scan(which("bandit"), _ctx(tmp_path, "a.py"), Config(), tmp_path)
    assert {f.path for f in trovati} == {"a.py"}
    assert "./a.py" in comandi[-1] and "-r" not in comandi[-1]
    trovati, _ = bandit.Bandit().scan(which("bandit"), build_context(tmp_path), Config(), tmp_path)
    assert {f.path for f in trovati} == {"a.py", "b.py"} and "-r" in comandi[-1]


@pytest.mark.skipif(not __import__("tcv.runner").runner.which("ruff"), reason="ruff non installato")
def test_ruff_solo_sui_file_dati_con_le_esclusioni_del_progetto(tmp_path, monkeypatch):
    from tcv.config import Config
    from tcv.runner import which
    from tcv.tools import ruff
    (tmp_path / "pyproject.toml").write_text('[tool.ruff]\nexclude = ["esclusa"]\n', encoding="utf-8")
    (tmp_path / "esclusa").mkdir()
    for nome in ("a.py", "b.py", "c.pyw", "esclusa/d.py"):
        (tmp_path / nome).write_text("x = nome_che_non_esiste\n", encoding="utf-8")
    comandi = _spia(monkeypatch, ruff)
    ctx = _ctx(tmp_path, "a.py", "c.pyw", "esclusa/d.py")
    trovati, _ = ruff.Ruff().scan(which("ruff"), ctx, Config(), tmp_path)
    # b.py non e' fra i file dati; c.pyw ruff non lo guarda neanche nella cartella; esclusa/ la esclude il progetto
    assert {f.path for f in trovati} == {"a.py"}
    assert "--force-exclude" in comandi[0] and "./a.py" in comandi[0] and "." not in comandi[0]


@pytest.mark.skipif(not __import__("tcv.runner").runner.which("opengrep", "semgrep"),
                    reason="opengrep/semgrep non installato")
def test_opengrep_solo_sui_file_dati_e_con_il_semgrepignore(tmp_path, monkeypatch):
    from tcv.config import Config
    from tcv.runner import which
    from tcv.tools import semgrep
    root, work = tmp_path / "p", tmp_path / "w"
    (root / "ign").mkdir(parents=True)
    work.mkdir()
    for nome in ("a.py", "b.py", "ign/c.py"):
        (root / nome).write_text("import subprocess\ncmd = input('x')\nsubprocess.call(cmd, shell=True)\n",
                                 encoding="utf-8")
    (root / ".semgrepignore").write_text("ign/\n", encoding="utf-8")
    cfg = Config()
    cfg.semgrep_config = [str(semgrep.BUNDLED_RULES)]
    cfg.bundled_rules = False
    comandi = _spia(monkeypatch, semgrep)
    trovati, _ = semgrep.Opengrep().scan(which("opengrep", "semgrep"), _ctx(root, "a.py", "ign/c.py"), cfg, work)
    assert {f.path for f in trovati} == {"a.py"}  # b.py non dato, ign/ escluso dal progetto anche se dato
    analisi = [c for c in comandi if "scan" in c][-1]
    assert "--include=a.py" in analisi and "--include=ign/c.py" in analisi
    assert semgrep.bersagli(_ctx(root, "x[1].py")) == ["."]  # un nome che non si scrive come modello: tutto
    assert semgrep.Opengrep().scan("non-parte", _ctx(root, "README.md"), cfg, work) == ([], "")


def _gitleaks_o_salta() -> str:
    """Il controllo va fatto mentre il collaudo gira: alla raccolta TCV_TOOLS_DIR non e' ancora quella del collaudo
    (conftest), e la cartella vera degli strumenti farebbe credere che gitleaks ci sia."""
    from tcv.runner import which
    exe = which("gitleaks")
    if not exe:
        pytest.skip("gitleaks non installato")
    return exe


def test_gitleaks_solo_sui_file_dati(tmp_path, monkeypatch):
    from tcv.config import Config
    from tcv.tools import gitleaks
    exe = _gitleaks_o_salta()
    progetto, work = tmp_path / "p", tmp_path / "w"
    progetto.mkdir()
    work.mkdir()
    (progetto / "b.py").write_text("x = 1\n", encoding="utf-8")
    git(progetto, "init", "-q", "-b", "main")
    git(progetto, "add", ".")
    git(progetto, "commit", "-qm", "base")
    (progetto / "a.py").write_text(f'TOKEN = "{_segreto()}"\n', encoding="utf-8")  # non ancora in un commit
    (progetto / "b.py").write_text(f'ALTRO = "{_segreto()}"\n', encoding="utf-8")
    comandi = _spia(monkeypatch, gitleaks)
    trovati, dettaglio = gitleaks.Gitleaks().scan(exe, _ctx(progetto, "a.py"), Config(), work)
    assert {f.path for f in trovati} == {"a.py"} and [c[1] for c in comandi] == ["dir"]
    assert "storia" in dettaglio


def test_gitleaks_changed_rif_guarda_i_commit_del_ramo(tmp_path, monkeypatch):
    from tcv.tools import gitleaks
    _gitleaks_o_salta()
    progetto = tmp_path / "p"
    progetto.mkdir()
    (progetto / "a.py").write_text("x = 1\n", encoding="utf-8")
    git(progetto, "init", "-q", "-b", "main")
    git(progetto, "add", ".")
    git(progetto, "commit", "-qm", "base")
    git(progetto, "checkout", "-q", "-b", "ramo")
    (progetto / "a.py").write_text(f'TOKEN = "{_segreto()}"\n', encoding="utf-8")
    git(progetto, "commit", "-qam", "con il segreto")
    (progetto / "a.py").write_text("x = 2\n", encoding="utf-8")  # tolto dal file, resta nel commit del ramo
    git(progetto, "commit", "-qam", "senza")
    comandi = _spia(monkeypatch, gitleaks)
    res = scan(progetto, only=["gitleaks"], changed="main")
    assert [(f.path, f.tool) for f in res.findings] == [("a.py", "gitleaks")]
    assert any("--log-opts" in c and "main..HEAD" in c for c in comandi)


def test_flow_parziale_analizza_solo_i_file_vicini(tmp_path):
    from tcv.config import Config
    from tcv.tools.flow import Flow
    (tmp_path / "lib").mkdir()
    (tmp_path / "web.py").write_text(
        "from fastapi import FastAPI\nfrom lib import util\n\napp = FastAPI()\n\n\n@app.get('/x')\n"
        "def x(c: str):\n    util.esegui(c)\n", encoding="utf-8")
    (tmp_path / "lib" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "lib" / "util.py").write_text("import os\n\n\ndef esegui(c):\n    os.system(c)\n", encoding="utf-8")
    for i in range(4):
        (tmp_path / f"altro{i}.py").write_text(f"def f{i}():\n    return {i}\n", encoding="utf-8")
    trovati, dettaglio = Flow().scan(None, _ctx(tmp_path, "lib/util.py"), Config(), tmp_path)
    assert [(f.path, f.rule_id) for f in trovati] == [("lib/util.py", "external-to-shell")]  # entra da web.py
    assert "(2 su 7;" in dettaglio
    trovati, dettaglio = Flow().scan(None, build_context(tmp_path), Config(), tmp_path)
    assert [(f.path, f.rule_id) for f in trovati] == [("lib/util.py", "external-to-shell")]
    assert "su 7" not in dettaglio


def test_flow_vicini_import_relativi_e_su_piu_righe():
    from tcv.tools.flow import vicini
    sources = {
        "pkg/__init__.py": "",
        "pkg/a.py": "from . import b\nfrom .c import (\n    f,  # commento\n    g,\n)\n",
        "pkg/b.py": "x = 1\n",
        "pkg/c.py": "def f():\n    pass\n",
        "pkg/d.py": "import requests\nfrom pkg import a\n",  # usa la rete e importa a: dentro
        "pkg/e.py": "from pkg import a\n",  # importa a ma non usa la rete: fuori
    }
    assert vicini(["pkg/a.py"], sources) == ["pkg/__init__.py", "pkg/a.py", "pkg/b.py", "pkg/c.py", "pkg/d.py"]


def test_psscriptanalyzer_solo_sugli_script_dati(tmp_path, monkeypatch):
    from tcv.config import Config
    from tcv.runner import ProcResult
    from tcv.tools import powershell
    (tmp_path / "s.ps1").write_text("Write-Output 1\n", encoding="utf-8")
    (tmp_path / "t.ps1").write_text("Write-Output 2\n", encoding="utf-8")
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    pssa = powershell.PSScriptAnalyzer()
    assert not pssa.relevant(_ctx(tmp_path, "a.py")) and pssa.relevant(_ctx(tmp_path, "s.ps1"))
    comandi = []
    monkeypatch.setattr(powershell, "_host", lambda: "powershell")
    monkeypatch.setattr(powershell, "run", lambda cmd, **k: comandi.append(cmd) or ProcResult(0, "", ""))
    pssa.scan("PSScriptAnalyzer.psd1", _ctx(tmp_path, "s.ps1"), Config(), tmp_path)
    script = comandi[-1][-1]
    assert "s.ps1" in script and "t.ps1" not in script and "-Recurse" not in script
    pssa.scan("PSScriptAnalyzer.psd1", build_context(tmp_path), Config(), tmp_path)
    assert "-Recurse" in comandi[-1][-1]


def test_cppcheck_solo_sui_sorgenti_dati(tmp_path, monkeypatch):
    from tcv.config import Config
    from tcv.runner import ProcResult
    from tcv.tools import extra
    for nome in ("a.c", "b.c", "c.h"):
        (tmp_path / nome).write_text("int x;\n", encoding="utf-8")
    comandi = []
    vuoto = '<?xml version="1.0"?><results version="2"><errors></errors></results>'
    monkeypatch.setattr(extra, "run", lambda cmd, **k: comandi.append(cmd) or ProcResult(0, "", vuoto))
    extra.Cppcheck().scan("cppcheck", _ctx(tmp_path, "a.c"), Config(), tmp_path)
    assert comandi[-1][-1] == "./a.c" and "./b.c" not in comandi[-1]
    extra.Cppcheck().scan("cppcheck", _ctx(tmp_path, "a.c", "c.h"), Config(), tmp_path)
    assert comandi[-1][-1] == "."  # un'intestazione cambiata: la leggono i file che la includono, cioe' tutti


def test_eslint_solo_sui_file_dati(tmp_path, monkeypatch):
    from tcv.config import Config
    from tcv.runner import ProcResult
    from tcv.tools import extra
    for nome in ("a.js", "b.js"):
        (tmp_path / nome).write_text("eval(x)\n", encoding="utf-8")
    comandi = []
    monkeypatch.setattr(extra, "run", lambda cmd, **k: comandi.append(cmd) or ProcResult(0, "[]", ""))
    monkeypatch.setattr(extra, "_eslint_almeno_9", lambda eseguibile: None)
    monkeypatch.setattr(extra, "_eslint_ts", lambda: None)
    monkeypatch.setattr(extra, "which", lambda *n: "eslint")
    tool = extra.ESLint()
    tool._propria = False  # regole di TCV
    tool.scan("eslint", _ctx(tmp_path, "a.js"), Config(), tmp_path)
    assert comandi[-1][-1] == "./a.js" and "." not in comandi[-1]
    tool._propria = True  # configurazione del progetto, quella vecchia (.eslintrc): tutto come prima
    (tmp_path / ".eslintrc.json").write_text("{}", encoding="utf-8")
    tool.scan("eslint", _ctx(tmp_path, "a.js"), Config(), tmp_path)
    assert comandi[-1][-1] == "."
    (tmp_path / "eslint.config.js").write_text("export default [];\n", encoding="utf-8")  # quella nuova: i file dati
    tool.scan("eslint", _ctx(tmp_path, "a.js"), Config(), tmp_path)
    assert comandi[-1][-1] == "./a.js"
    ignorato = json.dumps([{"filePath": str(tmp_path / "a.js"), "messages": [
        {"ruleId": None, "severity": 1, "message": "File ignored because of a matching ignore pattern."}]}])
    assert extra.parse_eslint(ignorato, build_context(tmp_path), senza_ignorati=True) == []


def test_la_versione_dei_programmi_si_ricorda(tmp_path, monkeypatch):
    from tcv.tools import base
    chiamate = []

    class Finto(base.Tool):
        name = "finto"

        def version(self, exe):
            chiamate.append(exe)
            return "finto 1.0"

        def scan(self, exe, ctx, cfg, workdir):
            return [], ""
    exe = tmp_path / "finto.exe"
    exe.write_bytes(b"1")
    finto = Finto()
    assert base.versione_ricordata(finto, str(exe)) == base.versione_ricordata(finto, str(exe)) == "finto 1.0"
    assert len(chiamate) == 1
    exe.write_bytes(b"22")  # aggiornato: si richiede
    assert base.versione_ricordata(finto, str(exe)) == "finto 1.0" and len(chiamate) == 2
    adesso = base.time.time()
    monkeypatch.setattr(base.time, "time", lambda: adesso + base.VERSIONE_ORE * 3600 + 1)  # troppo vecchia
    base.versione_ricordata(finto, str(exe))
    assert len(chiamate) == 3
    finto.versione_ricordabile = False  # un lanciatore come cargo di rustup: ogni volta
    base.versione_ricordata(finto, str(exe))
    assert len(chiamate) == 4


def test_impronta_parziale_legge_solo_i_file_dati(tmp_path):
    import os

    from tcv.cache import project_fingerprint
    for nome in ("a.py", "b.py"):
        (tmp_path / nome).write_text("x = 1\n", encoding="utf-8")
    ctx = build_context(tmp_path)
    prima = project_fingerprint(ctx, {}, {"a.py"})
    info = os.stat(tmp_path / "a.py")
    (tmp_path / "a.py").write_text("x = 2\n", encoding="utf-8")  # stessa lunghezza, stessa data: si legge
    os.utime(tmp_path / "a.py", ns=(info.st_atime_ns, info.st_mtime_ns))
    dopo = project_fingerprint(ctx, {}, {"a.py"})
    assert dopo != prima
    info = os.stat(tmp_path / "b.py")
    os.utime(tmp_path / "b.py", ns=(info.st_atime_ns, info.st_mtime_ns + 10**9))  # un altro file cambiato
    assert project_fingerprint(ctx, {}, {"a.py"}) != dopo


def test_web_parziale_senza_file_web_non_legge_il_progetto(tmp_path):
    from tcv.config import Config
    from tcv.tools.web import Web
    (tmp_path / "a.py").write_text("def somma(a, b):\n    return a + b\n", encoding="utf-8")
    (tmp_path / "server.py").write_text(
        "from fastapi import FastAPI\nfrom fastapi.middleware.cors import CORSMiddleware\n\napp = FastAPI()\n"
        "app.add_middleware(CORSMiddleware, allow_origins=['*'], allow_credentials=True)\n", encoding="utf-8")
    trovati, dettaglio = Web().scan(None, _ctx(tmp_path, "a.py"), Config(), tmp_path)
    assert trovati == [] and dettaglio == "nessuno dei file dati usa server web, cookie o JWT"
    nel_server, dettaglio = Web().scan(None, _ctx(tmp_path, "server.py"), Config(), tmp_path)
    assert "1 file letti" in dettaglio and nel_server
    completa, _ = Web().scan(None, build_context(tmp_path), Config(), tmp_path)
    assert [(f.path, f.rule_id) for f in completa] == [(f.path, f.rule_id) for f in nel_server]


def test_gli_import_python_si_ricordano_finche_il_file_non_cambia(tmp_path, monkeypatch):
    monkeypatch.setenv("TCV_CACHE", "1")
    progetto = tmp_path / "p"
    progetto.mkdir()
    (progetto / "a.py").write_text("import flask\n", encoding="utf-8")
    (progetto / "b.py").write_text("import requests\n", encoding="utf-8")
    assert build_context(progetto).python_imports == {"flask", "requests"}
    letti = []
    vero = context._python_imports
    monkeypatch.setattr(context, "_python_imports", lambda testo: letti.append(testo) or vero(testo))
    assert build_context(progetto).python_imports == {"flask", "requests"} and letti == []  # dalla cache
    (progetto / "a.py").write_bytes(b"import django\n")  # cambiato: si rilegge solo lui
    assert build_context(progetto).python_imports == {"django", "requests"} and letti == ["import django\n"]
    monkeypatch.setenv("TCV_CACHE", "0")  # cache spenta: si rilegge tutto
    assert build_context(progetto).python_imports == {"django", "requests"} and len(letti) == 3


# ====================================================================== 66. cartelle di lavoro di clippy e mypy
def test_cartella_stabile_per_progetto_solo_se_fidato_e_con_la_cache(tmp_path):
    from tcv import cache_strumenti, luoghi
    from tcv.config import Config
    a, b, provvisoria = tmp_path / "a", tmp_path / "b", tmp_path / "w"
    a.mkdir()
    b.mkdir()
    dove, stabile = cache_strumenti.per_scansione("clippy", build_context(a), Config(), provvisoria)
    assert stabile and luoghi.cache() in dove.parents and (dove / cache_strumenti.SEGNO).is_file()
    assert cache_strumenti.per_scansione("clippy", build_context(a), Config(), provvisoria)[0] == dove
    assert cache_strumenti.per_scansione("clippy", build_context(b), Config(), provvisoria)[0] != dove
    assert cache_strumenti.per_scansione("mypy", build_context(a), Config(), provvisoria)[0] != dove
    assert cache_strumenti.per_scansione("clippy", build_context(a), Config(untrusted=True), provvisoria) == (
        provvisoria, False)  # un progetto non fidato non lascia niente nelle cartelle di TCV
    assert cache_strumenti.per_scansione("clippy", build_context(a), Config(cache_enabled=False), provvisoria) == (
        provvisoria, False)


def _cartella_usata(cache_strumenti, strumento, nome, byte, ore_fa):
    import os
    import time
    dove = cache_strumenti.radice() / strumento / nome
    dove.mkdir(parents=True)
    (dove / "dati.bin").write_bytes(b"x" * byte)
    (dove / cache_strumenti.SEGNO).write_text(nome, encoding="utf-8")
    quando = time.time() - ore_fa * 3600
    os.utime(dove / cache_strumenti.SEGNO, (quando, quando))
    return dove


def test_il_tetto_cancella_le_cartelle_usate_meno_di_recente(tmp_path, monkeypatch):
    from tcv import cache_strumenti
    monkeypatch.setitem(cache_strumenti.TETTI, "clippy", 2500)
    vecchia = _cartella_usata(cache_strumenti, "clippy", "vecchia", 1000, 50)
    media = _cartella_usata(cache_strumenti, "clippy", "media", 1000, 30)
    in_uso = _cartella_usata(cache_strumenti, "clippy", "in-uso", 1000, 1)  # usata da poco: forse c'e' una scansione
    adesso = _cartella_usata(cache_strumenti, "clippy", "adesso", 1000, 100)  # quella appena usata: resta sempre
    assert cache_strumenti.rispetta_tetto("clippy", tenere=adesso) == [vecchia, media]
    assert in_uso.is_dir() and adesso.is_dir()
    assert cache_strumenti.rispetta_tetto("clippy", tenere=adesso) == []  # sopra il tetto, ma nessuna si puo' togliere
    assert cache_strumenti.occupazione()["clippy"][1] == 2


def test_svuota_cancella_solo_le_cartelle_di_tcv(tmp_path):
    from tcv import cache_strumenti, luoghi
    _cartella_usata(cache_strumenti, "clippy", "p1", 300, 0)
    _cartella_usata(cache_strumenti, "mypy", "p2", 200, 0)
    estranea = cache_strumenti.radice() / "clippy" / "non-di-tcv"
    estranea.mkdir()
    (luoghi.cache() / "versioni.json").write_text("{}", encoding="utf-8")
    assert cache_strumenti.svuota() >= 500
    assert cache_strumenti.occupazione() == {"clippy": (0, 0), "mypy": (0, 0)}
    assert estranea.is_dir() and not (luoghi.cache() / "versioni.json").exists()


def test_clippy_usa_la_cartella_stabile_e_rispetta_il_tetto(tmp_path, monkeypatch):
    from tcv import cache_strumenti
    from tcv.config import Config
    from tcv.runner import ProcResult
    from tcv.tools import clippy
    progetto, work = tmp_path / "p", tmp_path / "w"
    (progetto / "src").mkdir(parents=True)
    work.mkdir()
    (progetto / "Cargo.toml").write_text('[package]\nname = "p"\nversion = "0.1.0"\n', encoding="utf-8")
    (progetto / "src" / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
    comandi, tetti = [], []
    finito = '{"reason":"build-finished","success":true}\n'
    monkeypatch.setattr(clippy, "run", lambda cmd, **k: comandi.append(cmd) or ProcResult(0, finito, ""))
    monkeypatch.setattr(cache_strumenti, "rispetta_tetto", lambda s, tenere=None: tetti.append((s, tenere)) or [])
    ctx = build_context(progetto)
    clippy.Clippy().scan("cargo", ctx, Config(), work)
    stabile = cache_strumenti.cartella("clippy", progetto)
    assert comandi[-1][comandi[-1].index("--target-dir") + 1] == str(stabile) and tetti == [("clippy", stabile)]
    clippy.Clippy().scan("cargo", ctx, Config(cache_enabled=False), work)
    assert comandi[-1][comandi[-1].index("--target-dir") + 1] == str(work / "cargo-target") and len(tetti) == 1


def test_mypy_usa_la_cartella_stabile(tmp_path, monkeypatch):
    from tcv import cache_strumenti
    from tcv.config import Config
    from tcv.runner import ProcResult
    from tcv.tools import pytypes
    progetto, work = tmp_path / "p", tmp_path / "w"
    progetto.mkdir()
    work.mkdir()
    (progetto / "a.py").write_text("x: int = 1\n", encoding="utf-8")
    comandi = []
    monkeypatch.setattr(pytypes, "run", lambda cmd, **k: comandi.append(cmd) or ProcResult(0, "", ""))
    pytypes.Mypy().scan("mypy", build_context(progetto), Config(), work)
    stabile = cache_strumenti.cartella("mypy", progetto)
    assert comandi[-1][comandi[-1].index("--cache-dir") + 1] == str(stabile / "mypy-cache")


def test_dottore_dice_quanto_occupano_e_svuota(tmp_path, capsys, monkeypatch):
    from tcv import cache_strumenti
    # tcv dottore prova a scrivere in ogni cartella di TCV: mai in quella vera degli strumenti
    monkeypatch.setenv("TCV_TOOLS_DIR", str(tmp_path / "strumenti"))
    _cartella_usata(cache_strumenti, "clippy", "p1", 3 * 1024 * 1024, 0)
    main(["dottore"])
    riga = next(r for r in capsys.readouterr().out.splitlines() if "cache strumenti" in r)
    assert "clippy 3 MB in 1 progetti (tetto 2.0 GB)" in riga and "mypy 0 KB in 0 progetti" in riga
    main(["dottore", "--svuota-cache"])
    uscita = capsys.readouterr().out
    assert "svuotata: liberati 3 MB" in uscita and cache_strumenti.occupazione()["clippy"] == (0, 0)


@pytest.mark.skipif(not __import__("shutil").which("cargo"), reason="Rust non installato")
def test_clippy_vero_la_seconda_passata_riusa_la_compilazione(tmp_path):
    import subprocess

    from tcv import cache_strumenti
    from tcv.config import Config
    from tcv.tools import clippy
    if subprocess.run(["cargo", "clippy", "--version"], capture_output=True).returncode != 0:
        pytest.skip("clippy non installato")
    progetto, work = tmp_path / "p", tmp_path / "w"
    (progetto / "src").mkdir(parents=True)
    work.mkdir()
    (progetto / "Cargo.toml").write_text('[package]\nname = "p"\nversion = "0.1.0"\nedition = "2021"\n',
                                         encoding="utf-8")
    (progetto / "src" / "main.rs").write_text('fn main() {\n    let v: Option<u8> = None;\n    v.unwrap();\n}\n',
                                              encoding="utf-8")
    ctx = build_context(progetto)
    prima, _ = clippy.Clippy().scan("cargo", ctx, Config(), work)
    target = cache_strumenti.cartella("clippy", progetto)
    assert any(target.iterdir()) and not (work / "cargo-target").exists()
    dopo, _ = clippy.Clippy().scan("cargo", ctx, Config(), work)
    assert [(f.rule_id, f.path, f.line) for f in dopo] == [(f.rule_id, f.path, f.line) for f in prima]
    assert any(f.rule_id == "clippy::unwrap_used" for f in dopo)  # gli avvisi ripetuti da cargo, non persi
