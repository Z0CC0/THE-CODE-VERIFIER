"""Gruppo 9: probabili difetti e qualita' (pyright, ruff, clippy, file critici senza collaudi, mutazioni, squawk,
lychee, TODO vecchi). Nessun binario vero: le esecuzioni sono finte."""

import json
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from tcv.config import Config, _from_dict, restrict_untrusted
from tcv.context import build_context
from tcv.models import Category, Severity, Status, ToolState
from tcv.runner import ProcResult
from tests.test_triage import F, _ctx_with

# --- impostazioni ---------------------------------------------------------------------------------------------

def test_nuove_impostazioni_e_valori_di_default():
    cfg = _from_dict({})
    assert (cfg.types_pyright, cfg.mutation_enabled, cfg.links_online, cfg.todo_days) == (False, False, False, 180)
    assert cfg.mutation_timeout == 3600
    cfg = _from_dict({"types": {"pyright": True}, "mutation": {"enabled": True, "timeout": 120},
                      "links": {"online": True}, "todo": {"days": 30}})
    assert (cfg.types_pyright, cfg.mutation_enabled, cfg.mutation_timeout, cfg.links_online, cfg.todo_days) == \
        (True, True, 120, True, 30)
    eff = cfg.effective()
    assert eff["mutation"] == {"enabled": True, "timeout": 120} and eff["todo"] == {"days": 30}
    with pytest.raises(ValueError):
        _from_dict({"todo": {"days": 0}})
    with pytest.raises(ValueError):
        _from_dict({"mutation": {"timeout": 5}})


def test_il_modello_di_tcv_toml_si_legge():
    import tomllib

    from tcv.config import TEMPLATE
    dati = tomllib.loads(TEMPLATE)
    cfg = _from_dict(dati)
    assert cfg.todo_days == 180 and not cfg.mutation_enabled and not cfg.links_online


def test_progetto_non_fidato_spegne_mutazioni_e_rete_dei_link():
    cfg = _from_dict({"mutation": {"enabled": True}, "links": {"online": True}})
    restrict_untrusted(cfg)
    assert not cfg.mutation_enabled and not cfg.links_online
    assert any("[mutation]" in w and "[links].online" in w for w in cfg.warnings)


def test_impostazioni_nel_registro_dei_comandi():
    from tcv.comandi import IMPOSTAZIONI
    from tcv.config import KNOWN_KEYS
    for nome in ("pyright", "mutazioni", "link_online", "todo_giorni"):
        sez, chiave, _spec = IMPOSTAZIONI[nome]
        assert chiave in KNOWN_KEYS[sez]


def test_strumenti_registrati():
    from tcv.tools import all_tools
    nomi = [t.name for t in all_tools()]
    for nome in ("pyright", "squawk", "lychee", "todo", "copertura", "mutazioni"):
        assert nome in nomi


# --- 42: pyright ----------------------------------------------------------------------------------------------

PYRIGHT_JSON = json.dumps({"generalDiagnostics": [
    {"file": "{root}/src/db.py", "severity": "error", "message": "\"get\" is not a known attribute of \"None\"",
     "rule": "reportOptionalMemberAccess", "range": {"start": {"line": 4, "character": 0}}},
    {"file": "{root}/src/db.py", "severity": "error", "message": "Type \"int\" is not assignable",
     "rule": "reportAssignmentType", "range": {"start": {"line": 6, "character": 0}}},
    {"file": "{root}/src/db.py", "severity": "warning", "message": "Import \"x\" could not be resolved",
     "rule": "reportMissingImports", "range": {"start": {"line": 0, "character": 0}}},
    {"file": "{root}/src/db.py", "severity": "information", "message": "nota", "rule": "",
     "range": {"start": {"line": 1, "character": 0}}},
    {"file": "{root}/src/db.py", "severity": "warning", "message": "Variabile mai usata",
     "rule": "reportUnusedVariable", "range": {"start": {"line": 2, "character": 0}}},
], "summary": {}})


def _json_pyright(root: Path) -> str:
    return PYRIGHT_JSON.replace("{root}", root.as_posix())


def test_pyright_lettura_e_gravita(ctx):
    from tcv.tools.pytypes import parse_pyright
    out = parse_pyright(_json_pyright(ctx.root), ctx)
    assert [(f.rule_id, f.line, f.severity) for f in out] == [
        ("reportOptionalMemberAccess", 5, Severity.MEDIUM),   # righe da 0 in pyright
        ("reportAssignmentType", 7, Severity.MEDIUM),
        ("reportUnusedVariable", 3, Severity.INFO)]           # ambiente e informazioni saltati
    assert all(f.tool == "pyright" and f.path == "src/db.py" for f in out)


def test_pyright_parte_solo_se_configurato_o_chiesto(tmp_path, monkeypatch):
    from tcv.tools.pytypes import Pyright
    ctx = _ctx_with(tmp_path, {"a.py": "x = 1\n"})
    monkeypatch.setattr(Pyright, "executable", lambda self: None)
    t = Pyright()
    run = t.execute(ctx, Config(), tmp_path / "w")
    assert run.state is ToolState.SKIPPED and "pyright" in run.detail
    cfg = Config()
    cfg.richiesti = {"pyright"}
    assert t.execute(ctx, cfg, tmp_path / "w").state is ToolState.MISSING     # chiesto per nome: parte
    cfg = Config(types_pyright=True)
    assert t.execute(ctx, cfg, tmp_path / "w").state is ToolState.MISSING
    (tmp_path / "pyrightconfig.json").write_text("{}", encoding="utf-8")
    assert t.execute(build_context(tmp_path), Config(), tmp_path / "w").state is ToolState.MISSING


def test_pyright_con_la_configurazione_di_tcv(tmp_path, monkeypatch):
    from tcv.tools import pytypes
    ctx = _ctx_with(tmp_path, {"src/a.py": "x = 1\n"})
    visti = []

    def finto(cmd, cwd=None, timeout=900, env=None):
        visti.append(cmd)
        return ProcResult(1, _json_pyright(tmp_path).replace("src/db.py", "src/a.py"), "")
    monkeypatch.setattr(pytypes, "run", finto)
    cfg = Config(exclude=["vecchio/"])
    out, dettaglio = pytypes.Pyright().scan("pyright", ctx, cfg, tmp_path / "w")
    assert "configurazione di TCV" in dettaglio and len(out) == 3
    assert "-p" in visti[0] and "--threads" in visti[0]
    conf = json.loads((tmp_path / "w" / "pyright" / "pyrightconfig.json").read_text(encoding="utf-8"))
    assert conf["reportMissingImports"] == "none" and any("vecchio" in e for e in conf["exclude"])


def test_pyright_non_conta_gli_argomenti_spacchettati(tmp_path):
    from tcv.tools.pytypes import senza_conteggi_sbagliati
    ctx = _ctx_with(tmp_path, {"a.py": "f(\n    a,\n    *g(),\n    b,\n    c)\nh(1, 2, 3)\n"})
    falso = F(tool="pyright", rule_id="reportCallIssue", message="Expected 3 positional arguments",
              path="a.py", line=5, category=Category.BUG)
    vero = F(tool="pyright", rule_id="reportCallIssue", message="Expected 2 positional arguments",
             path="a.py", line=6, category=Category.BUG)
    assert senza_conteggi_sbagliati([falso, vero], ctx) == [vero]


def test_pyright_senza_configurazione_scende_di_un_gradino(tmp_path):
    from tcv.filters import soften_mypy_without_config
    ctx = _ctx_with(tmp_path, {"a.py": "x = 1\n"})
    f = F(tool="pyright", rule_id="reportOptionalMemberAccess", severity=Severity.MEDIUM, category=Category.BUG,
          path="a.py")
    soften_mypy_without_config([f], ctx)
    assert f.severity is Severity.LOW and "pyrightconfig.json" in f.notes[-1]
    ctx = _ctx_with(tmp_path, {"pyproject.toml": "[tool.pyright]\nstrict = []\n"})
    g = F(tool="pyright", rule_id="reportOptionalMemberAccess", severity=Severity.MEDIUM, category=Category.BUG,
          path="a.py")
    soften_mypy_without_config([g], ctx)
    assert g.severity is Severity.MEDIUM


def test_mypy_e_pyright_sulla_stessa_riga_sono_un_risultato_solo():
    from tcv.dedup import deduplicate
    m = F(tool="mypy", rule_id="union-attr", category=Category.BUG, severity=Severity.LOW, line=4)
    p = F(tool="pyright", rule_id="reportOptionalMemberAccess", category=Category.BUG, severity=Severity.LOW, line=4)
    altro = F(tool="pyright", rule_id="reportArgumentType", category=Category.BUG, severity=Severity.LOW, line=4)
    out = deduplicate([m, p, altro])
    assert len(out) == 2
    assert out[0].also_reported_by == ["pyright"] and out[1].rule_id == "reportArgumentType"


def test_mypy_e_pyright_non_raddoppiano_il_peso():
    from tcv.scoring import compute
    solo_mypy = [F(tool="mypy", rule_id="arg-type", category=Category.BUG, severity=Severity.LOW, line=i)
                 for i in range(10)]
    con_pyright = solo_mypy + [F(tool="pyright", rule_id="reportArgumentType", category=Category.BUG,
                                 severity=Severity.LOW, line=100 + i) for i in range(10)]
    assert compute(solo_mypy).quality_weight == compute(con_pyright).quality_weight == pytest.approx(2.5)


def test_pyright_si_installa_con_npm_a_parte():
    from tcv.setup import NPM_APARTE, PACKAGES
    assert PACKAGES["pyright"] == {NPM_APARTE: "pyright"}


# --- 43: ruff -------------------------------------------------------------------------------------------------

def test_ruff_regole_di_difetti_spiegate(ctx):
    from tcv.tools.ruff import DIFETTI, PREVIEW, SELECT, parse
    assert "PLW1641" in SELECT and "RUF034" in SELECT
    assert not set(PREVIEW.split(",")) & set(SELECT.split(","))
    dati = [{"code": "PLW1641", "message": "Object does not implement `__hash__` method",
             "filename": str(ctx.root / "src/db.py"), "location": {"row": 3}},
            {"code": "F401", "message": "unused", "filename": str(ctx.root / "src/db.py"), "location": {"row": 1}}]
    out = parse(json.dumps(dati), ctx)
    assert out[0].message.endswith("(Object does not implement `__hash__` method)") and "__eq__" in out[0].message
    assert out[0].severity is DIFETTI["PLW1641"][0]
    assert out[1].message == "unused"


def test_ruff_le_regole_in_anteprima_a_parte(ctx, monkeypatch):
    from tcv.tools import ruff
    visti = []

    def finto(cmd, cwd=None, timeout=900, env=None):
        visti.append(cmd)
        if "--preview" in cmd:
            return ProcResult(2, "", "unknown rule selector")
        return ProcResult(0, "[]", "")
    monkeypatch.setattr(ruff, "run", finto)
    out, dettaglio = ruff.Ruff().scan("ruff", ctx, Config(), ctx.root)
    assert out == [] and len(visti) == 2
    assert "anteprima" in dettaglio and "unknown rule selector" in dettaglio


# --- 44: clippy -----------------------------------------------------------------------------------------------

def _clippy(codice: str, file: str, testo: str, inizio: int = 1, fine: int | None = None) -> str:
    return json.dumps({"reason": "compiler-message", "message": {
        "level": "warning", "message": f"used `{codice}`", "code": {"code": codice}, "children": [],
        "spans": [{"is_primary": True, "file_name": file, "line_start": 7,
                   "text": [{"text": testo, "highlight_start": inizio,
                             "highlight_end": fine or len(testo) + 1}]}]}})


def test_clippy_crash_e_casi_innocui(ctx):
    from tcv.tools.clippy import parse
    righe = [
        _clippy("clippy::unwrap_used", "src/main.rs", "let v = conti.get(i).unwrap();"),
        _clippy("clippy::unwrap_used", "src/main.rs", "let g = stato.lock().unwrap();"),
        _clippy("clippy::expect_used", "src/main.rs", 'let u = APP_URL.parse().expect("indirizzo");'),
        _clippy("clippy::expect_used", "src/main.rs", 'tauri::Builder::default().run(ctx).expect("avvio");'),
        _clippy("clippy::unwrap_used", "build.rs", "let out = env::var(\"OUT_DIR\").unwrap();"),
        _clippy("clippy::unwrap_used", "C:/cargo-target/debug/build/x/out/gen.rs", "a.unwrap()"),
        _clippy("clippy::unwrap_used", "src/main.rs", "let n = testo.parse::<u32>().unwrap();"),
        _clippy("clippy::panic", "src/main.rs", 'panic!("mai")'),
        json.dumps({"reason": "build-finished", "success": True}),
    ]
    out, errori, ok = parse("\n".join(righe), ctx)
    assert ok and not errori
    assert [(f.rule_id, f.path) for f in out] == [("clippy::unwrap_used", "src/main.rs"),
                                                  ("clippy::unwrap_used", "src/main.rs"),
                                                  ("clippy::panic", "src/main.rs")]
    assert "crash" in out[0].message and out[0].message.endswith("(used `clippy::unwrap_used`)")


def test_clippy_guarda_solo_la_parte_evidenziata(ctx):
    from tcv.tools.clippy import parse
    testo = "let g = stato.lock().unwrap(); let v = x.get(0).unwrap();"
    inizio = testo.index("x.get") + 1
    out, _e, _ok = parse(_clippy("clippy::unwrap_used", "src/main.rs", testo, inizio), ctx)
    assert len(out) == 1


def test_clippy_chiede_i_lint_dei_crash():
    from tcv.tools.clippy import CRASH_ARGS
    assert CRASH_ARGS[:2] == ["-W", "clippy::unwrap_used"] and "clippy::panic" in CRASH_ARGS


# --- 46: file critici senza collaudi ---------------------------------------------------------------------------

COMPLESSA = "def calcola(x):\n" + "".join(f"    if x == {i}:\n        x += {i}\n" for i in range(12)) + \
    "    return x\n\n\ndef main():\n" + "".join(f"    if x == {i}:\n        pass\n" for i in range(12))


def test_copertura_letta_dai_report():
    from tcv.tools.copertura import leggi_cobertura, leggi_json, leggi_lcov
    xml = ('<coverage><sources><source>/p/src</source></sources><packages><package><classes>'
           '<class name="a" filename="pkg/a.py"><lines><line number="1" hits="1"/><line number="2" hits="0"/>'
           '</lines></class></classes></package></packages></coverage>')
    assert leggi_cobertura(xml) == {"pkg/a.py": {1}}
    assert leggi_lcov("SF:src/a.py\nDA:1,3\nDA:2,0\nend_of_record\n") == {"src/a.py": {1}}
    assert leggi_json(json.dumps({"files": {"a.py": {"executed_lines": [3, 4]}}})) == {"a.py": {3, 4}}
    assert leggi_json("non json") == {}


def test_copertura_funzione_complessa_mai_eseguita(tmp_path):
    from tcv.tools.copertura import Copertura
    sorgente = COMPLESSA.replace("def main():", "def esegui(x):")
    eseguita = sorgente.splitlines().index("def esegui(x):") + 2
    _ctx_with(tmp_path, {"src/conti.py": sorgente, "tests/test_conti.py": "def test_x():\n    pass\n"})
    xml = (f'<coverage><sources><source>{(tmp_path / "src").as_posix()}</source></sources><packages><package>'
           f'<classes><class name="c" filename="conti.py"><lines><line number="{eseguita}" hits="1"/>'
           f'<line number="{eseguita + 1}" hits="0"/></lines></class></classes></package></packages></coverage>')
    (tmp_path / "coverage.xml").write_text(xml, encoding="utf-8")
    os.utime(tmp_path / "coverage.xml", (time.time() + 10, time.time() + 10))
    out, dettaglio = Copertura().scan(None, build_context(tmp_path), Config(), tmp_path)
    assert len(out) == 1 and "'calcola'" in out[0].message and "report di copertura" in out[0].message
    assert out[0].severity is Severity.INFO and out[0].line == 1 and "coverage.xml" in dettaglio


def test_copertura_report_vecchio_vale_il_nome(tmp_path):
    from tcv.tools.copertura import Copertura
    _ctx_with(tmp_path, {"src/conti.py": COMPLESSA, "tests/test_altro.py": "import conti\n",
                         "lcov.info": "SF:src/conti.py\nDA:2,1\nend_of_record\n"})
    os.utime(tmp_path / "lcov.info", (time.time() - 3600, time.time() - 3600))
    out, dettaglio = Copertura().scan(None, build_context(tmp_path), Config(), tmp_path)
    assert out == [] and "cambiati dopo il report" in dettaglio


def test_copertura_senza_report_per_nome(tmp_path):
    from tcv.tools.copertura import Copertura
    ctx = _ctx_with(tmp_path, {"src/conti.py": COMPLESSA, "src/cassa.py": COMPLESSA,
                               "src/collaudo_campo.py": COMPLESSA,
                               "tests/test_x.py": "from src import cassa\n"})
    out, dettaglio = Copertura().scan(None, ctx, Config(), tmp_path)
    assert [f.path for f in out] == ["src/conti.py"] and "nomina" in out[0].message
    assert "'main'" not in out[0].message and "nessun report" in dettaglio


def test_copertura_non_parte_se_ci_pensa_tests(tmp_path):
    from tcv.tools.copertura import Copertura
    ctx = _ctx_with(tmp_path, {"src/conti.py": COMPLESSA, "tests/test_x.py": "pass\n"})
    run = Copertura().execute(ctx, Config(tests_enabled=True), tmp_path / "w")
    assert run.state is ToolState.SKIPPED and "tests" in run.detail
    ctx = _ctx_with(tmp_path / "b", {"src/conti.py": COMPLESSA})
    assert Copertura().execute(ctx, Config(), tmp_path / "w").state is ToolState.SKIPPED


# --- 47: mutazioni --------------------------------------------------------------------------------------------

def test_mutazioni_spente_di_default_e_mai_con_untrusted(tmp_path):
    from tcv.tools.mutazioni import Mutazioni
    ctx = _ctx_with(tmp_path, {"src/conti.py": "def f():\n    return 1\n", "tests/test_conti.py": "pass\n"})
    run = Mutazioni().execute(ctx, Config(), tmp_path / "w")
    assert run.state is ToolState.SKIPPED and "--only mutazioni" in run.detail
    cfg = Config(mutation_enabled=True, untrusted=True)
    run = Mutazioni().execute(ctx, cfg, tmp_path / "w")
    assert run.state is ToolState.SKIPPED and "non fidato" in run.detail


def test_mutazioni_mutmut_finto(tmp_path, monkeypatch):
    from tcv.tools import mutazioni
    ctx = _ctx_with(tmp_path / "p", {"src/conti.py": "def somma(a, b):\n    return a + b\n\n\ndef zero():\n    return 0\n",
                                     "tests/test_conti.py": "pass\n", ".git/HEAD": "ref\n"})
    chiamate = []

    def finto(cmd, cwd=None, timeout=900, env=None):
        chiamate.append((cmd, cwd))
        if cmd[-2:] == ["mutmut", "run"]:
            meta = Path(cwd) / "mutants" / "src" / "conti.py.meta"
            meta.parent.mkdir(parents=True)
            meta.write_text(json.dumps({"exit_code_by_key": {
                "src.conti.x_somma__mutmut_1": 0, "src.conti.x_somma__mutmut_2": 0,
                "src.conti.x_somma__mutmut_3": 1, "src.conti.x_zero__mutmut_1": None}}), encoding="utf-8")
        return ProcResult(0, "", "")
    monkeypatch.setattr(mutazioni, "run", finto)
    cfg = Config()
    cfg.richiesti = {"mutazioni"}
    run = mutazioni.Mutazioni().execute(ctx, cfg, tmp_path / "w")
    assert run.state is ToolState.OK, run.detail
    assert [(f.path, f.line, f.severity) for f in run.findings] == [("src/conti.py", 1, Severity.LOW)]
    assert "2 mutazioni sopravvissute" in run.findings[0].message and "'somma'" in run.findings[0].message
    assert "1 mutazioni su 3" in run.detail
    copia = Path(chiamate[-1][1])
    assert copia != ctx.root and not (copia / ".git").exists()     # su una copia, mai nel progetto
    assert not (ctx.root / "mutants").exists()


def test_mutazioni_mutmut_mancante(tmp_path, monkeypatch):
    from tcv.tools import mutazioni
    ctx = _ctx_with(tmp_path / "p", {"a.py": "x = 1\n", "tests/test_a.py": "pass\n"})
    monkeypatch.setattr(mutazioni, "run", lambda cmd, **k: ProcResult(1, "", "No module named mutmut"))
    run = mutazioni.Mutazioni().execute(ctx, Config(mutation_enabled=True), tmp_path / "w")
    assert run.state is ToolState.FAILED and "pip install mutmut" in run.detail


def test_mutazioni_report_di_stryker():
    from tcv.tools.mutazioni import leggi_stryker
    righe, uccise, totale = leggi_stryker(json.dumps({"files": {"src/a.js": {"mutants": [
        {"status": "Killed", "location": {"start": {"line": 1}}},
        {"status": "Survived", "location": {"start": {"line": 4}}},
        {"status": "NoCoverage", "location": {"start": {"line": 9}}},
        {"status": "CompileError", "location": {"start": {"line": 2}}}]}}}))
    assert righe == {"src/a.js": [4, 9]} and (uccise, totale) == (1, 3)


# --- 49: squawk -----------------------------------------------------------------------------------------------

MIGRAZIONE = ("ALTER TABLE conti ADD COLUMN saldo int NOT NULL;\n"
              "CREATE INDEX conti_saldo ON conti (saldo);\n"
              "CREATE TABLE nuova (id int);\n"
              "CREATE INDEX nuova_id ON nuova (id);\n")


def _squawk(file: str, riga: int, regola: str, messaggio: str = "m") -> dict:
    return {"file": file, "line": riga, "column": 0, "level": "Warning", "message": messaggio, "rule_name": regola,
            "line_end": riga, "column_end": 1, "note": None, "help": None}


def test_squawk_lettura(tmp_path):
    from tcv.tools.squawk import parse_squawk
    ctx = _ctx_with(tmp_path, {"db/migrations/001.sql": MIGRAZIONE, "db/migrations/002.sql": "CREAT x;\n"})
    dati = [_squawk("db/migrations/001.sql", 0, "adding-required-field"),
            _squawk("db/migrations/001.sql", 1, "require-concurrent-index-creation"),
            _squawk("db/migrations/001.sql", 3, "require-concurrent-index-creation"),   # tabella appena creata
            _squawk("db/migrations/001.sql", 0, "prefer-bigint-over-int"),             # stile: non tenuta
            _squawk("db/migrations/002.sql", 0, "syntax-error")]
    out, rotti = parse_squawk(json.dumps(dati), ctx)
    assert [(f.rule_id, f.line) for f in out] == [("adding-required-field", 1),
                                                  ("require-concurrent-index-creation", 2)]
    assert rotti == {"db/migrations/002.sql"}
    assert all(f.category is Category.BUG for f in out) and "(m)" in out[1].message


def test_squawk_solo_migrazioni_di_postgres(tmp_path, monkeypatch):
    from tcv.tools import squawk
    ctx = _ctx_with(tmp_path, {"supabase/migrations/001.sql": MIGRAZIONE,
                               "migrations/002.sql": "CREATE TABLE a (id INTEGER PRIMARY KEY AUTOINCREMENT);\n",
                               "schema.sql": "CREATE INDEX x ON y (z);\n"})
    assert squawk.migrazioni(ctx) == ["migrations/002.sql", "supabase/migrations/001.sql"] or \
        sorted(squawk.migrazioni(ctx)) == ["migrations/002.sql", "supabase/migrations/001.sql"]
    visti = []

    def finto(cmd, cwd=None, timeout=900, env=None):
        visti.append(cmd)
        return ProcResult(1, json.dumps([_squawk("supabase/migrations/001.sql", 1,
                                                 "require-concurrent-index-creation")]), "")
    monkeypatch.setattr(squawk, "run", finto)
    out, dettaglio = squawk.Squawk().scan("squawk", ctx, Config(), tmp_path)
    assert len(out) == 1 and visti[0][-1] == "supabase/migrations/001.sql" and len(visti[0]) == 4
    assert "SQLite o MySQL" in dettaglio
    assert not squawk.Squawk().applicable(_ctx_with(tmp_path / "b", {"schema.sql": "x"}))[0]


def test_squawk_e_lychee_nel_catalogo():
    from tcv.download import CATALOG
    for nome in ("squawk", "lychee"):
        fonte = CATALOG[nome]
        assert ("windows", "x64") in fonte.assets and ("linux", "x64") in fonte.assets


# --- 51: lychee -----------------------------------------------------------------------------------------------

def _lychee(root: Path) -> str:
    readme = (root / "README.md").as_posix()
    base = "file:///" + root.as_posix().lstrip("/")
    return json.dumps({"total": 4, "error_map": {readme: [
        {"url": f"{base}/docs/manca.md", "status": {"text": "Cannot find file", "details": "x"},
         "span": {"line": 3, "column": 1}},
        {"url": f"{base}/README.md#nessuna", "status": {"text": "Cannot find fragment"}, "span": {"line": 5}},
        {"url": f"{base}/issues", "status": {"text": "Cannot find file"}, "span": {"line": 6}},
        {"url": "https://example.invalid/", "status": {"text": "Network error"}, "span": {"line": 8}},
    ]}})


def test_lychee_lettura(tmp_path):
    from tcv.tools.lychee import parse_lychee
    ctx = _ctx_with(tmp_path, {"README.md": "# a\n"})
    out = parse_lychee(_lychee(tmp_path), ctx)
    assert [(f.rule_id, f.line) for f in out] == [("file-mancante", 3), ("ancora-rotta", 5),
                                                  ("link-esterno-rotto", 8)]    # ../../issues: pagina di GitHub
    assert "docs/manca.md" in out[0].message and "README.md#nessuna" in out[1].message
    assert all(f.path == "README.md" and f.category is Category.QUALITY for f in out)


@pytest.mark.parametrize("online,untrusted,offline", [(False, False, True), (True, False, False),
                                                      (True, True, True)])
def test_lychee_rete_solo_se_chiesta(tmp_path, monkeypatch, online, untrusted, offline):
    from tcv.tools import lychee
    ctx = _ctx_with(tmp_path, {"README.md": "# a\n", "docs/b.markdown": "x\n", "a.txt": "x"})
    visti = []

    def finto(cmd, cwd=None, timeout=900, env=None):
        visti.append(cmd)
        return ProcResult(2, _lychee(tmp_path), "")
    monkeypatch.setattr(lychee, "run", finto)
    out, _dettaglio = lychee.Lychee().scan("lychee", ctx, Config(links_online=online, untrusted=untrusted),
                                           tmp_path)
    assert ("--offline" in visti[0]) is offline and "--include-fragments" in visti[0]
    assert sorted(visti[0][-2:]) == ["README.md", "docs/b.markdown"] and len(out) == 3


def test_lychee_errore_vero(tmp_path, monkeypatch):
    from tcv.tools import lychee
    from tcv.tools.base import ToolFailure
    ctx = _ctx_with(tmp_path, {"README.md": "# a\n"})
    monkeypatch.setattr(lychee, "run", lambda cmd, **k: ProcResult(3, "", "Error: config"))
    with pytest.raises(ToolFailure, match="config"):
        lychee.Lychee().scan("lychee", ctx, Config(), tmp_path)


# --- 52: TODO vecchi ------------------------------------------------------------------------------------------

def test_todo_solo_nei_commenti():
    from tcv.tools.todo import commenti
    testo = ("x = 1  # TODO: togliere\n"
             "// FIXME rompe con zero\n"
             "/* XXX */\n"
             "todo_list = []\n"
             "    # HACK(mario): giro intorno\n"
             "s = 'TODOS'\n"
             "-- TODO migrare\n")
    assert [(n, m, t) for n, m, t in commenti(testo)] == [
        (1, "TODO", "togliere"), (2, "FIXME", "rompe con zero"), (3, "XXX", ""),
        (5, "HACK", "mario): giro intorno"), (7, "TODO", "migrare")]


def test_todo_date_da_git_blame():
    from tcv.tools.todo import date_blame
    porcelain = ("a" * 40 + " 3 3 1\nauthor x\nauthor-time 1600000000\nfilename a.py\n\t# TODO\n"
                 + "0" * 40 + " 9 9 1\nauthor Not Committed Yet\nauthor-time 1700000000\nfilename a.py\n\t# FIXME\n")
    assert date_blame(porcelain) == {3: 1600000000}


@pytest.mark.skipif(not shutil.which("git"), reason="git non installato")
def test_todo_vecchi_con_git_vero(tmp_path):
    from tcv.tools.todo import Todo
    (tmp_path / "a.py").write_text("x = 1  # TODO: vecchio\n", encoding="utf-8")

    def git(*args, data=None):
        env = {**os.environ, **({"GIT_AUTHOR_DATE": data, "GIT_COMMITTER_DATE": data} if data else {})}
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false",
                        *args], cwd=tmp_path, check=True, capture_output=True, env=env)
    git("init", "-q")
    git("add", "a.py")
    git("commit", "-q", "-m", "uno", data="2020-01-01T12:00:00")
    with (tmp_path / "a.py").open("a", encoding="utf-8") as f:
        f.write("y = 2  # FIXME: nuovo\n")
    git("commit", "-q", "-am", "due")
    with (tmp_path / "a.py").open("a", encoding="utf-8") as f:
        f.write("z = 3  # TODO: non committato\n")
    ctx = build_context(tmp_path)
    assert ctx.is_git_repo
    out, dettaglio = Todo().scan(None, ctx, Config(), tmp_path)
    assert [(f.rule_id, f.line, f.severity) for f in out] == [("todo-vecchio", 1, Severity.INFO)]
    assert "2020-01-01" in out[0].message and "vecchio" in out[0].message and "3 commenti" in dettaglio
    out, _d = Todo().scan(None, ctx, Config(todo_days=36500), tmp_path)
    assert out == []


def test_todo_serve_git(tmp_path):
    from tcv.tools.todo import Todo
    ctx = _ctx_with(tmp_path, {"a.py": "# TODO: x\n"})
    run = Todo().execute(ctx, Config(), tmp_path / "w")
    assert run.state is ToolState.SKIPPED and "git" in run.detail


def test_nuovi_risultati_non_pesano_se_informativi():
    from tcv.scoring import compute
    righe = [F(tool="todo", rule_id="todo-vecchio", category=Category.QUALITY, severity=Severity.INFO, line=i)
             for i in range(50)]
    assert compute(righe).quality_weight == 0
    assert all(f.status is Status.ACTIVE for f in righe)
