"""Gruppo 2: TypeScript, codice duplicato, espressioni regolari lente, workflow, file di configurazione."""

import json


from tcv.models import Severity


def test_redos_patterns():
    from tcv.tools.redos import analizza, lento
    lenti = [r"(a+)+$", r"^(\w+\s?)*$", r"(.*,)*x", r"([a-z]+)*", r"(?:\s*,\s*)+", r"(x+x+)+y",
             r"^(([a-z])+.)+[A-Z]([a-z])+$", r"(\s*\w+\s*)+"]
    sani = [r"(a|aa)+", r"(a+b)+", r"^\d+(\.\d+)?$", r"(\d{1,3}\.){3}\d{1,3}", r"(\w+[-.])*\w+@", r"^(\d+-)*\d+$",
            r"(?>a+)+", r"(\w+\s)+", r"\p{L}+"]
    assert [s for s in lenti if not lento(s)] == [] and [s for s in sani if lento(s)] == []
    js = "const a = /^(\\w+\\s?)*$/;\nconst b = x / 2 / y;\nconst c = new RegExp('(a+)+');\n"
    assert [(f.line, f.severity) for f in analizza("a.js", js, False)] == [(1, Severity.LOW), (3, Severity.LOW)]
    py = 'import re\nP = re.compile(r"(\\d+)*$")\n'
    assert [(f.line, f.severity) for f in analizza("a.py", py, True)] == [(2, Severity.MEDIUM)]


def test_config_files(tmp_path):
    from tcv.tools.configurazioni import controlla, senza_commenti
    assert json.loads(senza_commenti('{"a": 1, // c\n "b": "x//y", /* z */ "c": [1,],}')) == {"a": 1, "b": "x//y",
                                                                                             "c": [1]}
    assert controlla("tsconfig.json", '{"compilerOptions": {"strict": true,}, // ok\n}') == []
    rotto = controlla("web/package.json", '{"name": "x",, }')
    assert [(f.rule_id, f.severity) for f in rotto] == [("config-non-valida", Severity.MEDIUM)]
    doppi = controlla("package.json", json.dumps({"scripts": [], "dependencies": {"a": "1"},
                                                  "devDependencies": {"a": "2"}}))
    assert sorted(f.rule_id for f in doppi) == ["package-json-campo", "package-json-doppione"]
    assert controlla("altro.json", "{rotto") == []


def test_parsers_tsc_jscpd_actionlint(ctx):
    from tcv.tools.actionlint import parse_actionlint
    from tcv.tools.jscpd import parse_jscpd
    from tcv.tools.typescript import parse_tsc
    tsc = ("src/a.ts(3,5): error TS2322: Type 'string' is not assignable to type 'number'.\n"
           "src/b.ts(1,20): error TS2307: Cannot find module 'x' or its corresponding type declarations.\n")
    assert [(f.rule_id, f.path, f.line) for f in parse_tsc(tsc, ctx)] == [("TS2322", "src/a.ts", 3)]
    j = {"duplicates": [{"format": "javascript", "lines": 45, "tokens": 300,
                         "firstFile": {"name": "a.js", "start": 10, "end": 55},
                         "secondFile": {"name": "b.js", "start": 1, "end": 46}},
                        {"format": "python", "lines": 12, "tokens": 120,
                         "firstFile": {"name": "c.py", "start": 1, "end": 12},
                         "secondFile": {"name": "c.py", "start": 40, "end": 51}}]}
    out = parse_jscpd(json.dumps(j), ctx)
    assert [(f.path, f.line, f.severity) for f in out] == [("a.js", 10, Severity.LOW), ("c.py", 1, Severity.INFO)]
    assert "b.js:1-46" in out[0].message and "righe 40-51" in out[1].message
    a = [{"message": "property \"x\" is not defined", "filepath": ".github/workflows/ci.yml", "line": 7,
          "kind": "expression"},
         {"message": "SC2086", "filepath": ".github/workflows/ci.yml", "line": 9, "kind": "shellcheck"}]
    assert [(f.rule_id, f.severity) for f in parse_actionlint(json.dumps(a), ctx)] == [
        ("expression", Severity.MEDIUM), ("shellcheck", Severity.LOW)]


def test_tsc_needs_dependencies(tmp_path, monkeypatch):
    from tcv.context import build_context
    from tcv.tools.typescript import Tsc
    (tmp_path / "tsconfig.json").write_text("{}", encoding="utf-8")
    (tmp_path / "a.ts").write_text("export const a = 1;\n", encoding="utf-8")
    ok, perche = Tsc().applicable(build_context(tmp_path))
    assert not ok and "node_modules" in perche
    (tmp_path / ".tcv.toml").write_text('[typescript]\ndipendenze = "installa"\n', encoding="utf-8")
    assert Tsc().applicable(build_context(tmp_path))[0]


def test_eslint_ts_config_is_written_in_the_scan_workdir(tmp_path, monkeypatch):
    """La configurazione per TypeScript va nella cartella di lavoro della scansione e cerca typescript-eslint
    nella cartella degli strumenti: in quella, condivisa dalle copie di TCV, non si scrive niente."""
    from tcv import setup
    from tcv.tools import extra
    cartella = tmp_path / "eslint" / "node"
    monkeypatch.setattr(setup, "node_dir", lambda tool: cartella)
    assert extra._eslint_ts() is None and extra.ESLint().da_completare()
    (cartella / "node_modules" / "typescript-eslint").mkdir(parents=True)
    binario = cartella / "node_modules" / ".bin"
    binario.mkdir()
    for nome in ("eslint", "eslint.cmd"):
        (binario / nome).write_text("x", encoding="utf-8")
        (binario / nome).chmod(0o755)
    assert extra._eslint_ts()
    lavoro = tmp_path / "lavoro"
    lavoro.mkdir()
    config = extra._config_ts(lavoro)
    testo = config.read_text(encoding="utf-8")
    assert config.parent == lavoro and 'carica("typescript-eslint")' in testo and extra.TCV_ESLINT.as_uri() in testo
    assert f"createRequire({json.dumps(str(cartella / 'package.json'))})" in testo
    assert "no-unsanitized" not in testo and extra.ESLint().da_completare()  # manca il plugin dell'HTML
    assert sorted(p.name for p in cartella.iterdir()) == ["node_modules"]
    (cartella / "node_modules" / "eslint-plugin-no-unsanitized").mkdir()
    assert not extra.ESLint().da_completare()
