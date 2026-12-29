from tcv.config import Config, Suppression, load_config
from tcv.dedup import deduplicate
from tcv.filters import triage
from tcv.models import Category, Finding, Severity, Status
from tcv.scoring import compute
from tcv.tools.supplychain import check_dockerfile, check_requirements, check_workflow


def F(**kw):
    base = dict(tool="bandit", rule_id="X", message="m", severity=Severity.MEDIUM,
                category=Category.SECURITY, path="src/db.py", line=1)
    base.update(kw)
    return Finding(**base)


def test_assert_in_tests_suppressed(ctx):
    f = F(rule_id="B101", path="tests/test_db.py", severity=Severity.LOW)
    triage([f], ctx, Config())
    assert f.status is Status.SUPPRESSED


def test_assert_outside_tests_kept(ctx):
    f = F(rule_id="B101", path="src/db.py", severity=Severity.LOW)
    triage([f], ctx, Config())
    assert f.status is Status.ACTIVE


def test_framework_mismatch(ctx):
    f = F(tool="opengrep", rule_id="python.sqlalchemy.security.sqlalchemy-execute-raw-query",
          severity=Severity.HIGH, cwe=["CWE-89"])
    triage([f], ctx, Config())
    assert f.status is Status.SUPPRESSED and "sqlalchemy" in f.notes[0]


def test_framework_match_kept(project):
    from tcv.context import build_context
    (project / "src" / "orm.py").write_text("from sqlalchemy import text\n", encoding="utf-8")
    ctx = build_context(project)
    f = F(tool="opengrep", rule_id="python.sqlalchemy.security.sqlalchemy-execute-raw-query")
    triage([f], ctx, Config())
    assert f.status is Status.ACTIVE


def test_weak_hash_downgraded_and_usedforsecurity_suppressed(ctx):
    md5 = F(rule_id="B324", line=6, severity=Severity.HIGH)
    sha1 = F(rule_id="B324", line=9, severity=Severity.HIGH)
    triage([md5, sha1], ctx, Config())
    assert md5.status is Status.ACTIVE and md5.severity is Severity.LOW
    assert md5.original_severity is Severity.HIGH
    assert sha1.status is Status.SUPPRESSED


def test_security_in_tests_downgraded(ctx):
    f = F(rule_id="B602", path="tests/test_db.py", severity=Severity.HIGH)
    triage([f], ctx, Config())
    assert f.severity is Severity.MEDIUM


def test_config_suppression(ctx):
    cfg = Config(suppressions=[Suppression(rule="B608", reason="allow-list", path="src/*.py")])
    f = F(rule_id="B608")
    g = F(rule_id="B608", path="other/x.py")
    triage([f, g], ctx, cfg)
    assert f.status is Status.SUPPRESSED and g.status is Status.ACTIVE


def test_load_config(project):
    (project / ".tcv.toml").write_text(
        '[scan]\nexclude=["vendor/"]\ndisable=["Ruff"]\n'
        '[semgrep]\nconfig=["p/python"]\n'
        '[[suppress]]\nrule="B608"\nreason="ok"\n', encoding="utf-8")
    cfg = load_config(project)
    assert cfg.exclude == ["vendor/"] and cfg.disable == ["ruff"]
    assert cfg.semgrep_config == ["p/python"] and cfg.suppressions[0].rule == "B608"


def test_dedup_merges_same_cwe_keeps_highest():
    a = F(tool="bandit", rule_id="B602", cwe=["CWE-78"], severity=Severity.MEDIUM)
    b = F(tool="opengrep", rule_id="shell-true", cwe=["CWE-78"], severity=Severity.HIGH)
    c = F(tool="bandit", rule_id="B608", cwe=["CWE-89"])
    out = deduplicate([a, b, c])
    assert len(out) == 2
    merged = next(f for f in out if f.cwe == ["CWE-78"])
    assert merged.tool == "opengrep" and merged.also_reported_by == ["bandit"]


def test_dedup_overlapping_cwe_lists_and_same_rule():
    a = F(tool="opengrep", rule_id="mutable-tag", cwe=["CWE-1357", "CWE-353"], category=Category.SECURITY)
    b = F(tool="supplychain", rule_id="unpinned-action", cwe=["CWE-829", "CWE-1357"],
          category=Category.SUPPLY_CHAIN, severity=Severity.LOW)
    c = F(tool="ruff", rule_id="F401", cwe=[])
    d = F(tool="ruff", rule_id="F401", cwe=[])
    out = deduplicate([a, b, c, d])
    assert len(out) == 2
    # la regola di TCV vince, gravita' compresa: la corregge tcv fix e sa se l'azione e' di GitHub o di terzi
    assert out[0].tool == "supplychain" and out[0].also_reported_by == ["opengrep"]
    assert out[0].severity is Severity.LOW and "CWE-353" in out[0].cwe


def test_score_ignores_suppressed_and_weights_severity():
    many_low = [F(severity=Severity.LOW) for _ in range(10)]
    noise = [F(severity=Severity.HIGH) for _ in range(1000)]
    for n in noise:
        n.status = Status.SUPPRESSED
    s = compute(many_low + noise)
    assert s.security == 80  # W = 5 -> 100/1.25
    assert compute([]).security == 100
    assert compute([F(severity=Severity.HIGH), F(severity=Severity.HIGH)]).security == 50


def test_style_does_not_hit_security_score():
    s = compute([F(category=Category.BUG, severity=Severity.HIGH)])
    assert s.security == 100 and s.quality < 100


def test_supplychain_checks():
    reqs = check_requirements("requirements.txt", "pandas\nnumpy==1.2\n# c\n-r x.txt\ngit+https://x\nrequests>=2 # c\n")
    assert [f.line for f in reqs] == [1, 6]
    wf = check_workflow("ci.yml", "steps:\n  - uses: actions/checkout@v4\n  - uses: a/b@" + "a" * 40 + "\n  - uses: ./local\n")
    assert len(wf) == 1 and "checkout@v4" in wf[0].message
    df = check_dockerfile("Dockerfile", "FROM python\nFROM node:20\nFROM scratch\nFROM alpine:latest AS x\n")
    assert [f.line for f in df] == [1, 4]


# ------------------------------------------------- meno rumore (0.4.5)
def _ctx_with(tmp_path, files):
    from tcv.context import build_context
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return build_context(tmp_path)


def test_tests_do_not_count_but_secrets_do(ctx):
    bug = F(tool="ruff", rule_id="F405", category=Category.BUG, path="engine/collaudi/test_a.py", severity=Severity.LOW)
    sec = F(tool="gitleaks", rule_id="k", category=Category.SECRET, path="tests/test_k.py", severity=Severity.HIGH)
    prod = F(tool="ruff", rule_id="F405", category=Category.BUG, path="engine/a.py", severity=Severity.LOW)
    triage([bug, sec, prod], ctx, Config())
    assert bug.in_test and sec.in_test and not prod.in_test
    s = compute([bug, sec, prod])
    assert s.in_tests == 1 and s.quality_weight == 0.5 and s.security_weight == 10.0
    assert s.to_dict()["in_collaudi"] == 1


def test_ruff_and_bandit_twins_merge():
    a = F(tool="ruff", rule_id="S110", path="a.py", line=3, severity=Severity.MEDIUM, category=Category.BUG)
    b = F(tool="bandit", rule_id="B110", path="a.py", line=3, severity=Severity.LOW, cwe=["CWE-703"])
    out = deduplicate([a, b])
    assert len(out) == 1 and out[0].also_reported_by


def test_known_false_positive_patterns(tmp_path):
    ctx = _ctx_with(tmp_path, {
        "net.py": ('import urllib.request\nAPI = "http://127.0.0.1:8731"\n\n'
                   'def a(p):\n    req = urllib.request.Request(API + p)\n    return urllib.request.urlopen(req)\n\n'
                   'def b():\n    url = ("https://example.org/x"\n           "?y=1")\n'
                   '    return urllib.request.urlopen(url)\n\n'
                   'def c(u):\n    return urllib.request.urlopen(u)\n'),
        "db.py": ('def f(cx, ids, cols):\n    segni = ",".join("?" * len(ids))\n'
                  '    cx.execute(f"DELETE FROM t WHERE id IN ({segni})", ids)\n'
                  '    cx.execute(f"SELECT {cols} FROM t")\n'),
        "err.py": ('def f():\n    try:\n        g()\n    except Exception:  # se manca, pazienza\n        pass\n'
                   '    try:\n        g()\n    except Exception:\n        pass\n'),
    })
    url_locale = F(rule_id="B310", path="net.py", line=6)
    url_fisso = F(rule_id="B310", path="net.py", line=11)
    url_libero = F(rule_id="B310", path="net.py", line=14)
    sql_segni = F(rule_id="B608", path="db.py", line=3, cwe=["CWE-89"])
    sql_colonne = F(rule_id="B608", path="db.py", line=4, cwe=["CWE-89"])
    muto_spiegato = F(tool="ruff", rule_id="S110", path="err.py", line=4, category=Category.BUG)
    muto = F(tool="ruff", rule_id="S110", path="err.py", line=8, category=Category.BUG)
    sub = F(rule_id="B603", path="net.py", line=1, severity=Severity.LOW)
    tutti = [url_locale, url_fisso, url_libero, sql_segni, sql_colonne, muto_spiegato, muto, sub]
    triage(tutti, ctx, Config())
    assert url_locale.status is Status.SUPPRESSED and "locale" in url_locale.notes[-1]
    assert url_fisso.status is Status.SUPPRESSED and "file://" in url_fisso.notes[-1]
    assert url_libero.status is Status.ACTIVE and url_libero.severity is Severity.MEDIUM
    assert sql_segni.severity is Severity.INFO and "parametri" in sql_segni.notes[0] and "scritto tutto" in sql_segni.notes[1]
    assert sql_colonne.severity is Severity.MEDIUM and not sql_colonne.notes
    assert muto_spiegato.severity is Severity.INFO and muto.severity is Severity.MEDIUM
    assert sub.severity is Severity.INFO and "lista" in sub.notes[-1]


def test_one_rule_weighs_at_most_five_findings_in_quality():
    bugs = [F(tool="mypy", rule_id="arg-type", category=Category.BUG, line=i, severity=Severity.MEDIUM)
            for i in range(300)]
    other = F(tool="ruff", rule_id="B023", category=Category.BUG, severity=Severity.LOW)
    sec = [F(rule_id="B608", line=i, severity=Severity.MEDIUM) for i in range(10)]
    s = compute([*bugs, other, *sec])
    assert s.quality_weight == 5 * 3 + 0.5 and s.security_weight == 30  # la sicurezza resta piena


def test_mypy_softer_without_its_configuration(tmp_path):
    from tcv.context import build_context
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    f = F(tool="mypy", rule_id="arg-type", category=Category.BUG, path="a.py", severity=Severity.MEDIUM)
    triage([f], build_context(tmp_path), Config())
    assert f.severity is Severity.INFO and "non configura mypy" in f.notes[-1]  # 1.1.4: indizio, a info
    (tmp_path / "pyproject.toml").write_text("[tool.mypy]\nstrict = true\n", encoding="utf-8")
    g = F(tool="mypy", rule_id="arg-type", category=Category.BUG, path="a.py", severity=Severity.MEDIUM)
    triage([g], build_context(tmp_path), Config())
    assert g.severity is Severity.MEDIUM


def test_known_public_keys_and_firebase_web_config(tmp_path):
    chiave = "AIza" + "SyDLEeFI5OtFBwYBIoK_jj5m32rZK5CkCXA"  # la chiave pubblica di Google Traduttore (gtx)
    altra = "AIza" + "Sy" + "A" * 33
    ctx = _ctx_with(tmp_path, {
        "translate.ts": f'const url = "https://translate-pa.googleapis.com/v1/translate?key={chiave}";\n',
        "fb.js": f'const firebaseConfig = {{\n  apiKey: "{altra}",\n  authDomain: "x.firebaseapp.com",\n}};\n',
        "server.py": f'GOOGLE_KEY = "{altra}"\n',
    })
    pubblica = F(tool="gitleaks", rule_id="gcp-api-key", category=Category.SECRET, path="translate.ts", line=1,
                 severity=Severity.HIGH)
    firebase = F(tool="gitleaks", rule_id="gcp-api-key", category=Category.SECRET, path="fb.js", line=2,
                 severity=Severity.HIGH)
    vera = F(tool="gitleaks", rule_id="gcp-api-key", category=Category.SECRET, path="server.py", line=1,
             severity=Severity.HIGH)
    triage([pubblica, firebase, vera], ctx, Config())
    assert pubblica.status is Status.SUPPRESSED and "Google Traduttore" in pubblica.notes[-1]
    assert firebase.status is Status.ACTIVE and firebase.severity is Severity.LOW and "Firebase" in firebase.notes[-1]
    assert vera.status is Status.ACTIVE and vera.severity is Severity.HIGH


def test_js_rules_that_need_outside_input(tmp_path):
    """path.join / RegExp con una variabile: info in uno script senza ingressi dalla rete, restano in un server."""
    ctx = _ctx_with(tmp_path, {
        "hook.mjs": "import path from 'node:path';\nconst root = process.cwd();\n"
                    "const p = path.join(root, name);\nconst re = new RegExp(`^${k}:`);\n",
        "server.js": "const app = express();\napp.get('/f', (req, res) => {\n"
                     "  res.sendFile(path.join(base, req.query.f));\n});\n",
        "lsp.mjs": "const s = String(x).replace(/[.*+?^${}()|[\\]\\\\]/g, '\\\\$&');\nconst re = new RegExp(s);\n",
    })
    rid = "javascript.lang.security.audit.path-traversal.path-join-resolve-traversal.path-join-resolve-traversal"
    rx = "javascript.lang.security.audit.detect-non-literal-regexp.detect-non-literal-regexp"
    locale = F(tool="opengrep", rule_id=rid, path="hook.mjs", line=3, severity=Severity.MEDIUM)
    regexp = F(tool="opengrep", rule_id=rx, path="hook.mjs", line=4, severity=Severity.MEDIUM)
    argv = F(tool="opengrep", rule_id="tcv-js-external-to-path", path="hook.mjs", line=3, severity=Severity.MEDIUM)
    server = F(tool="opengrep", rule_id=rid, path="server.js", line=3, severity=Severity.MEDIUM)
    escape = F(tool="opengrep", rule_id=rx, path="lsp.mjs", line=2, severity=Severity.MEDIUM)
    triage([locale, regexp, argv, server, escape], ctx, Config())
    assert locale.severity is regexp.severity is argv.severity is Severity.INFO
    assert "nessun ingresso dalla rete" in locale.notes[-1] and "terminale" in argv.notes[-1]
    assert server.severity is Severity.MEDIUM
    assert escape.severity is Severity.INFO and "escape" in escape.notes[-1]


def test_inline_ignore_covers_the_same_problem_from_other_tools(tmp_path):
    """Un commento per B102 vale anche per exec-detected di Opengrep e per S102 di ruff sulla stessa riga."""
    from tcv.enrich import SourceCache, apply_inline_suppressions
    from tcv.context import build_context
    (tmp_path / "a.py").write_text("exec(codice)  # tcv: ignore[B102] lo script e' di chi lancia tcv\n"
                                   "\nexec(altro)\n", encoding="utf-8")
    ctx = build_context(tmp_path)
    og = F(tool="opengrep", rule_id="python.lang.security.audit.exec-detected.exec-detected", path="a.py", line=1)
    ruff = F(tool="ruff", rule_id="S102", path="a.py", line=1)
    pickle = F(tool="opengrep", rule_id="python.lang.security.deserialization.pickle.avoid-pickle", path="a.py",
               line=1)
    altra = F(tool="opengrep", rule_id="python.lang.security.audit.exec-detected.exec-detected", path="a.py", line=3)
    apply_inline_suppressions([og, ruff, pickle, altra], SourceCache(ctx))
    assert og.status is ruff.status is Status.SUPPRESSED
    assert pickle.status is altra.status is Status.ACTIVE


def test_js_spawn_without_shell_is_not_command_injection(tmp_path):
    ctx = _ctx_with(tmp_path, {"a.mjs": "const r = spawnSync(file, ['--version'], { encoding: 'utf8' });\n"
                                        "const c = spawn(cmd, args, {\n  shell: true,\n});\n"
                                        "exec(comando);\n"})
    rid = "javascript.lang.security.detect-child-process.detect-child-process"
    lista = F(tool="opengrep", rule_id=rid, path="a.mjs", line=1, severity=Severity.HIGH)
    shell = F(tool="opengrep", rule_id=rid, path="a.mjs", line=2, severity=Severity.HIGH)
    ex = F(tool="opengrep", rule_id=rid, path="a.mjs", line=5, severity=Severity.HIGH)
    triage([lista, shell, ex], ctx, Config())
    assert lista.severity is Severity.INFO and "senza shell" in lista.notes[-1]
    assert shell.severity is ex.severity is Severity.HIGH


def test_generated_and_vendored_code(tmp_path):
    """Codice generato, minificato o copiato: gli avvisi scendono a info; i segreti no; i file scritti a mano no."""
    from tcv.filters import _generato
    lungo = "var a=" + "1+" * 1500 + "1;"
    ctx = _ctx_with(tmp_path, {
        "api_pb2.py": "x = 1\n",
        "web/app.min.js": "eval(x)\n",
        "gen.go": "// Code generated by protoc-gen-go. DO NOT EDIT.\npackage x\n",
        "glue.js": "var ASM_CONSTS = {};\n" + "ASM_CONSTS[1] = 2;\n" * 6 + "eval(f);\n",
        "bundle.js": "\n".join([lungo] * 40),
        "mano.py": "# nessun @generated qui: e' un commento qualunque\nPATTERN = r'@generated\\b|DO NOT EDIT'\n",
    })
    assert _generato(ctx, "api_pb2.py") and _generato(ctx, "web/app.min.js") and _generato(ctx, "gen.go")
    assert "Emscripten" in _generato(ctx, "glue.js") and "minificato" in _generato(ctx, "bundle.js")
    assert _generato(ctx, "mano.py") is None
    ev = F(tool="opengrep", rule_id="eval-detected", path="glue.js", line=8, severity=Severity.MEDIUM)
    sec = F(tool="secrets", rule_id="github-token", path="glue.js", line=1, category=Category.SECRET,
            severity=Severity.HIGH)
    mano = F(tool="bandit", rule_id="B307", path="mano.py", line=2, severity=Severity.MEDIUM)
    triage([ev, sec, mano], ctx, Config())
    assert ev.severity is Severity.INFO and "alla fonte" in ev.notes[-1]
    assert sec.severity is Severity.HIGH and mano.severity is Severity.MEDIUM


def test_python_patterns_sql_names_xml_imports_and_cli_paths(tmp_path):
    ctx = _ctx_with(tmp_path, {
        "db.py": ("TABELLE = ('a', 'b')\n"
                  "def conti(cx):\n"
                  "    for t in TABELLE:\n"
                  "        cx.execute(f'SELECT COUNT(*) FROM {t}')\n"
                  "    nuove = {'x': 1, 'y': 2}\n"
                  "    for tab, n in nuove.items():\n"
                  "        cx.execute(f'PRAGMA table_info({tab})')\n"
                  "    colonne = [r[0] for r in cx.execute('select 1')]\n"
                  "    for c in colonne:\n"
                  "        cx.execute(f'ALTER TABLE z ADD COLUMN {c}')\n"
                  "    cx.execute(f'SELECT * FROM {nome_utente}')\n"),
        "xml_.py": "import xml.etree.ElementTree as ET\nET.fromstring(dati)\n",
        "imp.py": "import importlib\nm = importlib.import_module(f'engine.collaudi.test_{n}')\n"
                  "z = importlib.import_module(nome)\n",
        "cli.py": "import sys\nopen(sys.argv[1]).read()\n",
        "web.py": "from flask import request\nopen(request.args['f']).read()\n",
    })
    sql = "python.lang.security.audit.formatted-sql-query.formatted-sql-query"
    fs = {n: F(tool="opengrep", rule_id=sql, path="db.py", line=n, severity=Severity.MEDIUM) for n in (4, 7, 10, 11)}
    xml = F(tool="bandit", rule_id="B314", path="xml_.py", line=2, severity=Severity.MEDIUM)
    imp = F(tool="opengrep", rule_id="python.lang.security.audit.non-literal-import.non-literal-import", path="imp.py",
            line=2, severity=Severity.MEDIUM)
    imp2 = F(tool="opengrep", rule_id="python.lang.security.audit.non-literal-import.non-literal-import", path="imp.py",
             line=3, severity=Severity.MEDIUM)
    cli = F(tool="opengrep", rule_id="tcv-python-external-to-path", path="cli.py", line=2, severity=Severity.MEDIUM)
    web = F(tool="opengrep", rule_id="tcv-python-external-to-path", path="web.py", line=2, severity=Severity.MEDIUM)
    triage([*fs.values(), xml, imp, imp2, cli, web], ctx, Config())
    assert fs[4].severity is fs[7].severity is Severity.INFO and "TABELLE" in fs[4].notes[-1]
    assert fs[10].severity is fs[11].severity is Severity.MEDIUM   # dai dati o da chi chiama: restano
    assert xml.severity is Severity.LOW and "3.7.1" in xml.notes[-1]
    assert imp.severity is Severity.INFO and imp2.severity is Severity.MEDIUM
    assert cli.severity is Severity.INFO and web.severity is Severity.MEDIUM


def test_python_compatibility_rules_follow_the_declared_version(tmp_path):
    rid = "python.lang.compatibility.python36.python36-compatibility-Popen1"
    con = _ctx_with(tmp_path / "a", {"pyproject.toml": '[project]\nrequires-python = ">=3.11"\n', "x.py": "x\n"})
    senza = _ctx_with(tmp_path / "b", {"x.py": "x\n"})
    f1 = F(tool="opengrep", rule_id=rid, path="x.py", line=1, severity=Severity.HIGH, category=Category.BUG)
    f2 = F(tool="opengrep", rule_id=rid, path="x.py", line=1, severity=Severity.HIGH, category=Category.BUG)
    triage([f1], con, Config())
    triage([f2], senza, Config())
    assert f1.status is Status.SUPPRESSED and "3.11" in f1.notes[-1]
    assert f2.status is Status.ACTIVE and f2.severity is Severity.INFO


def test_sensitive_files_saved_in_git(tmp_path):
    import shutil
    import subprocess
    import pytest
    if not shutil.which("git"):
        pytest.skip("serve git")
    from tcv.context import build_context
    from tcv.tools.secrets import file_sensibili
    for nome, testo in {".env": "X=1\n", ".env.example": "X=\n", "chiavi/id_rsa": "x\n", "app.keystore": "x",
                        ".npmrc": "registry=https://r\n", "web/.npmrc": "//r/:_authToken=abc\n",
                        "README.md": "ciao\n"}.items():
        p = tmp_path / nome
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(testo, encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "add", "-A"], cwd=tmp_path, check=True)
    trovati = sorted(f.path for f in file_sensibili(build_context(tmp_path)))
    assert trovati == [".env", "app.keystore", "chiavi/id_rsa", "web/.npmrc"]
