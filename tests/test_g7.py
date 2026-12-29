"""Gruppo 7: precisione (scadenze, codice morto, esempi, fiducia, esposizione, verdetti condivisi, server aperti)."""

import json
from datetime import date
from pathlib import Path

from tcv import precisione, scadenze
from tcv.config import Config, Suppression
from tcv.context import ProjectContext, build_context
from tcv.enrich import SourceCache, apply_inline_suppressions
from tcv.filters import apply_config_suppressions, mark_tests
from tcv.models import Category, Finding, Severity, Status
from tcv.scoring import compute, priority
from tcv.tools.server import ServerAperti


def _f(**kw) -> Finding:
    base = dict(tool="bandit", rule_id="B602", severity=Severity.HIGH, category=Category.SECURITY, path="a.py",
                line=1, message="m")
    base.update(kw)
    return Finding(**base)


def test_scadenze(tmp_path):
    assert scadenze.data("fino al 31/03/2027") == date(2027, 3, 31)
    assert scadenze.scaduta("2020-01-01", tmp_path) == "scaduta il 2020-01-01"
    assert scadenze.scaduta("2999-01-01", tmp_path) is None
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "x"\nversion = "2.1.0"\n', encoding="utf-8")
    scadenze.versione_progetto.cache_clear()
    assert "2.1.0" in (scadenze.scaduta("2.0", tmp_path) or "")
    assert scadenze.scaduta("3.0", tmp_path) is None
    assert scadenze.da_commento("query fissa (fino al 2027-03-31)") == "2027-03-31"
    assert scadenze.da_commento("tabella interna (fino alla versione 2.0)") == "2.0"


def test_soppressioni_scadute(tmp_path):
    cfg = Config(suppressions=[Suppression(rule="B602", reason="vecchio", scade="2020-01-01"),
                               Suppression(rule="B608", reason="ancora valida", scade="2999-12-31")])
    vecchia, valida = _f(), _f(rule_id="B608")
    apply_config_suppressions([vecchia, valida], cfg, tmp_path)
    assert vecchia.status is Status.ACTIVE and "l'avviso e' tornato" in vecchia.notes[-1]
    assert valida.status is Status.SUPPRESSED
    (tmp_path / "a.py").write_text("x = 1  # tcv: ignore[B602] comando fisso (fino al 2020-06-30)\n"
                                   "y = 2  # tcv: ignore[B602] comando fisso (fino al 2999-06-30)\n", encoding="utf-8")
    ctx = build_context(tmp_path)
    a, b = _f(line=1), _f(line=2)
    apply_inline_suppressions([a, b], SourceCache(ctx), tmp_path)
    assert a.status is Status.ACTIVE and b.status is Status.SUPPRESSED


def test_esempi_come_collaudi(tmp_path):
    ctx = ProjectContext(root=tmp_path, files=[])
    assert ctx.is_example_path("examples/server.py") and ctx.is_example_path("docs/conf/x.js")
    assert ctx.is_example_path("src/Button.stories.tsx") and not ctx.is_example_path("src/app.py")
    f, g = _f(path="examples/demo.py"), _f(path="src/app.py")
    mark_tests([f, g], ctx)
    assert f.esempio and f.in_test and not g.in_test
    assert compute([f]).security == 100 and (compute([g]).security or 0) < 100


def test_codice_morto(tmp_path):
    (tmp_path / "a.py").write_text("import os\n\ndef vecchia(x):\n    os.system(x)\n\n@app.route('/')\n"
                                   "def pagina(x):\n    os.system(x)\n\ndef chiamata(x):\n    os.system(x)\n",
                                   encoding="utf-8")
    (tmp_path / "b.py").write_text("from a import chiamata\n", encoding="utf-8")
    ctx = build_context(tmp_path)
    v = [_f(tool="vulture", rule_id="unused-function", category=Category.QUALITY, severity=Severity.INFO, line=n,
            message=f"unused function '{nome}' (60% confidence)") for n, nome in ((3, "vecchia"), (7, "pagina"),
                                                                                  (10, "chiamata"))]
    difetti = [_f(line=4), _f(line=8), _f(line=11)]
    precisione.segna_codice_morto(v + difetti, ctx)
    assert [d.codice_morto for d in difetti] == [True, False, False]
    assert compute([difetti[0]]).security == 100


def test_fiducia():
    due = _f(also_reported_by=["opengrep"], trace=[["a.py", 1, "x"]])
    rumorosa = _f(rule_id="B404", severity=Severity.LOW)
    precisione.calcola_fiducia([due, rumorosa])
    assert due.fiducia == "alta" and rumorosa.fiducia == "bassa"
    assert priority(due) > priority(_f())


def test_esposizione(tmp_path):
    (tmp_path / "server.py").write_text("from flask import Flask\napp = Flask(__name__)\n", encoding="utf-8")
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "rilascio.py").write_text("import os\n", encoding="utf-8")
    (tmp_path / "lib.py").write_text("import os\n", encoding="utf-8")
    ctx = build_context(tmp_path)
    rete, svil, lib = _f(path="server.py"), _f(path="scripts/rilascio.py"), _f(path="lib.py")
    precisione.segna_esposizione([rete, svil, lib], ctx)
    assert (rete.esposizione, svil.esposizione, lib.esposizione) == ("rete", "sviluppo", None)
    assert compute([rete]).security_weight == 15 and compute([svil]).security_weight == 5
    assert compute([lib]).security_weight == 10


def test_verdetti_condivisi(tmp_path):
    for nome in ("p1", "p2"):
        (tmp_path / nome).mkdir()
        (tmp_path / nome / "a.py").write_text("subprocess.call(comando_fisso, shell=True)\n", encoding="utf-8")
    giudicato = _f(review={"verdict": "false_positive", "reason": "comando scritto nel codice"})
    precisione.applica_condivisi([giudicato], SourceCache(build_context(tmp_path / "p1")), "p1")
    assert list(precisione.leggi_condivisi().values())[0]["progetto"] == "p1"
    altro = _f()
    assert precisione.applica_condivisi([altro], SourceCache(build_context(tmp_path / "p2")), "p2") == 1
    assert altro.severity is Severity.MEDIUM and "p1/a.py" in altro.notes[0]
    segreto = _f(category=Category.SECRET, review={"verdict": "false_positive", "reason": "x"})
    assert precisione._chiave(segreto, "password = 'una-riga-lunga-abbastanza'") is None


def test_server_aperti(tmp_path):
    (tmp_path / "motore.py").write_text("import uvicorn\nuvicorn.run(app, host='0.0.0.0', port=8000)\n",
                                        encoding="utf-8")
    (tmp_path / "protetto.py").write_text("from fastapi import Depends\nimport uvicorn\n"
                                          "uvicorn.run(app, host=\"0.0.0.0\", port=1)  # token in Authorization\n",
                                          encoding="utf-8")
    (tmp_path / "ponte.cjs").write_text("const http = require('http')\nconst s = http.createServer(f)\n"
                                        "s.listen(porta, '0.0.0.0', () => {})\n", encoding="utf-8")
    (tmp_path / "locale.js").write_text("const s = require('http').createServer(f)\ns.listen(0, '127.0.0.1')\n",
                                        encoding="utf-8")
    (tmp_path / "porta.js").write_text("const app = express()\napp.listen(3000, () => console.log('ok'))\n",
                                       encoding="utf-8")
    ctx = build_context(tmp_path)
    out, _ = ServerAperti().scan(None, ctx, Config(), tmp_path)
    trovati = {(f.path, f.severity.value) for f in out}
    assert trovati == {("motore.py", "medium"), ("protetto.py", "low"), ("ponte.cjs", "medium"),
                       ("porta.js", "medium")}
    (tmp_path / "Dockerfile").write_text("FROM python\n", encoding="utf-8")
    out, _ = ServerAperti().scan(None, build_context(tmp_path), Config(), tmp_path)
    assert all(f.severity is Severity.LOW for f in out)


def test_comando_verdetti_condivisi(tmp_path):
    from tcv.comandi import carica, esegui
    precisione._scrivi_condivisi({"k": {"chiave": "k", "strumento": "bandit", "regola": "B602", "progetto": "p",
                                        "file": "a.py", "motivo": "m", "data": "2026-12-24"}})
    res = esegui(carica(tmp_path), "verdicts.shared", {})
    assert res["data"][0]["regola"] == "B602"
    assert json.loads(Path(precisione._file_condivisi()).read_text(encoding="utf-8"))["versione"] == 1


def test_flow_abort_di_flask_chiude_il_ramo(tmp_path):
    from tcv.engine import scan
    (tmp_path / "app.py").write_text(
        "from flask import Flask, abort, redirect, request\napp = Flask(__name__)\n\n"
        "@app.route('/a')\ndef a():\n    dopo = request.args.get('next', '/')\n"
        "    if not dopo.startswith('/') or dopo.startswith(('//', '/\\\\')):\n        abort(400)\n"
        "    return redirect(dopo)\n\n"
        "@app.route('/b')\ndef b():\n    return redirect(request.args.get('next', '/'))\n", encoding="utf-8")
    res = scan(tmp_path, only=["flow"], cache=False)
    assert [(f.rule_id, f.line) for f in res.findings] == [("external-to-redirect", 13)]


_REDIRECT = '''from flask import Flask, abort, redirect, request
app = Flask(__name__)

@app.route("/a")
def solo_radice():
    dopo = request.args.get("next", "/")
    if not dopo.startswith("/"):
        abort(400)
    return redirect(dopo)

@app.route("/b")
def completo():
    dopo = request.args.get("next", "/")
    if not dopo.startswith("/") or dopo.startswith(("//", "/\\\\")):
        abort(400)
    return redirect(dopo)

@app.route("/c")
def con_and():
    dopo = request.args.get("next", "/")
    if dopo.startswith("/") and not dopo.startswith("//"):
        return redirect(dopo)
    return redirect("/")

@app.route("/d")
def due_passi():
    dopo = request.args.get("next", "/")
    if not dopo.startswith("/"):
        dopo = "/"
    if dopo.startswith("//"):
        dopo = "/"
    return redirect(dopo)

@app.route("/e")
def cartella_fissa():
    dopo = request.args.get("next", "")
    if not dopo.startswith("/ordini/"):
        abort(400)
    return redirect(dopo)

@app.route("/f")
def solo_doppia():
    dopo = request.args.get("next", "")
    if dopo.startswith("//"):
        abort(400)
    return redirect(dopo)
'''


def test_flow_redirect_vuole_radice_e_non_doppia(tmp_path):
    from tcv.engine import scan
    (tmp_path / "app.py").write_text(_REDIRECT, encoding="utf-8")
    res = scan(tmp_path, only=["flow"], cache=False)
    righe = _REDIRECT.splitlines()
    funzioni = sorted(next(r.split("def ")[1].split("(")[0] for r in reversed(righe[:f.line]) if r.startswith("def "))
                      for f in res.findings if f.rule_id == "external-to-redirect")
    assert funzioni == ["solo_doppia", "solo_radice"]
