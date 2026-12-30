"""I modelli costruiti coi dati di fuori erano external-to-code fino alla 1.2.1 e ora sono external-to-template: chi aveva
gia' scritto un commento, accettato il risultato nella baseline o dato un verdetto col nome di prima non se lo ritrova
davanti."""

import pytest

from tcv.baseline import compare
from tcv.config import Suppression
from tcv.context import build_context
from tcv.enrich import SourceCache, apply_inline_suppressions, applica_severita, assign_fingerprints
from tcv.models import Finding, Severity, Status
from tcv.review import apply_reviews, load_reviews, store_verdicts
from tcv.tools import flow

APP = """from flask import Flask, render_template_string, request
from jinja2 import Template

app = Flask(__name__)


@app.route("/b")
def b():
    testo = request.args.get("t", "")
    return Template(testo).render(){commento}
"""
# L'impronta che la 1.2.1 dava a `return Template(testo).render()` in app.py, con la regola external-to-code.
IMPRONTA_1_2_1 = "16274d0bcfd7a56a240a"


def _modello(tmp_path, commento: str = "") -> tuple[Finding, SourceCache]:
    testo = APP.replace("{commento}", commento)
    (tmp_path / "app.py").write_text(testo, encoding="utf-8")
    trovati, _ = flow.analyze({"app.py": testo})
    f = next(f for f in trovati if f.rule_id == "external-to-template")
    src = SourceCache(build_context(tmp_path))
    assign_fingerprints([f], src)
    return f, src


@pytest.mark.parametrize(("nome", "vale"), [
    ("external-to-code", True), ("flow:external-to-code", True), ("external-to-template", True), ("CWE-94", True),
    ("external-to-sql", False),
])
def test_commento_nel_codice_col_nome_di_prima(tmp_path, nome, vale):
    f, src = _modello(tmp_path, f"  # tcv: ignore[{nome}] modello scritto da chi amministra")
    apply_inline_suppressions([f], src)
    assert (f.status is Status.SUPPRESSED) == vale


def test_baseline_col_nome_di_prima(tmp_path):
    f, _ = _modello(tmp_path)
    prima = {"findings": [{"fingerprint": IMPRONTA_1_2_1, "status": "active", "tool": "flow", "rule_id": "external-to-code"}]}
    diff = compare([f], prima, "prima.json")
    assert (f.baseline, diff.new, diff.existing, diff.resolved) == ("existing", 0, 1, [])


def test_verdetto_dato_col_nome_di_prima(tmp_path):
    f, _ = _modello(tmp_path)
    store_verdicts(tmp_path, [{"fingerprint": IMPRONTA_1_2_1, "verdict": "false_positive", "reason": "modello nostro"}])
    assert apply_reviews([f], load_reviews(tmp_path)) == 1
    assert f.status is Status.SUPPRESSED


def test_configurazione_col_nome_di_prima(tmp_path):
    f, _ = _modello(tmp_path)
    assert Suppression("external-to-code", "modello nostro").matches(f.rule_id, f.path, f.tool)
    assert Suppression("external-to-code", "modello nostro", tool="flow").matches(f.rule_id, f.path, f.tool)
    assert not Suppression("external-to-sql", "altro").matches(f.rule_id, f.path, f.tool)
    assert applica_severita([f], {"flow/external-to-code": "low"}) == 1 and f.severity is Severity.LOW


def test_flow_js_non_ha_mai_avuto_il_nome_di_prima():
    """In JavaScript i modelli non si segnalavano: una regola scritta per external-to-code non li deve nascondere."""
    assert not Suppression("external-to-code", "motivo").matches("external-to-template", "a.js", "flow-js")
