"""zizmor: i workflow di GitHub Actions, letti dal suo JSON."""

import json

from tcv.models import Category, Severity
from tcv.tools.zizmor import parse_zizmor


def _voce(ident, sev, conf, percorso, riga, nota="x"):
    return {"ident": ident, "desc": f"descrizione di {ident}", "determinations": {"severity": sev, "confidence": conf},
            "ignored": False, "locations": [{"symbolic": {"key": {"Local": {"verbatim_path": percorso}},
                                                          "annotation": nota, "kind": "Primary"},
                                             "concrete": {"location": {"start_point": {"row": riga}}}}]}


def test_parse_zizmor(ctx):
    dati = [_voce("template-injection", "High", "High", ".\\.github\\workflows\\ci.yml", 9, "titolo nel run"),
            _voce("artipacked", "Medium", "Low", "./.github/workflows/ci.yml", 3),
            _voce("unpinned-uses", "High", "High", ".github/workflows/ci.yml", 4),
            {**_voce("excessive-permissions", "Medium", "High", ".github/workflows/x.yml", 1), "ignored": True}]
    out = parse_zizmor(json.dumps(dati), ctx)
    assert [(f.rule_id, f.path, f.line, f.severity, f.category) for f in out] == [
        ("template-injection", ".github/workflows/ci.yml", 10, Severity.HIGH, Category.SECURITY),
        ("artipacked", ".github/workflows/ci.yml", 4, Severity.LOW, Category.SECURITY),
        ("unpinned-uses", ".github/workflows/ci.yml", 5, Severity.HIGH, Category.SUPPLY_CHAIN)]
    assert out[0].message == "descrizione di template-injection: titolo nel run"
    assert "CWE-829" in out[2].cwe  # si unisce a unpinned-action di TCV, che vince


def test_ci_template_does_not_keep_the_token():
    from tcv import ci
    assert "persist-credentials: false" in ci.testo("ab" * 20)
