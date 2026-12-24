"""Gruppo 13: cose prese dai progetti simili (dipendenze, controlli, gestione dei risultati, correzioni)."""
import json

import pytest

from tcv.config import Config
from tcv.context import build_context
from tcv.models import Category, Severity


@pytest.fixture
def ctx(tmp_path):
    (tmp_path / "package-lock.json").write_text("{}", encoding="utf-8")
    return build_context(tmp_path)


def _osv(ctx, pacchetto, gruppi, vulns):
    return json.dumps({"results": [{"source": {"path": str(ctx.root / "package-lock.json")}, "packages": [{
        "package": {"name": pacchetto, "version": "1.0.0", "ecosystem": "npm"},
        "vulnerabilities": vulns, "groups": gruppi}]}]})


def test_osv_v2_funzione_mai_chiamata_e_poco_importante(ctx):
    from tcv.tools.extra import parse_osv
    vulns = [{"id": "GHSA-a", "summary": "x", "affected": []}, {"id": "GHSA-b", "summary": "y", "affected": []}]
    gruppi = [{"ids": ["GHSA-a"], "max_severity": "8.1", "experimental_analysis": {"GHSA-a": {"called": False}}},
              {"ids": ["GHSA-b"], "max_severity": "7.5",
               "experimental_analysis": {"GHSA-b": {"called": True, "unimportant": True}}}]
    a, b = parse_osv(_osv(ctx, "lodash", gruppi, vulns), ctx)
    assert a.severity is Severity.LOW and "mai chiamata" in a.notes[-1]
    assert b.severity is Severity.LOW and "unimportant" in b.notes[-1]


def test_osv_pacchetto_malevolo_critico_senza_sconti(ctx, tmp_path):
    from tcv.filters import triage
    from tcv.tools.extra import parse_osv
    mal = [{"id": "MAL-2026-4616", "summary": "Malicious code in muaddib-scanner (npm)",
            "affected": [{"package": {"name": "muaddib-scanner", "ecosystem": "npm"}, "versions": ["1.0.0"],
                          "database_specific": {"cwes": [{"cweId": "CWE-506"}]}}]}]
    cwe = [{"id": "GHSA-c", "summary": "embedded malware", "database_specific": {"cwe_ids": ["CWE-506"]},
            "affected": []}]
    f, g = (parse_osv(_osv(ctx, "muaddib-scanner", [{"ids": ["MAL-2026-4616"], "max_severity": "",
                                                       "experimental_analysis": {"MAL-2026-4616": {"called": False}}}],
                           mal), ctx)
            + parse_osv(_osv(ctx, "altro", [{"ids": ["GHSA-c"], "max_severity": "5.0"}], cwe), ctx))
    for x in (f, g):
        assert x.severity is Severity.CRITICAL and x.category is Category.SUPPLY_CHAIN and x.fixed_in is None
        assert "MALEVOLO" in x.message
    # anche se fosse una dipendenza di sviluppo mai importata: resta critico
    (tmp_path / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "": {"devDependencies": {"muaddib-scanner": "1.0.0"}},
        "node_modules/muaddib-scanner": {"version": "1.0.0", "dev": True}}}), encoding="utf-8")
    triage([f], build_context(tmp_path), Config())
    assert f.severity is Severity.CRITICAL and not f.notes
    from tcv.correzioni_dipendenze import obiettivi
    assert obiettivi([f]) == ({}, [])


def test_gitleaks_segreto_della_storia_alla_riga_di_adesso(tmp_path):
    """Un segreto trovato in un commit vecchio ma ancora nel file prende la riga di adesso: cosi' il commento
    tcv: ignore scritto accanto vale anche quando il file e' cambiato sopra."""
    from tcv.enrich import SourceCache, apply_inline_suppressions
    from tcv.models import Finding, Status
    from tcv.tools.gitleaks import esposizione
    (tmp_path / "a.py").write_text("x = 1\n\nK = 'Zq8f3kLm9Xw2'  # tcv: ignore[generic-api-key] finto\n",
                                   encoding="utf-8")
    ctx = build_context(tmp_path)
    f = Finding(tool="gitleaks", rule_id="generic-api-key", message="m", severity=Severity.HIGH,
                category=Category.SECRET, path="a.py", line=10)
    esposizione([f], [{"File": "a.py", "Secret": "Zq8f3kLm9Xw2", "Commit": ""}], ctx)  # tcv: ignore[generic-secret,generic-api-key] segreto finto del collaudo
    assert f.line == 3
    apply_inline_suppressions([f], SourceCache(ctx), tmp_path)
    assert f.status is Status.SUPPRESSED


def test_import_della_libreria_accanto_agli_altri(tmp_path):
    """`import math` aggiunto da una correzione va accanto agli import della libreria standard, non dopo quelli
    relativi del progetto."""
    from tcv.correzioni_sicurezza import _File
    testo = '"""doc"""\nimport json\nimport os\n\nimport requests\nfrom . import config\n\nx = 1\n'
    f = _File(tmp_path, "a.py", testo, None, [])
    nuovo = f.con_riga_in_cima("import math", testo)
    assert nuovo.splitlines()[1:4] == ["import json", "import os", "import math"]


def test_modifiche_ai_con_rientro_sbagliato():
    from tcv.correzioni_ai import applica_modifiche
    f = "def f():\n    if x:\n        a = 1\n    return a\n"
    assert applica_modifiche(f, [{"vecchio": "if x:\n    a = 1", "nuovo": "if x:\n    a = 2"}]) == \
        "def f():\n    if x:\n        a = 2\n    return a\n"
    doppio = "    a = 1\nb\n    a = 1\n"
    with pytest.raises(ValueError, match="non c'e'"):
        applica_modifiche(doppio, [{"vecchio": "a = 1 ", "nuovo": "a = 2"}])


def test_prova_api_solo_lettura(tmp_path):
    from pathlib import Path
    from tcv import dinamica
    cmd = dinamica.comando_api("st", "http://127.0.0.1:8000/openapi.json", None, 5, Path("x"), solo_lettura=True)
    assert cmd[-2:] == ["--include-method", "GET"]
    assert "--include-method" not in dinamica.comando_api("st", "http://127.0.0.1:8000/openapi.json", None, 5, Path("x"))


def test_osv_record_con_database_specific_strano():
    from tcv.tools.extra import _osv_malevolo
    assert _osv_malevolo(["GHSA-x"], [{"database_specific": "testo", "affected": [{"database_specific": None}, "x"]}]) is False
