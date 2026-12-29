"""I report in inglese: HTML, Markdown, revisione, confronto, cruscotto, andamento, attestato; l'italiano resta com'era."""

from __future__ import annotations

import json
from pathlib import Path

from tcv import lingua

FP1, FP2 = "a" * 40, "b" * 40


def _f(fp, tool="bandit", rule="B608", line=2, trace=None):
    return {"tool": tool, "rule_id": rule, "message": f"{rule} in src/db.py", "severity": "high", "category": "security",
            "path": "src/db.py", "line": line, "cwe": [], "confidence": None, "status": "active", "notes": [],
            "also_reported_by": [], "original_severity": None, "package": None, "fixed_in": None, "aliases": [],
            "snippet": [], "trace": trace or [], "fingerprint": fp, "baseline": None, "review": None}


def _risultato(root: Path):
    from tcv.engine import ScanResult
    (root / "src").mkdir(exist_ok=True)
    (root / "src" / "db.py").write_text("import os\nv = os.environ['X']\nq = 'S' + v\ncur.execute(q)\n",
                                        encoding="utf-8")
    trace = [["src/db.py", 2, "entra"], ["src/db.py", 3, "passa"], ["src/db.py", 4, "usati qui"]]
    data = {"schema": 1, "tool": "THE CODE VERIFIER", "version": "0", "started": "2026-12-21T09:00:00+00:00",
            "platform": "test", "root": str(root),
            "project": {"files": 2, "languages": {"python": 1}, "stack": {}, "git_repo": False, "config": None,
                        "untrusted": True},
            "scores": {"security": 70, "quality": 90, "security_weight": 0.0, "quality_weight": 0.0, "formula": ""},
            "baseline": None, "coverage_gaps": [], "warnings": [],
            "tools": [{"name": "bandit", "state": "ok", "detail": "", "findings": 2, "duration_s": 0.1, "version": "1"}],
            "summary": {"active": 2, "suppressed": 0, "reviews_applied": 0, "pending_review": 0, "cache_hits": 0},
            "findings": [_f(FP1, "flow", "external-to-sql", line=4, trace=trace), _f(FP2)], "limits": []}
    return ScanResult.from_report(data)


def test_report_html_inglese_e_italiano(tmp_path):
    from tcv.report import render_html
    r = _risultato(tmp_path)
    it = render_html(r)
    assert '<html lang="it">' in it and "<h2>Strumenti</h2>" in it and "passo 1 di 3" in it
    assert "'passo '+(i+1)+' di '+li.length" in it
    lingua.imposta("en")
    en = render_html(r)
    assert '<html lang="en">' in en and "<h2>Tools</h2>" in en and "<h2>Findings</h2>" in en
    assert "step 1 of 3" in en and "the input comes in here" in en and "Untrusted project" in en
    assert "'step '+(i+1)+' of '+li.length" in en
    assert "Strumenti" not in en and "Sicurezza" not in en
    lingua.imposta(None)
    assert render_html(r) == it


def test_report_markdown_e_revisione(tmp_path):
    from tcv.report import render_markdown
    from tcv.review import render_review_document
    r = _risultato(tmp_path)

    class Src:
        def lines(self, path):
            return (tmp_path / path).read_text(encoding="utf-8").splitlines()

    it_md, it_rv = render_markdown(r), render_review_document(r, Src())
    assert "| Sicurezza | Probabili difetti |" in it_md and "## Istruzioni" in it_rv
    lingua.imposta("en")
    md, rv = render_markdown(r), render_review_document(r, Src())
    assert "| Security | Probable defects |" in md and "| Severity | Location | Description | Source |" in md
    assert "## Instructions" in rv and "- location: `src/db.py:4`" in rv and "# Review - " in rv
    lingua.imposta(None)
    assert render_markdown(r) == it_md and render_review_document(r, Src()) == it_rv


def test_andamento_e_attestato(tmp_path):
    from tcv import attestato
    from tcv.history import render_dashboard
    voci = [{"date": "2026-12-20T09:00:00", "security": 70, "quality": 90},
            {"date": "2026-12-21T09:00:00", "security": 80, "quality": 95}]
    it = render_dashboard("p", voci)
    assert "Andamento" in it and '<html lang="it">' in it
    (tmp_path / "report.json").write_text(json.dumps({"findings": [], "tools": [], "scores": {}}), encoding="utf-8")
    att_it = attestato.crea(tmp_path, "p")
    assert "Attestato di verifica del codice" in att_it
    lingua.imposta("en")
    en = render_dashboard("p", voci)
    assert "<h1>Trend &ndash; p</h1>" in en and '<html lang="en">' in en and "2 scans recorded" in en
    att = attestato.crea(tmp_path, "p")
    assert "Code verification certificate" in att and '<html lang="en">' in att and "Attestato" not in att
    lingua.imposta(None)
    assert render_dashboard("p", voci) == it


def test_errori_dei_verdetti_e_pr():
    import pytest

    from tcv import review
    lingua.imposta("en")
    with pytest.raises(ValueError, match="'reason' is required"):
        review.validate_verdicts({"reviews": [{"fingerprint": "x", "verdict": "confirmed"}]})
    from tcv import pr
    titolo, corpo = pr.testi([], [])
    assert titolo.startswith("tcv fix: 0 fixes") and "Files touched: 0" in corpo
    lingua.imposta(None)
    titolo, corpo = pr.testi([], [])
    assert titolo.startswith("tcv fix: 0 correzioni") and "File toccati: 0" in corpo


def test_descrizione_dei_comandi_dei_rapporti():
    from tcv import comandi
    import tcv.comandi_rapporti  # noqa: F401  registra i comandi
    c = comandi.REGISTRO["scans.compare"]
    assert "peggiorato" in c.descrizione()["summary"]
    lingua.imposta("en")
    d = c.descrizione()
    assert "two versions" in d["summary"] and d["params"]["before"]["help"].startswith("the starting")
    assert d["id"] == "scans.compare" and set(d["params"]) == {"before", "after", "tools", "trusted", "folder"}


def test_confronto_in_inglese():
    from types import SimpleNamespace as NS

    from tcv import confronto
    from tcv.scoring import Scores

    def ris(s):
        return NS(scores=Scores(s, 90, 0.0, 0.0), active=[], runs=[], config=NS(untrusted=True))
    c = confronto.Confronto(confronto.Versione("v1", "git", commit="a" * 40), confronto.Versione("v2", "git"),
                            ris(80), ris(70))
    it_md, it_html = confronto.markdown(c), confronto.html(c)
    assert "Esito: **peggiorato**" in it_md and "<h1>Confronto:" in it_html
    lingua.imposta("en")
    md, html = confronto.markdown(c), confronto.html(c)
    assert md.startswith("## Comparison: v1 -> v2") and "Outcome: **worse**" in md
    assert '<html lang="en">' in html and "<h2>Worse: 0 new</h2>" in html and "Outcome: <b>worse</b>" in html
    assert confronto.riassunto(c)["esito"] == "peggiorato"   # il dato resta lo stesso in ogni lingua
    lingua.imposta(None)
    assert confronto.markdown(c) == it_md and confronto.html(c) == it_html
