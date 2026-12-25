"""report.md, report-pr.md e confronto.md scappano i testi del progetto; report.html anche data-base.

Un messaggio, un nome di regola o un percorso vengono dal progetto analizzato (anche da una pull request da fork):
`<script>`, `<img onerror>`, `<svg onload>`, un link, un'immagine o una | non devono diventare HTML, link o
colonne in piu' quando il Markdown si mostra (il commento della pull request su GitHub, un'anteprima).
"""

from __future__ import annotations

import re

import pytest

from tcv.engine import ScanResult
from tcv import report
from tcv.report import codice_md, render_html, render_markdown

CATTIVI = ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>", "<svg onload=alert(1)>",
           "[clicca](javascript:alert(1)) ![](https://traccia.example/p.gif)", "a | b | c", "`codice` e \\`"]


def _voce(i, messaggio, path="src/a.py", rule="B602", **altro):
    return {"tool": "bandit", "rule_id": rule, "message": messaggio, "severity": "high", "category": "security",
            "path": path, "line": i + 1, "cwe": [], "confidence": None, "status": "active", "notes": [],
            "also_reported_by": [], "original_severity": None, "package": None, "fixed_in": None, "aliases": [],
            "snippet": [], "trace": [], "fingerprint": f"{i:04d}" + "0" * 16, "baseline": "new", "review": None,
            **altro}


def _risultato(tmp_path, findings, **altro) -> ScanResult:
    root = tmp_path / "<b>progetto|x"  # solo il nome (su Windows una cartella cosi' non si crea)
    data = {"schema": 1, "tool": "THE CODE VERIFIER", "version": "0", "started": "2026-12-21T09:00:00+00:00",
            "platform": "test", "root": str(root),
            "project": {"files": 1, "languages": {"python": 1}, "stack": {}, "git_repo": False, "config": None,
                        "untrusted": False},
            "scores": {"security": 40, "quality": 90, "security_weight": 8.0, "quality_weight": 0.0, "formula": ""},
            "baseline": {"source": "base.json", "new": len(findings), "existing": 0, "returned": 0,
                         "resolved_findings": []},
            "coverage_gaps": ["bandit: errore <img src=x onerror=alert(2)>"], "warnings": [],
            "tools": [{"name": "bandit", "state": "ok", "detail": "", "findings": len(findings), "duration_s": 0.1,
                       "version": "1"}],
            "summary": {"active": len(findings), "suppressed": 0, "reviews_applied": 0, "pending_review": 0,
                        "cache_hits": 0},
            "findings": findings, "limits": [], **altro}
    return ScanResult.from_report(data)


def _findings():
    out = [_voce(i, m) for i, m in enumerate(CATTIVI)]
    out.append(_voce(len(out), "percorso strano", path="src/a`b|<i>.py", rule="regola|<u>x</u>"))
    return out


def _celle(riga: str) -> list[str]:
    return re.split(r"(?<!\\)\|", riga)[1:-1]


@pytest.mark.parametrize("solo_nuovi", [False, True])  # report.md e report-pr.md
def test_markdown_senza_html_ne_colonne_in_piu(tmp_path, solo_nuovi):
    md = render_markdown(_risultato(tmp_path, _findings()), solo_nuovi=solo_nuovi)
    fuori_dal_codice = re.sub(r"(`+) .*? \1|`[^`]*`", "", md)  # nel codice in linea un < resta testo
    assert not re.search(r"(?<!\\)<(?:script|img|svg|b|i|u)\b", fuori_dal_codice), md
    assert not re.search(r"(?<!\\)\]\(", fuori_dal_codice)  # nessun link o immagine
    righe = [r for r in md.splitlines() if r.startswith("| high")]
    assert len(righe) == len(_findings())
    assert all(len(_celle(r)) == 4 for r in righe), righe
    assert "`` src/a`b\\|<i>.py:7 ``" in md  # il percorso resta codice, la | non chiude la cella


def test_markdown_come_lo_mostra_github(tmp_path):
    """Lo stesso Markdown passato a un lettore vero (markdown-it, con le tabelle e l'HTML attivi)."""
    markdown_it = pytest.importorskip("markdown_it")
    md = render_markdown(_risultato(tmp_path, _findings()))
    html = markdown_it.MarkdownIt("commonmark").enable("table").render(md)
    assert not re.search(r"<(?:script|img|svg|b|i|u)\b", html), html
    assert "<a " not in html
    corpo = html.split("<tbody>")[-1]
    assert all(r.count("<td>") == 4 for r in corpo.split("<tr>")[1:])


def test_html_data_base_scappato(tmp_path):
    f = _voce(0, "m", baseline="new' onmouseover='alert(1)")
    html = render_html(_risultato(tmp_path, [f]))
    assert "onmouseover='alert" not in html
    assert "data-base='new&#x27; onmouseover=&#x27;alert(1)'" in html


def test_confronto_md(tmp_path):
    from tcv.confronto import _riga
    riga = _riga(_voce(0, "<script>x</script> | y", path="a|`b`.py"))
    assert not re.search(r"(?<!\\)<script", riga) and "\\|" in riga


@pytest.mark.parametrize("testo, atteso", [
    ("<b>", "\\<b\\>"), ("a|b", "a\\|b"), ("riga\nnuova", "riga nuova"), ("\\", "\\\\"), ("`x`", "\\`x\\`"),
])
def test_testo_md(testo, atteso):
    assert report.testo_md(testo) == atteso


@pytest.mark.parametrize("testo, tabella, atteso", [
    ("a.py:1", False, "`a.py:1`"), ("a`b", False, "`` a`b ``"), ("a|b", True, "`a\\|b`"), ("a|b", False, "`a|b`"),
])
def test_codice_md(testo, tabella, atteso):
    assert codice_md(testo, tabella) == atteso
