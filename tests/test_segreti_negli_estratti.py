"""Un segreto non passa in chiaro dal codice attorno a un altro risultato.

Il caso dell'elenco: gitleaks trova un token Shopify alla riga 3, bandit un B602 alla riga 2; l'estratto di codice
del B602 mostrava la riga 3 in chiaro in report.json, report.html, risultati.read, risultati.spiega e nel prompt
`fix_one` mandato a Claude, perche' `maschera()` conosceva solo i formati di TCV. Adesso in ogni estratto le righe
dei risultati di tipo segreto dello stesso file sono coperte, chiunque li abbia trovati, e `maschera()` conosce
anche hf_, AccountKey di Azure, shpat_, SK di Twilio, JWT, Bearer, Doppler e Linear.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tcv.comandi import carica, esegui
from tcv.context import build_context
from tcv.enrich import SourceCache, attach_snippets, copri_riga, ripulisci
from tcv.models import Category, Finding, Severity
from tcv.tools.secrets import maschera

# Un formato che nessuna regola conosce: si copre solo perche' un altro strumento l'ha segnalato. Costruito a
# pezzi, come gli altri segreti finti dei collaudi.
STRANO = "zq9_" + "Hk3Lm8Pn2Rs7Tv4Wx6Yz1Ab5Cd0Ef9Gh"
SHOPIFY = "shpat_" + "0a1b2c3d4e5f60718293a4b5c6d7e8f9"
FP_B602, FP_VICINO, FP_SEGRETO, FP_SHOP = "b602" + "0" * 16, "b603" + "0" * 16, "5e9e" + "0" * 16, "5409" + "0" * 16
CODICE = ("import subprocess\n"
          "subprocess.call(cmd, shell=True)\n"
          f'negozio = "{STRANO}"\n'
          f'shop = "{SHOPIFY}"\n'
          "subprocess.call(altro, shell=True)\n"
          "x = 1\n")


def _voce(fp, tool, rule, line, cat="security", **altro):
    return {"tool": tool, "rule_id": rule, "message": f"{rule} alla riga {line}", "severity": "high",
            "category": cat, "path": "app.py", "line": line, "cwe": [], "confidence": None, "status": "active",
            "notes": [], "also_reported_by": [], "original_severity": None, "package": None, "fixed_in": None,
            "aliases": [], "snippet": [], "trace": [], "fingerprint": fp, "baseline": None, "review": None, **altro}


@pytest.fixture
def progetto(tmp_path, monkeypatch):
    """Un report scritto da una versione di TCV che non copriva le righe: estratto in chiaro e percorso dei dati con
    la riga del segreto; un secondo B602 senza estratto (il codice si legge dal file)."""
    d = tmp_path / "progetto"
    d.mkdir()
    (d / "app.py").write_bytes(CODICE.encode("utf-8"))
    righe = CODICE.splitlines()
    findings = [
        _voce(FP_B602, "bandit", "B602", 2, snippet=[[n, righe[n - 1]] for n in range(1, 6)],
              trace=[["app.py", 3, righe[2]], ["app.py", 2, "subprocess.call"]]),
        _voce(FP_VICINO, "bandit", "B602", 5),
        _voce(FP_SEGRETO, "gitleaks", "generic-api-key", 3, cat="secret"),
        _voce(FP_SHOP, "gitleaks", "shopify-access-token", 4, cat="secret"),
    ]
    report = {"schema": 1, "tool": "THE CODE VERIFIER", "version": "0", "started": "2026-12-21T09:00:00+00:00",
              "platform": "test", "root": str(d),
              "project": {"files": 1, "languages": {"python": 1}, "stack": {}, "git_repo": False, "config": None,
                          "untrusted": False},
              "scores": {"security": 40, "quality": 90, "security_weight": 8.0, "quality_weight": 0.0, "formula": ""},
              "baseline": None, "coverage_gaps": [], "warnings": [],
              "tools": [{"name": "bandit", "state": "ok", "detail": "", "findings": 2, "duration_s": 0.1,
                         "version": "1"}],
              "summary": {"active": 4, "suppressed": 0, "reviews_applied": 0, "pending_review": 0, "cache_hits": 0},
              "findings": findings, "limits": []}
    (d / "tcv-report").mkdir()
    (d / "tcv-report" / "report.json").write_text(json.dumps(report), encoding="utf-8")
    monkeypatch.setenv("TCV_DATA", str(d))
    return d


def _senza_segreti(testo: str):
    assert STRANO not in testo and STRANO[4:20] not in testo
    assert SHOPIFY not in testo and SHOPIFY[6:22] not in testo


def test_nella_scansione_estratto_e_percorso_coprono_le_righe_dei_segreti(tmp_path):
    (tmp_path / "app.py").write_bytes(CODICE.encode("utf-8"))
    src = SourceCache(build_context(tmp_path))

    def F(rule, line, cat=Category.SECURITY, **kw):
        return Finding(tool="gitleaks" if cat is Category.SECRET else "bandit", rule_id=rule, message="m",
                       severity=Severity.HIGH, category=cat, path="app.py", line=line, **kw)
    b602 = F("B602", 2, trace=[["app.py", 3, f'negozio = "{STRANO}"'], ["app.py", 2, "call"]],
             trace_en=[f'negozio = "{STRANO}"', "call"])
    findings = [b602, F("generic-api-key", 3, Category.SECRET), F("shopify-access-token", 4, Category.SECRET)]
    attach_snippets(findings, src)
    ripulisci(findings)
    _senza_segreti(json.dumps(b602.to_dict()))
    assert dict(b602.snippet)[3] == "negozio = ***" and dict(b602.snippet)[4] == "shop = ***"
    assert dict(b602.snippet)[2] == "subprocess.call(cmd, shell=True)"  # le altre righe restano
    assert b602.trace[0][2] == "negozio = ***" and b602.trace_en[0] == "negozio = ***"


def test_report_html(progetto):
    from tcv.engine import ScanResult
    from tcv.report import render_html
    data = json.loads((progetto / "tcv-report" / "report.json").read_text(encoding="utf-8"))
    html = render_html(ScanResult.from_report(data))
    _senza_segreti(html)
    assert "negozio" in html and "***" in html  # il codice c'e' (colorato), senza i segreti


def test_risultati_read_e_spiega(progetto):
    ctx = carica(progetto)
    for fp in (FP_B602, FP_VICINO):
        letto = esegui(ctx, "risultati.read", {"risultato": fp})
        _senza_segreti(json.dumps(letto, ensure_ascii=False))
        spiegato = esegui(ctx, "risultati.spiega", {"risultato": fp})
        _senza_segreti(spiegato["text"] + json.dumps(spiegato["data"], ensure_ascii=False))
    assert "subprocess.call(altro, shell=True)" in esegui(ctx, "risultati.spiega", {"risultato": FP_VICINO})["text"]


def test_prompt_fix_one_per_claude(progetto):
    for fp in (FP_B602, FP_VICINO):
        r = esegui(carica(progetto), "prompt.build", {"activity": "fix_one", "findings": fp})
        _senza_segreti(r["text"])
        assert "subprocess.call" in r["text"]


def test_revisione_ai_e_correzioni_ai_oscurano_le_righe(progetto):
    from tcv import autoreview, correzioni_ai
    from tcv.enrich import righe_segrete
    segrete = righe_segrete(json.loads((progetto / "tcv-report" / "report.json").read_text())["findings"])
    codice, _ = autoreview.codice_del_file(progetto, "app.py", [2], segrete["app.py"])
    _senza_segreti(codice)
    assert codice.count("[riga oscurata: contiene un segreto]") == 2
    lotti = autoreview.lotti(progetto, [_voce(FP_B602, "bandit", "B602", 2)], None, segrete)
    _senza_segreti(lotti[0].codice)
    richieste = correzioni_ai.richieste(progetto, [{**_voce(FP_B602, "bandit", "B602", 2), "id": FP_B602}], segrete)
    _senza_segreti(richieste[0].codice)


@pytest.mark.parametrize("testo, resta", [
    ('k = "hf_' + 'abcdefghijklmnopqrstuvwxyzABCDEFGH"', 'k = "hf_a***"'),
    ("conn = 'DefaultEndpointsProtocol=https;AccountName=x;AccountKey=" + "Ab9+" * 22 + "==;'",
     "conn = 'DefaultEndpointsProtocol=https;AccountName=x;AccountKey=Ab9+***;'"),
    ('shop = "' + SHOPIFY + '"', 'shop = "shpa***"'),
    ('tw = "SK' + '0123456789abcdef0123456789abcdef"', 'tw = "SK01***"'),
    ('t = "eyJ' + 'hbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"',
     't = "eyJh***"'),
    ("Authorization: Bearer " + "abcDEF123456ghiJKL789mno", "Authorization: Bearer abcD***"),
    ('d = "dp.pt.' + "a1B2c3D4e5" * 5 + '"', 'd = "dp.p***"'),
    ('l = "lin_api_' + "aB3" * 14 + '"', 'l = "lin_***"'),
])
def test_maschera_conosce_i_formati_di_gitleaks(testo, resta):
    assert maschera(testo) == resta


@pytest.mark.parametrize("riga, coperta", [
    ('    token = "abc"', "    token = ***"),
    ('"api": "' + STRANO + '"', '"api": ***'),
    (STRANO, "***"),
    (STRANO + " = 1", "***"),  # il token prima dell'uguale: non resta niente
])
def test_copri_riga(riga, coperta):
    assert copri_riga(riga) == coperta
