"""Il riassunto di un progetto in parole semplici (tcv.sintesi, summary.read) e i filtri di findings.list che danno
gli stessi numeri (bucket, counted)."""

import json

import pytest

from tcv import lingua, sintesi
from tcv.comandi import ErroreComando, carica, esegui

TOKEN = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"  # finto, costruito a pezzi


def _f(fp, tool, rule, path, line, sev="high", cat="security", status="active", **altro):
    f = {"tool": tool, "rule_id": rule, "message": altro.pop("message", f"{rule} in {path}"), "severity": sev,
         "category": cat, "path": path, "line": line, "cwe": [], "confidence": None, "status": status, "notes": [],
         "also_reported_by": [], "original_severity": None, "package": None, "fixed_in": None, "aliases": [],
         "snippet": [], "trace": [], "fingerprint": fp, "baseline": None, "review": None}
    f.update(altro)
    return f


FINDINGS = [
    _f("a1" * 10, "bandit", "B608", "src/db.py", 3),                                   # sicurezza, grave
    _f("a2" * 10, "secrets", "github-token", "src/k.py", 1, cat="secret", sev="critical",
       message=f"token {TOKEN}"),                                                       # sicurezza, grave
    _f("a3" * 10, "osv", "vulnerable-dependency", "requirements.txt", 1, sev="medium", cat="dependency",
       package="flask", version="0.12", fixed_in="2.2.5"),                              # librerie
    _f("a4" * 10, "complexity", "high-complexity", "src/big.py", 5, sev="high", cat="quality",
       message="'grande' ha complessita' 31 (soglia 15)"),                              # codice difficile, grave
    _f("a5" * 10, "jscpd", "codice-duplicato", "src/x.py", 9, sev="low", cat="quality"),  # codice difficile
    _f("a6" * 10, "ruff", "C901", "src/y.py", 2, sev="medium", cat="quality"),         # codice difficile
    _f("a7" * 10, "ruff", "F821", "src/z.py", 4, sev="high", cat="bug"),               # errori, grave
    _f("a8" * 10, "mypy", "arg-type", "src/z.py", 8, sev="medium", cat="bug"),         # errori
    _f("b1" * 10, "bandit", "B101", "tests/t.py", 1, sev="high", in_test=True),        # nei collaudi: non conta
    _f("b2" * 10, "bandit", "B105", "src/p.py", 1, sev="high", status="suppressed"),   # soppresso: non conta
    _f("b3" * 10, "bandit", "B602", "src/q.py", 7, sev="high"),                        # falso positivo: non conta
    _f("b4" * 10, "secrets", "aws-key", "tests/conf.py", 2, cat="secret", sev="high", in_test=True),  # conta lo stesso
]


@pytest.fixture
def dati(tmp_path, monkeypatch):
    d = tmp_path / "progetto"
    (d / "tcv-report").mkdir(parents=True)
    report = {"schema": 1, "tool": "THE CODE VERIFIER", "version": "0", "started": "2026-12-21T09:00:00+00:00",
              "root": str(d), "scores": {"security": 35, "quality": 70}, "findings": FINDINGS, "tools": [],
              "baseline": {}, "coverage_gaps": [], "warnings": [], "limits": [], "summary": {}, "project": {}}
    (d / "tcv-report" / "report.json").write_text(json.dumps(report), encoding="utf-8")
    (d / "tcv-report" / "report.pdf").write_bytes(b"%PDF-1.4\n")
    (d / "tcv-report" / "report.txt").write_text("report", encoding="utf-8")
    (d / ".tcv-reviews.json").write_text(json.dumps({"version": 1, "reviews": [
        {"fingerprint": "b3" * 10, "verdict": "false_positive", "reason": "comando fisso"}]}), encoding="utf-8")
    monkeypatch.setenv("TCV_DATA", str(d))
    return d


def test_i_gruppi():
    gruppi = [sintesi.secchio(f) for f in FINDINGS[:8]]
    assert gruppi == ["security", "security", "deps", "complexity", "complexity", "complexity", "bugs", "bugs"]
    assert sintesi.secchio({"category": "supply-chain", "tool": "dependencies"}) == "security"


def test_riassunto(dati):
    r = esegui(carica(dati), "summary.read", {})
    d = r["data"]
    assert d["state"] == "fix" and d["serious"] == 5 and d["active"] == 9
    assert d["verdict"] == "Da sistemare: 5 problemi gravi"
    assert d["score"] == 35 and d["quality"] == 70 and d["checked"] == "2026-12-21T09:00:00+00:00"
    assert "sicurezza 35/100" in d["detail"] and "report PDF e TXT salvati" in d["detail"]
    numeri = {b["key"]: (b["label"], b["count"], b["serious"]) for b in d["buckets"]}
    assert numeri == {"security": ("Sicurezza", 3, 3), "bugs": ("Errori nel codice", 2, 1),
                      "deps": ("Librerie vecchie", 1, 0), "complexity": ("Codice difficile", 3, 1)}
    assert [b["key"] for b in d["buckets"]] == ["security", "bugs", "deps", "complexity"]
    assert all(b["hint"] for b in d["buckets"])
    # i tre peggiori nell'ordine del report (gia' dal piu' urgente), con il titolo della pagina della regola
    assert [x["id"] for x in d["top"]] == ["a1" * 10, "a2" * 10, "a3" * 10]
    assert d["top"][0]["where"] == "src/db.py:3" and d["top"][0]["bucket"] == "security"
    assert d["top"][2]["title"] == "La libreria flask 0.12 ha una falla nota: va aggiornata alla 2.2.5"
    assert TOKEN not in json.dumps(d) and TOKEN not in r["text"]
    assert d["report_pdf"].endswith("report.pdf") and d["report_txt"].endswith("report.txt")
    assert r["text"].splitlines()[0] == "progetto: Da sistemare: 5 problemi gravi"
    assert "Sicurezza 3 (3 gravi)" in r["text"]


def test_titolo_dalla_pagina_della_regola():
    pagina = sintesi.titolo(FINDINGS[3])
    assert pagina and pagina != FINDINGS[3]["message"]  # la pagina di complexity/high-complexity
    senza = _f("c1" * 10, "boh", "boh-1", "a.py", 1, message="qualcosa\n  su due righe")
    assert sintesi.titolo(senza) == "qualcosa su due righe"


def test_mai_controllato_e_tutto_a_posto(tmp_path, dati):
    vuota = tmp_path / "vuota"
    vuota.mkdir()
    d = esegui(carica(vuota), "summary.read", {})["data"]
    assert d["state"] == "never" and d["verdict"] == "Mai controllato: premi CONTROLLA" and d["top"] == []
    assert [b["count"] for b in d["buckets"]] == [0, 0, 0, 0] and d["score"] is None
    report = json.loads((dati / "tcv-report" / "report.json").read_text(encoding="utf-8"))
    report["findings"] = [f for f in FINDINGS if f["severity"] not in ("high", "critical")]
    # il voto di sicurezza e' ancora quello di quando c'erano i gravi: «Tutto a posto» lo smentirebbe
    for sicurezza, stato, frase in ((report["scores"]["security"], "look", "Nessun problema grave, ma 4 da guardare"),
                                    (96, "ok", "Tutto a posto: nessun problema grave")):
        report["scores"]["security"] = sicurezza
        (dati / "tcv-report" / "report.json").write_text(json.dumps(report), encoding="utf-8")
        d = esegui(carica(dati), "summary.read", {})["data"]
        assert (d["state"], d["verdict"], d["active"]) == (stato, frase, 4)


def test_progetto_dell_elenco_e_inglese(dati, tmp_path):
    from tcv import progetti
    p = progetti.nuovo(str(dati), nome="MIO", report_dentro=True)
    progetti.scrivi_elenco([p])
    lingua.imposta("en")
    d = esegui(carica(tmp_path), "summary.read", {"project": "MIO"})["data"]
    assert d["project"] == "MIO" and d["id"] == p["id"]
    assert d["verdict"] == "To fix: 5 serious problems" and "PDF and TXT report saved" in d["detail"]
    assert [b["label"] for b in d["buckets"]] == ["Security", "Bugs", "Old libraries", "Hard code"]
    with pytest.raises(ErroreComando, match=r'^summary.read: project: given "NESSUNO"'):
        esegui(carica(tmp_path), "summary.read", {"project": "NESSUNO"})


def test_risultati_list_con_gli_stessi_numeri(dati):
    ctx = carica(dati)
    tutti = esegui(ctx, "findings.list", {"counted": True})["data"]
    assert len(tutti) == 9 and all(set(x) >= {"title", "bucket", "where"} for x in tutti)
    for chiave, n in (("security", 3), ("bugs", 2), ("deps", 1), ("complexity", 3)):
        assert len(esegui(ctx, "findings.list", {"counted": True, "bucket": chiave})["data"]) == n
    gravi = esegui(ctx, "findings.list", {"counted": True, "gravita": "high"})["data"]
    assert len(gravi) == 5
    # il testo resta quello di sempre: i campi nuovi sono solo nei dati
    r = esegui(ctx, "findings.list", {"bucket": "deps"})
    assert r["text"].split("  ")[0] == ("a3" * 10)[:8] and "title" not in r["text"]
    with pytest.raises(ErroreComando, match=r'^findings.list: bucket: given "boh", accepted: security, bugs'):
        esegui(ctx, "findings.list", {"bucket": "boh"})


def test_i_peggiori_uno_per_titolo():
    # lo stesso problema in tre file si mostra una volta, con quanti posti sono; poi i problemi diversi che seguono
    stessi = [_f(f"d{i}" * 10, "bandit", "B608", f"src/q{i}.py", i) for i in range(3)]
    altri = [_f("e1" * 10, "ruff", "F821", "src/z.py", 4, cat="bug"),
             _f("e2" * 10, "ruff", "F401", "src/w.py", 1, cat="bug", sev="medium")]
    top = sintesi._peggiori(stessi + altri)
    assert [(x["id"], x["places"]) for x in top] == [("d0" * 10, 3), ("e1" * 10, 1), ("e2" * 10, 1)]
    assert top[0]["where"] == "src/q0.py"
    testo = sintesi.testo({"project": "p", "verdict": "v", "detail": "d", "state": "fix", "buckets": [],
                           "top": top, "fixable": 0})
    assert "src/q0.py (e altri 2 posti)" in testo


def test_tutti_gli_attivi(dati):
    d = esegui(carica(dati), "summary.read", {})["data"]
    assert d["all_active"] == sum(1 for f in FINDINGS if f["status"] == "active") and d["active"] == 9
