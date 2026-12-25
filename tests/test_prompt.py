"""I prompt per Claude Code (tcv.prompt, prompt.list e prompt.build): le dieci attivita', i risultati scelti, il
tetto con «altri N», i segreti mai mostrati, gli errori dei parametri, l'inglese."""

import json
from pathlib import Path

import pytest

from tcv import lingua, prompt
from tcv.comandi import ErroreComando, carica, esegui

TOKEN = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"  # finto, costruito a pezzi


def _finding(fp, tool, rule, path, line, sev="high", cat="security", status="active", message=None, **altro):
    f = {"tool": tool, "rule_id": rule, "message": message or f"{rule} in {path}", "severity": sev,
         "category": cat, "path": path, "line": line, "cwe": [], "confidence": None, "status": status,
         "notes": [], "also_reported_by": [], "original_severity": None, "package": None, "fixed_in": None,
         "aliases": [], "snippet": [], "trace": [], "fingerprint": fp, "baseline": None, "review": None}
    f.update(altro)
    return f


@pytest.fixture
def dati(tmp_path, monkeypatch):
    d = tmp_path / "progetto"
    (d / "src").mkdir(parents=True)
    (d / "src" / "db.py").write_text("import sqlite3\n" + "\n".join(f"x{i} = {i}" for i in range(30)) + "\n"
                                     f"TOKEN = '{TOKEN}'\nq = f'SELECT {{c}} FROM t'\n", encoding="utf-8")
    findings = [
        _finding("aaaa000000000000000a", "bandit", "B608", "src/db.py", 33, message="SQL costruito con f-string",
                 trace=[["src/db.py", 2, "c = input()"], ["src/db.py", 33, "execute(q)"]]),
        _finding("bbbb000000000000000b", "secrets", "github-token", "src/db.py", 32, cat="secret",
                 message=f"token GitHub {TOKEN}", snippet=[[32, f"TOKEN = '{TOKEN}'"]]),
        _finding("cccc000000000000000c", "osv", "vulnerable-dependency", "requirements.txt", 1, sev="medium",
                 cat="dependency", package="flask", version="0.12", fixed_in="2.2.5", aliases=["CVE-2023-30861"]),
        _finding("dddd000000000000000d", "complexity", "high-complexity", "src/db.py", 5, sev="low", cat="quality",
                 message="'grande' ha complessita' 31 (soglia 15)"),
        _finding("eeee000000000000000e", "complexity", "high-complexity", "src/db.py", 9, sev="low", cat="quality",
                 message="'media' ha complessita' 18 (soglia 15)"),
        _finding("ffff000000000000000f", "bandit", "B101", "tests/t.py", 1, sev="low", status="suppressed"),
    ]
    findings += [_finding(f"{i:04d}11112222333344", "opengrep", "sqli", f"src/m{i}.py", i, sev="medium")
                 for i in range(15)]
    findings += [_finding(f"abab00000000000000{x}", "ruff", "E501", "src/x.py", n, sev="info", cat="quality")
                 for n, x in ((1, "0a"), (2, "0b"))]
    report = {"schema": 1, "tool": "THE CODE VERIFIER", "version": "0", "started": "2026-12-21T09:00:00+00:00",
              "platform": "test", "root": str(d),
              "project": {"files": 2, "languages": {"python": 1}, "stack": {}, "git_repo": False, "config": None,
                          "untrusted": False},
              "scores": {"security": 40, "quality": 90, "security_weight": 8.0, "quality_weight": 0.0,
                         "formula": ""},
              "baseline": {"new": 2, "resolved_findings": []}, "coverage_gaps": [], "warnings": [],
              "tools": [{"name": "bandit", "state": "ok", "detail": "", "findings": 2, "duration_s": 0.1,
                         "version": "1"},
                        {"name": "semgrep", "state": "missing", "detail": "", "findings": 0, "duration_s": 0,
                         "version": None}],
              "summary": {}, "findings": findings, "limits": []}
    (d / "tcv-report").mkdir()
    (d / "tcv-report" / "report.json").write_text(json.dumps(report), encoding="utf-8")
    (d / ".tcv-reviews.json").write_text(json.dumps({"version": 1, "reviews": [
        {"fingerprint": "0000111122223333" + "44", "verdict": "false_positive", "reason": "elenco fisso"},
        {"fingerprint": "0001111122223333" + "44", "verdict": "confirmed", "reason": "arriva dall'utente"}]}),
        encoding="utf-8")
    (d / ".tcv.toml").write_text('[gate]\nfail_on = "medium"\n', encoding="utf-8")
    monkeypatch.setenv("TCV_DATA", str(d))
    return d


def _build(d, **params):
    return esegui(carica(d), "prompt.build", params)


def test_elenco_delle_attivita():
    r = esegui(carica(Path(".")), "prompt.list", {})
    ids = [a["id"] for a in r["data"]]
    assert ids == ["fix", "fix_one", "review", "explain", "deps", "simplify", "release", "ci_setup", "handover",
                   "question"]
    assert all(len(i) <= 8 for i in ids)  # le liste in testo tagliano l'id a 8 caratteri
    assert r["text"].splitlines()[0].startswith("fix  Correggi i problemi gravi  ")
    fix_one = next(a for a in r["data"] if a["id"] == "fix_one")
    nomi = {p["name"]: p for p in fix_one["params"]}
    assert nomi["findings"]["required"] is True and "max_findings" not in nomi
    release = next(a for a in r["data"] if a["id"] == "release")
    sev = next(p for p in release["params"] if p["name"] == "severity")
    assert sev["values"] == ["critical", "high", "medium", "low", "info"] and sev["default"] is None
    assert set(nomi["project"]) == {"name", "type", "values", "default", "required", "help"}


def test_ogni_attivita_ha_le_parti_comuni(dati):
    for a in prompt.IDS:
        params = {"activity": a}
        if a in ("fix_one", "explain"):
            params["findings"] = "aaaa"
        if a == "question":
            params["question"] = "quali file hanno piu' problemi?"
        r = _build(dati, **params)
        t, d = r["text"], r["data"]
        assert t.startswith("# ") and str(dati) in t, a
        assert "## Il progetto" in t and "## Come si usa THE CODE VERIFIER" in t and "## Regole" in t, a
        assert "## Quando hai finito" in t and "report.json" in t and "report.pdf" in t, a
        assert "Niente commit ne' push" in t and "Rispondi in italiano." in t, a
        assert TOKEN not in t and TOKEN[8:] not in t, a
        assert d["activity"] == a and d["characters"] == len(d["prompt"]) and d["language"] == "it"
        assert d["project"] == "progetto" and d["path"] == str(dati) and d["data"] == str(dati)


def test_fix_tetto_ordine_e_altri(dati):
    r = _build(dati, activity="fix", severity="medium", max_findings=3)
    d = r["data"]
    assert d["findings_included"] == 3
    # 18 attivi di gravita' >= medium meno quello giudicato falso positivo
    assert d["findings_matching"] == 17
    assert d["findings"][0] == "0001111122223333" + "44"  # il confermato prima di tutto
    assert "Altri 14 non sono nell'elenco" in r["text"] and "risultati.list gravita=medium" in r["text"]
    assert "0000111122223333" + "44" not in d["findings"]  # falso positivo escluso
    assert r["ids"] == d["findings"]


def test_fix_con_dati_del_risultato(dati):
    t = _build(dati, activity="fix", findings="aaaa")["text"]
    assert "[high] bandit/B608 — src/db.py:33 — id aaaa000000000000000a" in t
    assert "Percorso dei dati: src/db.py:2 → src/db.py:33" in t
    assert "Come si corregge:" in t
    assert "scansioni.verifica --data" in t and "verdetti.aggiungi" in t


def test_segreto_solo_dove_e_regola(dati):
    t = _build(dati, activity="fix_one", findings="bbbb")["text"]
    assert "secrets/github-token — src/db.py:32" in t
    assert "il valore non si mostra" in t
    assert TOKEN not in t and TOKEN[4:] not in t and "Il codice (>" not in t


def test_dettaglio_con_codice_coperto(dati):
    t = _build(dati, activity="explain", findings="aaaa000000000000000a")["text"]
    assert "Il codice (> = la riga segnalata):" in t
    assert ">   33  q = f'SELECT {c} FROM t'" in t
    assert TOKEN not in t  # la riga 32 accanto ha il token: coperto
    assert "1. src/db.py:2  c = input()" in t
    assert "risultati.spiega risultato=aaaa0000" in t


def test_review_solo_senza_verdetto(dati):
    d = _build(dati, activity="review", max_findings=50)["data"]
    assert "0000111122223333" + "44" not in d["findings"] and "0001111122223333" + "44" not in d["findings"]
    assert "cccc000000000000000c" in d["findings"] and "dddd000000000000000d" not in d["findings"]  # low < medium
    t = _build(dati, activity="review")["text"]
    assert '"id": "verdetti.aggiungi"' in t and "tcv run verdetti.jsonl" in t


def test_deps_raggruppa_per_pacchetto(dati):
    r = _build(dati, activity="deps")
    t = r["text"]
    assert "flask 0.12 (requirements.txt): 1 avvisi, aggiornare a 2.2.5 li chiude tutti" in t
    assert "CVE-2023-30861" in t and "correzioni.list regole=vulnerable-dependency" in t
    assert "correzioni.applica regole=vulnerable-dependency --data" in t and "--dry-run" in t
    assert r["data"]["findings"] == ["cccc000000000000000c"]


def test_simplify_dal_piu_complesso(dati):
    d = _build(dati, activity="simplify")["data"]
    assert d["findings"] == ["dddd000000000000000d", "eeee000000000000000e"]


def test_release_usa_la_soglia_del_gate(dati):
    r = _build(dati, activity="release")
    assert "Soglia del gate ([gate] fail_on in .tcv.toml): medium." in r["text"]
    assert r["data"]["findings_matching"] == 17 and "PRONTO o NON PRONTO" in r["text"]
    assert "Strumenti non installati: semgrep." in r["text"]
    assert _build(dati, activity="release", severity="high")["data"]["findings_matching"] == 2


def test_ci_setup_stato_e_comandi(dati):
    t = _build(dati, activity="ci_setup")["text"]
    assert "CI di TCV: non installata." in t and "Hook Git di TCV: non installato." in t
    assert "ci.installa fail_on=medium --data" in t and "--dry-run" in t and "settings.installa_hook soglia=high" in t


def test_question_e_handover(dati):
    r = _build(dati, activity="question", question="Quali sono i file peggiori?", findings="aaaa,cccc")
    assert "Quali sono i file peggiori?" in r["text"] and "tcv py domanda.py" in r["text"]
    assert r["data"]["findings"] == ["aaaa000000000000000a", "cccc000000000000000c"]
    r = _build(dati, activity="handover", max_findings=2)
    assert r["data"]["findings_included"] == 2 and "Al massimo 350 parole." in r["text"]


def test_errori_dei_parametri(dati):
    with pytest.raises(ErroreComando, match=r"^prompt.build: findings: given nothing, accepted: "):
        _build(dati, activity="explain")
    with pytest.raises(ErroreComando, match=r"^prompt.build: question: given nothing, accepted: "):
        _build(dati, activity="question")
    with pytest.raises(ErroreComando, match=r'^prompt.build: findings: given "zzzz", accepted: one of these: '):
        _build(dati, activity="fix", findings="zzzz")
    with pytest.raises(ErroreComando, match=r'^prompt.build: findings: given "abab", matches 2: .*; use the id$'):
        _build(dati, activity="fix", findings="abab")
    with pytest.raises(ErroreComando, match=r"^prompt.build: max_findings: given 51, accepted: an integer from 1"):
        _build(dati, activity="fix", max_findings=51)
    with pytest.raises(ErroreComando, match=r'^prompt.build: findings: given "aaaa", accepted: niente'):
        _build(dati, activity="deps", findings="aaaa")
    with pytest.raises(ErroreComando, match=r'^prompt.build: activity: given "boh", accepted: fix, fix_one'):
        _build(dati, activity="boh")
    with pytest.raises(ErroreComando, match=r"^prompt.build: findings: given \"aaaa,cccc\", accepted: un risultato"):
        _build(dati, activity="explain", findings="aaaa,cccc")


def test_senza_report_comincia_dalla_verifica(tmp_path):
    vuota = tmp_path / "nuovo"
    vuota.mkdir()
    r = esegui(carica(vuota), "prompt.build", {"activity": "fix"})
    assert "Nessuna verifica ancora: comincia con `tcv scansioni.verifica --data" in r["text"]
    assert r["data"]["findings_included"] == 0


def test_progetto_dell_elenco(dati, tmp_path):
    from tcv import progetti
    p = progetti.nuovo(str(dati), nome="MIO", report_dentro=True)
    progetti.scrivi_elenco([p])
    r = esegui(carica(tmp_path), "prompt.build", {"activity": "fix", "project": "MIO"})
    assert r["data"]["project"] == "MIO" and r["data"]["path"] == str(dati)
    assert f"progetti.verifica progetto={p['id']} tutto=true" in r["text"]
    # report fuori dal progetto: i dati sono nella cartella dei report di TCV
    p2 = progetti.nuovo(str(dati), nome="FUORI")
    progetti.scrivi_elenco([p2])
    r = esegui(carica(tmp_path), "prompt.build", {"activity": "fix", "project": "FUORI"})
    assert r["data"]["data"] == str(progetti.dati(p2)) and "Nessuna verifica ancora" in r["text"]


def test_prompt_in_inglese(dati):
    lingua.imposta("en")
    r = _build(dati, activity="fix")
    t = r["text"]
    assert t.startswith("# Fix the serious problems — progetto")
    assert "## The project" in t and "## Rules" in t and "Answer in English." in t and "## When you are done" in t
    assert r["data"]["language"] == "en"
    assert esegui(carica(dati), "prompt.list", {})["data"][0]["title"] == "Fix the serious problems"


def test_lanciatore_del_repository():
    assert prompt.lanciatore().endswith('tcv.cmd"') or prompt.lanciatore().endswith('tcv.sh"')


def test_stessa_correzione_non_si_ripete(dati):
    t = _build(dati, activity="fix", findings="dddd,eeee")["text"]
    assert t.count("Come si corregge: ") == 2 and "Come si corregge: come al punto 1." in t
