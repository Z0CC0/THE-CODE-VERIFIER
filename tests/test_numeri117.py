"""1.1.7: i numeri della finestra veri e uguali dappertutto. Un report rovinato non blocca il progetto (summary.read lo
dice, projects.verify e scans.run lo mettono da parte e rifanno il controllo); i risultati che non entrano nei numeri
hanno il loro perche'; i problemi gravi sono gli stessi in summary.read, projects.read e findings.list; il controllo
vecchio o incompleto si dice; il prompt usa gli stessi numeri e cita i problemi scelti col titolo; cos'e' un problema lo
dice un testo di TCV, non il messaggio inglese dello strumento."""

import json
from datetime import datetime
from pathlib import Path

import pytest

from tcv import engine, lingua, progetti, prompt, sintesi, spiega
from tcv.comandi import carica, commit, esegui


def _f(fp, tool, rule, path, line, sev="high", cat="security", status="active", **altro):
    f = {"tool": tool, "rule_id": rule, "message": altro.pop("message", f"{rule} in {path}"), "severity": sev,
         "category": cat, "path": path, "line": line, "cwe": [], "confidence": None, "status": status, "notes": [],
         "also_reported_by": [], "original_severity": None, "package": None, "fixed_in": None, "aliases": [],
         "snippet": [], "trace": [], "fingerprint": fp, "baseline": None, "review": None}
    f.update(altro)
    return f


FINDINGS = [
    _f("a1" * 10, "bandit", "B608", "src/db.py", 3, message="Possible SQL injection vector through string-based "
       "query construction."),                                                          # conta, grave
    _f("a2" * 10, "ruff", "F821", "src/z.py", 4, cat="bug"),                           # conta, grave (non sicurezza)
    _f("a3" * 10, "bandit", "B101", "tests/t.py", 1, in_test=True),                    # nei collaudi
    _f("a4" * 10, "vulture", "unused-function", "src/v.py", 2, sev="info", cat="quality"),  # informativo
    _f("a5" * 10, "bandit", "B602", "src/morto.py", 7, codice_morto=True),             # nel codice mai usato
    _f("a6" * 10, "bandit", "B105", "esempi/e.py", 1, esempio=True),                   # negli esempi
    _f("a7" * 10, "bandit", "B608", "src/q.py", 9),                                    # falso allarme (salvato dopo)
    _f("a8" * 10, "bandit", "B105", "src/p.py", 1, status="suppressed"),               # soppresso: non e' attivo
    _f("a9" * 10, "supplychain", "unpinned-action", ".github/workflows/ci.yml", 5, sev="medium",
       cat="supply-chain"),                                                             # conta, correggibile
]
STRUMENTI = [{"name": "opengrep", "state": "skipped", "detail": "disattivato in .tcv.toml"},
             {"name": "pyright", "state": "missing", "detail": "non installato"},
             {"name": "mypy", "state": "failed", "detail": "x"}, {"name": "bandit", "state": "ok", "detail": ""}]


def _report(d: Path, findings=FINDINGS, **altro) -> dict:
    report = {"schema": 1, "tool": "THE CODE VERIFIER", "version": "1.1.6", "started": "2026-12-21T09:00:00+00:00",
              "root": str(d), "scores": {"security": 38, "quality": 70}, "findings": findings, "tools": [],
              "baseline": {}, "coverage_gaps": [], "warnings": [], "limits": [], "summary": {}, "project": {}}
    report.update(altro)
    (d / "tcv-report").mkdir(parents=True, exist_ok=True)
    (d / "tcv-report" / "report.json").write_text(json.dumps(report), encoding="utf-8")
    return report


@pytest.fixture
def dati(tmp_path):
    d = tmp_path / "progetto"
    _report(d)
    (d / ".tcv-reviews.json").write_text(json.dumps({"version": 1, "reviews": [
        {"fingerprint": "a7" * 10, "verdict": "false_positive", "reason": "query fissa"}]}), encoding="utf-8")
    return d


def _nel_elenco(d: Path, nome="MIO") -> dict:
    p = progetti.nuovo(str(d), nome=nome, report_dentro=True)
    progetti.scrivi_elenco([p])
    return p


# ------------------------------------------------------------------ punti 14 e 15: chi conta e chi no
def test_ogni_risultato_attivo_ha_il_suo_posto(dati):
    d = esegui(carica(dati), "summary.read", {})["data"]
    assert d["active"] == 3 and d["serious"] == 2 and d["all_active"] == 8
    assert d["not_counted"] == {"total": 5, "info": 1, "simplify": 0, "tests": 1, "examples": 1, "unused": 1, "false_positive": 1}
    assert d["active"] + d["not_counted"]["total"] == d["all_active"]
    assert ("Altri 5 risultati non entrano nei numeri (1 informativo, 1 nei collaudi, 1 negli esempi, 1 nel codice "
            "mai usato, 1 falso allarme).") in d["notes"]


def test_quelli_da_semplificare_non_sono_detti_due_volte(tmp_path):
    """Hanno gia' la loro riga (`simplify`): la frase dei risultati fuori dai numeri conta solo gli altri."""
    semplifica = [_f(f"c{i}" * 10, "semplifica", "comprehension", "src/a.py", i, sev="info", cat="quality") for i in (1, 2)]
    _report(tmp_path, [FINDINGS[0], *semplifica])
    r = esegui(carica(tmp_path), "summary.read", {})["data"]
    assert r["not_counted"]["simplify"] == r["not_counted"]["total"] == 2
    assert not [n for n in r["notes"] if "nei numeri" in n]
    _report(tmp_path, [FINDINGS[0], FINDINGS[3], *semplifica])
    r = esegui(carica(tmp_path), "summary.read", {})["data"]
    assert "Un altro risultato non entra nei numeri (1 informativo)." in r["notes"]


def test_un_solo_risultato_fuori_e_l_inglese(tmp_path):
    d = tmp_path / "uno"
    _report(d, [FINDINGS[0], FINDINGS[3], FINDINGS[3] | {"fingerprint": "b4" * 10}])
    r = esegui(carica(d), "summary.read", {})["data"]
    assert "Altri 2 risultati non entrano nei numeri (2 informativi)." in r["notes"]
    _report(d, [FINDINGS[0], FINDINGS[4]])
    r = esegui(carica(d), "summary.read", {})["data"]
    assert "Un altro risultato non entra nei numeri (1 nel codice mai usato)." in r["notes"]
    lingua.imposta("en")
    r = esegui(carica(d), "summary.read", {})["data"]
    assert "One other finding is not in the numbers (1 in code that is never used)." \
        in r["notes"]


# ------------------------------------------------------------------ punto 16: gli stessi gravi ovunque
def test_gravi_e_correggibili_uguali_in_summary_projects_e_findings(dati, tmp_path):
    _nel_elenco(dati)
    ctx = carica(tmp_path)
    riassunto = esegui(ctx, "summary.read", {"project": "MIO"})["data"]
    letto = esegui(ctx, "projects.read", {"progetto": "MIO"})["data"]
    gravi = esegui(carica(dati), "findings.list", {"counted": True, "gravita": "high"})["data"]
    # prima projects.read contava 5 falle di sicurezza (anche nei collaudi, negli esempi, nel codice mai usato e il
    # falso allarme salvato dopo) e lasciava fuori l'errore grave nel codice: la tabella non tornava con la scheda
    assert letto["gravi"] == riassunto["serious"] == len(gravi) == 2
    # la tabella mostra gli stessi problemi della scheda (counted), gli attivi sono tutti
    assert letto["contati"] == riassunto["active"] == 3 and letto["attivi"] == riassunto["all_active"] == 8
    assert letto["correggibili"] == riassunto["fixable"] == 1
    elenco = esegui(ctx, "projects.list", {})["data"]
    assert elenco[0]["gravi"] == 2


# ------------------------------------------------------------------ punto 5: il report rovinato
def test_report_rovinato_non_e_mai_controllato(dati, tmp_path):
    (dati / "tcv-report" / "report.json").write_text('{"findings": [', encoding="utf-8")
    d = esegui(carica(dati), "summary.read", {})["data"]
    assert d["state"] == "unreadable" and d["verdict"] == "Report illeggibile: premi CONTROLLA per rifarlo"
    assert "rovinato" in d["detail"] and d["not_counted"]["total"] == 0
    assert sintesi.testo(d).splitlines()[1] == d["detail"]
    _nel_elenco(dati)
    letto = esegui(carica(tmp_path), "projects.read", {"progetto": "MIO"})["data"]
    assert letto["report_illeggibile"] is True and letto["verificato"] is None
    vuota = tmp_path / "vuota"
    vuota.mkdir()
    assert esegui(carica(vuota), "summary.read", {})["data"]["state"] == "never"


def _scan_veloce(monkeypatch):
    """La verifica vera, solo con lo strumento interno dei segreti: in pochi secondi."""
    vera = engine.scan
    monkeypatch.setattr(engine, "scan", lambda root, **k: vera(root, only=["secrets"], **k))


def test_la_verifica_mette_da_parte_il_report_rovinato(tmp_path, monkeypatch):
    _scan_veloce(monkeypatch)
    codice = tmp_path / "codice"
    codice.mkdir()
    (codice / "app.py").write_text("print('ciao')\n", encoding="utf-8")
    ctx = carica(tmp_path)
    esegui(ctx, "projects.add", {"sorgente": str(codice)})
    commit(ctx)
    pr = progetti.carica()[0][0]
    rotto = progetti.dati(pr) / "tcv-report" / "report.json"
    rotto.parent.mkdir(parents=True)
    rotto.write_text('{"findings": [ rotto', encoding="utf-8")
    ctx = carica(tmp_path)
    res = esegui(ctx, "projects.verify", {"progetto": pr["id"], "tutto": True})
    assert res["data"]["progetti"][0]["errore"] is None   # prima: «baseline non leggibile (...)»
    assert rotto.read_text(encoding="utf-8").startswith('{"findings": [ rotto')  # niente si tocca prima del commit
    commit(ctx)
    messi = list(rotto.parent.glob("report.rotto-*.json"))
    assert len(messi) == 1 and messi[0].read_text(encoding="utf-8") == '{"findings": [ rotto'
    nuovo = json.loads(rotto.read_text(encoding="utf-8"))
    assert isinstance(nuovo["findings"], list)
    assert any("messo da parte come " + messi[0].name in w for w in nuovo["warnings"])
    # la schermata Controlla lo dice (summary.read notes), fino al controllo dopo
    note = esegui(carica(tmp_path), "summary.read", {"project": pr["id"]})["data"]["notes"]
    assert note[0] == (f"Il report di prima era rovinato: è stato messo da parte come {messi[0].name} (non "
                       "cancellato) e il controllo è stato rifatto da capo, senza confronto con la volta prima.")


def test_scans_run_mette_da_parte_il_report_rovinato(tmp_path, monkeypatch):
    d = tmp_path / "progetto"
    (d / "tcv-report").mkdir(parents=True)
    (d / "app.py").write_text("print('ciao')\n", encoding="utf-8")
    (d / "tcv-report" / "report.json").write_text("[1, 2", encoding="utf-8")
    ctx = carica(d)
    esegui(ctx, "scans.run", {"strumenti": "secrets", "confronta": True})
    commit(ctx)
    messi = list((d / "tcv-report").glob("report.rotto-*.json"))
    assert len(messi) == 1 and messi[0].read_text(encoding="utf-8") == "[1, 2"  # prima: sovrascritto e perso
    nuovo = json.loads((d / "tcv-report" / "report.json").read_text(encoding="utf-8"))
    assert any("rovinato" in w for w in nuovo["warnings"])


def test_un_report_che_si_legge_non_si_sposta(tmp_path):
    from tcv import baseline
    buono = tmp_path / "report.json"
    buono.write_text(json.dumps({"findings": []}), encoding="utf-8")
    assert baseline.metti_da_parte(buono) is None and buono.is_file()
    assert baseline.metti_da_parte(tmp_path / "manca.json") is None
    for testo in ("{", "[]", '{"findings": 3}'):
        rotto = tmp_path / "r" / "report.json"
        rotto.parent.mkdir(exist_ok=True)
        rotto.write_text(testo, encoding="utf-8")
        messo = baseline.metti_da_parte(rotto)
        assert messo is not None and messo.read_text(encoding="utf-8") == testo and not rotto.exists()
    assert len(list((tmp_path / "r").glob("report.rotto-*.json"))) == 3  # mai uno sopra l'altro


# ------------------------------------------------------------------ punto 18: vecchio, versione vecchia, incompleto
def test_controllo_vecchio_e_incompleto(tmp_path):
    d = tmp_path / "vecchio"
    _report(d, [FINDINGS[0]], started="2025-03-14T10:00:00+00:00", version="1.0.2", tools=STRUMENTI,
            coverage_gaps=["pyright: non installato", "mypy: fallito (x)", "Cartelle non lette (1): x"])
    r = esegui(carica(d), "summary.read", {})["data"]
    assert r["coverage"] == {"complete": False, "missing": ["pyright"], "failed": ["mypy"], "disabled": ["opengrep"],
                             "gaps": 1}
    assert r["age_days"] > 30 and r["tcv_version"] == "1.0.2"
    note = r["notes"]
    assert note[0] == f"Il controllo ha {r['age_days']} giorni: rifallo con CONTROLLA per avere numeri di oggi."
    assert note[1].startswith("Fatto con TCV 1.0.2, una versione vecchia")
    assert note[2] == ("Controllo incompleto: mancano pyright; non sono riusciti mypy; sono spenti nelle impostazioni "
                       "del progetto opengrep; altre 1 cose non controllate (sono nel report).")
    assert "14/03/2025" in r["detail"]  # la data con l'anno, che non e' quello di adesso
    assert r["detail"].startswith("voto sicurezza 38/100 · voto codice 70/100 · controllato il ")
    _report(d, [FINDINGS[0]], started=datetime.now().astimezone().isoformat(), version=sintesi_versione())
    r = esegui(carica(d), "summary.read", {})["data"]
    assert r["notes"] == [] and r["coverage"]["complete"] and r["age_days"] == 0


def sintesi_versione() -> str:
    from tcv import __version__
    return __version__


def test_data_con_l_anno_solo_quando_serve():
    oggi = datetime(2026, 12, 26)
    assert sintesi.ora_locale("2026-03-14T10:00:00", oggi) == "14/03 10:00"
    assert sintesi.ora_locale("2025-03-14T10:00:00", oggi) == "14/03/2025 10:00"
    lingua.imposta("en")
    assert sintesi.ora_locale("2026-03-14T10:00:00", oggi) == "Mar 14 10:00"
    assert sintesi.ora_locale("2025-03-14T10:00:00", oggi) == "Mar 14 2025 10:00"


def test_versione_vecchia():
    assert sintesi.versione_vecchia("1.0.9") and sintesi.versione_vecchia("0.9.1")
    assert not sintesi.versione_vecchia(sintesi_versione()) and not sintesi.versione_vecchia(None)


# ------------------------------------------------------------------ punto 15 e 23: il prompt
def test_il_rapporto_per_un_collega_usa_gli_stessi_numeri(dati):
    r = esegui(carica(dati), "prompt.build", {"activity": "handover", "count": "all"})["data"]
    # prima: 6 (gli attivi che contano nel punteggio, informativi compresi), contro i 3 della schermata Controlla
    assert r["findings_matching"] == 3
    testo = r["prompt"]
    assert "- Problemi che contano nei numeri: 3 (" in testo
    assert ("- Altri 5 risultati attivi non contano: 1 informativo, 1 nei collaudi, 1 negli esempi, 1 nel codice mai "
            "usato, 1 falso allarme. In tutto 8 risultati attivi.") in testo


def test_problemi_scelti_col_titolo_e_senza_tutto_e_quanti(dati):
    from tcv import pagine
    titolo = pagine.trova("bandit", "B608")["titolo"]
    r = esegui(carica(dati), "prompt.build", {"activity": "fix", "findings": "a1a1"})["data"]
    righe = r["prompt"].splitlines()
    assert f"Problemi scelti: {titolo} (a1a1a1a1)" in righe  # prima: «Problemi scelti: a1a1a1a1»
    assert not any(x.startswith(("Su cosa:", "Quanti:")) for x in righe)
    # piu' problemi uno per riga; senza pagina della regola il titolo e' il messaggio dello strumento, tra i segni
    # dei dati (viene dal progetto)
    _report(dati, FINDINGS + [_f("d1" * 10, "boh", "boh-1", "a.py", 1, message="qualcosa di strano")])
    r = esegui(carica(dati), "prompt.build", {"activity": "fix", "findings": "d1d1,a1a1"})["data"]
    righe = r["prompt"].splitlines()
    assert righe[righe.index("Problemi scelti:") + 1:][:2] == [
        f"- {prompt.APRE}qualcosa di strano{prompt.CHIUDE} (d1d1d1d1)", f"- {titolo} (a1a1a1a1)"]


def test_i_problemi_scelti_entrano_tutti(tmp_path):
    d = tmp_path / "molti"
    molti = [_f(f"{i:02d}" * 10, "bandit", "B608", f"src/f{i}.py", i) for i in range(12)]
    _report(d, molti)
    scelti = ",".join(f["fingerprint"][:8] for f in molti)
    r = esegui(carica(d), "prompt.build", {"activity": "fix", "findings": scelti})["data"]
    assert r["findings_included"] == 12   # prima: 10, come «I 10 più gravi»


def test_tutto_e_quanti_spariscono_coi_problemi_scelti():
    campi = {c["name"]: c for c in prompt.campi_di(prompt.PER_ID["fix"])}
    assert campi["scope"]["show_if"] == campi["count"]["show_if"] == {"field": "findings", "empty": True}
    assert campi["after"]["show_if"] == {"field": "mode", "not": "list_only"}
    risultati = {c["name"]: c for c in prompt.campi_di(prompt.PER_ID["results"])}
    assert risultati["scope"]["show_if"] is None  # senza problemi da scegliere restano sempre


# ------------------------------------------------------------------ punto 22: cos'e', detto da TCV
def test_cos_e_lo_dice_tcv_nella_lingua_scelta(dati):
    from tcv import pagine
    d = esegui(carica(dati), "findings.explain", {"risultato": "a1a1"})["data"]
    assert d["significa"] == " ".join(pagine.trova("bandit", "B608")["significa"].split())
    assert d["messaggio_strumento"].startswith("Possible SQL injection")
    senza = _f("c1" * 10, "boh", "boh-1", "a.py", 1, message="something odd")
    assert spiega.significato(senza) == ("Un possibile problema di sicurezza nel codice: chi controlla i dati che "
                                         "arrivano al programma potrebbe fargli fare cose non previste.")
    di_tcv = _f("c2" * 10, "flow", "boh-2", "a.py", 1, message="Dati esterni arrivano qui", message_en="External data")
    assert spiega.significato(di_tcv) == "Dati esterni arrivano qui"
    lingua.imposta("en")
    assert spiega.significato(di_tcv) == "External data"
    assert spiega.significato(senza).startswith("A possible security problem in the code: ")
