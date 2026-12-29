"""Gruppo 10: report, cruscotto e automazione.

Pagine delle regole, codice colorato e percorso dei dati nel report, `tcv spiega`, `tcv regola`, confronto tra due
versioni, `tcv scan --watch`, famiglie, cruscotto interattivo con l'andamento e «cosa e' cambiato da ieri», giro
di ogni notte che riparte da dove si era fermato, attivita' pianificata (finta), notifica su Telegram (finta),
rapporto settimanale e rapporti per le chat dei progetti. Niente rete, niente schtasks veri.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import warnings
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from tcv import automazione, evidenzia, pagine, progetti
from tcv.cli import build_parser, main
from tcv.runner import which
from tcv.scoring import Scores

def _pagina(strumento: str, regola: str) -> dict:
    p = pagine.trova(strumento, regola)
    assert p is not None, f"manca la pagina {strumento}/{regola}"
    return p


def _dato(d: dict | None) -> dict:
    assert d is not None
    return d


def _registra(chiamate: list, codice: int, testo: str):
    """Un schtasks finto: ricorda gli argomenti e risponde sempre uguale."""
    def finto(args):
        chiamate.append(args)
        return codice, testo
    return finto


def _ricorda(inviati: list):
    """Un invio Telegram finto: ricorda il testo."""
    def finto(cfg, testo):
        inviati.append(testo)
    return finto


TOKEN = "123456789:ABCdefGHIjklMNOpqrSTUvwxYZ_0123456789"  # nosec B105: token finto dei collaudi
FP1, FP2, FP3 = "a" * 40, "b" * 40, "c" * 40


@pytest.fixture(autouse=True)
def _altrove(tmp_path, monkeypatch):
    """La cartella corrente e' una cartella provvisoria; schtasks e Telegram veri restano vietati."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(automazione, "_SCHTASKS", None)
    monkeypatch.setattr(automazione, "_INVIA", None)


def _f(fp, tool="bandit", rule="B608", path="src/db.py", line=2, sev="high", cat="security", status="active",
       trace=None, **altro):
    return {"tool": tool, "rule_id": rule, "message": f"{rule} in {path}", "severity": sev, "category": cat,
            "path": path, "line": line, "cwe": [], "confidence": None, "status": status, "notes": [],
            "also_reported_by": [], "original_severity": None, "package": None, "fixed_in": None, "aliases": [],
            "snippet": [], "trace": trace or [], "fingerprint": fp, "baseline": None, "review": None, **altro}


def _report(root: Path, findings: list[dict], sicurezza=70, difetti=90, quando="2026-12-21T09:00:00+00:00") -> dict:
    return {"schema": 1, "tool": "THE CODE VERIFIER", "version": "0", "started": quando, "platform": "test",
            "root": str(root), "project": {"files": 2, "languages": {"python": 1}, "stack": {}, "git_repo": False,
                                           "config": None, "untrusted": False},
            "scores": {"security": sicurezza, "quality": difetti, "security_weight": 0.0, "quality_weight": 0.0,
                       "formula": ""},
            "baseline": None, "coverage_gaps": [], "warnings": [],
            "tools": [{"name": "bandit", "state": "ok", "detail": "", "findings": len(findings), "duration_s": 0.1,
                       "version": "1"}],
            "summary": {"active": len(findings), "suppressed": 0, "reviews_applied": 0, "pending_review": 0,
                        "cache_hits": 0},
            "findings": findings, "limits": []}


def _progetto(base: Path, nome: str, findings: list[dict], storia: list[tuple[str, int, int]] | None = None,
              famiglia: str | None = None, cartella: str | None = None, **report) -> dict:
    """Un progetto locale con il suo report e lo storico (data, sicurezza, difetti) nella cartella di TCV."""
    d = base / (cartella or nome)
    (d / "src").mkdir(parents=True, exist_ok=True)
    (d / "src" / "db.py").write_text("import sqlite3\nq = f'SELECT {c} FROM t'\ncur.execute(q)\n", encoding="utf-8")
    p = progetti.nuovo(str(d), nome=nome)
    if famiglia is not None:
        p["famiglia"] = famiglia
    scrivi_report(p, findings, **report)
    if storia:
        (progetti.dati(p) / ".tcv-history.jsonl").write_text("".join(
            json.dumps({"date": q, "tcv_version": "0", "commit": None, "security": s, "quality": q2, "active": 1})
            + "\n" for q, s, q2 in storia), encoding="utf-8")
    return p


def scrivi_report(p: dict, findings: list[dict], **report) -> None:
    dove = progetti.dati(p) / "tcv-report"
    dove.mkdir(parents=True, exist_ok=True)
    (dove / "report.json").write_text(json.dumps(_report(Path(p["percorso"]), findings, **report)), encoding="utf-8")


# ---------------------------------------------------------------- 71. pagine delle regole
def test_pagine_complete_e_senza_errori():
    tutte = pagine.tutte()
    assert pagine.problemi() == []
    assert len(tutte) >= 400
    for p in tutte.values():
        for campo in pagine.OBBLIGATORI:
            assert p[campo], f"{p['id']}: manca {campo}"
        assert p["linguaggio"] in pagine.LINGUAGGI, p["id"]
    strumenti = {p["strumento"] for p in tutte.values()}
    # le regole interne di TCV e gli strumenti esterni piu' frequenti nei report veri
    for s in ("secrets", "flow", "supplychain", "logic", "dependencies", "electron", "mql", "supabase", "guida",
              "bandit", "ruff", "opengrep", "zizmor", "gitleaks", "osv-scanner", "eslint", "mypy"):
        assert s in strumenti, s


def test_esempi_python_si_compilano():
    """Gli esempi in Python sono codice vero: si compilano (tranne quelli che mostrano un errore di sintassi)."""
    apposta = {"ruff/syntax-error", "ruff/PLE1142"}
    for p in pagine.tutte().values():
        if p["linguaggio"] != "python":
            continue
        for chiave in ("sbagliato", "corretto"):
            if p[chiave] and not (chiave == "sbagliato" and p["id"] in apposta):
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    compile(p[chiave], p["id"], "exec")


def test_trova_e_cerca_le_pagine():
    assert _pagina("bandit", "B608")["id"] == "bandit/B608"
    assert _pagina("ruff", "S608")["id"] == "bandit/B608"                 # sinonimo
    assert _pagina("zizmor", "una-regola-nuova")["id"] == "zizmor/*"      # pagina generica dello strumento
    assert pagine.trova("nessuno", "X1") is None
    assert [p["id"] for p in pagine.cerca("S608")] == ["bandit/B608"]
    assert [p["id"] for p in pagine.cerca("b608")] == ["bandit/B608"]
    assert [p["id"] for p in pagine.cerca("ruff/S608")] == ["bandit/B608"]
    assert pagine.cerca("zizmor/una-regola-nuova") == []
    testo = pagine.testo(_pagina("bandit", "B608"))
    assert "Esempio sbagliato" in testo and "Esempio corretto" in testo and "ruff/S608" in testo
    html = pagine.html(_pagina("bandit", "B608"))
    assert "class='esempio no'" in html and "class='esempio si'" in html and "<pre class='code'>" in html


def test_regola_da_terminale(capsys):
    assert main(["regola", "S608"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("bandit/B608: ") and "Come correggerlo" in out
    assert main(["regola", "nessuna-regola-cosi"]) == 2
    assert "nessuna pagina" in capsys.readouterr().err
    assert main(["regola", "--strumento", "gitleaks"]) == 0
    righe = capsys.readouterr().out.splitlines()
    assert righe and all(r.split("  ")[2] == "gitleaks" for r in righe)  # id corto, regola, strumento, titolo
    assert main(["rules.read", "regola=B608"]) == 0
    assert "see_also: " in capsys.readouterr().out
    assert main(["rules.list", "cerca=pickle"]) == 0
    assert "  B301  bandit  " in capsys.readouterr().out


# ---------------------------------------------------------------- 69. codice colorato e percorso dei dati
def test_evidenzia_python_e_escape():
    r = evidenzia.riga("def f(x): return 'a<b>' + 42  # nota <script>", "python")
    assert "<b>def</b>" in r and "<b>return</b>" in r and "<i>&#x27;a&lt;b&gt;&#x27;</i>" in r and "<u>42</u>" in r
    assert "<s># nota &lt;script&gt;</s>" in r and "<script>" not in r
    assert evidenzia.riga("SELECT * FROM t -- x", "sql").startswith("<b>SELECT</b>")
    assert evidenzia.riga("let s = 'x';", "rust").count("<i>") == 0  # in Rust ' non apre un testo
    b = evidenzia.blocco(["a = 1", "b = 2"], "python", [10, 11], 11)
    assert b.startswith("<pre class='code'>") and "<q>   10</q>" in b and "<span class='hl'><q>   11</q>" in b
    assert evidenzia.linguaggio("src/a.py") == "python" and evidenzia.linguaggio("Dockerfile") == "dockerfile"
    assert evidenzia.linguaggio("x.sconosciuto") == "testo" and evidenzia.linguaggio(None) == "testo"


def test_report_con_percorso_navigabile_e_pagine(tmp_path):
    from tcv.engine import ScanResult
    from tcv.report import contesto, render_html
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "db.py").write_text("import os\nv = os.environ['X']  # <b>\nq = 'S' + v\ncur.execute(q)\n",
                                             encoding="utf-8")
    trace = [["src/db.py", 2, "entra: variabile d'ambiente <script>"], ["src/db.py", 3, "passa"],
             ["src/db.py", 4, "usati qui"]]
    data = _report(tmp_path, [_f(FP1, "flow", "external-to-sql", line=4, trace=trace),
                              _f(FP2, "bandit", "B608", line=3)])
    html = render_html(ScanResult.from_report(data))
    assert html.count("class='passo'") == 2 and html.count("class='passo ora'") == 1 and "passo 1 di 3" in html
    assert "da qui arriva l'input" in html and "finisce qui" in html
    assert "<script>" not in html.split("<script>", 1)[0] or "&lt;script&gt;" in html
    assert "&lt;b&gt;" in html                       # il codice del progetto entra solo con escape
    assert "id='regola-flow-external-to-sql'" in html and "href='#regola-bandit-B608'" in html
    assert "Le regole di questo report" in html
    # il contesto non esce mai dalla cartella del progetto
    assert contesto(tmp_path, "src/db.py", 3, 1) == [(2, "v = os.environ['X']  # <b>"), (3, "q = 'S' + v"),
                                                     (4, "cur.execute(q)")]
    fuori = tmp_path.parent / "fuori.txt"
    fuori.write_text("segreto\n", encoding="utf-8")
    assert contesto(tmp_path, "../fuori.txt", 1) == []
    assert contesto(tmp_path, "src/nessuno.py", 1) == [] and contesto(None, "src/db.py", 1) == []


# ---------------------------------------------------------------- 70. tcv spiega
def _progetto_con_report(tmp_path) -> Path:
    d = tmp_path / "prog"
    (d / "src").mkdir(parents=True)
    (d / "src" / "db.py").write_text("import os\nv = os.environ['X']\nq = 'S' + v\ncur.execute(q)\n",
                                      encoding="utf-8")
    trace = [["src/db.py", 2, "entra: variabile d'ambiente"], ["src/db.py", 3, "passa a q"],
             ["src/db.py", 4, "usati qui"]]
    data = _report(d, [_f(FP1, "flow", "external-to-sql", line=4, trace=trace),
                       _f(FP2, "strumento-nuovo", "R1", line=3, cat="bug", sev="medium")])
    (d / "tcv-report").mkdir()
    (d / "tcv-report" / "report.json").write_text(json.dumps(data), encoding="utf-8")
    return d


def test_spiega(tmp_path, capsys):
    d = _progetto_con_report(tmp_path)
    assert main(["spiega", FP1[:8], str(d)]) == 0
    out = capsys.readouterr().out
    for parte in ("Cosa succede", "Il codice", ">    4  cur.execute(q)", "Il percorso dei dati",
                  "L'input arriva da qui: src/db.py:2", "passa di qui: src/db.py:3", "e finisce li': src/db.py:4",
                  "Perche' e' un problema", "Come correggerlo", "Esempio corretto", "tcv regola flow/external-to-sql"):
        assert parte in out, parte
    # una regola senza pagina: testo generico dalla categoria, senza inventare
    assert main(["findings.explain", f"risultato={FP2[:8]}", "--data", str(d)]) == 0
    out = capsys.readouterr().out
    assert "un probabile difetto" in out and "tcv regola" not in out
    assert main(["findings.explain", "risultato=zzzzzzzz", "--data", str(d)]) == 1


# ---------------------------------------------------------------- 73. confronto tra due versioni
def _git(cwd: Path, *args: str) -> str:
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@example.invalid"}
    return subprocess.run(["git", *args], cwd=cwd, env=env, check=True, capture_output=True, text=True).stdout


@pytest.mark.skipif(not which("git"), reason="serve git")
def test_confronto_tra_due_tag_senza_toccare_il_progetto(tmp_path, capsys):
    from tcv import confronto
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    (repo / "app.py").write_text("import subprocess\n\n\ndef f(c):\n    subprocess.call(c, shell=True)\n",
                                 encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "uno")
    _git(repo, "tag", "v1")
    (repo / "app.py").write_text("import pickle\n\n\ndef f(d):\n    return pickle.loads(d)\n", encoding="utf-8")
    _git(repo, "commit", "-q", "-am", "due")
    _git(repo, "tag", "v2")
    (repo / "app.py").write_text("# modifica non salvata\n", encoding="utf-8")  # deve restare cosi'
    prima = (_git(repo, "status", "--porcelain"), _git(repo, "rev-parse", "HEAD"), _git(repo, "worktree", "list"))

    c = confronto.confronta(repo, "v1", "v2", ["bandit"])
    r = confronto.riassunto(c)
    assert r["prima"]["tipo"] == "git" and r["prima"]["commit"] and r["dopo"]["versione"] == "v2"
    assert any(f["rule_id"] in ("B301", "B403") for f in c.nuovi)          # peggiorato: pickle
    assert any(f["rule_id"] == "B602" for f in c.risolti)                   # migliorato: shell=True tolto
    assert r["esito"] == "misto" or r["esito"] in ("peggiorato", "migliorato")
    assert (_git(repo, "status", "--porcelain"), _git(repo, "rev-parse", "HEAD"),
            _git(repo, "worktree", "list")) == prima
    assert (repo / "app.py").read_text(encoding="utf-8") == "# modifica non salvata\n"
    assert not list(Path(os.environ.get("TEMP", tmp_path)).glob("tcv-versione-*/v/app.py"))
    with pytest.raises(confronto.ErroreVersione):
        confronto.versione(repo, "v9")

    out = tmp_path / "out"
    assert main(["confronta", "v1", "v2", "--path", str(repo), "--only", "bandit", "--out", str(out)]) == 0
    testo = capsys.readouterr().out
    assert "confrontate v1 -> v2" in testo and "peggiorato:" in testo and "migliorato:" in testo
    assert {p.name for p in out.iterdir()} == {"confronto.html", "confronto.md", "confronto.json"}
    assert "Peggiorato" in (out / "confronto.md").read_text(encoding="utf-8")
    assert not (repo / "tcv-report").exists()
    assert main(["scans.compare", "prima=v9", "--data", str(repo)]) == 1
    assert 'scans.compare: before: given "v9"' in capsys.readouterr().err


def test_confronto_tra_due_cartelle(tmp_path, capsys):
    for nome, codice in (("a", "import pickle\npickle.loads(b'')\n"), ("b", "x = 1\n")):
        (tmp_path / nome).mkdir()
        (tmp_path / nome / "m.py").write_text(codice, encoding="utf-8")
    (tmp_path / "prog").mkdir()
    assert main(["scans.compare", "prima=a", "dopo=b", "strumenti=bandit", "--data", str(tmp_path / "prog"),
                 "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "migliorato" in out and "new=0" in out
    assert not (tmp_path / "prog" / "tcv-report").exists()  # --dry-run non scrive


# ---------------------------------------------------------------- 74. watch
def test_watch_riverifica_solo_i_file_toccati(tmp_path):
    from tcv import osserva
    (tmp_path / "uno.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "due.py").write_text("import pickle\npickle.loads(b'')\n", encoding="utf-8")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text("eval(x)\n", encoding="utf-8")
    impronte = osserva.impronte(tmp_path)
    assert set(impronte) == {"uno.py", "due.py"}
    righe: list[str] = []
    giri = {"n": 0}

    def dormi(_s):
        giri["n"] += 1
        if giri["n"] == 1:  # al primo controllo cambia uno.py
            (tmp_path / "uno.py").write_text("import pickle\npickle.loads(b'')\nprint(1)\n", encoding="utf-8")

    fatte = osserva.osserva(tmp_path, ["bandit"], intervallo=0, stampa=righe.append, dormi=dormi, giri=3)
    testo = "\n".join(righe)
    assert fatte == 1 and "cambiati: uno.py" in testo
    assert "uno.py:2" in testo and "due.py" not in testo.split("cambiati:", 1)[1]
    # 1.1.5, punto 70: prima suggeriva `tcv spiega <id>`, che senza report non trova il risultato; ora la pagina
    # della regola, e il comando suggerito funziona davvero
    assert "tcv spiega" not in testo
    suggerito = re.search(r"tcv regola (\S+)", testo)
    assert suggerito and suggerito.group(1).startswith("bandit/")
    assert main(["regola", suggerito.group(1)]) == 0
    assert build_parser().parse_args(["scan", "--watch", "--intervallo", "5"]).watch


# ---------------------------------------------------------------- 85. famiglie
def test_famiglie_dedotte_e_impostate():
    def p(i, nome, **k):
        return {"id": str(i), "nome": nome, **k}
    elenco = [p(1, "ATLAS"), p(2, "ATLAS-code"), p(3, "atlas-max"), p(4, "THE-CORD"), p(5, "THE-CORD-LITE"),
              p(6, "THE-QUANT"), p(7, "THE-PC"), p(8, "Solo"), p(9, "ATLAS-brain", famiglia=""),
              p(10, "Altro", famiglia="ATLAS")]
    fam = progetti.famiglie(elenco)
    assert [fam[str(i)] for i in (1, 2, 3)] == ["ATLAS", "ATLAS", "ATLAS"]
    assert fam["4"] == fam["5"] == "THE-CORD"
    assert fam["6"] is None and fam["7"] is None and fam["8"] is None  # «THE» da solo non e' una famiglia
    assert fam["9"] is None and fam["10"] == "ATLAS"
    i = progetti.insieme([{"nome": "a", "sicurezza": 90, "difetti": 80, "gravi": 1, "attivi": 3, "nuovi": 1},
                          {"nome": "b", "sicurezza": 40, "difetti": 60, "gravi": 2, "attivi": 5, "nuovi": None},
                          {"nome": "c"}])
    assert i == {"progetti": 3, "verificati": 2, "sicurezza": 65, "difetti": 70, "peggiore": 40,
                 "security_state": None, "peggiore_stato": None,  # numeri di prima: nessuno sa quanto valgono
                 "peggiore_nome": "b", "gravi": 3, "attivi": 8, "nuovi": 1}


def test_cambia_famiglia_e_chat(tmp_path, capsys):
    elenco = [_progetto(tmp_path, "ATLAS", []), _progetto(tmp_path, "ATLAS-code", []),
              _progetto(tmp_path, "THE-QUANT", [])]
    progetti.scrivi_elenco(elenco)
    assert main(["progetti", "cambia", "THE-QUANT", "--famiglia", "QUANT", "--chat", "THE QUANT WINDOWS"]) == 0
    assert 'family=QUANT chat="THE QUANT WINDOWS"' in capsys.readouterr().out
    quant = next(p for p in progetti.carica()[0] if p["nome"] == "THE-QUANT")
    assert quant["famiglia"] == "QUANT" and quant["chat"] == "THE QUANT WINDOWS"
    assert main(["progetti", "famiglie"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("ATLAS  70") and "QUANT" in out
    assert main(["progetti", "cambia", "THE-QUANT", "--famiglia", "auto"]) == 0
    assert "famiglia" not in next(p for p in progetti.carica()[0] if p["nome"] == "THE-QUANT")
    assert main(["projects.change", "progetto=THE-QUANT"]) == 1
    assert "given nothing to change" in capsys.readouterr().err


# ---------------------------------------------------------------- 68, 86, 87: cruscotto
def test_cruscotto_interattivo(tmp_path):
    cattivo = "<img src=x onerror=alert(1)>"
    elenco = [
        _progetto(tmp_path, "ATLAS", [_f(FP1)], [("2026-12-20T10:00:00+00:00", 60, 80),
                                                 ("2026-12-21T10:00:00+00:00", 70, 85)]),
        _progetto(tmp_path, "ATLAS-code", [], [("2026-12-20T10:00:00+00:00", 90, 90),
                                               ("2026-12-21T10:00:00+00:00", 95, 92)], sicurezza=95),
        _progetto(tmp_path, cattivo, [], famiglia="", cartella="cattivo", sicurezza=100),
    ]
    progetti.scrivi_elenco(elenco)
    righe = automazione.righe_cruscotto(elenco)
    html = progetti.cruscotto(elenco, righe)
    assert "default-src 'none'" in html and "script-src 'unsafe-inline'" in html
    assert "http://" not in html and "https://" not in html and "<script src" not in html  # niente da internet
    assert cattivo not in html and escape_attr_ok(html)
    for parte in ("id=\"cerca\"", "id=\"famiglia\"", "id=\"soloGravi\"", "id=\"soloNovita\"", "id=\"soloErrori\"",
                  "class=\"ordina\"", "Andamento di tutti i progetti", "<h2>Famiglie</h2>", "Cosa &egrave; cambiato",
                  "tabella dei valori", "<b>ATLAS</b>", "Copertura", "Da guardare per primi", "Per sistemare"):
        assert parte in html, parte
    assert html.count("class='serie s0 linea'") == 2 and "class='serie s1 media'" in html
    assert html.count("class='serie s1'") == 2 and html.count("class='serie s2'") == 2  # i due grafici di progetto
    assert html.count("<details open>") == 3 and "data-punti=" in html
    assert "Ancora nessun confronto" in html


def escape_attr_ok(html: str) -> bool:
    return "&lt;img src=x onerror=alert(1)&gt;" in html


def test_cosa_e_cambiato_da_ieri(tmp_path):
    elenco = [_progetto(tmp_path, "ATLAS", [_f(FP1), _f(FP2, sev="critical", path="src/b.py")]),
              _progetto(tmp_path, "THE-PC", [_f(FP3, sev="medium")])]
    progetti.scrivi_elenco(elenco)
    righe = automazione.righe_cruscotto(elenco)
    ieri_q = datetime.now(timezone.utc) - timedelta(days=1)
    ieri = automazione.istantanea(elenco, righe, ieri_q)
    ieri["progetti"][elenco[0]["id"]]["problemi"].pop(FP2)          # ieri FP2 non c'era
    ieri["progetti"][elenco[0]["id"]]["sicurezza"] = 80
    ieri["progetti"][elenco[1]["id"]]["problemi"]["d" * 40] = ["high", "security", "bandit", "B1", "x.py", 1, "vecchio"]
    automazione.salva_istantanea(ieri)
    c = automazione.cambi_da_ieri(elenco, righe)
    per_nome = {x["nome"]: x for x in c["progetti"]}
    assert [x["impronta"] for x in per_nome["ATLAS"]["nuovi"]] == [FP2]
    assert per_nome["ATLAS"]["sicurezza"] == [80, 70]
    assert [x["regola"] for x in per_nome["THE-PC"]["risolti"]] == ["B1"]
    html = progetti.cruscotto(elenco, righe)
    assert "<b>1 nuovi</b> (1 gravi)" in html and "sicurezza 80 &rarr; <b>70</b>" in html and "1 risolti" in html


# ---------------------------------------------------------------- istantanee
def test_istantanee_e_problemi(tmp_path):
    p = _progetto(tmp_path, "P", [_f(FP1), _f(FP2, sev="info"), _f(FP3, cat="bug"),
                                  _f("e" * 40, in_test=True), _f("f" * 40, cat="secret", in_test=True),
                                  _f("0" * 40, status="suppressed")])
    assert set(automazione.problemi(progetti.dati(p))) == {FP1, "f" * 40}
    oggi = datetime.now(timezone.utc)
    vecchia = {"schema": 1, "giorno": (oggi.date() - timedelta(days=500)).isoformat(), "progetti": {}}
    automazione.salva_istantanea(vecchia)
    automazione.salva_istantanea(automazione.istantanea([p], automazione.righe_cruscotto([p]), oggi))
    assert automazione.giorni_salvati() == [automazione.giorno_locale(oggi).isoformat()]  # la vecchia e' tolta
    assert automazione.precedente(automazione.giorno_locale(oggi)) is None
    assert _dato(automazione.precedente(automazione.giorno_locale(oggi) + timedelta(days=1)))["progetti"]


# ---------------------------------------------------------------- 87. giro di ogni notte, riprendibile
class _Finto:
    def __init__(self, s):
        self.scores = Scores(s, 90, 0.0, 0.0)
        self.baseline = None


def test_giro_riparte_da_dove_si_era_fermato(tmp_path, monkeypatch):
    elenco = [_progetto(tmp_path, n, []) for n in ("uno", "due", "tre")]
    chiamati: list[str] = []
    rompi: dict[str, str | None] = {"su": "due"}

    def analizza(pr, tutto=False):
        if pr["nome"] == rompi["su"]:
            raise KeyboardInterrupt  # il computer si spegne
        chiamati.append(pr["nome"])
        return _Finto(80), None, None

    monkeypatch.setattr(progetti, "analizza", analizza)
    monkeypatch.setattr(progetti, "scrivi_risultato", lambda pr, r: [])
    piano = automazione.piano_giro(elenco)
    assert not piano["ripresa"] and len(piano["da_fare"]) == 3
    with pytest.raises(KeyboardInterrupt):
        automazione.esegui_giro(elenco, piano)
    stato = _dato(automazione.stato_giro())
    assert stato["fatti"] == [elenco[0]["id"]] and stato["finito"] is None

    rompi["su"] = None
    piano = automazione.piano_giro(elenco)
    assert piano["ripresa"] and piano["da_fare"] == [elenco[1]["id"], elenco[2]["id"]]
    stato = automazione.esegui_giro(elenco, piano)
    assert chiamati == ["uno", "due", "tre"] and stato["finito"]          # «uno» non e' stato rifatto
    assert set(stato["esiti"]) == {p["id"] for p in elenco}
    assert automazione.piano_giro(elenco)["gia_fatto"]                     # finito da poco: non si rifa'
    assert automazione.piano_giro(elenco, tutto=True)["da_fare"] == [p["id"] for p in elenco]
    # un giro rimasto a meta' da troppo tempo non si riprende
    vecchio = {**stato, "finito": None, "fatti": [elenco[0]["id"]],
               "iniziato": (datetime.now(timezone.utc) - timedelta(hours=40)).isoformat()}
    automazione._scrivi_json(automazione.file_giro(), vecchio)
    assert not automazione.piano_giro(elenco)["ripresa"]


def test_comando_notte(tmp_path, monkeypatch, capsys):
    elenco = [_progetto(tmp_path, n, [_f(FP1)]) for n in ("uno", "due")]
    progetti.scrivi_elenco(elenco)
    monkeypatch.setattr(progetti, "analizza", lambda pr, tutto=False: (None, "clone non riuscito", None)
                        if pr["nome"] == "due" else (None, None, "invariato dal ieri"))
    assert main(["projects.nightly", "--dry-run"]) == 0
    assert capsys.readouterr().out.startswith("giro nuovo: da verificare 2 (uno, due)")
    assert not automazione.file_giro().exists()
    assert main(["progetti", "notte"]) == 0
    out = capsys.readouterr().out
    assert "[1/2] uno..." in out and "non riuscita: clone non riuscito" in out and "Cruscotto:" in out
    assert _dato(automazione.stato_giro())["finito"] and automazione.giorni_salvati()
    assert (progetti.cartella() / "cruscotto.html").is_file()
    assert "clone non riuscito" in (progetti.cartella() / "cruscotto.html").read_text(encoding="utf-8")
    assert main(["projects.nightly"]) == 0
    assert "giro gia' fatto" in capsys.readouterr().out


# ---------------------------------------------------------------- 87. attivita' pianificata (finta)
def test_pianifica_prova_non_cambia_niente(capsys):
    chiamate: list = []
    automazione._SCHTASKS = _registra(chiamate, 0, "")
    assert main(["progetti", "pianifica", "--ora", "3:30", "--prova"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("prova: alle 03:30 di ogni notte") and "schtasks /Create /TN" in out
    assert chiamate == [] and not automazione.file_attivita().exists() and not automazione.file_script_notte().exists()
    assert main(["projects.schedule", "togli=true", "prova=true"]) == 0
    assert "schtasks /Delete /TN" in capsys.readouterr().out and chiamate == []
    assert main(["projects.schedule", "ora=25:00", "prova=true"]) == 1
    assert 'projects.schedule: time: given "25:00", accepted: HH:MM' in capsys.readouterr().err


def test_attivita_usa_le_cartelle_vere(tmp_path, monkeypatch):
    """Dentro l'app di Claude AppData e' una copia privata: l'attivita', che gira fuori, deve puntare li'."""
    from tcv import luoghi
    monkeypatch.delenv("TCV_HOME")
    monkeypatch.delenv("TCV_PROGETTI_DIR")
    copia = tmp_path / "LocalCache"
    monkeypatch.setattr(automazione, "vera", lambda c: copia / c.name if c == luoghi.base() else c)
    assert automazione.cartelle_tcv() == {"TCV_HOME": str(copia / luoghi.base().name),
                                          "TCV_TOOLS_DIR": os.environ["TCV_TOOLS_DIR"]}
    assert json.dumps(str(copia))[1:-1] in automazione.script_notte()


def test_schtasks_vero_vietato_nei_collaudi():
    with pytest.raises(RuntimeError, match="vietato"):
        automazione.esegui_schtasks(["schtasks", "/Query"])


@pytest.mark.skipif(os.name != "nt", reason="l'Utilita' di pianificazione c'e' solo su Windows")
def test_pianifica_con_schtasks_finto(capsys):
    chiamate: list = []
    automazione._SCHTASKS = _registra(chiamate, 0, "OPERAZIONE RIUSCITA")
    # --dry-run: l'attivita' sta fuori da TCV, il testo dice cosa farebbe e schtasks non parte
    assert main(["projects.schedule", "time=02:15", "--dry-run"]) == 0
    assert capsys.readouterr().out.startswith("pianificherebbe l'attivita'") and chiamate == []
    assert main(["projects.schedule", "remove=true", "--dry-run"]) == 0
    assert capsys.readouterr().out.startswith("toglierebbe l'attivita'") and chiamate == []
    assert main(["projects.schedule", "ora=02:15"]) == 0
    assert "pianificata attivita'" in capsys.readouterr().out
    xml = automazione.file_attivita()
    assert chiamate == [["schtasks", "/Create", "/TN", automazione.NOME_ATTIVITA, "/XML", str(xml), "/F"]]
    radice = ET.fromstring(xml.read_text(encoding="utf-16"))
    ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
    def valore(percorso: str) -> str:
        nodo = radice.find(percorso, ns)
        assert nodo is not None and nodo.text is not None, percorso
        return nodo.text

    assert valore("t:Triggers/t:CalendarTrigger/t:StartBoundary").endswith("T02:15:00")
    assert valore("t:Triggers/t:LogonTrigger/t:Delay") == "PT10M"
    assert valore("t:Settings/t:StartWhenAvailable") == "true"
    assert valore("t:Principals/t:Principal/t:RunLevel") == "LeastPrivilege"
    script = automazione.file_script_notte().read_text(encoding="utf-8")
    compile(script, "notte.pyw", "exec")
    assert "main(['progetti', 'notte'])" in script and "TCV_PROGETTI_DIR" in script
    automazione._SCHTASKS = _registra(chiamate, 1, "ERRORE: Accesso negato.")
    assert main(["progetti", "pianifica", "--togli"]) == 2
    assert chiamate[-1] == ["schtasks", "/Delete", "/TN", automazione.NOME_ATTIVITA, "/F"]
    assert "Accesso negato" in capsys.readouterr().err


# ---------------------------------------------------------------- 88. Telegram (finto)
def _tutti_i_file(*cartelle: Path) -> str:
    return "".join(f.read_text(encoding="utf-8", errors="replace") for c in cartelle if c.is_dir()
                   for f in c.rglob("*") if f.is_file() and f.name != "notifiche.json")


def test_telegram_configurazione_senza_mostrare_il_token(tmp_path, capsys):
    assert main(["notifiche"]) == 0
    assert "telegram: non configurata" in capsys.readouterr().out
    assert main(["notifications.change", "token=sbagliato-segreto", "chat=123"]) == 1
    err = capsys.readouterr().err
    assert "sbagliato-segreto" not in err and "not shown" in err
    assert main(["notifiche", "telegram", "--chat", "123456", "--token", TOKEN]) == 0
    assert main(["notifications.read"]) == 0
    assert main(["notifications.read", "--json"]) == 0
    assert main(["events"]) == 0
    out = capsys.readouterr().out
    assert TOKEN not in out and "telegram: configurata" in out and "chat: 123456" in out
    from tcv import luoghi
    cfg = json.loads((luoghi.base() / "notifiche.json").read_text(encoding="utf-8"))
    assert cfg["telegram"] == {"token": TOKEN, "chat": "123456"}
    assert TOKEN not in _tutti_i_file(luoghi.base(), progetti.cartella(), tmp_path)
    # prova: finta; con --dry-run non parte niente
    inviati: list = []
    automazione._INVIA = _ricorda(inviati)
    capsys.readouterr()
    assert main(["notifications.test", "--dry-run"]) == 0 and inviati == []
    assert capsys.readouterr().out.startswith("manderebbe un messaggio di prova alla chat 123456 (--dry-run")
    assert main(["notifiche", "prova"]) == 0 and len(inviati) == 1
    assert main(["notifiche", "spegni"]) == 0
    assert main(["notifiche", "prova"]) == 0
    assert "inviato niente: notifiche spente" in capsys.readouterr().out and len(inviati) == 1


def test_invio_vero_vietato_nei_collaudi():
    with pytest.raises(RuntimeError, match="vietato"):
        automazione.invia_telegram({"telegram": {"token": TOKEN, "chat": "1"}}, "x")


def test_notifica_solo_dei_problemi_gravi_nuovi(tmp_path, capsys):
    automazione.scrivi_notifiche({"telegram": {"token": TOKEN, "chat": "1"}})
    p = _progetto(tmp_path, "ATLAS", [_f(FP1)])
    elenco = [p]
    progetti.scrivi_elenco(elenco)
    inviati: list = []
    automazione._INVIA = _ricorda(inviati)
    esito = automazione.dopo_verifica(elenco)
    assert not esito["notifica"]["inviata"] and "prima volta" in esito["notifica"]["motivo"] and inviati == []
    scrivi_report(p, [_f(FP1), _f(FP2, sev="critical", path="src/nuovo.py"), _f(FP3, sev="medium")])
    esito = automazione.dopo_verifica(elenco)
    assert esito["notifica"]["inviata"] and esito["notifica"]["nuovi"] == 1 and len(inviati) == 1
    assert "ATLAS" in inviati[0] and "src/nuovo.py" in inviati[0] and FP3 not in inviati[0] and TOKEN not in inviati[0]
    assert not automazione.dopo_verifica(elenco)["notifica"]["inviata"] and len(inviati) == 1  # gia' mandato

    def rotto(cfg, testo):
        raise RuntimeError("Telegram non raggiunto")
    automazione._INVIA = rotto
    scrivi_report(p, [_f(FP1), _f(FP2, sev="critical"), _f("9" * 40, sev="high", path="src/altro.py")])
    assert "non inviata" in automazione.dopo_verifica(elenco)["notifica"]["motivo"]
    automazione._INVIA = _ricorda(inviati)
    assert automazione.dopo_verifica(elenco)["notifica"]["inviata"] and "src/altro.py" in inviati[-1]  # riprovato
    from tcv import luoghi
    assert TOKEN not in _tutti_i_file(luoghi.base(), progetti.cartella()) + capsys.readouterr().out


# ---------------------------------------------------------------- 89. rapporto settimanale
def test_rapporto_settimanale(tmp_path, capsys):
    p = _progetto(tmp_path, "ATLAS", [_f(FP1)])
    q = _progetto(tmp_path, "ATLAS-code", [])
    elenco = [p, q]
    progetti.scrivi_elenco(elenco)
    righe = automazione.righe_cruscotto(elenco)
    adesso = datetime.now(timezone.utc)
    vecchia = automazione.istantanea(elenco, righe, adesso - timedelta(days=8))
    vecchia["progetti"][p["id"]]["problemi"] = {}
    automazione.salva_istantanea(vecchia)
    doc = automazione.rapporto_settimanale(elenco, righe, adesso)
    md = doc.md()
    assert md.startswith("# Rapporto settimanale di THE CODE VERIFIER, settimana ")
    assert "problemi di sicurezza nuovi in settimana: 1, risolti: 0" in md
    assert "## Progetto per progetto" in md and "nuovo: high src/db.py:2" in md and "## Senza novita'" in md
    assert "## Famiglie" in md and "ATLAS: sicurezza d'insieme 70" in md
    assert "<h1>Rapporto settimanale" in doc.html() and "<script" not in doc.html()
    assert main(["progetti", "settimanale"]) == 0
    nome = automazione.settimana(automazione.giorno_locale())
    assert (automazione.cartella_settimanali() / f"{nome}.md").is_file()
    assert (automazione.cartella_settimanali() / f"{nome}.html").is_file()
    assert not automazione.settimanale_dovuto()


# ---------------------------------------------------------------- 90. rapporti per le chat dei progetti
def test_rapporti_per_le_chat(tmp_path, capsys):
    p = _progetto(tmp_path, "THE-QUANT", [_f(FP1)])
    p["chat"] = "THE QUANT WINDOWS"
    q = _progetto(tmp_path, "THE-PC", [_f(FP3, path="segreto/altro.py")])
    elenco = [p, q]
    progetti.scrivi_elenco(elenco)
    assert automazione.prepara_rapporti(elenco, automazione.righe_cruscotto(elenco)) == []  # punto di partenza
    scrivi_report(p, [_f(FP1), _f(FP2, sev="critical", path="engine/nuovo.py")], sicurezza=55)
    scritti = automazione.prepara_rapporti(elenco, automazione.righe_cruscotto(elenco))
    assert [s["nome"] for s in scritti] == ["THE-QUANT"] and scritti[0]["nuovi"] == 1
    testo = Path(scritti[0]["file"]).read_text(encoding="utf-8")
    assert testo.startswith("# Rapporto di THE CODE VERIFIER per «THE QUANT WINDOWS»")
    assert "engine/nuovo.py" in testo and "Sicurezza 55/100 (era 70/100)" in testo and "(tcv spiega bbbbbbbb)" in testo
    assert "THE-PC" not in testo and "segreto/altro.py" not in testo        # solo cio' che riguarda il progetto
    assert automazione.prepara_rapporti(elenco, automazione.righe_cruscotto(elenco)) == []  # niente di nuovo
    assert main(["progetti", "rapporti"]) == 0
    out = capsys.readouterr().out
    assert "THE-QUANT  THE QUANT WINDOWS" in out and "THE-PC" not in out
    assert main(["projects.reports", "--json"]) == 0
    voci = json.loads(capsys.readouterr().out)["data"]
    assert voci[0]["chat"] == "THE QUANT WINDOWS" and voci[0]["file"].endswith(".md")


def test_verifica_dei_progetti_aggiorna_istantanea_e_rapporti(tmp_path, monkeypatch, capsys):
    elenco = [_progetto(tmp_path, "uno", [_f(FP1)])]
    progetti.scrivi_elenco(elenco)
    monkeypatch.setattr(progetti, "analizza", lambda pr, tutto=False: (None, "rete assente", None))
    assert main(["progetti", "verifica"]) == 0
    assert "errors=1" in capsys.readouterr().out
    assert automazione.giorni_salvati() and (progetti.cartella() / "cruscotto.html").is_file()
    assert (automazione.cartella_rapporti() / "indice.json").is_file()
