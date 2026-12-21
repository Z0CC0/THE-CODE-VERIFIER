"""Collaudi del sistema dei comandi (GUIDA del sistema dei comandi, 2.17).

THE CODE VERIFIER non ha una finestra: i collaudi 9 e 10 (la finestra non
scrive da se', la finestra vede i cambiamenti) non si applicano. Il 7 (ordine
di commit) e' adattato: "togli e rimetti la stessa cosa" nello stesso script.
"""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from tcv.comandi import (REGISTRO, RIFERIMENTI, TIPI_BASE, ErroreComando, carica, commit, esegui)
from tcv.comandi_cli import main as cli
from tcv.hooks import MARKER

ROOT = Path(__file__).resolve().parents[1]
FP_A = "9e6e6d85fcb3643534d0"
FP_B = "9e6e1111aaaabbbbcccc"


def _finding(fp, tool, rule, path, line, sev="high", cat="security", status="active"):
    return {"tool": tool, "rule_id": rule, "message": f"{rule} in {path}", "severity": sev, "category": cat,
            "path": path, "line": line, "cwe": [], "confidence": None, "status": status, "notes": [],
            "also_reported_by": [], "original_severity": None, "package": None, "fixed_in": None,
            "aliases": [], "snippet": [], "trace": [], "fingerprint": fp, "baseline": None, "review": None}


@pytest.fixture
def dati(tmp_path, monkeypatch):
    """Dati di prova: un progetto con un report, un verdetto, una scansione,
    una soppressione, un repository Git e un file di verdetti da importare."""
    d = tmp_path / "progetto"
    (d / ".git" / "hooks").mkdir(parents=True)
    (d / "src").mkdir()
    (d / "src" / "db.py").write_text("import sqlite3\nq = f'SELECT {c} FROM t'\n", encoding="utf-8")
    (d / "requirements.txt").write_text("flask\n", encoding="utf-8")
    (d / ".tcv.toml").write_text(
        '# commento da conservare\n[gate]\nonly_new = false\n\n[[suppress]]\nrule = "B101"\n'
        'path = "tests/*"\nreason = "assert nei test"\n', encoding="utf-8")
    report = {
        "schema": 1, "tool": "THE CODE VERIFIER", "version": "0", "started": "2026-12-21T09:00:00+00:00",
        "platform": "test", "root": str(d),
        "project": {"files": 2, "languages": {"python": 1}, "stack": {}, "git_repo": True, "config": None,
                    "untrusted": False},
        "scores": {"security": 70, "quality": 100, "security_weight": 8.0, "quality_weight": 0.0, "formula": ""},
        "baseline": None, "coverage_gaps": [], "warnings": [],
        "tools": [{"name": "bandit", "state": "ok", "detail": "", "findings": 2, "duration_s": 0.1,
                   "version": "1"}],
        "summary": {"active": 2, "suppressed": 1, "reviews_applied": 0, "pending_review": 2, "cache_hits": 0},
        "findings": [_finding(FP_A, "bandit", "B608", "src/db.py", 2),
                     _finding(FP_B, "opengrep", "sqli", "src/db.py", 3, sev="medium"),
                     _finding("1234567890abcdef1234", "bandit", "B101", "tests/t.py", 1, sev="low",
                              status="suppressed")],
        "limits": [],
    }
    (d / "tcv-report").mkdir()
    (d / "tcv-report" / "report.json").write_text(json.dumps(report), encoding="utf-8")
    (d / ".tcv-reviews.json").write_text(json.dumps({"schema": 1, "version": 1, "reviews": [
        {"fingerprint": FP_A, "verdict": "uncertain", "reason": "da capire", "severity": None, "fix": None,
         "reviewer": None, "date": "2026-12-21T09:00:00+00:00"}]}), encoding="utf-8")
    (d / ".tcv-history.jsonl").write_text(json.dumps(
        {"date": "2026-12-21T09:00:00+00:00", "tcv_version": "0", "commit": None, "security": 70, "quality": 100,
         "active": 2, "suppressed": 1, "by_severity": {"high": 1}, "tools_ok": ["bandit"]}) + "\n", encoding="utf-8")
    (d / "verdetti.json").write_text(json.dumps({"reviews": [
        {"fingerprint": FP_B, "verdict": "confirmed", "reason": "il valore arriva dall'utente"}]}), encoding="utf-8")
    monkeypatch.chdir(d)  # gli esempi indicano i file relativi alla cartella da cui si lancia
    return d


def _istantanea(d: Path) -> dict:
    return {p.relative_to(d).as_posix(): p.read_bytes() for p in sorted(d.rglob("*")) if p.is_file()}


# 1. il registro si descrive da solo
def test_registro_si_descrive():
    tipi = set(TIPI_BASE) | set(RIFERIMENTI)
    for cid, c in REGISTRO.items():
        assert re.fullmatch(r"[a-z]+\.[a-z_]+", cid), cid
        assert c.sommario and isinstance(c.parametri, dict) and isinstance(c.esempio, dict), cid
        for nome, spec in c.parametri.items():
            assert spec["tipo"] in tipi, (cid, nome)
        assert set(c.esempio) <= set(c.parametri), cid
        obbligatori = {n for n, s in c.parametri.items() if s.get("obbligatorio")}
        assert obbligatori <= set(c.esempio), cid
    for area in ("risultati", "verdetti", "scansioni", "strumenti"):
        assert f"{area}.elenco" in REGISTRO and f"{area}.leggi" in REGISTRO
    assert "impostazioni.leggi" in REGISTRO and "soppressioni.elenco" in REGISTRO


# 2. ogni esempio funziona sui dati di prova
@pytest.mark.parametrize("cid", sorted(REGISTRO))
def test_ogni_esempio_funziona(dati, cid):
    ctx = carica(dati)
    res = esegui(ctx, cid, dict(REGISTRO[cid].esempio))
    assert res["testo"] is not None
    commit(ctx)


# 3. errori E1-E4, testo esatto
def test_errori_esatti(dati):
    ctx = carica(dati)
    casi = [
        ("nope.x", {}, "nope.x: comando sconosciuto; vedi «commands»"),
        ("verdetti.elimina", {"x": 1},
         "verdetti.elimina: x: parametro sconosciuto; va bene: verdetto"),
        ("verdetti.aggiungi", {"risultato": FP_A, "verdetto": "confirmed"},
         "verdetti.aggiungi: motivo: dato niente, va bene: un testo"),
        ("verdetti.aggiungi", {"risultato": FP_A, "verdetto": "boh", "motivo": "m"},
         'verdetti.aggiungi: verdetto: dato "boh", va bene: false_positive, confirmed, uncertain'),
        ("soppressioni.elimina", {"posizione": "uno"},
         'soppressioni.elimina: posizione: dato "uno", va bene: un numero intero'),
        ("soppressioni.elimina", {"posizione": 7},
         "soppressioni.elimina: posizione: dato 7, va bene: da 0 a 0"),
    ]
    for cid, params, atteso in casi:
        with pytest.raises(ErroreComando) as exc:
            esegui(ctx, cid, params, da_terminale=isinstance(params.get("posizione"), str))
        assert str(exc.value) == atteso


def test_conversioni_dal_terminale(dati):
    ctx = carica(dati)
    res = esegui(ctx, "impostazioni.cambia", {"solo_nuovi": "SI", "timeout": "+60", "escludi": '["vendor/"]'},
                 da_terminale=True)
    assert "solo_nuovi=true" in res["testo"]
    with pytest.raises(ErroreComando, match='dato "forse", va bene: true o false'):
        esegui(ctx, "impostazioni.cambia", {"solo_nuovi": "forse"}, da_terminale=True)
    with pytest.raises(ErroreComando, match="va bene: un testo"):  # da JSON il tipo deve essere gia' giusto
        esegui(ctx, "verdetti.aggiungi", {"risultato": FP_A, "verdetto": "confirmed", "motivo": 3})
    # valori: senza badare alle maiuscole, si salva la forma dell'elenco
    esegui(ctx, "verdetti.aggiungi", {"risultato": FP_B, "verdetto": "CONFIRMED", "motivo": "m"})
    assert next(v for v in ctx.stato["verdetti"] if v["id"] == FP_B)["verdict"] == "confirmed"


# 4. riferimenti
def test_riferimenti(dati):
    ctx = carica(dati)
    assert esegui(ctx, "risultati.leggi", {"risultato": FP_A})["ids"] == [FP_A]
    assert esegui(ctx, "risultati.leggi", {"risultato": "BANDIT/B608 src/db.py:2"})["ids"] == [FP_A]
    assert esegui(ctx, "risultati.leggi", {"risultato": "9e6e6d"})["ids"] == [FP_A]
    with pytest.raises(ErroreComando) as e6:
        esegui(ctx, "risultati.leggi", {"risultato": "9e6e"})
    assert str(e6.value).startswith('risultati.leggi: risultato: dato "9e6e", corrisponde a 2: 9e6e6d85 "bandit/B608')
    assert str(e6.value).endswith("; usa l'id")
    with pytest.raises(ErroreComando) as e5:
        esegui(ctx, "risultati.leggi", {"risultato": "zzz"})
    assert str(e5.value).startswith('risultati.leggi: risultato: dato "zzz", va bene: una di queste: 9e6e6d85 "')
    with pytest.raises(ErroreComando):
        esegui(ctx, "verdetti.leggi", {"verdetto": "$last"})  # niente creato in questo contesto
    esegui(ctx, "verdetti.aggiungi", {"risultato": FP_B, "verdetto": "confirmed", "motivo": "m"})
    assert esegui(ctx, "verdetti.leggi", {"verdetto": "$last"})["ids"] == [FP_B]
    esegui(ctx, "verdetti.elimina", {"verdetto": "$last"})
    with pytest.raises(ErroreComando):
        esegui(ctx, "verdetti.leggi", {"verdetto": "$last"})  # chi cancella toglie $last


# 5. niente su disco prima di commit; dopo, si rilegge uguale; un secondo commit non scrive
def test_prima_in_memoria_poi_su_disco(dati):
    prima = _istantanea(dati)
    ctx = carica(dati)
    esegui(ctx, "verdetti.aggiungi", {"risultato": FP_B, "verdetto": "false_positive", "motivo": "costante"})
    esegui(ctx, "soppressioni.aggiungi", {"regola": "B608", "motivo": "colonne fisse"})
    esegui(ctx, "impostazioni.cambia", {"soglia": "high"})
    assert _istantanea(dati) == prima
    scritti = commit(ctx)
    assert scritti
    toml = (dati / ".tcv.toml").read_text(encoding="utf-8")
    assert toml.startswith("# commento da conservare") and 'fail_on = "high"' in toml
    di_nuovo = carica(dati)
    assert sorted(v["id"] for v in di_nuovo.stato["verdetti"]) == sorted(v["id"] for v in ctx.stato["verdetti"])
    assert di_nuovo.stato["impostazioni"]["soglia"] == "high"
    assert len(di_nuovo.stato["impostazioni"]["soppressioni"]) == 2
    dopo = _istantanea(dati)
    assert commit(carica(dati)) == [] and _istantanea(dati) == dopo


# 6. uno script che sbaglia non scrive niente (E7); --dry-run non scrive
def test_script_tutto_o_niente(dati, capsys):
    prima = _istantanea(dati)
    script = dati / "s.jsonl"
    script.write_text("\n".join([
        "# commento",
        json.dumps({"id": "verdetti.aggiungi", "params": {"risultato": FP_B, "verdetto": "confirmed",
                                                          "motivo": "m"}}),
        "",
        json.dumps({"id": "soppressioni.elimina", "params": {"posizione": 9}}),
    ]), encoding="utf-8")
    prima = _istantanea(dati)
    assert cli(["run", str(script)]) == 1
    assert capsys.readouterr().err.strip() == "riga 4: soppressioni.elimina: posizione: dato 9, va bene: da 0 a 0"
    assert _istantanea(dati) == prima
    assert cli(["verdetti.aggiungi", f"risultato={FP_B}", "verdetto=confirmed", "motivo=x", "--dry-run"]) == 0
    assert _istantanea(dati) == prima


def test_script_chiavi_sconosciute_e_stdin(dati, capsys, monkeypatch):
    import io
    script = dati / "s.jsonl"
    script.write_text('﻿{"id": "verdetti.elenco", "parametri": {}}\n', encoding="utf-8")
    assert cli(["run", str(script)]) == 1
    assert capsys.readouterr().err.startswith("riga 1: tcv: chiave sconosciuta «parametri»; uso: tcv commands")
    monkeypatch.setattr(sys, "stdin", io.StringIO('{"id": "verdetti.elenco"}\n'))
    assert cli(["run", "-"]) == 0
    assert capsys.readouterr().out.startswith("ok verdetti.elenco: 9e6e6d85  uncertain")
    assert cli(["run"]) == 1


# 7. togli e rimetti la stessa cosa nello stesso script: resta
def test_togli_e_rimetti(dati):
    ctx = carica(dati)
    esegui(ctx, "impostazioni.installa_hook", {"soglia": "medium"})
    commit(ctx)
    hook = dati / ".git" / "hooks" / "pre-commit"
    assert MARKER in hook.read_text(encoding="utf-8")
    ctx = carica(dati)
    esegui(ctx, "impostazioni.rimuovi_hook", {})
    esegui(ctx, "impostazioni.installa_hook", {"soglia": "high"})
    commit(ctx)
    assert "--fail-on high" in hook.read_text(encoding="utf-8")
    ctx = carica(dati)
    esegui(ctx, "verdetti.elimina", {"verdetto": FP_A})
    esegui(ctx, "verdetti.aggiungi", {"risultato": FP_A, "verdetto": "confirmed", "motivo": "di nuovo"})
    commit(ctx)
    assert [v["verdict"] for v in carica(dati).stato["verdetti"]] == ["confirmed"]


# 8. versioni: un file con schema piu' alto non si legge e non si tocca
def test_versione_piu_nuova(dati, capsys):
    nuovo = json.dumps({"schema": 99, "reviews": [{"fingerprint": "x", "verdict": "confirmed", "reason": "r"}]})
    (dati / ".tcv-reviews.json").write_text(nuovo, encoding="utf-8")
    ctx = carica(dati)
    assert ctx.stato["verdetti"] == [] and ctx.saltati == [".tcv-reviews.json"]
    with pytest.raises(ErroreComando) as exc:
        esegui(ctx, "verdetti.aggiungi", {"risultato": FP_A, "verdetto": "confirmed", "motivo": "m"})
    assert str(exc.value) == "verdetti.aggiungi: .tcv-reviews.json: scritto da una versione più nuova; non si tocca"
    assert cli(["stato"]) == 0
    io = capsys.readouterr()
    assert "saltati, scritti da una versione più nuova: .tcv-reviews.json" in io.err
    assert "saltati, scritti da una versione più nuova: .tcv-reviews.json" in io.out
    assert (dati / ".tcv-reviews.json").read_text(encoding="utf-8") == nuovo


# 12. eventi
def test_eventi(dati, capsys):
    assert cli(["eventi"]) == 0 and capsys.readouterr().out == ""
    assert cli(["impostazioni.cambia", "soglia=low"]) == 0
    assert cli(["verdetti.elenco"]) == 0  # una lettura non e' un evento
    capsys.readouterr()
    assert cli(["eventi", "--json"]) == 0
    ev = json.loads(capsys.readouterr().out)
    assert [e["n"] for e in ev] == [1] and ev[0]["comando"] == "impostazioni.cambia"
    assert set(ev[0]) == {"n", "quando", "comando", "ids", "testo"}
    assert cli(["impostazioni.cambia", "soglia=high"]) == 0
    capsys.readouterr()
    assert cli(["eventi", "--dopo", "1"]) == 0
    righe = capsys.readouterr().out.splitlines()
    assert len(righe) == 1 and righe[0].startswith("2  ") and "impostazioni.cambia" in righe[0]


def test_irreversibili_e_describe(dati, capsys):
    assert cli(["commands"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert "!verdetti.elimina  toglie un verdetto: il risultato torna da rivedere" in out
    assert out[-1].startswith("Non sono comandi (serve una persona): ")
    assert cli(["describe", "verdetti.elimina"]) == 0
    desc = capsys.readouterr().out.splitlines()
    assert desc[:2] == ["verdetti.elimina: toglie un verdetto: il risultato torna da rivedere",
                        "non si può annullare"]
    assert desc[-1] == "esempio: tcv exec verdetti.elimina verdetto=9e6e6d85"
    assert cli(["verdetti.elimina", "verdetto=9e6e6d85"]) == 0
    assert capsys.readouterr().out.strip().endswith(", non si può annullare")


def test_liste_lunghe_campi_e_inspect(dati, capsys):
    assert cli(["risultati.elenco", "stato=tutti", "--limite", "1"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert len(out) == 2 and out[-1] == "(3 voci, 1 mostrate; --limite per cambiare)"
    assert cli(["risultati.elenco", "--campi", "severity", "--json"]) == 0
    dati_json = json.loads(capsys.readouterr().out)["dati"]
    assert all(set(x) == {"id", "severity"} for x in dati_json)
    assert cli(["risultati.elenco", "--campi", "nonesiste"]) == 1
    assert "risultati.elenco: --campi: dato \"nonesiste\", va bene:" in capsys.readouterr().err
    assert cli(["inspect", f"risultati.{FP_A[:6]}.severity"]) == 0
    assert capsys.readouterr().out.strip() == '"high"'
    assert cli(["inspect", "impostazioni.soppressioni.0.regola"]) == 0
    assert capsys.readouterr().out.strip() == '"B101"'
    assert cli(["inspect", "impostazioni.nulla"]) == 1
    assert capsys.readouterr().err.startswith("inspect: impostazioni.nulla: niente «nulla» qui; c'è: file, ")
    assert cli(["inspect", "verdetti.5"]) == 1
    assert capsys.readouterr().err.strip() == "inspect: verdetti.5: niente «5» qui; c'è: posizioni da 0 a 0"
    assert cli(["impostazioni.cambia", "soglia=low", "--campi", "x"]) == 1
    assert capsys.readouterr().err.startswith("tcv: --campi e --limite valgono solo")


def test_parametri_da_file_e_json(dati, capsys):
    f = dati / "p.json"
    f.write_text('{"escludi": ["vendor/"], "soglia": "low"}', encoding="utf-8")
    assert cli(["impostazioni.cambia", "--params-file", str(f), "--params", '{"soglia": "medium"}',
                "soglia=high", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True and out["id"] == "impostazioni.cambia" and "soglia=high" in out["testo"]
    imp = carica(dati).stato["impostazioni"]
    assert imp["soglia"] == "high" and imp["escludi"] == ["vendor/"]
    assert cli(["impostazioni.cambia", "x=1", "--json"]) == 1
    err = json.loads(capsys.readouterr().err)
    assert err == {"ok": False, "errore": err["errore"], "riga": None, "parametro": "x"}
    assert err["errore"].startswith("impostazioni.cambia: x: parametro sconosciuto; va bene: soglia, ")


def test_uso_sbagliato(dati, capsys):
    for argv in (["bah"], ["describe"], ["stato", "x"], ["eventi", "--dopo", "x"], ["--colore"]):
        assert cli(argv) == 1
        err = capsys.readouterr().err
        assert err.startswith("tcv: ") and "; uso: tcv commands | describe <comando> |" in err, argv


def test_scansione_e_dashboard_in_uno_script(dati, capsys):
    script = dati / "s.jsonl"
    script.write_text("\n".join(json.dumps(x) for x in [
        {"id": "scansioni.esegui", "params": {"strumenti": "supplychain", "formati": "md"}},
        {"id": "scansioni.leggi", "params": {"scansione": "$last"}},
        {"id": "scansioni.grafico"},
    ]), encoding="utf-8")
    assert cli(["run", str(script)]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[0].startswith("ok scansioni.esegui: eseguita ") and len(out) == 3
    assert (dati / "tcv-report" / "report.md").exists() and (dati / "tcv-report" / "dashboard.html").exists()
    assert len(carica(dati).stato["scansioni"]) == 2
    assert "unpinned-requirement" in (dati / "tcv-report" / "report.json").read_text(encoding="utf-8")


# 11. il terminale come processo vero, con il lanciatore del sistema
def _lanciatore(args, cwd, data=None):
    env = {**os.environ, "TCV_PYTHON": sys.executable}
    env.pop("TCV_DATA", None)
    if data:
        env["TCV_DATA"] = str(data)
    if os.name == "nt":
        cmd = ["cmd", "/c", str(ROOT / "tcv.cmd"), *args]
    else:
        cmd = ["sh", str(ROOT / "tcv.sh"), *args]
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8", env=env)


def test_terminale_processo_vero(dati, tmp_path):
    altrove = tmp_path / "altrove"
    altrove.mkdir()
    r = _lanciatore(["stato", "--data", str(dati)], altrove)
    assert r.returncode == 0 and r.stdout.splitlines()[1:4] == ["risultati: 3", "verdetti: 1", "scansioni: 1"]
    r = _lanciatore(["stato", "--json"], altrove, data=dati)  # TCV_DATA
    assert json.loads(r.stdout)["aree"]["risultati"] == 3
    r = _lanciatore(["commands", "--json"], altrove)
    assert {c["id"] for c in json.loads(r.stdout)} == set(REGISTRO)
    r = _lanciatore(["describe", "risultati.leggi", "--json"], altrove)
    assert json.loads(r.stdout)["parametri"]["risultato"]["tipo"] == "risultato"
    r = _lanciatore(["exec", "risultati.elenco", "--data", str(dati), "--limite", "1", "--campi", "path", "--json"],
                    altrove)
    assert r.returncode == 0 and len(json.loads(r.stdout)["dati"]) == 1 and "2 mostrate" not in r.stderr
    r = _lanciatore(["verdetti.aggiungi", f"risultato={FP_B}", "verdetto=confirmed", "motivo=vero problema",
                     "--data", str(dati), "--dry-run"], altrove)
    assert r.returncode == 0 and r.stdout.startswith(f'aggiunto verdetto {FP_B[:8]}')
    assert len(carica(dati).stato["verdetti"]) == 1
    r = _lanciatore(["inspect", "verdetti.0.verdict", "--data", str(dati)], altrove)
    assert r.stdout.strip() == '"uncertain"'
    script = altrove / "s.jsonl"
    script.write_text(json.dumps({"id": "verdetti.elenco"}) + "\n", encoding="utf-8")
    r = _lanciatore(["run", str(script), "--data", str(dati), "--json"], altrove)
    assert json.loads(r.stdout)[0]["ok"] is True
    r = _lanciatore(["eventi", "--data", str(dati)], altrove)
    assert r.returncode == 0
    r = _lanciatore(["exec", "nope.x", "--data", str(dati)], altrove)
    assert r.returncode == 1 and r.stderr.strip() == "nope.x: comando sconosciuto; vedi «commands»"


def test_sottocomandi_classici_usano_il_registro(dati, capsys):
    from tcv.cli import main
    assert main(["review", "apply", "verdetti.json", "--project", str(dati)]) == 0
    assert "importati 1 verdetti" in capsys.readouterr().out
    assert len(carica(dati).stato["verdetti"]) == 2
    assert any(e["comando"] == "verdetti.importa" for e in
               [json.loads(x) for x in (dati / "tcv-report" / "eventi.jsonl").read_text(encoding="utf-8").splitlines()])
