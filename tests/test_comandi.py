"""Collaudi del sistema dei comandi (GUIDA del sistema dei comandi, 2.17 e 2.24).

THE CODE VERIFIER non ha una finestra: i collaudi 9 e 10 (la finestra non
scrive da se', la finestra vede i cambiamenti) non si applicano. Il 7 (ordine
di commit) e' adattato: "togli e rimetti la stessa cosa" nello stesso script.
"""

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from tcv.comandi import REGISTRO, RIFERIMENTI, TIPI_BASE, ErroreComando, carica, commit, esegui
from tcv.comandi_cli import esempio, main as cli
from tcv.hooks import MARKER

ROOT = Path(__file__).resolve().parents[1]
FP_A = "9e6e6d85fcb3643534d0"
FP_B = "9e6e1111aaaabbbbcccc"
FP_S = "1234567890abcdef1234"
USO = ("usage: tcv commands | describe <command> | [exec] <command> name=value … | run <file|-> | "
       "inspect <path> | status | events | py <file|->")


def _finding(fp, tool, rule, path, line, sev="high", cat="security", status="active"):
    return {"tool": tool, "rule_id": rule, "message": f"{rule} in {path}", "severity": sev, "category": cat,
            "path": path, "line": line, "cwe": [], "confidence": None, "status": status, "notes": [],
            "also_reported_by": [], "original_severity": None, "package": None, "fixed_in": None,
            "aliases": [], "snippet": [], "trace": [], "fingerprint": fp, "baseline": None, "review": None}


@pytest.fixture
def dati(tmp_path, monkeypatch):
    """Dati di prova (regola 28): `dati/` e' il progetto, accanto i file usati dagli esempi.
    Ogni collaudo ne ha una copia nuova; la cartella corrente e' quella che contiene `dati/`."""
    d = tmp_path / "data"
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
                     _finding(FP_S, "bandit", "B101", "tests/t.py", 1, sev="low", status="suppressed")],
        "limits": [],
    }
    report["findings"][1]["trace"] = [["src/db.py", 1, "input()"], ["src/db.py", 3, "execute"]]
    (d / "tcv-report").mkdir()
    (d / "tcv-report" / "report.json").write_text(json.dumps(report), encoding="utf-8")
    (d / ".tcv-reviews.json").write_text(json.dumps({"version": 1, "reviews": [
        {"fingerprint": FP_A, "verdict": "uncertain", "reason": "da capire", "severity": None, "fix": None,
         "reviewer": None, "date": "2026-12-21T09:00:00+00:00"}]}), encoding="utf-8")  # senza schema: vale 1
    (d / ".tcv-history.jsonl").write_text(json.dumps(
        {"date": "2026-12-21T09:00:00+00:00", "tcv_version": "0", "commit": None, "security": 70, "quality": 100,
         "active": 2, "suppressed": 1, "by_severity": {"high": 1}, "tools_ok": ["bandit"]}) + "\n", encoding="utf-8")
    # due versioni in cartelle per l'esempio di scansioni.confronta: v2 toglie un segreto e aggiunge un difetto
    for nome, codice in (("v1", "PASSWORD = 'hunter2hunter2'\n"), ("v2", "import pickle\n\n\ndef leggi(dati):\n"
                                                                      "    return pickle.loads(dati)\n")):
        (tmp_path / nome).mkdir()
        (tmp_path / nome / "app.py").write_text(codice, encoding="utf-8")
    (tmp_path / "verdetti.json").write_text(json.dumps({"reviews": [
        {"fingerprint": FP_B, "verdict": "confirmed", "reason": "il valore arriva dall'utente"}]}), encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("TCV_DATA", str(d))
    _niente_rete(tmp_path, monkeypatch)
    from tcv import progetti  # un progetto nell'elenco (cartella locale: niente rete)
    progetti.scrivi_elenco([progetti.nuovo(str(d), nome="THE-QUANT")])
    return d


def _niente_rete(tmp_path, monkeypatch):
    """strumenti.scarica nei collaudi: una cartella provvisoria e un download finto, mai la rete."""
    from tcv import download
    monkeypatch.setenv("TCV_TOOLS_DIR", str(tmp_path / "strumenti"))

    def finto(tool):
        staging = tmp_path / "strumenti" / f".{tool}-prova"
        staging.mkdir(parents=True, exist_ok=True)
        (staging / f"{download.CATALOG[tool].binary}.exe").write_bytes(b"MZ")
        return {"versione": "v1.0.0", "file": f"{tool}.zip", "url": "https://github.com/x", "impronta": "00"}, staging

    monkeypatch.setattr(download, "fetch", finto)
    monkeypatch.setattr(download, "available", lambda tool: tool in download.CATALOG)


def _istantanea(d: Path) -> dict:
    return {p.relative_to(d).as_posix(): p.read_bytes() for p in sorted(d.rglob("*")) if p.is_file()}


def _io(capsys):
    io = capsys.readouterr()
    return io.out, io.err


# 1. il registro si descrive da solo
def test_registro_si_descrive():
    tipi = set(TIPI_BASE) | set(RIFERIMENTI)
    for cid, c in REGISTRO.items():
        assert re.fullmatch(r"[a-z]+\.[a-z_]+", cid), cid
        assert c.summary and isinstance(c.params, dict) and isinstance(c.example, dict), cid
        for nome, spec in c.params.items():
            assert spec["type"] in tipi, (cid, nome)
        assert set(c.example) <= set(c.params), cid
        assert {n for n, s in c.params.items() if s.get("required")} <= set(c.example), cid
        assert (c.fields is None) or (c.read and c.fields), cid
    for area in ("risultati", "verdetti", "scansioni", "strumenti"):
        assert REGISTRO[f"{area}.list"].read and REGISTRO[f"{area}.read"].read
    assert REGISTRO["settings.read"].read and REGISTRO["soppressioni.list"].read


# 2. ogni esempio funziona, su una copia nuova dei dati di prova
@pytest.mark.parametrize("cid", sorted(REGISTRO))
def test_ogni_esempio_funziona(dati, cid, capsys):
    import shlex
    assert cli(shlex.split(esempio(REGISTRO[cid]))[1:]) == 0, _io(capsys)


# 3. errori E1-E4, testo esatto
def test_errori_esatti(dati):
    ctx = carica(dati)
    casi = [
        ("nope.x", {}, False, 'nope.x: unknown command; see "commands"'),
        ("verdetti.elimina", {"x": 1, "y": 2}, False, "verdetti.elimina: x: unknown parameter; accepted: verdetto"),
        ("scansioni.list", {"x": 1}, False, "scansioni.list: x: unknown parameter; accepted: nothing"),
        ("verdetti.aggiungi", {"risultato": FP_A, "verdetto": "confirmed"}, False,
         "verdetti.aggiungi: motivo: given nothing, accepted: string"),
        ("verdetti.aggiungi", {"verdetto": "boh"}, False,
         "verdetti.aggiungi: risultato: given nothing, accepted: risultato"),
        ("verdetti.aggiungi", {"risultato": FP_A, "verdetto": "boh", "motivo": "m"}, False,
         'verdetti.aggiungi: verdetto: given "boh", accepted: false_positive, confirmed, uncertain'),
        ("soppressioni.elimina", {"posizione": "uno"}, True,
         'soppressioni.elimina: posizione: given "uno", accepted: integer'),
        ("soppressioni.elimina", {"posizione": "3"}, False,
         'soppressioni.elimina: posizione: given "3", accepted: integer'),
        ("soppressioni.elimina", {"posizione": 1.5}, False,
         "soppressioni.elimina: posizione: given 1.5, accepted: integer"),
        ("soppressioni.elimina", {"posizione": 7}, False,
         "soppressioni.elimina: posizione: given 7, accepted: 0 to 0"),
        ("settings.cambia", {"solo_nuovi": 1}, False,
         "settings.cambia: solo_nuovi: given 1, accepted: boolean"),
        ("verdetti.aggiungi", {"risultato": FP_A, "verdetto": "confirmed", "motivo": None}, False,
         "verdetti.aggiungi: motivo: given nothing, accepted: string"),  # regola 6: null = mancante
    ]
    for cid, params, term, atteso in casi:
        with pytest.raises(ErroreComando) as exc:
            esegui(ctx, cid, params, da_terminale=term)
        assert str(exc.value) == atteso


def test_ordine_dei_controlli(dati):
    """Regola 31: E2, poi E3, poi i tipi, poi i valori, poi i rifiuti."""
    ctx = carica(dati)
    with pytest.raises(ErroreComando, match="x: unknown parameter"):
        esegui(ctx, "verdetti.aggiungi", {"verdetto": "boh", "x": 1})
    with pytest.raises(ErroreComando, match="gravita: given 3, accepted: string"):  # tipo prima dei valori
        esegui(ctx, "verdetti.aggiungi", {"risultato": FP_A, "verdetto": "boh", "motivo": "m", "gravita": 3})
    with pytest.raises(ErroreComando, match="verdetto: given \"boh\""):  # valori prima dei riferimenti
        esegui(ctx, "verdetti.aggiungi", {"risultato": "zzzz", "verdetto": "boh", "motivo": "m"})


def test_conversioni(dati):
    ctx = carica(dati)
    res = esegui(ctx, "settings.cambia", {"solo_nuovi": "Sì", "timeout": "+60", "escludi": '["vendor/"]'},
                 da_terminale=True)
    assert res["text"] == 'cambiate impostazioni solo_nuovi=true escludi=["vendor/"] timeout=60'
    with pytest.raises(ErroreComando, match='given "forse", accepted: boolean'):
        esegui(ctx, "settings.cambia", {"solo_nuovi": "forse"}, da_terminale=True)
    assert esegui(ctx, "settings.cambia", {"timeout": 90.0})["text"] == "cambiate impostazioni timeout=90"
    esegui(ctx, "verdetti.aggiungi", {"risultato": FP_B, "verdetto": "CONFIRMED", "motivo": "m"})
    assert next(v for v in ctx.stato["verdetti"] if v["id"] == FP_B)["verdict"] == "confirmed"
    with pytest.raises(ErroreComando, match="given true, accepted: string"):
        esegui(ctx, "verdetti.aggiungi", {"risultato": FP_A, "verdetto": "confirmed", "motivo": True})
    assert esegui(ctx, "verdetti.aggiungi", {"risultato": FP_A, "verdetto": "confirmed", "motivo": "true"},
                  da_terminale=True)["data"]["reason"] == "true"  # string: come scritto


# 4. riferimenti
def test_riferimenti(dati):
    ctx = carica(dati)
    assert esegui(ctx, "risultati.read", {"risultato": FP_A})["ids"] == [FP_A]
    assert esegui(ctx, "risultati.read", {"risultato": "BANDIT/B608 src/db.py:2"})["ids"] == [FP_A]
    assert esegui(ctx, "risultati.read", {"risultato": "9E6E6D"})["ids"] == [FP_A]  # regola 62
    with pytest.raises(ErroreComando) as e6:
        esegui(ctx, "risultati.read", {"risultato": "9e6e"})
    assert str(e6.value) == ('risultati.read: risultato: given "9e6e", matches 2: '
                             '9e6e6d85 "bandit/B608 src/db.py:2", 9e6e1111 "opengrep/sqli src/db.py:3"; use the id')
    with pytest.raises(ErroreComando) as e5:
        esegui(ctx, "risultati.read", {"risultato": "zzz"})
    assert str(e5.value) == ('risultati.read: risultato: given "zzz", accepted: one of these: '
                             '9e6e6d85 "bandit/B608 src/db.py:2", 9e6e1111 "opengrep/sqli src/db.py:3", '
                             '12345678 "bandit/B101 tests/t.py:1"')
    with pytest.raises(ErroreComando, match='given "\\$last", accepted: one of these'):
        esegui(ctx, "verdetti.read", {"verdetto": "$last"})
    esegui(ctx, "verdetti.aggiungi", {"risultato": FP_B, "verdetto": "confirmed", "motivo": "m"})
    assert esegui(ctx, "verdetti.read", {"verdetto": "$last"})["ids"] == [FP_B]
    esegui(ctx, "verdetti.elimina", {"verdetto": FP_A})
    assert esegui(ctx, "verdetti.read", {"verdetto": "$last"})["ids"] == [FP_B]  # regola 42
    esegui(ctx, "verdetti.elimina", {"verdetto": "$last"})
    with pytest.raises(ErroreComando):
        esegui(ctx, "verdetti.read", {"verdetto": "$last"})
    esegui(ctx, "verdetti.aggiungi", {"risultato": FP_B, "verdetto": "confirmed", "motivo": "m"})
    esegui(ctx, "settings.cambia", {"soglia": "low"})
    assert ctx.ultimo == FP_B  # le impostazioni non toccano $last (regola 11)


def test_exec_dollar_last_da_terminale(dati, capsys):
    assert cli(["verdetti.read", "verdetto=$last"]) == 1
    assert _io(capsys)[1].startswith('verdetti.read: verdetto: given "$last", accepted: one of these: 9e6e6d85')


# 5. niente su disco prima di commit; dopo, si rilegge uguale; un secondo commit non scrive
def test_prima_in_memoria_poi_su_disco(dati):
    prima = _istantanea(dati)
    ctx = carica(dati)
    esegui(ctx, "verdetti.aggiungi", {"risultato": FP_B, "verdetto": "false_positive", "motivo": "costante"})
    esegui(ctx, "soppressioni.aggiungi", {"regola": "B608", "motivo": "colonne fisse"})
    esegui(ctx, "settings.cambia", {"soglia": "high"})
    assert _istantanea(dati) == prima
    assert commit(ctx)
    toml = (dati / ".tcv.toml").read_text(encoding="utf-8")
    assert toml.startswith("# commento da conservare") and 'fail_on = "high"' in toml
    di_nuovo = carica(dati)
    assert [v["id"] for v in di_nuovo.stato["verdetti"]] == [FP_A, FP_B]  # ordine salvato
    assert di_nuovo.stato["impostazioni"]["soglia"] == "high"
    assert len(di_nuovo.stato["impostazioni"]["soppressioni"]) == 2
    assert json.loads((dati / ".tcv-reviews.json").read_text(encoding="utf-8"))["schema"] == 1
    dopo = _istantanea(dati)
    assert commit(carica(dati)) == [] and _istantanea(dati) == dopo


def test_scrive_solo_cio_che_cambia(dati, tmp_path):
    """Regola 23 e 47: un file senza schema non si riscrive se i dati sono gli stessi;
    un .tcv.toml che manca si crea solo se diverso dai valori predefiniti."""
    prima = (dati / ".tcv-reviews.json").read_bytes()
    ctx = carica(dati)
    esegui(ctx, "settings.cambia", {"soglia": "low"})
    commit(ctx)
    assert (dati / ".tcv-reviews.json").read_bytes() == prima
    vuota = tmp_path / "vuota"
    vuota.mkdir()
    ctx = carica(vuota)
    esegui(ctx, "settings.cambia", {"solo_nuovi": False})
    commit(ctx)
    assert not (vuota / ".tcv.toml").exists() and (vuota / "events.jsonl").exists()  # regola 24
    ctx = carica(vuota)
    esegui(ctx, "settings.cambia", {"solo_nuovi": True})
    commit(ctx)
    assert "only_new = true" in (vuota / ".tcv.toml").read_text(encoding="utf-8")


# 6. uno script che sbaglia non scrive niente (E7); --dry-run non scrive
def test_script_tutto_o_niente(dati, capsys):
    script = Path("s.jsonl")
    script.write_text("\n".join([
        "# commento",
        json.dumps({"id": "verdetti.aggiungi", "params": {"risultato": FP_B, "verdetto": "confirmed",
                                                          "motivo": "m"}}),
        "",
        json.dumps({"id": "soppressioni.elimina", "params": {"posizione": 9}}),
        "questa riga non e' JSON",
    ]), encoding="utf-8")
    prima = _istantanea(dati)
    assert cli(["run", str(script)]) == 1
    out, err = _io(capsys)
    assert out == "" and err.strip() == "line 4: soppressioni.elimina: posizione: given 9, accepted: 0 to 0"
    assert _istantanea(dati) == prima
    assert cli(["run", str(script), "--json"]) == 1
    err = json.loads(_io(capsys)[1])
    assert err == {"ok": False, "error": "line 4: soppressioni.elimina: posizione: given 9, accepted: 0 to 0",
                   "line": 4, "param": "posizione"}
    assert cli(["verdetti.aggiungi", f"risultato={FP_B}", "verdetto=confirmed", "motivo=x", "--dry-run"]) == 0
    assert _istantanea(dati) == prima


def test_script_forme_sbagliate(dati, capsys, monkeypatch):
    import io
    casi = [('\ufeff{"id": "verdetti.list", "parametri": {}}', "line 1: tcv: chiave sconosciuta «parametri»; "),
            ('{"id": "verdetti.list", "params": null}', "line 1: tcv: «params» deve essere un oggetto; "),
            ('{"params": {}}', 'line 1: tcv: ogni riga e\' {"id": ..., "params": {...}}; '),
            ("\n\nnon json", "line 3: tcv: la riga non e' JSON; ")]
    for testo, inizio in casi:
        Path("s.jsonl").write_text(testo, encoding="utf-8")
        assert cli(["run", "s.jsonl"]) == 1
        assert _io(capsys)[1].strip() == inizio + USO
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b'{"id": "verdetti.list"}\n')))
    assert cli(["run", "-"]) == 0
    assert _io(capsys)[0] == "ok verdetti.list: 9e6e6d85  9e6e6d85fcb3643534d0  uncertain  null  da capire\n"
    Path("bin.jsonl").write_bytes(b"\xff\xfe\x00x")
    assert cli(["run", "bin.jsonl"]) == 1
    assert _io(capsys)[1].startswith("tcv: il file bin.jsonl non e' UTF-8; usage:")


# 7. togli e rimetti la stessa cosa nello stesso script: resta
def test_togli_e_rimetti(dati):
    ctx = carica(dati)
    esegui(ctx, "settings.installa_hook", {"soglia": "medium"})
    commit(ctx)
    hook = dati / ".git" / "hooks" / "pre-commit"
    assert MARKER in hook.read_text(encoding="utf-8")
    ctx = carica(dati)
    esegui(ctx, "settings.rimuovi_hook", {})
    esegui(ctx, "settings.installa_hook", {"soglia": "high"})
    commit(ctx)
    assert "--fail-on high" in hook.read_text(encoding="utf-8")
    ctx = carica(dati)
    esegui(ctx, "verdetti.elimina", {"verdetto": FP_A})
    esegui(ctx, "verdetti.aggiungi", {"risultato": FP_A, "verdetto": "confirmed", "motivo": "di nuovo"})
    commit(ctx)
    assert [v["verdict"] for v in carica(dati).stato["verdetti"]] == ["confirmed"]


# 8. versioni: uno schema piu' alto (o non numerico) non si legge e non si tocca
@pytest.mark.parametrize("schema", [99, "2"])
def test_versione_piu_nuova(dati, capsys, schema):
    nuovo = json.dumps({"schema": schema, "reviews": [{"fingerprint": "x", "verdict": "confirmed", "reason": "r"}]})
    (dati / ".tcv-reviews.json").write_text(nuovo, encoding="utf-8")
    ctx = carica(dati)
    assert ctx.stato["verdetti"] == [] and ctx.saltati == [".tcv-reviews.json"]
    with pytest.raises(ErroreComando) as exc:
        esegui(ctx, "verdetti.aggiungi", {"risultato": FP_A, "verdetto": "confirmed", "motivo": "m"})
    assert str(exc.value) == "verdetti.aggiungi: .tcv-reviews.json: written by a newer version; left untouched"
    assert cli(["status", "--json"]) == 0
    out, err = _io(capsys)
    assert json.loads(out)["skipped"] == [".tcv-reviews.json"]
    assert err.strip() == "skipped, written by a newer version: .tcv-reviews.json"  # testo anche con --json
    assert cli(["status"]) == 0
    assert "skipped, written by a newer version: .tcv-reviews.json" in _io(capsys)[0]
    assert cli(["events"]) == 0 and _io(capsys)[1] == ""  # eventi non carica lo stato (regola 55)
    assert (dati / ".tcv-reviews.json").read_text(encoding="utf-8") == nuovo


def test_json_rotto_vale_assente(dati):
    (dati / ".tcv-reviews.json").write_text("{rotto", encoding="utf-8")
    assert carica(dati).stato["verdetti"] == []


# 12. eventi
def test_eventi(dati, capsys):
    assert cli(["events"]) == 0 and _io(capsys) == ("", "")
    assert cli(["settings.cambia", "soglia=low"]) == 0
    assert cli(["verdetti.list"]) == 0  # una lettura non e' un evento
    _io(capsys)
    assert cli(["events", "--json"]) == 0
    ev = json.loads(_io(capsys)[0])
    assert [e["n"] for e in ev] == [1] and list(ev[0]) == ["n", "when", "command", "ids", "text"]
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00", ev[0]["when"])
    assert (dati / "events.jsonl").exists()
    assert cli(["settings.cambia", "soglia=high"]) == 0
    _io(capsys)
    assert cli(["events", "--after", "1"]) == 0
    righe = _io(capsys)[0].splitlines()
    assert len(righe) == 1 and re.fullmatch(r"2  \S+  settings\.cambia  cambiate impostazioni soglia=high",
                                            righe[0])
    assert cli(["events", "--fields", "text,command"]) == 0
    assert _io(capsys)[0].splitlines()[0] == "1  cambiate impostazioni soglia=low  settings.cambia"
    assert cli(["events", "--after", "x"]) == 1
    assert _io(capsys)[1].strip() == 'events: --after: given "x", accepted: an integer from 0 up'


def test_commands_describe_irreversibili(dati, capsys):
    assert cli(["commands"]) == 0
    out = _io(capsys)[0].splitlines()
    assert "!verdetti.elimina  toglie un verdetto: il risultato torna da rivedere" in out
    assert out[-1] == ("Not commands (a person is needed): installare gli strumenti di sistema, guardare il report, "
                       "usare la finestra, riverificare i file mentre cambiano")
    assert cli(["commands", "--json"]) == 0
    tutti = json.loads(_io(capsys)[0])
    el = next(c for c in tutti if c["id"] == "verdetti.list")
    assert el["fields"] == ["id", "nome", "verdict", "reviewer", "reason"]
    assert el["params"]["verdetto"] == {"type": "string", "required": False,
                                           "values": ["false_positive", "confirmed", "uncertain"]}
    assert next(c for c in tutti if c["id"] == "verdetti.read")["fields"] is None
    assert cli(["describe", "verdetti.elimina"]) == 0
    desc = _io(capsys)[0].splitlines()
    assert desc[:3] == ["verdetti.elimina: toglie un verdetto: il risultato torna da rivedere",
                        "cannot be undone", "  verdetto*  verdetto  il verdetto da togliere"]
    assert desc[-1] == "example: tcv exec verdetti.elimina verdetto=9e6e6d85"
    assert all(r == r.rstrip() for r in desc)
    assert cli(["describe", "verdetti.aggiungi"]) == 0
    assert _io(capsys)[0].splitlines()[-1] == ('example: tcv exec verdetti.aggiungi risultato=9e6e6d85 '
                                               'verdetto=false_positive motivo="la colonna viene da un elenco fisso"')
    assert cli(["describe", "nope.x"]) == 1 and _io(capsys)[1].strip() == 'nope.x: unknown command; see "commands"'
    assert cli(["verdetti.elimina", "verdetto=9e6e6d85"]) == 0
    assert _io(capsys)[0].strip() == 'eliminato 9e6e6d85 "9e6e6d85fcb3643534d0", cannot be undone'


def test_letture(dati, capsys):
    assert cli(["risultati.list", "stato=tutti", "--limit", "1"]) == 0
    assert _io(capsys)[0].splitlines() == [
        "9e6e6d85  bandit/B608 src/db.py:2  high  security  active  null  B608 in src/db.py",
        "(3 items, 1 shown; --limit to change)"]
    assert cli(["risultati.list", "--fields", "message, severity,,severity", "--json"]) == 0
    out = json.loads(_io(capsys)[0])
    assert [list(x) for x in out["data"]] == [["id", "severity", "message"]] * 2  # ordine di campi (regola 58)
    assert out["text"].splitlines()[0] == "9e6e6d85  high  B608 in src/db.py"
    assert cli(["risultati.list", "--fields", "nonesiste"]) == 1
    assert _io(capsys)[1].strip() == ('risultati.list: --fields: given "nonesiste", accepted: '
                                      'id, nome, severity, category, status, baseline, message')
    assert cli(["risultati.list", "--limit", "1", "--json"]) == 0
    out, err = _io(capsys)
    assert len(json.loads(out)["data"]) == 1 and "(2 items, 1 shown" in err  # regola 17
    assert "\n" not in out.strip()  # regola 74: JSON su una riga
    assert cli(["risultati.read", f"risultato={FP_B}", "--limit", "1"]) == 0  # regola 67
    testo = _io(capsys)[0].splitlines()
    assert testo[0] == f"id: {FP_B}" and testo[1] == "nome: opengrep/sqli src/db.py:3"
    assert 'trace: [["src/db.py", 1, "input()"], ["src/db.py", 3, "execute"]]' in testo
    assert "confidence: null" in testo
    assert cli(["verdetti.list", "verdetto=confirmed"]) == 0 and _io(capsys)[0] == "nothing\n"
    assert cli(["soppressioni.list", "--fields", "motivo"]) == 0
    assert _io(capsys)[0] == "0  assert nei test\n"  # la chiave delle sotto-cose e' la prima di campi
    for argv, dove in ((["risultati.read", f"risultato={FP_A}", "--fields", "x"], "risultati.read"),
                       (["settings.read", "--fields", "x"], "settings.read"),
                       (["settings.cambia", "soglia=low", "--limit", "2"], "settings.cambia"),
                       (["status", "--after", "1"], "status"), (["inspect", "--dry-run"], "inspect"),
                       (["run", "x", "--params", "{}"], "run")):
        assert cli(argv) == 1
        opzione = next(a for a in argv if a.startswith("--"))
        assert _io(capsys)[1].strip() == f"tcv: {opzione} does not apply to {dove}; {USO}", argv


def test_inspect(dati, capsys):
    assert cli(["inspect", f"risultati.{FP_A[:6]}.severity"]) == 0
    assert _io(capsys)[0].strip() == '"high"'
    assert cli(["inspect", "risultati.bandit/B608 src/db.py:2.line"]) == 0  # punti dentro il nome (regola 20)
    assert _io(capsys)[0].strip() == "2"
    assert cli(["inspect", "settings.soppressioni.0.regola"]) == 0
    assert _io(capsys)[0].strip() == '"B101"'
    assert cli(["inspect", "settings.nulla"]) == 1
    assert _io(capsys)[1].startswith('inspect: settings.nulla: no "nulla" here; there is: file, soglia, ')
    assert cli(["inspect", "verdetti.5"]) == 1
    assert _io(capsys)[1].strip() == 'inspect: verdetti.5: no "5" here; there is: positions 0 to 0'
    assert cli(["inspect", "risultati.$last"]) == 1
    assert _io(capsys)[1].strip() == 'inspect: risultati.$last: no "$last" here; there is: positions 0 to 2'
    assert cli(["inspect", "settings.soglia.x"]) == 1
    assert _io(capsys)[1].strip() == 'inspect: settings.soglia.x: no "x" here; there is: nothing'
    assert cli(["inspect", "risultati.9e6e"]) == 1
    assert _io(capsys)[1].startswith('inspect: risultati.9e6e: given "9e6e", matches 2: 9e6e6d85 "bandit/B608')
    assert cli(["inspect", "risultati", "--fields", "severity", "--json"]) == 0
    out, err = _io(capsys)
    assert json.loads(out) == [{"id": FP_A, "severity": "high"}, {"id": FP_B, "severity": "medium"},
                               {"id": FP_S, "severity": "low"}] and err == ""
    assert cli(["inspect", "verdetti", "--fields", "x"]) == 1
    assert _io(capsys)[1].startswith('inspect: --fields: given "x", accepted: id, nome, verdict,')
    assert cli(["inspect", "settings", "--fields", "x"]) == 1
    assert cli(["inspect", "risultati", "--limit", "1", "--full"]) == 0
    assert len(json.loads(_io(capsys)[0])) == 3  # --full vince (regola 77)
    assert cli(["inspect"]) == 0
    radice = json.loads(_io(capsys)[0])
    assert list(radice) == ["risultati", "verdetti", "scansioni", "strumenti", "progetti", "regole", "settings"]


def test_parametri_da_file_e_json(dati, capsys):
    Path("p.json").write_text('{"escludi": ["vendor/"], "soglia": "low"}', encoding="utf-8")
    assert cli(["settings.cambia", "--params-file", "p.json", "--params", '{"soglia": "medium"}',
                "soglia=high", "--json"]) == 0
    out = json.loads(_io(capsys)[0])
    assert out["ok"] is True and out["id"] == "settings.cambia" and out["data"]["soglia"] == "high"
    assert out["text"] == 'cambiate impostazioni soglia=high escludi=["vendor/"]'
    assert carica(dati).stato["impostazioni"]["escludi"] == ["vendor/"]
    assert cli(["settings.cambia", "x=1", "--json"]) == 1
    err = json.loads(_io(capsys)[1])
    assert err == {"ok": False, "error": err["error"], "line": None, "param": "x"}
    assert err["error"].startswith("settings.cambia: x: unknown parameter; accepted: soglia, solo_nuovi, ")


def test_uso_sbagliato(dati, capsys):
    casi = [(["bah"], "verbo sconosciuto «bah»"), (["describe"], "«describe» vuole un comando"),
            (["status", "x"], "«status» non vuole argomenti, dato x"), (["--colore", "status"], "opzione sconosciuta --colore"),
            (["status", "--data"], "manca il valore di --data"), (["--limit=3", "events"], "--limit vuole il valore dopo uno spazio, non dopo «=»"),
            (["verdetti.list", "boh"], "argomento senza «=»: boh"), (["run"], "«run» vuole un file di comandi (o -)"),
            (["verdetti.list", "--params", "{x"], "--params non e' JSON")]
    for argv, cosa in casi:
        assert cli(argv) == 1, argv
        assert _io(capsys)[1].strip() == f"tcv: {cosa}; {USO}", argv
    assert cli(["--json", "bah"]) == 1
    assert json.loads(_io(capsys)[1])["error"] == f"tcv: verbo sconosciuto «bah»; {USO}"  # regola 76


def test_stato(dati, capsys):
    assert cli(["status"]) == 0
    from tcv import __version__
    assert _io(capsys)[0].splitlines() == [
        f"tcv {__version__}", "risultati: 3", "verdetti: 1", "scansioni: 1", f"strumenti: {len(carica(dati).lista('strumenti'))}",
        "progetti: 1", f"regole: {len(carica(dati).lista('regole'))}",
        "settings: soglia=none solo_nuovi=false escludi=[] disattiva=[] cache=true timeout=1800",
        "last event: 0"]
    assert cli(["status", "--json"]) == 0
    assert list(json.loads(_io(capsys)[0])) == ["program", "version", "areas", "settings", "skipped",
                                                "engine", "last_event"]


def test_scansione_e_grafico_in_uno_script(dati, capsys):
    Path("s.jsonl").write_text("\n".join(json.dumps(x) for x in [
        {"id": "scansioni.esegui", "params": {"strumenti": "supplychain", "formati": "md"}},
        {"id": "scansioni.read", "params": {"scansione": "$last"}},
        {"id": "scansioni.grafico"},
    ]), encoding="utf-8")
    assert cli(["run", "s.jsonl"]) == 0
    out = _io(capsys)[0].splitlines()
    assert out[0].startswith("ok scansioni.esegui: eseguita ") and out[1].startswith("ok scansioni.read: id: ")
    assert (dati / "tcv-report" / "report.md").exists() and (dati / "tcv-report" / "dashboard.html").exists()
    assert len(carica(dati).stato["scansioni"]) == 2
    assert "unpinned-requirement" in (dati / "tcv-report" / "report.json").read_text(encoding="utf-8")
    assert cli(["scansioni.esegui", "strumenti=nope"]) == 1
    assert _io(capsys)[1].startswith('scansioni.esegui: strumenti: given "nope", accepted: opengrep, pysa, ')


def test_code_mode(dati, capsys):
    Path("q.py").write_text(
        "print(uno('select count(*) from risultati where stato = ?', ('active',)))\n"
        "print(conteggi('strumento'))\n"
        "r = risultato('9e6e11')\nprint(r['regola'], [p['riga'] for p in r['percorso_dei_dati']])\n"
        "print(sorted(viste()))\n"
        "print(sql(\"select verdetto from risultati where id = ?\", ('" + FP_A + "',)))\n"
        "for q in ('delete from risultati', 'drop view risultati', 'pragma query_only = off'):\n"
        "    try:\n        sql(q)\n    except PermissionError:\n        print('no')\n", encoding="utf-8")
    assert cli(["py", "q.py"]) == 0, _io(capsys)
    assert _io(capsys)[0].splitlines() == [
        "2", "{'bandit': 1, 'opengrep': 1}", "sqli [1, 3]",
        "['percorsi', 'risultati', 'scansioni', 'strumenti', 'verdetti']", "[{'verdetto': 'uncertain'}]",
        "no", "no", "no"]
    Path("rotto.py").write_text("1/0\n", encoding="utf-8")
    assert cli(["py", "rotto.py"]) == 1 and "ZeroDivisionError" in _io(capsys)[1]
    assert cli(["py", "q.py", "--limit", "2"]) == 1
    assert _io(capsys)[1].strip() == f"tcv: --limit does not apply to py; {USO}"


# 11. il terminale come processo vero, con i lanciatori
def _sh() -> str | None:
    """sh nel PATH o, su Windows, quello di Git per Windows (<Git>\\cmd\\git.exe -> <Git>\\bin\\sh.exe)."""
    sh = shutil.which("sh")
    if sh or os.name != "nt" or not shutil.which("git"):
        return sh
    radice = Path(shutil.which("git")).resolve().parent.parent
    return next((str(c) for c in (radice / "bin" / "sh.exe", radice / "usr" / "bin" / "sh.exe") if c.is_file()), None)


def _lanciatore(args, cwd, data=None, sh=False):
    env = {**os.environ, "TCV_PYTHON": sys.executable}
    env.pop("TCV_DATA", None)
    if data:
        env["TCV_DATA"] = str(data)
    if sh:
        cmd = [_sh(), str(ROOT / "tcv.sh").replace("\\", "/"), *args]
    elif os.name == "nt":
        cmd = ["cmd", "/c", str(ROOT / "tcv.cmd"), *args]
    else:
        cmd = ["sh", str(ROOT / "tcv.sh"), *args]
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8", env=env)


def test_terminale_processo_vero(dati, tmp_path):
    altrove = tmp_path / "altrove"
    altrove.mkdir()
    r = _lanciatore(["status", "--data", str(dati)], altrove)
    assert r.returncode == 0 and r.stdout.splitlines()[1:4] == ["risultati: 3", "verdetti: 1", "scansioni: 1"]
    r = _lanciatore(["status", "--json"], altrove, data=dati)
    assert json.loads(r.stdout)["areas"]["risultati"] == 3
    r = _lanciatore(["commands", "--json"], altrove)
    assert {c["id"] for c in json.loads(r.stdout)} == set(REGISTRO)
    r = _lanciatore(["describe", "risultati.read", "--json"], altrove)
    assert json.loads(r.stdout)["params"]["risultato"]["type"] == "risultato"
    r = _lanciatore(["exec", "risultati.list", "--data", str(dati), "--limit", "1", "--fields", "nome", "--json"],
                    altrove)
    assert r.returncode == 0 and json.loads(r.stdout)["data"] == [{"id": FP_A, "nome": "bandit/B608 src/db.py:2"}]
    assert r.stderr.strip() == "(2 items, 1 shown; --limit to change)"
    r = _lanciatore(["verdetti.aggiungi", f"risultato={FP_B}", "verdetto=confirmed", "motivo=vero problema",
                     "--data", str(dati), "--dry-run"], altrove)
    assert r.returncode == 0 and r.stdout.strip() == f'aggiunto {FP_B[:8]} "opengrep/sqli src/db.py:3" confirmed'
    assert len(carica(dati).stato["verdetti"]) == 1
    r = _lanciatore(["inspect", "verdetti.0.verdict", "--data", str(dati)], altrove)
    assert r.stdout.strip() == '"uncertain"'
    script = altrove / "s.jsonl"
    script.write_text(json.dumps({"id": "verdetti.list"}) + "\n", encoding="utf-8")
    r = _lanciatore(["run", str(script), "--data", str(dati), "--json"], altrove)
    assert json.loads(r.stdout)[0]["ok"] is True
    r = _lanciatore(["events", "--data", str(dati)], altrove)
    assert r.returncode == 0 and r.stdout == ""
    r = _lanciatore(["exec", "nope.x", "--data", str(dati)], altrove)
    assert r.returncode == 1 and r.stderr.strip() == 'nope.x: unknown command; see "commands"'


def test_lanciatori_letti_e_sh(dati, tmp_path):
    """Regola 29: l'altro lanciatore si controlla leggendolo e, se c'e' sh, lanciandolo."""
    cmd = (ROOT / "tcv.cmd").read_text(encoding="utf-8")
    assert '"%PY%" -P -m tcv.cli %*' in cmd and "TCV_PYTHON" in cmd and "PYTHONUTF8=1" in cmd
    sh = (ROOT / "tcv.sh").read_text(encoding="utf-8")
    assert sh.startswith("#!/bin/sh\n") and 'exec "$PY" -P -m tcv.cli "$@"' in sh and "\r" not in sh
    if not _sh():  # su Windows lo sh di Git per Windows
        pytest.skip("sh non disponibile")
    r = _lanciatore(["status", "--json"], tmp_path, data=dati, sh=True)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["areas"]["verdetti"] == 1


def test_sottocomandi_classici_usano_il_registro(dati, capsys):
    from tcv.cli import main
    assert main(["review", "apply", "verdetti.json", "--project", str(dati)]) == 0
    assert "importati verdetti" in _io(capsys)[0]
    assert len(carica(dati).stato["verdetti"]) == 2
    assert any(e["command"] == "verdetti.importa" for e in
               [json.loads(x) for x in (dati / "events.jsonl").read_text(encoding="utf-8").splitlines()])
