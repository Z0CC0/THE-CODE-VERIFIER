"""La misura della precisione (`tests/misura/`): i casi e la loro verita' sono a posto, il conto e' giusto, il
confronto fallisce quando un caso peggiora, e PRECISIONE.md dice gli stessi numeri di attesi.json."""

import importlib.util
import json
from pathlib import Path

import pytest

RADICE = Path(__file__).resolve().parents[1]
CARTELLA = RADICE / "tests" / "misura"
_spec = importlib.util.spec_from_file_location("misura", CARTELLA / "misura.py")
misura = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(misura)
VERITA = misura.leggi(CARTELLA / "verita.json")
ATTESI = misura.leggi(CARTELLA / "attesi.json")


def _risultato(path, tool="flow", **altro):
    return {"tool": tool, "path": path, "status": "active", "category": "security", "severity": "high", "also_reported_by": [], **altro}


def _report(*risultati, strumenti=misura.INTERNI):
    return {"version": "9.9.9", "findings": list(risultati), "tools": [{"name": n, "state": "ok"} for n in strumenti]}


# ------------------------------------------------------------------ i casi
def test_ogni_caso_ha_la_sua_verita_e_ogni_verita_il_suo_caso():
    for caso, v in VERITA.items():
        assert (CARTELLA / "casi" / caso).exists(), caso
        assert isinstance(v["pericolo"], bool) and v["tipo"], caso
    senza = [r for f in sorted((CARTELLA / "casi").rglob("*")) if f.is_file()
             for r in (f.relative_to(CARTELLA / "casi").as_posix(),) if misura.caso_di(r, VERITA) is None]
    assert senza == []


def test_meta_dei_casi_e_sicura_in_ogni_gruppo():
    for gruppo in ("aggiunti", "ciechi"):
        suoi = [v["pericolo"] for c, v in VERITA.items() if c.startswith(gruppo + "/")]
        assert len(suoi) >= 40 and 0.4 <= sum(suoi) / len(suoi) <= 0.6, (gruppo, len(suoi), sum(suoi))


def test_i_casi_python_si_leggono():
    for f in sorted((CARTELLA / "casi").rglob("*.py")):
        compile(f.read_text(encoding="utf-8"), f.name, "exec")


def test_la_scansione_di_tcv_su_se_stesso_non_conta_i_casi():
    from tcv.config import load_config
    from tcv.context import build_context
    cfg = load_config(RADICE)
    assert "tests/misura/casi/" in cfg.exclude
    assert [r for r in build_context(RADICE, cfg.exclude).files if str(r).replace("\\", "/").startswith("tests/misura/casi/")] == []


# ------------------------------------------------------------------ il conto
def test_un_caso_e_segnalato_solo_da_un_risultato_attivo_di_sicurezza_medio_o_piu():
    verita = {"a.py": {"pericolo": True, "tipo": "sql"}, "tre/b": {"pericolo": False, "tipo": "percorsi"}}
    report = _report(_risultato("a.py", also_reported_by=["bandit"]), _risultato("tre/b/uno.py", severity="info"),
                     _risultato("tre/b/due.py", status="suppressed"), _risultato("tre/b/due.py", category="quality"),
                     _risultato("altro.py"))
    assert misura.segnalati(report, verita) == {"a.py": {"flow", "bandit"}}
    report["findings"].append(_risultato("tre\\b\\due.py", severity="medium"))
    assert misura.segnalati(report, verita)["tre/b"] == {"flow"}


def test_un_server_aperto_non_conta_per_un_caso_di_sql():
    verita = {"a.js": {"pericolo": False, "tipo": "sql"}, "b.js": {"pericolo": True, "tipo": "accessi"}}
    report = _report(_risultato("a.js", "server-aperti"), _risultato("b.js", "server-aperti"))
    assert misura.segnalati(report, verita) == {"b.js": {"server-aperti"}}


def test_punteggio_e_conto_per_strumento():
    verita = {"a": {"pericolo": True, "tipo": "sql"}, "b": {"pericolo": True, "tipo": "sql"},
              "c": {"pericolo": False, "tipo": "sql"}, "d": {"pericolo": False, "tipo": "sql"}}
    trovati = {"a": {"flow", "bandit"}, "b": {"flow"}, "c": {"bandit"}}
    n = misura.conta(verita, trovati, verita)
    assert n == {"pericoli": 2, "trovati": 2, "sicuri": 2, "falsi": 1}
    assert misura.punteggio(n) == 50
    assert misura.punteggio({"pericoli": 2, "trovati": 2, "sicuri": 2, "falsi": 2}) == 0  # segnalare tutto non vale niente
    assert misura.per_strumento(verita, trovati) == {"bandit": {"trovati": 1, "da_solo": 0, "falsi": 1},
                                                     "flow": {"trovati": 2, "da_solo": 1, "falsi": 0}}


# ------------------------------------------------------------------ il confronto
def _misura_finta(tmp_path, monkeypatch, *risultati, strumenti=misura.INTERNI):
    (tmp_path / "casi").mkdir(exist_ok=True)
    (tmp_path / "verita.json").write_text(json.dumps({"a.py": {"pericolo": True, "tipo": "sql"},
                                                      "b.py": {"pericolo": False, "tipo": "sql"}}), encoding="utf-8")
    monkeypatch.setattr(misura, "QUI", tmp_path)
    monkeypatch.setattr(misura, "ATTESI", tmp_path / "attesi.json")
    r = tmp_path / "report.json"
    r.write_text(json.dumps(_report(*risultati, strumenti=strumenti)), encoding="utf-8")
    return ["--report", str(r)]


@pytest.mark.parametrize(("risultati", "codice", "dice"), [
    ([_risultato("a.py")], 0, "Nessun caso va peggio di prima."),
    ([], 1, "non lo trova piu': a.py"),
    ([_risultato("a.py"), _risultato("b.py")], 1, "nuovo falso allarme: b.py"),
])
def test_il_confronto_fallisce_solo_se_un_caso_peggiora(tmp_path, monkeypatch, capsys, risultati, codice, dice):
    assert misura.main([*_misura_finta(tmp_path, monkeypatch, _risultato("a.py")), "--scrivi"]) == 0
    assert misura.leggi(tmp_path / "attesi.json")["interni"]["versione"] == "9.9.9"
    capsys.readouterr()
    assert misura.main([*_misura_finta(tmp_path, monkeypatch, *risultati), "--confronta"]) == codice
    assert dice in capsys.readouterr().out


def test_senza_uno_strumento_non_si_confronta_e_non_si_scrive(tmp_path, monkeypatch, capsys):
    argomenti = _misura_finta(tmp_path, monkeypatch, _risultato("a.py"), strumenti=misura.INTERNI[1:])
    assert misura.main([*argomenti, "--confronta"]) == 2
    assert misura.main([*argomenti, "--scrivi"]) == 2
    assert not (tmp_path / "attesi.json").exists()
    assert f"Mancano strumenti ({misura.INTERNI[0]})" in capsys.readouterr().out


def test_coi_controlli_interni_non_contano_gli_strumenti_di_chi_misura(tmp_path, monkeypatch):
    monkeypatch.setenv("TCV_FAIL_ON", "low")
    monkeypatch.setenv("TCV_TOOLS_READONLY_DIR", str(tmp_path / "suoi"))
    env = misura.ambiente(tmp_path, misura.INTERNI)
    assert {k for k in env if k.startswith("TCV_")} == {"TCV_HOME", "TCV_TOOLS_DIR"}
    assert misura.ambiente(tmp_path, misura.MODI["opengrep"])["TCV_TOOLS_READONLY_DIR"] == str(tmp_path / "suoi")


# ------------------------------------------------------------------ i numeri scritti
def test_i_numeri_attesi_parlano_di_casi_che_esistono():
    assert set(ATTESI) == {"interni", "opengrep"}
    for modo in ATTESI.values():
        assert all(VERITA[c]["pericolo"] for c in modo["mancati"]) and not any(VERITA[c]["pericolo"] for c in modo["falsi"])


def test_sui_primi_quaranta_casi_almeno_22_pericoli_su_25_e_al_massimo_2_falsi_su_15():
    primi = [c for c in VERITA if c.startswith("primi/")]
    atteso = ATTESI["opengrep"]
    assert len(primi) == 40 and sum(VERITA[c]["pericolo"] for c in primi) == 25
    assert 25 - sum(c in atteso["mancati"] for c in primi) >= 22 and sum(c in atteso["falsi"] for c in primi) <= 2


@pytest.mark.parametrize(("nome", "lingua"), [("PRECISIONE.md", "it"), ("PRECISIONE.en.md", "en")])
def test_il_documento_dice_i_numeri_della_misura(nome, lingua):
    """Le tabelle si rifanno con `python tests/misura/misura.py --con opengrep --tabelle it` (o `en`)."""
    testo = (RADICE / nome).read_text(encoding="utf-8")
    for modo in ("opengrep", "interni"):
        assert misura.tabelle_md(VERITA, ATTESI[modo], lingua) in testo, (nome, modo)
