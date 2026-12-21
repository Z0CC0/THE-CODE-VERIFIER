"""Revisione automatica con Claude, con un client finto (nessuna chiamata vera)."""

import json
import threading
from types import SimpleNamespace

import pytest

from tcv import autoreview, comandi
from tcv.comandi import ErroreComando, carica, commit, esegui

SEGRETO = "ghp_" + "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xY3zA5"  # tcv: ignore[B105] valore finto


def _finding(fp, rule, path, line, sev="high", cat="security", status="active"):
    return {"tool": "bandit", "rule_id": rule, "message": f"{rule} trovato", "severity": sev, "category": cat,
            "path": path, "line": line, "cwe": ["CWE-89"], "confidence": None, "status": status, "notes": [],
            "also_reported_by": [], "original_severity": None, "package": None, "fixed_in": None, "aliases": [],
            "snippet": [], "trace": [["src/db.py", 1, "input()"]], "fingerprint": fp, "baseline": None,
            "review": None}


@pytest.fixture
def progetto(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "db.py").write_text(
        f"import sqlite3\nTOKEN = '{SEGRETO}'\nq = f'SELECT {{c}} FROM t'\n", encoding="utf-8")
    (tmp_path / "src" / "web.py").write_text("eval(input())\n", encoding="utf-8")
    findings = [_finding("a" * 20, "B608", "src/db.py", 3), _finding("b" * 20, "B307", "src/web.py", 1),
                _finding("c" * 20, "B101", "src/db.py", 1, sev="info"),
                _finding("d" * 20, "github-pat", "src/db.py", 2, cat="secret"),
                _finding("e" * 20, "B608", "src/db.py", 3, status="suppressed")]
    (tmp_path / "tcv-report").mkdir()
    (tmp_path / "tcv-report" / "report.json").write_text(json.dumps({
        "schema": 1, "root": str(tmp_path), "scores": {"security": 50, "quality": 100}, "tools": [],
        "findings": findings}), encoding="utf-8")
    return tmp_path


class ClientFinto:
    """Imita client.beta.messages.create dell'SDK: registra le richieste e risponde con verdetti."""

    def __init__(self, risposta=None, stop="end_turn"):
        self.richieste = []
        self.risposta = risposta
        self.stop = stop
        self.lock = threading.Lock()
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=self.create))

    def create(self, **kw):
        with self.lock:
            self.richieste.append(kw)
        testo = kw["messages"][0]["content"]
        ids = [r.split("]")[0][1:] for r in testo.splitlines() if r.startswith("[R")]
        dati = self.risposta(ids, testo) if self.risposta else {"verdetti": [
            {"id": i, "verdetto": "false_positive", "motivo": "il valore e' una costante", "gravita": "invariata",
             "correzione": ""} for i in ids]}
        uso = SimpleNamespace(input_tokens=1000, output_tokens=200, cache_creation_input_tokens=0,
                              cache_read_input_tokens=500)
        return SimpleNamespace(stop_reason=self.stop, content=[SimpleNamespace(type="text", text=json.dumps(dati))],
                               usage=uso)


@pytest.fixture
def finto(monkeypatch):
    client = ClientFinto()
    monkeypatch.setattr(comandi, "_CLIENT_AI", client)
    return client


def test_manda_solo_cio_che_serve(progetto, finto):
    ctx = carica(progetto)
    res = esegui(ctx, "verdetti.automatici", {"gravita": "low"})
    assert res["testo"].startswith("giudicati 2 risultati false_positive=2 confirmed=0 uncertain=0 richieste=2")
    assert "costo=$0.02" in res["testo"]  # 2 x (1000 x 4 + 200 x 20 + 500 x 0.2) / 1e6
    inviati = "\n".join(r["messages"][0]["content"] for r in finto.richieste)
    assert SEGRETO not in inviati and "[riga oscurata: contiene un segreto]" in inviati
    assert "github-pat" not in inviati and "B101" not in inviati  # segreti e gravita' info esclusi
    assert "percorso dei dati: src/db.py:1 input()" in inviati
    r = finto.richieste[0]
    assert r["model"] == "claude-opus-5-5" and r["fallbacks"] == "default"
    assert r["betas"] == ["server-side-fallback-2026-07-01"]
    assert r["output_config"]["format"]["schema"] == autoreview.SCHEMA and r["output_config"]["effort"] == "high"
    assert r["system"][0]["cache_control"] == {"type": "ephemeral"}
    commit(ctx)
    salvati = carica(progetto).stato["verdetti"]
    assert {v["id"] for v in salvati} == {"a" * 20, "b" * 20}
    assert all(v["reviewer"] == "claude:claude-opus-5-5" and v["verdict"] == "false_positive" for v in salvati)
    # alla seconda volta sono gia' giudicati: non si rimanda niente
    finto.richieste.clear()
    assert esegui(carica(progetto), "verdetti.automatici", {})["testo"].startswith("giudicati 0 risultati")
    assert finto.richieste == []


def test_stima_non_invia(progetto, finto):
    res = esegui(carica(progetto), "verdetti.automatici", {"stima": True, "modello": "claude-sonnet-5-5"})
    assert res["testo"].startswith("stimato invio di 2 risultati in 2 richieste a claude-sonnet-5-5")
    assert res["testo"].endswith("niente inviato") and finto.richieste == []
    assert res["dati"]["file"] == 2


def test_verdetti_validati(progetto, monkeypatch):
    def risposta(ids, testo):
        return {"verdetti": [
            {"id": ids[0], "verdetto": "confirmed", "motivo": "query costruita con dati esterni",
             "gravita": "critical", "correzione": "usare i parametri ?"},
            {"id": "R99", "verdetto": "confirmed", "motivo": "id inventato", "gravita": "invariata", "correzione": ""},
        ]}
    monkeypatch.setattr(comandi, "_CLIENT_AI", ClientFinto(risposta))
    res = esegui(carica(progetto), "verdetti.automatici", {"strumento": "bandit", "percorso": "src/db"})
    assert res["testo"].startswith("giudicati 1 risultati false_positive=0 confirmed=1")
    v = res["dati"]["verdetti"][0]
    assert v["severity"] == "critical" and v["fix"] == "usare i parametri ?"


def test_rifiuto_e_errori(progetto, monkeypatch):
    monkeypatch.setattr(comandi, "_CLIENT_AI", ClientFinto(stop="refusal"))
    res = esegui(carica(progetto), "verdetti.automatici", {})
    assert "errori=2" in res["testo"] and "rifiutato" in res["dati"]["errori"][0]


def test_senza_pacchetto_o_credenziali(progetto, monkeypatch):
    import builtins
    vero = builtins.__import__

    def finto_import(nome, *a, **k):
        if nome == "anthropic":
            raise ImportError(nome)
        return vero(nome, *a, **k)

    monkeypatch.setattr(builtins, "__import__", finto_import)
    with pytest.raises(ErroreComando, match='pip install "the-code-verifier\\[ai\\]"'):
        esegui(carica(progetto), "verdetti.automatici", {})


def test_parametri(progetto, finto):
    with pytest.raises(ErroreComando, match="paralleli: dato 99, va bene: da 1 a 16"):
        esegui(carica(progetto), "verdetti.automatici", {"paralleli": 99})


def test_file_lungo_manda_finestre(tmp_path):
    (tmp_path / "big.py").write_text("\n".join(f"x{i} = {i}" for i in range(1, 3001)), encoding="utf-8")
    codice, nota = autoreview.codice_del_file(tmp_path, "big.py", [1500])
    righe = codice.splitlines()
    assert "il file ha 3000 righe" in nota and righe[0].strip().startswith("1460")
    assert any(r.strip() == "..." for r in righe) is False and len(righe) == 81
    assert autoreview.codice_del_file(tmp_path, "../fuori.py", [1]) == ("", "")
