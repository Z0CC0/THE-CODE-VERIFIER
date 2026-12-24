"""Gruppo 13 D, punti 8 e 9: correzioni AI piu' affidabili (nuovi tentativi col motivo dello scarto, guardia sul
codice cancellato, import che il progetto non ha, collaudi confrontati uno per uno, riverifica JS/TS), triage
asimmetrico dei falsi positivi e modello locale facoltativo. Nessuna chiamata vera: client finti e un server HTTP
finto su 127.0.0.1."""

import json
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

from tcv import autoreview, comandi, correzioni_ai
from tcv.comandi import ErroreComando, carica, commit, esegui

USO = SimpleNamespace(input_tokens=1000, output_tokens=200, cache_creation_input_tokens=100,
                      cache_read_input_tokens=500)


def _finding(fp, rule, path, line, sev="high", cat="security", tool="bandit", trace=None, confidence=None,
             fiducia=None, baseline=None):
    return {"tool": tool, "rule_id": rule, "message": f"{rule} trovato", "severity": sev, "category": cat,
            "path": path, "line": line, "cwe": [], "confidence": confidence, "fiducia": fiducia, "status": "active",
            "notes": [], "also_reported_by": [], "original_severity": None, "package": None, "fixed_in": None,
            "aliases": [], "snippet": [[line, "codice"]] if line else [], "trace": trace or [], "fingerprint": fp,
            "baseline": baseline, "review": None}


def _progetto(cartella: Path, findings: list[dict], file: dict[str, str] | None = None) -> Path:
    for rel, testo in (file or {}).items():
        (cartella / rel).parent.mkdir(parents=True, exist_ok=True)
        (cartella / rel).write_text(testo, encoding="utf-8")
    (cartella / "tcv-report").mkdir(exist_ok=True)
    (cartella / "tcv-report" / "report.json").write_text(json.dumps({
        "schema": 1, "root": str(cartella), "started": "2026-12-24T10:00:00+00:00", "version": "0.9.5",
        "scores": {"security": 60, "quality": 90}, "tools": [{"name": "bandit", "state": "ok"}],
        "findings": findings}), encoding="utf-8")
    return cartella


def _messaggio(dati, stop="end_turn"):
    return SimpleNamespace(stop_reason=stop, content=[SimpleNamespace(type="text", text=json.dumps(dati))], usage=USO)


def _testo(contenuto) -> str:
    return contenuto if isinstance(contenuto, str) else "\n".join(b["text"] for b in contenuto)


def _ids(contenuto) -> list[str]:
    return [r.split("]")[0][1:] for r in _testo(contenuto).splitlines() if r.startswith("[R")]


class ClientFinto:
    """client.beta.messages.create dell'SDK: `risposta(kw, n)` riceve la richiesta e il suo numero (da 1)."""

    def __init__(self, risposta):
        self.richieste: list[dict] = []
        self.lock = threading.Lock()
        self.risposta = risposta
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=self.create))

    def create(self, **kw):
        with self.lock:
            self.richieste.append(kw)
            n = len(self.richieste)
        return self.risposta(kw, n)


class ClientVietato:
    def __getattr__(self, nome):
        raise AssertionError(f"chiamata all'API non attesa ({nome})")


# ------------------------------------------------------------------ correzioni: il progetto da correggere
CALC = "import ast\n\n\ndef calcola():\n    testo = input()\n    return eval(testo)\n"
TRACCIA = [["src/calc.py", 5, "entra: input dell'utente (input())"], ["src/calc.py", 6, "usati qui"]]
BUONA = ("    return eval(testo)", "    return ast.literal_eval(testo)")


@pytest.fixture
def da_fixare(tmp_path):
    progetto = tmp_path / "progetto"
    progetto.mkdir()
    return _progetto(progetto, [_finding("f" * 20, "external-to-code", "src/calc.py", 6, tool="flow",
                                         trace=TRACCIA)], {"src/calc.py": CALC})


def _correzione(vecchio, nuovo, corretto=True, motivo="eval esegue il testo"):
    ids = ["R1"]
    return {"risultati": [{"id": i, "corretto": corretto, "motivo": motivo} for i in ids],
            "modifiche": [{"vecchio": vecchio, "nuovo": nuovo}], "spiegazione": "literal_eval accetta solo valori"}


def _in_sequenza(*risposte):
    """Un client che da' le risposte una dopo l'altra (l'ultima si ripete)."""
    return ClientFinto(lambda kw, n: _messaggio(risposte[min(n, len(risposte)) - 1]))


# ------------------------------------------------------------------ 8a: nuovo tentativo col motivo
def test_scartata_poi_corretta_al_secondo_tentativo(da_fixare, monkeypatch):
    client = _in_sequenza(_correzione("    return eval(testo)", "    return eval(testo)  # noqa"),
                          _correzione(*BUONA))
    monkeypatch.setattr(comandi, "_CLIENT_AI", client)
    res = esegui(carica(da_fixare), "correzioni.proponi_ai", {})
    assert len(client.richieste) == 2, res["text"]
    prop = res["data"]["proposte"][0]
    assert prop["tentativi"] == 2 and "il problema non sparisce" in prop["scartate_prima"][0]
    assert "al tentativo 2" in res["text"]
    # la seconda richiesta e' la conversazione: il file, la risposta scartata, il motivo
    messaggi = client.richieste[1]["messages"]
    assert [m["role"] for m in messaggi] == ["user", "assistant", "user"]
    assert "src/calc.py" in _testo(messaggi[0]["content"]) and messaggi[0]["content"][0]["cache_control"]
    assert "# noqa" in messaggi[1]["content"]
    assert "scartata: il problema non sparisce" in messaggi[2]["content"]
    assert res["data"]["proposte"][0]["verifica"]["spariti"] == 1


def test_un_solo_tentativo_non_riprova(da_fixare, monkeypatch):
    client = _in_sequenza(_correzione("    return eval(testo)", "    return eval(testo)  # noqa"),
                          _correzione(*BUONA))
    monkeypatch.setattr(comandi, "_CLIENT_AI", client)
    res = esegui(carica(da_fixare), "correzioni.proponi_ai", {"tentativi": 1})
    assert len(client.richieste) == 1 and res["data"]["proposte"] == []
    assert res["data"]["scartate"][0]["motivo"].startswith("il problema non sparisce")
    with pytest.raises(ErroreComando, match="tentativi: given 0"):
        esegui(carica(da_fixare), "correzioni.proponi_ai", {"tentativi": 0})


def test_tentativi_finiti_dicono_tutti_i_motivi(da_fixare, monkeypatch):
    client = _in_sequenza(_correzione("    return eval(testo)", "    return eval(testo)  # noqa"))
    monkeypatch.setattr(comandi, "_CLIENT_AI", client)
    res = esegui(carica(da_fixare), "correzioni.proponi_ai", {})
    assert len(client.richieste) == correzioni_ai.TENTATIVI
    scartata = res["data"]["scartate"][0]
    assert len(scartata["tentativi"]) == 3 and "dopo 3 tentativi" in scartata["motivo"]


def test_scarti_che_non_si_riprovano(da_fixare, monkeypatch):
    # il modello dice che non si corregge: non si insiste
    client = _in_sequenza(_correzione("x", "y", corretto=False))
    monkeypatch.setattr(comandi, "_CLIENT_AI", client)
    res = esegui(carica(da_fixare), "correzioni.proponi_ai", {})
    assert len(client.richieste) == 1 and "Claude non lo corregge" in res["data"]["scartate"][0]["motivo"]
    # lo strumento che deve confermare non gira nella copia: un'altra correzione non cambierebbe niente
    from collections import Counter
    monkeypatch.setattr(correzioni_ai.Prova, "verifica", lambda self, rel, strumenti: (Counter(), {"flow": "missing"}))
    client = _in_sequenza(_correzione(*BUONA))
    monkeypatch.setattr(comandi, "_CLIENT_AI", client)
    res = esegui(carica(da_fixare), "correzioni.proponi_ai", {})
    assert len(client.richieste) == 1 and "non verificabile: flow" in res["data"]["scartate"][0]["motivo"]


def test_stima_con_il_costo_massimo_dei_tentativi(da_fixare, monkeypatch):
    monkeypatch.setattr(comandi, "_CLIENT_AI", ClientVietato())
    res = esegui(carica(da_fixare), "correzioni.proponi_ai", {"stima": True})
    s = res["data"]
    assert s["tentativi"] == 3 and s["costo_massimo_usd"] > s["costo_stimato_usd"] > 0
    assert "se ogni correzione va riprovata 2 volte" in res["text"]
    uno = esegui(carica(da_fixare), "correzioni.proponi_ai", {"stima": True, "tentativi": 1})["data"]
    assert uno["costo_massimo_usd"] == uno["costo_stimato_usd"]


# ------------------------------------------------------------------ 8b: guardia sul codice cancellato
FUNZIONI = "def a(x):\n    if x:\n        return 1\n    return 2\n\n\ndef b():\n    return a(1)\n"


def test_guardia_righe_funzioni_e_return():
    lungo = "".join(f"v{i} = {i}\n" for i in range(60))
    assert "toglie 50 righe" in correzioni_ai.guardia("a.py", lungo, "".join(f"v{i} = {i}\n" for i in range(10)))
    assert "piu' di quante ne aggiunge" in correzioni_ai.guardia("a.py", lungo,
                                                                  "".join(f"v{i} = {i}\n" for i in range(47)))
    assert "elimina b" in correzioni_ai.guardia("a.py", FUNZIONI, FUNZIONI.split("\n\n\ndef b")[0] + "\n")
    assert "toglie dei return da a" in correzioni_ai.guardia("a.py", FUNZIONI,
                                                             FUNZIONI.replace("        return 1\n", "        pass\n"))
    # una correzione piccola passa, anche con righe in piu'
    assert correzioni_ai.guardia("a.py", FUNZIONI, FUNZIONI.replace("return 1", "return int(1)")) is None
    assert correzioni_ai.guardia("a.py", FUNZIONI, FUNZIONI.replace("    if x:\n", "    x = bool(x)\n    if x:\n")) is None
    js = "function f(a) {\n  return a\n}\n// function finta() {}\nclass C {}\n"
    assert "elimina C" in correzioni_ai.guardia("a.js", js, js.replace("class C {}\n", ""))
    assert correzioni_ai.guardia("a.js", js, js.replace("// function finta() {}\n", "")) is None  # era un commento
    assert correzioni_ai.guardia("a.txt", "a\n" * 5, "b\n") is None  # altri file: solo i limiti sulle righe


def test_correzione_che_toglie_il_return_scartata(da_fixare, monkeypatch):
    monkeypatch.setattr(comandi, "_CLIENT_AI", _in_sequenza(_correzione("    return eval(testo)", "    pass")))
    res = esegui(carica(da_fixare), "correzioni.proponi_ai", {"tentativi": 1})
    assert res["data"]["proposte"] == []
    assert "cancella codice: toglie dei return da calcola" in res["data"]["scartate"][0]["motivo"]


# ------------------------------------------------------------------ 8c: import che il progetto non ha
def test_import_mancanti_python(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.32.3\nPyYAML>=6\n", encoding="utf-8")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "mio.py").write_text("X = 1\n", encoding="utf-8")
    prima = "import os\n"
    dopo = "import os\nimport json\nimport requests\nimport yaml\nimport mio\nfrom frobnicate import x\n"
    assert correzioni_ai.import_mancanti(tmp_path, "src/a.py", prima, dopo) == ["frobnicate"]
    assert correzioni_ai.import_mancanti(tmp_path, "src/a.py", prima, "import os, hmac\n") == []


def test_import_mancanti_javascript(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"lodash": "4"},
                                                       "devDependencies": {"@scope/pkg": "1"}}), encoding="utf-8")
    prima = "const fs = require('fs')\n"
    dopo = (prima + "import get from 'lodash/get'\nimport x from '@scope/pkg/sub'\nimport y from './locale'\n"
            "import { a } from 'node:path'\nconst crypto = require('crypto')\nconst p = require('left-pad')\n"
            "// require('nel-commento')\n")
    assert correzioni_ai.import_mancanti(tmp_path, "src/a.js", prima, dopo) == ["left-pad"]


def test_correzione_con_un_pacchetto_che_non_c_e_scartata(da_fixare, monkeypatch):
    monkeypatch.setattr(comandi, "_CLIENT_AI", _in_sequenza(_correzione(
        "    return eval(testo)", "    import simpleeval\n    return simpleeval.simple_eval(testo)")))
    res = esegui(carica(da_fixare), "correzioni.proponi_ai", {"tentativi": 1})
    assert "importa simpleeval, che il progetto non ha" in res["data"]["scartate"][0]["motivo"]


# ------------------------------------------------------------------ 8d: collaudi confrontati uno per uno
COLLAUDI = ("import pathlib\n"
            "t = pathlib.Path('src/calc.py').read_text()\n"
            "print('PASSED tests/test_calc.py::test_a' if 'rompe' not in t else 'FAILED tests/test_calc.py::test_a - no')\n"
            "print('FAILED tests/test_calc.py::test_vecchio - falliva gia')\n"
            "raise SystemExit(1)\n")


def test_collaudi_uno_per_uno(da_fixare, monkeypatch):
    monkeypatch.setattr(correzioni_ai.Prova, "_comando", lambda self: [sys.executable, "-c", COLLAUDI])
    monkeypatch.setattr(comandi, "_CLIENT_AI", _in_sequenza(_correzione(*BUONA)))
    res = esegui(carica(da_fixare), "correzioni.proponi_ai", {"collaudi": True})
    # il collaudo che falliva gia' non conta: prima l'esito complessivo cattivo li avrebbe spenti tutti
    assert "1 passati, 1 falliti gia' prima" in res["data"]["note"][0]
    assert res["data"]["proposte"][0]["verifica"]["collaudi"].startswith("nessun collaudo cambia esito")
    rompe = _correzione("    return eval(testo)", "    return ast.literal_eval(testo)  # rompe")
    monkeypatch.setattr(comandi, "_CLIENT_AI", _in_sequenza(rompe))
    res = esegui(carica(da_fixare), "correzioni.proponi_ai", {"collaudi": True, "tentativi": 1})
    assert res["data"]["proposte"] == []
    assert "1 collaudi che passavano ora falliscono: tests/test_calc.py::test_a" in res["data"]["scartate"][0]["motivo"]


def test_collaudi_senza_esiti_singoli_come_prima(da_fixare, monkeypatch):
    monkeypatch.setattr(correzioni_ai.Prova, "_comando", lambda self: [sys.executable, "-c", "print('ok')"])
    monkeypatch.setattr(comandi, "_CLIENT_AI", _in_sequenza(_correzione(*BUONA)))
    res = esegui(carica(da_fixare), "correzioni.proponi_ai", {"collaudi": True})
    assert res["data"]["proposte"][0]["verifica"]["collaudi"] == "passati prima e dopo"


# ------------------------------------------------------------------ 8e: riverifica JS/TS
def test_riverifica_js_e_ts_con_eslint_e_tsc():
    assert {"eslint", "tsc"} <= correzioni_ai.strumenti_per("src/a.ts", [], set())
    js = correzioni_ai.strumenti_per("src/a.js", [], set())
    assert "eslint" in js and "tsc" not in js and "bandit" not in js
    assert {"bandit", "ruff"} <= correzioni_ai.strumenti_per("a.py", [], set())


# ------------------------------------------------------------------ 8f: triage asimmetrico
def _risposta_verdetti(*voci):
    return _messaggio({"verdetti": [{"id": f"R{i}", "verdetto": v, "motivo": "perche' si'", "gravita": "invariata",
                                     "correzione": "", **({"falso_positivo": fp} if fp else {})}
                                    for i, (v, fp) in enumerate(voci, 1)]})


def test_falso_positivo_solo_se_certo():
    risultati = [{"id": c * 20, "severity": "high"} for c in "abcde"]
    out = autoreview.verdetti_dalla_risposta(_risposta_verdetti(
        ("false_positive", "certo"), ("false_positive", "probabile"), ("confirmed", "certo"),
        ("confirmed", "no"), ("false_positive", None)), risultati)
    assert [v["verdict"] for v in out] == ["false_positive", "uncertain", "uncertain", "confirmed", "false_positive"]
    assert out[1]["reason"].startswith("possibile falso positivo, ma non certo (probabile)")
    assert "contraddittoria" in out[2]["reason"]
    assert "falso_positivo" in autoreview.SCHEMA["properties"]["verdetti"]["items"]["required"]


def test_affidabilita_e_verdetti_passati_nella_richiesta(tmp_path):
    (tmp_path / "db.py").write_text("q = 1\n", encoding="utf-8")
    verdetti = [{"id": "x" * 20, "nome": "bandit/B608 altro.py:3", "verdict": "false_positive",
                 "reason": "colonne da un elenco fisso"},
                {"id": "y" * 20, "nome": "bandit/B608 terzo.py:9", "verdict": "confirmed", "reason": "input"},
                {"id": "z" * 20, "nome": "zzzzzzzz", "verdict": "confirmed", "reason": "senza nome"}]
    condivisi = {"k1": {"strumento": "bandit", "regola": "B608"}, "k2": {"strumento": "ruff", "regola": "S608"}}
    storia = autoreview.storia_regole(verdetti, condivisi)
    assert storia[("bandit", "B608")]["false_positive"] == 1 and storia[("bandit", "B608")]["condivisi"] == 1
    f = {**_finding("a" * 20, "B608", "db.py", 1, confidence="high", fiducia="bassa"), "id": "a" * 20}
    g = {**_finding("b" * 20, "B101", "db.py", 1), "id": "b" * 20}
    testo = autoreview.lotti(tmp_path, [f, g], storia)[0].testo()
    assert "affidabilita' della regola: fiducia di TCV bassa, confidenza dello strumento high" in testo
    assert ("verdetti passati sulla stessa regola: 1 false_positive, 1 confirmed in questo progetto; 1 falsi "
            "positivi in altri progetti (es. false_positive: colonne da un elenco fisso") in testo
    assert testo.count("verdetti passati") == 1  # B101 non ha storia


@pytest.fixture
def rev(tmp_path):
    findings = [_finding("a" * 20, "B608", "src/db.py", 2, baseline="new"),
                _finding("b" * 20, "B307", "src/web.py", 1, sev="medium", baseline="existing")]
    return _progetto(tmp_path, findings, {"src/db.py": "import sqlite3\nq = f'SELECT {c}'\n",
                                          "src/web.py": "eval(input())\n"})


def test_verdetti_automatici_con_il_triage_asimmetrico(rev, monkeypatch):
    (rev / ".tcv-reviews.json").write_text(json.dumps({"schema": 1, "reviews": [
        {"fingerprint": "c" * 20, "label": "bandit/B608 src/vecchio.py:4", "verdict": "false_positive",
         "reason": "elenco fisso", "severity": None, "fix": None, "reviewer": "persona", "date": "2026-12-01"}]}),
        encoding="utf-8")

    def risposta(kw, n):
        return _risposta_verdetti(*[("false_positive", "probabile")] * len(_ids(kw["messages"][0]["content"])))
    client = ClientFinto(risposta)
    monkeypatch.setattr(comandi, "_CLIENT_AI", client)
    ctx = carica(rev)
    res = esegui(ctx, "verdetti.automatici", {})
    commit(ctx)
    inviati = "\n".join(_testo(r["messages"][0]["content"]) for r in client.richieste)
    assert "verdetti passati sulla stessa regola: 1 false_positive in questo progetto" in inviati
    assert {v["verdict"] for v in res["data"]["verdetti"]} == {"uncertain"}
    assert res["data"]["verdetti"][0]["reviewer"] == "claude:claude-opus-5-6"


# ------------------------------------------------------------------ 9: modello locale
def _toml(cartella: Path, testo: str) -> None:
    (cartella / ".tcv.toml").write_text(testo, encoding="utf-8")


def test_fornitore_locale_dalle_impostazioni_e_dall_ambiente(tmp_path, monkeypatch):
    monkeypatch.delenv("TCV_AI_FORNITORE", raising=False)
    assert autoreview.fornitore_locale(tmp_path) is None
    _toml(tmp_path, '[ai]\nfornitore = "locale"\n')
    loc = autoreview.fornitore_locale(tmp_path)
    assert loc.indirizzo == "http://127.0.0.1:8091/v1" and loc.nome == "locale:Qwen3.5-9B"
    _toml(tmp_path, '[ai]\nfornitore = "anthropic"\n')
    monkeypatch.setenv("TCV_AI_FORNITORE", "locale")
    monkeypatch.setenv("TCV_AI_MODELLO", "altro")
    assert autoreview.fornitore_locale(tmp_path).nome == "locale:altro"
    monkeypatch.setenv("TCV_AI_FORNITORE", "openai")
    with pytest.raises(autoreview.ErroreRevisione, match="TCV_AI_FORNITORE"):
        autoreview.fornitore_locale(tmp_path)


def test_indirizzo_fuori_dal_pc_rifiutato(tmp_path, monkeypatch):
    monkeypatch.delenv("TCV_AI_FORNITORE", raising=False)
    _toml(tmp_path, '[ai]\nfornitore = "locale"\nindirizzo = "http://192.0.2.5:8091/v1"\n')
    with pytest.raises(autoreview.ErroreRevisione, match="non e' su questo PC"):
        autoreview.fornitore_locale(tmp_path)
    _toml(tmp_path, '[ai]\nfornitore = "locale"\nindirizzo = "http://192.0.2.5:8091/v1"\nsolo_locale = false\n')
    assert autoreview.fornitore_locale(tmp_path).indirizzo == "http://192.0.2.5:8091/v1"
    with pytest.raises(autoreview.ErroreRevisione, match="non e' su questo PC"):  # progetto non fidato: mai
        autoreview.fornitore_locale(tmp_path, untrusted=True)
    _toml(tmp_path, '[ai]\nfornitore = "locale"\nindirizzo = "file:///etc/passwd"\n')
    with pytest.raises(autoreview.ErroreRevisione, match="indirizzo non valido"):
        autoreview.fornitore_locale(tmp_path)
    _toml(tmp_path, '[ai]\nfornitore = "gpt"\n')
    with pytest.raises(autoreview.ErroreRevisione, match="impostazioni non lette"):
        autoreview.fornitore_locale(tmp_path)


class _Server:
    """Un server finto compatibile con OpenAI su 127.0.0.1: `risposta(corpo)` -> (stato, intestazioni, corpo)."""

    def __init__(self, risposta):
        self.richieste: list[dict] = []
        server = self

        class Gestore(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                lunghezza = int(self.headers.get("Content-Length") or 0)
                corpo = json.loads(self.rfile.read(lunghezza) or b"{}")
                server.richieste.append({"percorso": self.path, "corpo": corpo})
                stato, intestazioni, dati = risposta(corpo)
                self.send_response(stato)
                for k, v in intestazioni.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(dati)))
                self.end_headers()
                self.wfile.write(dati)

            def log_message(self, *a):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Gestore)
        self.indirizzo = f"http://127.0.0.1:{self.httpd.server_address[1]}/v1"
        self.filo = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.filo.start()

    def chiudi(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def _openai(testo: str, fine: str = "stop") -> tuple[int, dict, bytes]:
    return 200, {"Content-Type": "application/json"}, json.dumps({
        "choices": [{"message": {"role": "assistant", "content": testo}, "finish_reason": fine}],
        "usage": {"prompt_tokens": 120, "completion_tokens": 30}}).encode()


@pytest.fixture
def server():
    creati = []

    def nuovo(risposta):
        s = _Server(risposta)
        creati.append(s)
        return s
    yield nuovo
    for s in creati:
        s.chiudi()


SCHEMA_PICCOLO = {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"],
                  "additionalProperties": False}


def _chiedi_locale(indirizzo: str):
    client = autoreview.ClientLocale(indirizzo, "Qwen3.5-9B", timeout=10)
    return client.beta.messages.create(
        model="locale:Qwen3.5-9B", max_tokens=99999, betas=["x"], fallbacks="default",
        system=[{"type": "text", "text": "sei un revisore", "cache_control": {"type": "ephemeral"}}],
        output_config={"effort": "high", "format": {"type": "json_schema", "schema": SCHEMA_PICCOLO}},
        messages=[{"role": "user", "content": [{"type": "text", "text": "ciao"}]}])


def test_client_locale_parla_openai(server):
    s = server(lambda corpo: _openai('{"ok": true}'))
    r = _chiedi_locale(s.indirizzo)
    assert r.stop_reason == "end_turn" and json.loads(autoreview.testo_risposta(r)) == {"ok": True}
    assert r.usage.input_tokens == 120 and r.usage.output_tokens == 30
    corpo = s.richieste[0]["corpo"]
    assert s.richieste[0]["percorso"] == "/v1/chat/completions"
    assert corpo["model"] == "Qwen3.5-9B" and corpo["max_tokens"] == 16000 and corpo["stream"] is False
    assert corpo["messages"][0]["role"] == "system" and '"required": ["ok"]' in corpo["messages"][0]["content"]
    assert corpo["messages"][1] == {"role": "user", "content": "ciao"}
    assert corpo["response_format"]["json_schema"]["schema"] == SCHEMA_PICCOLO


@pytest.mark.parametrize("testo,fine,stop", [
    ('<think>ci penso</think>\n```json\n{"ok": false}\n```', "stop", "end_turn"),
    ('{"ok": "si"}', "stop", "schema_enforcement_failed"),
    ('{"ok": true, "altro": 1}', "stop", "schema_enforcement_failed"),
    ("non e' JSON", "stop", "schema_enforcement_failed"),
    ('{"ok": tr', "length", "max_tokens"),
])
def test_client_locale_risposte_da_ripulire_o_scartare(server, testo, fine, stop):
    s = server(lambda corpo: _openai(testo, fine))
    r = _chiedi_locale(s.indirizzo)
    assert r.stop_reason == stop
    if stop == "end_turn":
        assert json.loads(autoreview.testo_risposta(r)) == {"ok": False}
    else:
        with pytest.raises(RuntimeError):
            autoreview.testo_risposta(r)


def test_client_locale_errori_spento_e_redirect(server):
    s = server(lambda corpo: (500, {}, b"modello non caricato"))
    with pytest.raises(autoreview.ErroreLocale, match="errore 500: modello non caricato"):
        _chiedi_locale(s.indirizzo)
    altrove = server(lambda corpo: _openai('{"ok": true}'))
    s = server(lambda corpo: (307, {"Location": altrove.indirizzo + "/chat/completions"}, b""))
    with pytest.raises(autoreview.ErroreLocale, match="307"):
        _chiedi_locale(s.indirizzo)
    assert altrove.richieste == []  # il codice non va dove dice il redirect
    with socket.socket() as sock:  # una porta libera, dove non ascolta nessuno
        sock.bind(("127.0.0.1", 0))
        porta = sock.getsockname()[1]
    with pytest.raises(autoreview.LocaleSpento, match="non risponde"):
        _chiedi_locale(f"http://127.0.0.1:{porta}/v1")


def _verdetti_per(corpo):
    testo = corpo["messages"][-1]["content"]
    ids = [r.split("]")[0][1:] for r in testo.splitlines() if r.startswith("[R")]
    return _openai(json.dumps({"verdetti": [
        {"id": i, "verdetto": "confirmed", "motivo": "dato esterno", "gravita": "invariata", "correzione": "",
         "falso_positivo": "no"} for i in ids]}))


def test_verdetti_col_modello_locale(rev, server, monkeypatch):
    monkeypatch.delenv("TCV_AI_FORNITORE", raising=False)
    monkeypatch.setattr(comandi, "_CLIENT_AI", None)
    s = server(_verdetti_per)
    _toml(rev, f'[ai]\nfornitore = "locale"\nindirizzo = "{s.indirizzo}"\nmodello = "qwen-prova"\n')
    stima = esegui(carica(rev), "verdetti.automatici", {"stima": True})
    assert stima["data"]["costo_stimato_usd"] == 0 and "locale:qwen-prova" in stima["text"] and not s.richieste
    ctx = carica(rev)
    res = esegui(ctx, "verdetti.triage", {})  # di default con la Batch API, che il modello locale non ha
    commit(ctx)
    assert "niente Batch API" in res["text"] and "costo=$0.00" in res["text"]
    assert {v["reviewer"] for v in res["data"]["verdetti"]} == {"locale:qwen-prova"}
    assert len(s.richieste) == 1 and s.richieste[0]["corpo"]["model"] == "qwen-prova"
    assert not (rev / "tcv-report" / autoreview.STATO_BATCH).exists()
    assert json.loads((rev / ".tcv-reviews.json").read_text(encoding="utf-8"))["reviews"][0]["reviewer"] == \
        "locale:qwen-prova"


def test_modello_locale_spento_ferma_tutto(rev, monkeypatch):
    monkeypatch.delenv("TCV_AI_FORNITORE", raising=False)
    monkeypatch.setattr(comandi, "_CLIENT_AI", None)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        porta = sock.getsockname()[1]
    _toml(rev, f'[ai]\nfornitore = "locale"\nindirizzo = "http://127.0.0.1:{porta}/v1"\n')
    with pytest.raises(ErroreComando, match="non risponde su"):
        esegui(carica(rev), "verdetti.automatici", {})
    _toml(rev, '[ai]\nfornitore = "locale"\nindirizzo = "http://192.0.2.10:8091/v1"\n')
    with pytest.raises(ErroreComando, match="non e' su questo PC"):
        esegui(carica(rev), "verdetti.automatici", {})
    # permesso dal progetto, ma l'ultima scansione l'ha trattato come non fidato (scansioni.verifica non_fidato=true
    # claude=true, tcv verifica --untrusted --claude): il codice non va a un server scelto da lui
    _toml(rev, '[ai]\nfornitore = "locale"\nindirizzo = "http://192.0.2.10:8091/v1"\nsolo_locale = false\n')
    report = json.loads((rev / "tcv-report" / "report.json").read_text(encoding="utf-8"))
    report["project"] = {"untrusted": True}
    (rev / "tcv-report" / "report.json").write_text(json.dumps(report), encoding="utf-8")
    with pytest.raises(ErroreComando, match="non e' su questo PC"):
        esegui(carica(rev), "verdetti.automatici", {})


def test_correzioni_col_modello_locale(da_fixare, server, monkeypatch):
    monkeypatch.delenv("TCV_AI_FORNITORE", raising=False)
    monkeypatch.setattr(comandi, "_CLIENT_AI", None)
    s = server(lambda corpo: _openai(json.dumps(_correzione(*BUONA))))
    _toml(da_fixare, f'[ai]\nfornitore = "locale"\nindirizzo = "{s.indirizzo}"\n')
    res = esegui(carica(da_fixare), "correzioni.proponi_ai", {})
    prop = res["data"]["proposte"][0]
    assert prop["modello"] == "locale:Qwen3.5-9B" and "+    return ast.literal_eval(testo)" in prop["diff"]
    assert res["data"]["costo_usd"] == 0
    s2 = server(lambda corpo: _openai(json.dumps(_correzione("x", "y", corretto=False, motivo="serve altro file"))))
    _toml(da_fixare, f'[ai]\nfornitore = "locale"\nindirizzo = "{s2.indirizzo}"\n')
    res = esegui(carica(da_fixare), "correzioni.proponi_ai", {})
    assert "il modello locale non lo corregge: serve altro file" in res["data"]["scartate"][0]["motivo"]


def test_domande_rifiutate_col_modello_locale(rev, monkeypatch):
    monkeypatch.delenv("TCV_AI_FORNITORE", raising=False)
    monkeypatch.setattr(comandi, "_CLIENT_AI", ClientVietato())
    _toml(rev, '[ai]\nfornitore = "locale"\n')
    assert "niente inviato" in esegui(carica(rev), "risultati.chiedi", {"domanda": "?", "stima": True})["text"]
    with pytest.raises(ErroreComando, match="manderebbero i dati ad Anthropic"):
        esegui(carica(rev), "risultati.chiedi", {"domanda": "quali file?"})
