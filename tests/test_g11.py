"""Gruppo 11: la parte AI (revisione economica, Batch API, triage, domande, correzioni provate), i percorsi dei
dati spiegati a parole e gli strumenti esterni dichiarati. Nessuna chiamata vera: client finti."""

import json
import shutil
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from tcv import autoreview, chiedi, comandi, correzioni_ai, percorsi, plugin
from tcv.comandi import ErroreComando, carica, commit, esegui

RADICE = Path(__file__).resolve().parents[1]
USO = SimpleNamespace(input_tokens=1000, output_tokens=200, cache_creation_input_tokens=100,
                      cache_read_input_tokens=500)


def _finding(fp, rule, path, line, sev="high", cat="security", tool="bandit", baseline=None, trace=None,
             status="active"):
    return {"tool": tool, "rule_id": rule, "message": f"{rule} trovato", "severity": sev, "category": cat,
            "path": path, "line": line, "cwe": [], "confidence": None, "status": status, "notes": [],
            "also_reported_by": [], "original_severity": None, "package": None, "fixed_in": None, "aliases": [],
            "snippet": [[line, "codice"]] if line else [], "trace": trace or [], "fingerprint": fp,
            "baseline": baseline, "review": None}


def _progetto(cartella: Path, findings: list[dict], file: dict[str, str] | None = None) -> Path:
    for rel, testo in (file or {}).items():
        (cartella / rel).parent.mkdir(parents=True, exist_ok=True)
        (cartella / rel).write_text(testo, encoding="utf-8")
    (cartella / "tcv-report").mkdir(exist_ok=True)
    (cartella / "tcv-report" / "report.json").write_text(json.dumps({
        "schema": 1, "root": str(cartella), "started": "2026-12-24T10:00:00+00:00", "version": "0.8.4",
        "scores": {"security": 60, "quality": 90},
        "tools": [{"name": "bandit", "state": "ok"}, {"name": "eslint", "state": "missing"}],
        "findings": findings}), encoding="utf-8")
    return cartella


def _messaggio(dati, stop="end_turn", uso=USO):
    return SimpleNamespace(stop_reason=stop, content=[SimpleNamespace(type="text", text=json.dumps(dati))], usage=uso)


def _ids(contenuto) -> list[str]:
    testo = contenuto if isinstance(contenuto, str) else "\n".join(b["text"] for b in contenuto)
    return [r.split("]")[0][1:] for r in testo.splitlines() if r.startswith("[R")]


def _verdetti(ids, verdetto="confirmed"):
    return {"verdetti": [{"id": i, "verdetto": verdetto, "motivo": "dato esterno senza controlli",
                          "gravita": "invariata", "correzione": ""} for i in ids]}


class ClientFinto:
    """client.beta.messages.create e client.messages.batches.* dell'SDK, senza rete."""

    def __init__(self, risposta=None):
        self.richieste: list[dict] = []
        self.lotti: list[list[dict]] = []
        self.stato_lotto = "in_progress"
        self.risposta = risposta
        self.lock = threading.Lock()
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=self.create))
        self.messages = SimpleNamespace(batches=SimpleNamespace(create=self.b_create, retrieve=self.b_retrieve,
                                                                results=self.b_results))

    def create(self, **kw):
        with self.lock:
            self.richieste.append(kw)
        if self.risposta:
            return self.risposta(kw)
        return _messaggio(_verdetti(_ids(kw["messages"][0]["content"])))

    def b_create(self, requests):
        self.lotti.append(requests)
        return SimpleNamespace(id=f"msgbatch_{len(self.lotti)}")

    def b_retrieve(self, id_):
        n = len(self.lotti[-1])
        fatte = n if self.stato_lotto == "ended" else 0
        return SimpleNamespace(processing_status=self.stato_lotto, request_counts=SimpleNamespace(
            processing=n - fatte, succeeded=fatte, errored=0, canceled=0, expired=0))

    def b_results(self, id_):
        for r in self.lotti[-1]:
            yield SimpleNamespace(custom_id=r["custom_id"], result=SimpleNamespace(
                type="succeeded", message=_messaggio(_verdetti(_ids(r["params"]["messages"][0]["content"])))))


class ClientVietato:
    """Un client che non deve essere usato: --dry-run e stima non chiamano l'API."""

    def __getattr__(self, nome):
        raise AssertionError(f"chiamata all'API non attesa ({nome})")


@pytest.fixture
def finto(monkeypatch):
    client = ClientFinto()
    monkeypatch.setattr(comandi, "_CLIENT_AI", client)
    return client


@pytest.fixture
def rev(tmp_path):
    findings = [_finding("a" * 20, "B608", "src/db.py", 2, baseline="new"),
                _finding("b" * 20, "B307", "src/web.py", 1, sev="medium", baseline="existing"),
                _finding("c" * 20, "B101", "src/db.py", 1, sev="low", baseline="new")]
    return _progetto(tmp_path, findings, {"src/db.py": "import sqlite3\nq = f'SELECT {c}'\n",
                                          "src/web.py": "eval(input())\n"})


# ------------------------------------------------------------------ 96: percorsi spiegati a parole
def test_percorso_di_flow_a_parole():
    trace = [["src/app.py", 10, "entra: richiesta web (request.args)"], ["src/app.py", 12, "passa a carica()"],
             ["src/db.py", 30, "restituito da leggi()"], ["src/db.py", 41, "usati qui"]]
    assert percorsi.spiega(trace, "external-to-sql") == (
        "L'input arriva da una richiesta web (request.args) in src/app.py alla riga 10, passa a carica() alla "
        "riga 12, torna indietro da leggi() in src/db.py alla riga 30 e finisce nel testo di una query SQL alla "
        "riga 41.")


def test_percorso_di_codice_e_lungo():
    semgrep = [["a.py", 3, 'request.GET.get("q")'], ["a.py", 5, "q2 = q"], ["b.py", 9, "cursor.execute(q2)"]]
    assert percorsi.spiega(semgrep, "python.django.sqli") == (
        "L'input arriva da `request.GET.get(\"q\")` in a.py alla riga 3, passa da `q2 = q` alla riga 5 e finisce "
        "in `cursor.execute(q2)` in b.py alla riga 9.")
    lungo = [["a.py", 1, "entra: argomenti della riga di comando (sys.argv)"]] + \
        [["a.py", i, f"passa a f{i}()"] for i in range(2, 9)] + [["a.py", 9, "usati qui"]]
    testo = percorsi.spiega(lungo, "external-to-path") or ""
    assert "fa altri 4 passaggi" in testo and testo.endswith("finisce nel percorso di un file alla riga 9.")
    assert percorsi.spiega([], "x") is None and percorsi.spiega([["a.py", 1, "solo"]]) is None
    assert percorsi.spiega_risultato({"trace": lungo, "rule_id": "external-to-path"}) == testo
    assert percorsi.spiega_risultato({"trace": None}) is None
    # un percorso unito a un risultato di bandit: la destinazione viene dal CWE
    pickle = [["cfg.py", 20, "entra: variabile d'ambiente (os.environ)"], ["r.py", 841, "usati qui"]]
    assert percorsi.spiega_risultato({"trace": pickle, "rule_id": "B301", "cwe": ["CWE-502"]}) == (
        "L'input arriva da una variabile d'ambiente (os.environ) in cfg.py alla riga 20 e finisce in una lettura di "
        "dati che puo' eseguire codice (deserializzazione) in r.py alla riga 841.")


# ------------------------------------------------------------------ 92: revisione piu' economica
def test_default_solo_medium_e_sopra_e_stima_con_batch(rev, monkeypatch):
    monkeypatch.setattr(comandi, "_CLIENT_AI", ClientVietato())
    res = esegui(carica(rev), "verdetti.automatici", {"stima": True})
    s = res["data"]
    assert s["risultati"] == 2  # B101 e' low: di default non si manda
    assert s["costo_batch_usd"] == pytest.approx(s["costo_subito_usd"] / 2, abs=1e-4)
    assert "Batch API" in res["text"] and res["text"].endswith("niente inviato")
    assert s["modello"] == "claude-opus-5-6"


def test_dry_run_non_chiama_l_api(rev, monkeypatch):
    monkeypatch.setattr(comandi, "_CLIENT_AI", ClientVietato())
    ctx = carica(rev)
    ctx.prova = True
    for cid, p in (("verdetti.automatici", {}), ("verdetti.triage", {}), ("risultati.chiedi", {"domanda": "come va?"}),
                   ("correzioni.proponi_ai", {"risultati": "aaaa"})):
        assert "(--dry-run)" in esegui(ctx, cid, p)["text"], cid


def test_dry_run_dalla_riga_di_comando(rev, monkeypatch, capsys):
    from tcv.cli import main
    monkeypatch.setattr(comandi, "_CLIENT_AI", ClientVietato())
    assert main(["exec", "verdetti.automatici", "--data", str(rev), "--dry-run"]) == 0
    assert "niente inviato (--dry-run)" in capsys.readouterr().out


def test_prezzi_cache_e_batch():
    esito = autoreview.Esito(token_in=1_000_000, token_out=100_000, token_cache=1_000_000, token_scritti=1_000_000)
    assert esito.costo("claude-opus-5-6") == pytest.approx(4 + 2 + 0.2 + 5)
    esito.batch = True
    assert esito.costo("claude-opus-5-6") == pytest.approx((4 + 2 + 0.2 + 5) / 2)
    assert autoreview.Esito().costo("modello-sconosciuto") is None
    assert autoreview.dollari(0.004) == "$0.0040" and autoreview.dollari(1.5) == "$1.50"


def test_file_diviso_in_piu_lotti_usa_la_cache(tmp_path):
    (tmp_path / "a.py").write_text("\n".join(f"x{i} = {i}" for i in range(60)), encoding="utf-8")
    scelti = [{**_finding(f"{i:020d}", "B1", "a.py", i + 1), "id": f"{i:020d}"} for i in range(30)]
    lotti = autoreview.lotti(tmp_path, scelti)
    assert [len(lt.risultati) for lt in lotti] == [25, 5] and all(lt.condiviso for lt in lotti)
    primo, secondo = lotti[0].contenuto(), lotti[1].contenuto()
    assert primo[0]["cache_control"] == {"type": "ephemeral"} and primo[0]["text"] == secondo[0]["text"]
    assert "[R1]" in primo[1]["text"] and "cache_control" not in primo[1]
    ordine = []

    def risposta(kw):
        ordine.append(_ids(kw["messages"][0]["content"])[-1])
        return _messaggio(_verdetti(_ids(kw["messages"][0]["content"])))
    esito = autoreview.esegui(lotti, client=ClientFinto(risposta), paralleli=4)
    assert len(esito.verdetti) == 30 and ordine == ["R25", "R5"]  # lo stesso file, uno dopo l'altro
    assert esito.token_scritti == 200 and esito.token_in == 2000


def test_batch_invia_poi_ritira(rev, finto):
    ctx = carica(rev)
    res = esegui(ctx, "verdetti.automatici", {"batch": True})
    assert "Batch API" in res["text"] and "msgbatch_1" in res["text"] and finto.richieste == []
    params = finto.lotti[0][0]["params"]
    assert "fallbacks" not in params and params["model"] == "claude-opus-5-6"
    assert params["system"][0]["cache_control"] == {"type": "ephemeral"}
    commit(ctx)
    stato = json.loads((rev / "tcv-report" / autoreview.STATO_BATCH).read_text(encoding="utf-8"))
    assert stato["id"] == "msgbatch_1" and len(stato["lotti"]) == 2
    # ancora in corso: non se ne manda un altro
    res = esegui(carica(rev), "verdetti.automatici", {"batch": True})
    assert "ancora in corso" in res["text"] and len(finto.lotti) == 1
    # finito: si ritira, a meta' prezzo, e lo stato sparisce
    finto.stato_lotto = "ended"
    ctx = carica(rev)
    res = esegui(ctx, "verdetti.automatici", {"batch": True})
    assert "ritirati dal lotto msgbatch_1 2 risultati" in res["text"] and len(finto.lotti) == 1
    pieno = autoreview.Esito(token_in=2000, token_out=400, token_cache=1000, token_scritti=200).costo("claude-opus-5-6")
    assert pieno is not None and res["data"]["costo_usd"] == pytest.approx(round(pieno / 2, 4))
    commit(ctx)
    assert not (rev / "tcv-report" / autoreview.STATO_BATCH).exists()
    assert {v["id"] for v in carica(rev).stato["verdetti"]} == {"a" * 20, "b" * 20}
    assert all(v["reviewer"] == "claude:claude-opus-5-6" for v in carica(rev).stato["verdetti"])


def test_batch_con_attesa(rev, finto, monkeypatch):
    monkeypatch.setattr(autoreview, "ATTESA_TRA_CONTROLLI", 0)
    finto.stato_lotto = "ended"
    ctx = carica(rev)
    res = esegui(ctx, "verdetti.automatici", {"batch": True, "attendi": 1})
    assert res["text"].startswith("giudicati con la Batch API 2 risultati") and res["data"]["batch"]["stato"] == "ritirato"
    commit(ctx)
    assert not (rev / "tcv-report" / autoreview.STATO_BATCH).exists()


# ------------------------------------------------------------------ 95: triage dei risultati nuovi
def test_triage_solo_i_nuovi(rev, finto):
    finto.stato_lotto = "ended"
    res = esegui(carica(rev), "verdetti.triage", {"batch": False, "gravita": "low"})
    inviati = "\n".join(_ids_e_testo(r) for r in finto.richieste)
    assert "B608" in inviati and "B101" in inviati and "B307" not in inviati  # B307 c'era gia'
    assert res["text"].startswith("giudicati 2 risultati")


def _ids_e_testo(kw):
    c = kw["messages"][0]["content"]
    return c if isinstance(c, str) else "\n".join(b["text"] for b in c)


def test_triage_di_default_con_batch_e_funzione_python(rev, finto):
    res = autoreview.triage(rev)
    assert "Batch API" in res["text"] and len(finto.lotti) == 1 and len(finto.lotti[0]) == 1  # solo B608 (medium+)
    assert (rev / "tcv-report" / autoreview.STATO_BATCH).is_file()  # salvato: la funzione fa anche il commit
    finto.stato_lotto = "ended"
    res = autoreview.triage(rev)
    assert "ritirati dal lotto msgbatch_1 1 risultati" in res["text"]
    assert not (rev / "tcv-report" / autoreview.STATO_BATCH).exists()


def test_triage_senza_confronto_conta_tutti(tmp_path, finto):
    p = _progetto(tmp_path, [_finding("a" * 20, "B608", "x.py", 1)], {"x.py": "x = 1\n"})
    res = esegui(carica(p), "verdetti.triage", {"batch": False})
    assert "contano tutti come nuovi" in res["text"] and res["text"].startswith("giudicati 1 risultati")


# ------------------------------------------------------------------ 94: tcv chiedi
def _blocco_strumento(id_, nome, argomenti):
    return SimpleNamespace(type="tool_use", id=id_, name=nome, input=argomenti)


def test_chiedi_usa_gli_strumenti(rev, monkeypatch):
    giri = []

    def risposta(kw):
        giri.append({**kw, "messages": list(kw["messages"])})  # la conversazione cresce: una copia per giro
        n = len(giri)
        if n == 1:
            return SimpleNamespace(stop_reason="tool_use", usage=USO, content=[
                SimpleNamespace(type="thinking", thinking=""),
                _blocco_strumento("t1", "conta_risultati", {"per": "file"}),
                _blocco_strumento("t2", "leggi_risultato", {"id": "zzzz"})])
        if n == 2:
            return SimpleNamespace(stop_reason="tool_use", usage=USO, content=[
                _blocco_strumento("t3", "cerca_risultati", {"percorso": "db", "gravita": "high"})])
        return SimpleNamespace(stop_reason="end_turn", usage=USO, content=[
            SimpleNamespace(type="text", text="Nel file src/db.py c'e' un problema grave (aaaaaaaa).")])
    monkeypatch.setattr(comandi, "_CLIENT_AI", ClientFinto(risposta))
    res = esegui(carica(rev), "risultati.chiedi", {"domanda": "quali problemi gravi ci sono nei file del database?"})
    assert res["data"]["risposta"].startswith("Nel file src/db.py") and res["data"]["richieste"] == 3
    assert [s["nome"] for s in res["data"]["strumenti"]] == ["conta_risultati", "leggi_risultato", "cerca_risultati"]
    primo = giri[0]
    assert primo["messages"] == [{"role": "user", "content": "quali problemi gravi ci sono nei file del database?"}]
    assert "B608" not in json.dumps(primo["messages"])  # il report non va nel prompt
    assert primo["tool_choice"] == {"type": "auto"} and primo["output_config"] == {"effort": "medium"}
    assert primo["cache_control"] == {"type": "ephemeral"} and primo["fallbacks"] == "default"
    risultati = giri[1]["messages"][2]["content"]
    conti = json.loads(risultati[0]["content"])
    assert conti["conteggi"] == {"src/db.py": 2, "src/web.py": 1}
    assert risultati[1]["is_error"] is True and "nessun risultato" in risultati[1]["content"]
    trovati = json.loads(giri[2]["messages"][4]["content"][0]["content"])
    assert trovati["totale"] == 1 and trovati["risultati"][0]["regola"] == "bandit/B608"
    assert "costo=$" in res["text"]


def test_chiedi_funzioni_sui_dati(rev):
    from tcv import leggi
    dati = chiedi.Dati(carica(rev))
    assert chiedi.cerca_risultati(dati, {"solo_nuovi": True, "gravita": "low"})["totale"] == 2
    assert chiedi.cerca_risultati(dati, {"testo": "b307"})["risultati"][0]["posizione"] == "src/web.py:1"
    assert chiedi.conta_risultati(dati, {"per": "gravita"})["conteggi"] == {"high": 1, "low": 1, "medium": 1}
    voce = chiedi.leggi_risultato(dati, {"id": "aaaa"})
    assert voce["id"] == "a" * 20 and "codice" in voce
    assert chiedi.riassunto(dati, {})["strumenti_non_riusciti"] == ["eslint: missing"]
    assert chiedi.sql(dati, {"query": "select count(*) as n from risultati"})["dati"] == [{"n": 3}]
    testo, errore = chiedi.esegui_strumento(dati, "sql", {"query": "delete from risultati"})
    assert errore and "sola lettura" in testo
    testo, errore = chiedi.esegui_strumento(dati, "rm", {})
    assert errore and "sconosciuto" in testo
    leggi.apri(Path("."))


def test_chiedi_niente_codice_dei_segreti(tmp_path):
    p = _progetto(tmp_path, [_finding("s" * 20, "github-pat", "a.py", 1, cat="secret")], {"a.py": "x = 1\n"})
    assert "codice" not in chiedi.leggi_risultato(chiedi.Dati(carica(p)), {"id": "ssss"})


def test_chiedi_stima_e_cli(rev, monkeypatch, capsys):
    from tcv.cli import main
    monkeypatch.setattr(comandi, "_CLIENT_AI", ClientVietato())
    assert main(["chiedi", "ci sono problemi gravi?", "--progetto", str(rev), "--estimate"]) == 0
    assert "stimata domanda a claude-opus-5-6" in capsys.readouterr().out
    with pytest.raises(ErroreComando, match="domanda"):
        esegui(carica(rev), "risultati.chiedi", {})


def test_chiedi_rifiuto(rev, monkeypatch):
    monkeypatch.setattr(comandi, "_CLIENT_AI", ClientFinto(lambda kw: SimpleNamespace(
        stop_reason="refusal", usage=USO, content=[])))
    with pytest.raises(ErroreComando, match="rifiutato"):
        esegui(carica(rev), "risultati.chiedi", {"domanda": "?"})


# ------------------------------------------------------------------ 63 + 93: correzioni provate
CALC = "import ast\n\n\ndef calcola():\n    testo = input()\n    return eval(testo)\n"
TRACCIA = [["src/calc.py", 5, "entra: input dell'utente (input())"], ["src/calc.py", 6, "usati qui"]]


@pytest.fixture
def da_fixare(tmp_path):
    progetto = tmp_path / "progetto"
    progetto.mkdir()
    return _progetto(progetto, [
        _finding("f" * 20, "external-to-code", "src/calc.py", 6, tool="flow", trace=TRACCIA),
        _finding("g" * 20, "github-pat", "src/calc.py", 2, cat="secret", tool="secrets")], {"src/calc.py": CALC})


def _correzione(vecchio, nuovo, corretto=True):
    def risposta(kw):
        ids = _ids(kw["messages"][0]["content"])
        return _messaggio({"risultati": [{"id": i, "corretto": corretto, "motivo": "eval esegue il testo"} for i in ids],
                           "modifiche": [{"vecchio": vecchio, "nuovo": nuovo}],
                           "spiegazione": "ast.literal_eval accetta solo valori, non codice"})
    return ClientFinto(risposta)


def test_correzione_provata_proposta_e_applicata(da_fixare, monkeypatch):
    client = _correzione("    return eval(testo)", "    return ast.literal_eval(testo)")
    monkeypatch.setattr(comandi, "_CLIENT_AI", client)
    ctx = carica(da_fixare)
    res = esegui(ctx, "correzioni.proponi_ai", {})
    assert res["text"].startswith("proposte 1 correzioni provate, scartate 0"), res["text"]
    inviato = client.richieste[0]["messages"][0]["content"]
    assert "external-to-code" in inviato and "github-pat" not in inviato  # i segreti non si mandano
    prop = res["data"]["proposte"][0]
    assert "-    return eval(testo)" in prop["diff"] and "+    return ast.literal_eval(testo)" in prop["diff"]
    assert prop["verifica"]["spariti"] == 1 and "flow" in prop["verifica"]["strumenti"]
    assert "non lanciati" in prop["verifica"]["collaudi"]
    assert (da_fixare / "src" / "calc.py").read_text(encoding="utf-8") == CALC  # la cartella vera non si tocca
    commit(ctx)
    elenco = esegui(carica(da_fixare), "correzioni.list_ai", {})
    assert elenco["data"][0]["id"] == prop["id"] and "flow/external-to-code riga 6" in elenco["data"][0]["corregge"]
    ctx = carica(da_fixare)
    res = esegui(ctx, "correzioni.applica_ai", {"correzioni": prop["id"]})
    assert res["text"].startswith("applicate 1 correzioni di Claude in 1 file")
    commit(ctx)
    assert "ast.literal_eval(testo)" in (da_fixare / "src" / "calc.py").read_text(encoding="utf-8")
    assert not (da_fixare / "tcv-report" / correzioni_ai.STATO).exists()


def test_correzione_che_peggiora_scartata(da_fixare, monkeypatch):
    monkeypatch.setattr(comandi, "_CLIENT_AI", _correzione("    return eval(testo)",
                                                           "    import os\n    return os.system(testo)"))
    res = esegui(carica(da_fixare), "correzioni.proponi_ai", {})
    assert res["data"]["proposte"] == [] and "compaiono problemi nuovi" in res["data"]["scartate"][0]["motivo"]
    assert "external-to-shell" in res["data"]["scartate"][0]["motivo"]


@pytest.mark.parametrize("vecchio,nuovo,motivo", [
    ("return eval(x)", "return 1", "non c'e' nel file"),
    ("    return eval(testo)", "    return eval(testo", "non e' Python valido"),
    ("    return eval(testo)", "    return eval(testo)  # noqa", "il problema non sparisce"),
    ("    return eval(testo)", "    return eval(testo)  # tcv: ignore[external-to-code]", "il problema non sparisce"),
])
def test_correzioni_sbagliate_scartate(da_fixare, monkeypatch, vecchio, nuovo, motivo):
    monkeypatch.setattr(comandi, "_CLIENT_AI", _correzione(vecchio, nuovo))
    res = esegui(carica(da_fixare), "correzioni.proponi_ai", {})
    assert res["data"]["proposte"] == [] and motivo in res["data"]["scartate"][0]["motivo"]


def test_correzione_rifiutata_da_claude(da_fixare, monkeypatch):
    monkeypatch.setattr(comandi, "_CLIENT_AI", _correzione("x", "y", corretto=False))
    res = esegui(carica(da_fixare), "correzioni.proponi_ai", {})
    assert "Claude non lo corregge: eval esegue il testo" in res["data"]["scartate"][0]["motivo"]


def test_collaudi_nella_copia(da_fixare, monkeypatch):
    comandi_lanciati = []

    def comando(self):
        comandi_lanciati.append(self.copia)
        return [sys.executable, "-c", "print('1 passed')"]
    monkeypatch.setattr(correzioni_ai.Prova, "_comando", comando)
    monkeypatch.setattr(comandi, "_CLIENT_AI", _correzione("    return eval(testo)", "    return ast.literal_eval(testo)"))
    res = esegui(carica(da_fixare), "correzioni.proponi_ai", {"collaudi": True})
    assert res["data"]["proposte"][0]["verifica"]["collaudi"] == "passati prima e dopo"
    assert comandi_lanciati and comandi_lanciati[0] != da_fixare and not comandi_lanciati[0].exists()  # copia buttata
    # mai con un progetto non fidato
    comandi_lanciati.clear()
    res = esegui(carica(da_fixare), "correzioni.proponi_ai", {"collaudi": True, "non_fidato": True})
    assert comandi_lanciati == [] and "non fidato" in res["data"]["proposte"][0]["verifica"]["collaudi"]


def test_collaudi_che_falliscono_gia_prima(da_fixare, monkeypatch):
    monkeypatch.setattr(correzioni_ai.Prova, "_comando", lambda self: [sys.executable, "-c", "raise SystemExit(1)"])
    monkeypatch.setattr(comandi, "_CLIENT_AI", _correzione("    return eval(testo)", "    return ast.literal_eval(testo)"))
    res = esegui(carica(da_fixare), "correzioni.proponi_ai", {"collaudi": True})
    assert "falliscono gia' prima" in res["data"]["note"][0] and res["data"]["proposte"]


def test_applica_salta_un_file_cambiato(da_fixare, monkeypatch):
    monkeypatch.setattr(comandi, "_CLIENT_AI", _correzione("    return eval(testo)", "    return ast.literal_eval(testo)"))
    ctx = carica(da_fixare)
    esegui(ctx, "correzioni.proponi_ai", {})
    commit(ctx)
    (da_fixare / "src" / "calc.py").write_text(CALC + "# cambiato\n", encoding="utf-8")
    res = esegui(carica(da_fixare), "correzioni.applica_ai", {})
    assert res["text"].startswith("applicate 0") and "cambiato dopo la prova" in res["text"]
    with pytest.raises(ErroreComando, match="correzioni: given"):
        esegui(carica(da_fixare), "correzioni.applica_ai", {"correzioni": "nessuna"})


def test_applica_modifiche_esatte():
    testo = "a = 1\r\nb = 2\r\nb = 2\r\n"
    assert correzioni_ai.applica_modifiche(testo, [{"vecchio": "a = 1", "nuovo": "a = 3"}]) == "a = 3\r\nb = 2\r\nb = 2\r\n"
    with pytest.raises(ValueError, match="compare 2 volte"):
        correzioni_ai.applica_modifiche(testo, [{"vecchio": "b = 2", "nuovo": "b = 3"}])
    with pytest.raises(ValueError, match="oscurata"):
        correzioni_ai.applica_modifiche(testo, [{"vecchio": correzioni_ai.OSCURATA, "nuovo": ""}])
    # copiato con i numeri di riga a sinistra
    assert correzioni_ai.applica_modifiche("x = 1\ny = 2\n", [{"vecchio": "2  y = 2", "nuovo": "2  y = 3"}]) == \
        "x = 1\ny = 3\n"


def test_selezione_dei_problemi():
    risultati = [{**_finding("a" * 20, "R", "a.py", 1, sev="medium"), "id": "a" * 20},
                 {**_finding("b" * 20, "R", "a.py", 2, sev="high"), "id": "b" * 20},
                 {**_finding("c" * 20, "R", "a.py", 3, sev="critical"), "id": "c" * 20},
                 {**_finding("d" * 20, "R", "a.py", 4, cat="dependency"), "id": "d" * 20},
                 {**_finding("e" * 20, "R", None, None), "id": "e" * 20}]
    verdetti = [{"id": "a" * 20, "verdict": "confirmed", "fix": "usare X"}, {"id": "c" * 20, "verdict": "false_positive"}]
    scelti = correzioni_ai.da_correggere(risultati, verdetti)
    assert [f["id"][0] for f in scelti] == ["a", "b"] and scelti[0]["_suggerimento"] == "usare X"
    assert [f["id"][0] for f in correzioni_ai.da_correggere(risultati, verdetti, ids=["cccc"])] == ["c"]


def test_fix_ai_dalla_riga_di_comando(da_fixare, monkeypatch, capsys):
    from tcv.cli import main
    monkeypatch.setattr(comandi, "_CLIENT_AI", ClientVietato())
    assert main(["fix", str(da_fixare), "--ai", "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "stimato invio di 1 risultati in 1 richieste a claude-opus-5-6" in out and "Niente inviato (--dry-run)" in out
    monkeypatch.setattr(comandi, "_CLIENT_AI", _correzione("    return eval(testo)", "    return ast.literal_eval(testo)"))
    assert main(["fix", str(da_fixare), "--ai", "--yes"]) == 0
    out = capsys.readouterr().out
    assert "+    return ast.literal_eval(testo)" in out and "applicate 1 correzioni di Claude" in out
    assert "ast.literal_eval" in (da_fixare / "src" / "calc.py").read_text(encoding="utf-8")


# ------------------------------------------------------------------ 103: strumenti esterni dichiarati
@pytest.fixture
def cartella_plugin(tmp_path, monkeypatch):
    cartella = tmp_path / "plugin"
    shutil.copytree(RADICE / "esempi" / "plugin", cartella)
    monkeypatch.setenv("TCV_PLUGIN_DIR", str(cartella))
    return cartella


@pytest.fixture
def con_debug(tmp_path):
    p = tmp_path / "prog"
    (p / "src").mkdir(parents=True)
    (p / "src" / "a.py").write_text("import pdb\n\n\ndef f(x):\n    pdb.set_trace()\n    return x\n", encoding="utf-8")
    (p / "src" / "b.js").write_text("function g() {\n  debugger;\n  console.log(1)\n}\n", encoding="utf-8")
    (p / "tests").mkdir()
    (p / "tests" / "test_a.py").write_text("breakpoint()\n", encoding="utf-8")
    return p


def test_plugin_di_esempio_dalla_cartella(cartella_plugin, con_debug):
    from tcv.engine import scan
    r = scan(con_debug, only=["debug-rimasti"], cache=False)
    assert r.runs[0].state.value == "ok", r.runs[0].detail
    trovati = sorted((f.rule_id, f.path, f.line, f.severity.value) for f in r.findings)
    assert trovati == [("console-log", "src/b.js", 3, "info"), ("debugger", "src/b.js", 2, "medium"),
                       ("pdb", "src/a.py", 5, "medium")]
    assert all(f.category.value == "bug" and f.tool == "debug-rimasti" for f in r.findings)


def test_plugin_del_progetto_in_sarif_solo_se_fidato(con_debug):
    script = (RADICE / "esempi" / "plugin" / "debug_rimasti.py").as_posix()
    (con_debug / ".tcv.toml").write_text(f'''
[[plugin]]
nome = "debug-sarif"
comando = ["{{python}}", "{script}", "--elenco", "{{elenco}}", "--uscita", "{{uscita}}", "--sarif"]
formato = "sarif"
uscita = "file"
quando = ["*.py"]
categoria = "quality"
''', encoding="utf-8")
    from tcv.engine import scan
    r = scan(con_debug, only=["debug-sarif"], cache=False)
    assert [(f.rule_id, f.severity.value, f.category.value) for f in r.findings] == [("pdb", "medium", "quality")]
    # non fidato: il .tcv.toml del progetto non si usa (dalla 0.9.6), quindi il plugin non c'e' nemmeno
    with pytest.raises(ValueError, match="debug-sarif"):
        scan(con_debug, only=["debug-sarif"], cache=False, untrusted=True)
    # e anche da una configurazione fidata (--config-base) un plugin con --untrusted non parte
    r = scan(con_debug, only=["debug-sarif"], cache=False, untrusted=True,
             config_base=str(con_debug / ".tcv.toml"))
    assert r.runs[0].state.value == "skipped" and "non fidato" in r.runs[0].detail and r.findings == []
    assert any("[[plugin]]" in w for w in r.warnings)


def test_dichiarazioni_sbagliate(tmp_path, monkeypatch):
    with pytest.raises(ValueError, match="nome deve essere"):
        plugin.dichiarazione({"nome": "Brutto Nome", "comando": ["x"]}, "prova")
    with pytest.raises(ValueError, match="formato deve essere"):
        plugin.dichiarazione({"nome": "x", "comando": ["x"], "formato": "xml"}, "prova")
    with pytest.raises(ValueError, match="deve contenere \\{uscita\\}"):
        plugin.dichiarazione({"nome": "x", "comando": ["x"], "uscita": "file"}, "prova")
    with pytest.raises(ValueError, match="chiavi sconosciute colore"):
        plugin.dichiarazione({"nome": "x", "comando": ["x"], "colore": "rosso"}, "prova")
    with pytest.raises(ValueError, match="vale solo nella cartella dei plugin"):
        plugin.dal_toml([{"nome": "x", "comando": ["{plugin}/x"]}])
    with pytest.raises(ValueError, match="dichiarati due volte"):
        plugin.dal_toml([{"nome": "x", "comando": ["a"]}, {"nome": "x", "comando": ["b"]}])
    assert plugin.dal_toml([{"nome": "x", "comando": ["a"]}])[0].esegue_codice_del_progetto is True
    # un file rotto o un nome gia' preso nella cartella dei plugin: uno strumento fallito, non una scansione rotta
    cartella = tmp_path / "plugin"
    cartella.mkdir()
    (cartella / "rotto.toml").write_text("nome = \n", encoding="utf-8")
    (cartella / "doppio.toml").write_text('nome = "bandit"\ncomando = ["x"]\n', encoding="utf-8")
    monkeypatch.setenv("TCV_PLUGIN_DIR", str(cartella))
    from tcv.tools import all_tools
    rotti = {t.name: t for t in all_tools() if t.name.startswith("plugin-")}
    assert set(rotti) == {"plugin-rotto", "plugin-bandit"}
    from tcv.config import Config
    from tcv.context import ProjectContext
    run_ = rotti["plugin-bandit"].execute(ProjectContext(root=tmp_path), Config(), tmp_path)
    assert run_.state.value == "failed" and "gia' usato" in run_.detail


def test_json_semplice_e_sarif(tmp_path):
    from tcv.context import ProjectContext
    from tcv.tools.esterni import Esterno, leggi_json, leggi_sarif
    s = Esterno(plugin.dichiarazione({"nome": "x", "comando": ["x"], "gravita": "low", "categoria": "security"}, "p"))
    ctx = ProjectContext(root=tmp_path)
    trovati = leggi_json({"results": [
        {"path": str(tmp_path / "a.py"), "line": 3, "rule": "R1", "message": "m", "cwe": "CWE-79"},
        {"file": "b.py", "riga": "x", "regola": "R2", "messaggio": "n", "severity": "error", "category": "bug"},
        {"path": "c.py", "message": ""}]}, ctx, s)
    assert [(f.path, f.line, f.rule_id, f.severity.value, f.category.value, f.cwe) for f in trovati] == [
        ("a.py", 3, "R1", "low", "security", ["CWE-79"]), ("b.py", None, "R2", "high", "bug", [])]
    sarif = {"runs": [{"tool": {"driver": {"rules": [{"id": "S1", "defaultConfiguration": {"level": "note"},
                                                      "properties": {"tags": ["external/cwe/cwe-22"]}}]}},
                       "results": [{"ruleId": "S1", "message": {"text": "percorso"},
                                    "locations": [{"physicalLocation": {
                                        "artifactLocation": {"uri": (tmp_path / "d.py").as_uri()},
                                        "region": {"startLine": 7}}}]}]}]}
    f = leggi_sarif(sarif, ctx, s)[0]
    assert (f.path, f.line, f.severity.value, f.cwe) == ("d.py", 7, "low", ["CWE-22"])
    from tcv.tools.base import ToolFailure
    with pytest.raises(ToolFailure, match="runs"):
        leggi_sarif({"x": 1}, ctx, s)


def test_config_mostra_i_plugin(tmp_path):
    from tcv.config import load_config
    (tmp_path / ".tcv.toml").write_text('[[plugin]]\nnome = "mio"\ncomando = ["mio-strumento", "{cartella}"]\n',
                                        encoding="utf-8")
    cfg = load_config(tmp_path)
    assert cfg.effective()["plugin"] == [{"nome": "mio", "comando": ["mio-strumento", "{cartella}"], "formato": "sarif"}]
    assert cfg.warnings == []
    assert load_config(tmp_path, untrusted=True).plugin == []
    (tmp_path / ".tcv.toml").write_text('[[plugin]]\nnome = "mio"\n', encoding="utf-8")
    with pytest.raises(ValueError, match="comando deve essere"):
        load_config(tmp_path)


def test_percorso_a_parole_nelle_note(tmp_path):
    from tcv.engine import scan
    (tmp_path / "app.py").write_text("import os\nimport sys\n\ncomando = sys.argv[1]\nos.system(comando)\n",
                                     encoding="utf-8")
    res = scan(tmp_path, only=["flow"], cache=False)
    con_percorso = [f for f in res.findings if f.trace]
    assert con_percorso and con_percorso[0].notes[0].startswith("L'input arriva")
