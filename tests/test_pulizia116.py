"""Pulizia della 1.1.6 (punti 88-91 della lista): i comportamenti fissati prima di toccare il codice.

- 90: lo scrittore PDF spezza le parole lunghissime in una passata sola; le righe e il PDF dei testi normali sono
  quelli di prima (impronte prese sul codice vecchio).
- 91: le query SQL che Claude scrive in `tcv chiedi` hanno un tetto di tempo e di righe; la connessione resta di
  sola lettura.
"""

import hashlib
import json
import random
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

from tcv import chiedi, esporta, leggi, pdf
from tcv.comandi import carica


# ------------------------------------------------------------------ 90: PDF, parole lunghissime
def _casi_a_capo() -> list[tuple]:
    """Testi a caso (parole corte, lunghe, accenti, caratteri fuori da WinAnsi, a capo) e casi scelti: la prima parola
    piu' larga della prima riga, la prima riga di larghezza diversa, righe strettissime."""
    rnd = random.Random(116)
    alfabeto = "abcdefghijklmnopqrstuvwxyzàèéìòù ABCDEFGHIJ0123456789/\\:._-→日本\t()"
    casi = []
    for _ in range(600):
        k = rnd.choice([1, 5, 20, 80, 300, 2000])
        testo = "".join(rnd.choice(alfabeto) if rnd.random() > 0.15 else rnd.choice(" \n") for _ in range(k))
        if rnd.random() < 0.2:
            testo += " " + "x" * rnd.choice([50, 150, 400, 1200]) + " fine"
        casi.append((testo, rnd.choice(["F1", "F2", "F3"]), rnd.choice([7.5, 8, 9, 9.5, 11, 17]),
                     rnd.choice([30.0, 100.0, 300.0, 499.28, 525.28]), rnd.choice([None, 50.0, 400.0])))
    for prima in (None, 20.0, 60.0, 400.0, 1.0):
        for testo in ("x" * 300 + " a b c dd ee ff gg hh ii jj kk ll mm nn oo pp qq rr ss tt uu vv ww",
                      "W" * 97 + " " + "i" * 400 + " fine\n" + "m" * 250 + " dopo",
                      "a" * 2, "ab", "W", "", "   ", "x" * 50 + " " + "y" * 51, "é→日" * 80 + " ok"):
            for font in ("F1", "F2", "F3"):
                for corpo, larghezza in ((9.5, 100.0), (7.5, 30.0), (17, 499.28), (8, 3.0)):
                    casi.append((testo, font, corpo, larghezza, prima))
    return casi


def test_a_capo_uguale_a_prima():
    h = hashlib.sha1(usedforsecurity=False)
    for caso in _casi_a_capo():
        h.update(repr(pdf.a_capo(*caso)).encode())
    assert h.hexdigest()[:16] == "e95f521ce3247b6e"


class _Adesso:
    @staticmethod
    def now(tz=None):
        return datetime(2026, 12, 26, 12, 0, 0, tzinfo=timezone.utc)


def test_pdf_di_un_report_uguale_a_prima(monkeypatch):
    monkeypatch.setattr(pdf, "datetime", _Adesso)
    lungo = "src/" + "cartella_molto_lunga/" * 40 + "file.py"
    blocchi = [
        ("titolo", "THE CODE VERIFIER — report di prova"),
        ("sezione", "Riassunto"),
        ("coppie", [("Progetto", "prova"), ("Percorso", lungo), ("Sicurezza", "72/100")]),
        ("testo", "Un paragrafo normale con parole normali, accenti (perché, città) e una freccia →. " * 6),
        ("nota", "https://example.com/" + "a" * 500),
        ("gravita", "high", "Gravi"),
        ("risultato", "high", "bandit/B608  " + lungo + ":3",
         ["Possibile SQL injection: la query e' costruita con dei dati esterni.",
          "  query = 'select * from t where id = ' + richiesta.args['id']" + " " * 3 + "x" * 300,
          "id 0123456789abcdef · id lungo"]),
        ("voce", "una voce con un testo lungo " * 20),
        ("progetto", "Secondo progetto"),
        ("forte", "Testo in grassetto " + "Z" * 900),
    ]
    dati = esporta.pdf_da_blocchi(blocchi, "Report", "piede")
    assert hashlib.sha1(dati, usedforsecurity=False).hexdigest()[:16] == "998338c9698fe3d0"


def test_parola_lunghissima_in_tempo_lineare():
    """Prima una parola di 200 000 caratteri chiedeva circa 1,5 s (ogni pezzo ricopiava e rimisurava il resto)."""
    parola = "a/" * 100_000
    inizio = time.perf_counter()
    righe = pdf.a_capo(parola, "F1", 9.5, 500.0)
    doc = pdf.Pdf("prova")
    doc.testo(parola)
    dati = doc.bytes()
    durata = time.perf_counter() - inizio
    assert len(righe) == 1588 and b"".join(righe) == parola.encode() and dati.startswith(b"%PDF-")
    assert durata < 1.0, f"{durata:.2f} s"


# ------------------------------------------------------------------ 91: tcv chiedi, query con tetti
def _risultato(fp: str, riga: int) -> dict:
    return {"tool": "bandit", "rule_id": "B608", "message": "query costruita a mano", "severity": "high",
            "category": "security", "path": f"src/f{riga % 7}.py", "line": riga, "cwe": [], "confidence": None,
            "status": "active", "notes": [], "also_reported_by": [], "original_severity": None, "package": None,
            "fixed_in": None, "aliases": [], "snippet": [], "trace": [], "fingerprint": fp, "baseline": None,
            "review": None}


@pytest.fixture
def dati_chiedi(tmp_path):
    (tmp_path / "tcv-report").mkdir()
    (tmp_path / "tcv-report" / "report.json").write_text(json.dumps({
        "schema": 1, "root": str(tmp_path), "started": "2026-12-26T10:00:00+00:00", "version": "1.1.5",
        "scores": {"security": 60, "quality": 90}, "tools": [{"name": "bandit", "state": "ok"}],
        "findings": [_risultato(f"{i:020d}", i) for i in range(1, 31)]}), encoding="utf-8")
    yield chiedi.Dati(carica(tmp_path))
    leggi.apri(Path("."))  # la connessione del modulo non resta sul progetto finto


LENTA = "with recursive c(x) as (select 1 union all select x + 1 from c) select count(*) as n from c"
TANTE = "with recursive c(x) as (select 1 union all select x + 1 from c limit 20000) select x from c"


def test_chiedi_query_lenta_fermata(dati_chiedi, monkeypatch):
    monkeypatch.setattr(chiedi, "MAX_SECONDI_SQL", 0.3)
    inizio = time.monotonic()
    testo, errore = chiedi.esegui_strumento(dati_chiedi, "sql", {"query": LENTA})
    assert time.monotonic() - inizio < 5
    assert errore and json.loads(testo) == {"errore": "la query ha superato il tempo massimo di 0.3 s ed e' stata "
                                                      "fermata: restringerla (where, limit) o dividerla in domande "
                                                      "piu' piccole"}
    # la connessione resta usabile, senza il tetto della query di prima
    assert chiedi.sql(dati_chiedi, {"query": "select count(*) as n from risultati"})["dati"] == [{"n": 30}]
    assert leggi.sql("select count(*) as n from risultati") == [{"n": 30}]


def test_chiedi_query_con_troppe_righe(dati_chiedi, monkeypatch):
    monkeypatch.setattr(chiedi, "MAX_RIGHE_SQL", 1000)
    out = chiedi.sql(dati_chiedi, {"query": TANTE})
    assert out["righe"] == 1000 and out["mostrate"] == chiedi.MAX_RIGHE and out["troncata"] is True
    assert out["dati"][0] == {"x": 1} and out["dati"][-1] == {"x": chiedi.MAX_RIGHE}
    assert out["nota"].startswith("la query restituisce piu' di 1000 righe: lette e contate solo le prime 1000")
    pochi = chiedi.sql(dati_chiedi, {"query": "select id from risultati"})
    assert pochi["righe"] == 30 and pochi["mostrate"] == 30 and "troncata" not in pochi and "nota" not in pochi


def test_chiedi_tetti_predefiniti():
    assert chiedi.MAX_SECONDI_SQL == 5.0 and chiedi.MAX_RIGHE_SQL == 5_000


def test_sql_con_tetti_in_inglese(dati_chiedi, monkeypatch):
    from tcv import lingua
    lingua.imposta("en")
    with pytest.raises(leggi.QueryTroppoLunga, match="went over the time limit of 0.2 s"):
        leggi.sql_con_tetti(LENTA, 10, 0.2)
    monkeypatch.setattr(chiedi, "MAX_RIGHE_SQL", 10)
    assert chiedi.sql(dati_chiedi, {"query": TANTE})["nota"].startswith("the query returns more than 10 rows")


@pytest.mark.parametrize("query", [
    "delete from risultati", "with x as (select 1) delete from _risultati", "update _risultati set riga = 0",
    "insert into _verdetti values (1,2,3,4,5,6,7,8,9)", "drop view risultati", "pragma query_only = off",
    "attach database ':memory:' as altro", "select load_extension('x')", "create table t (x)",
    "with x as (select 1) insert into _strumenti select 1,2,3,4,5,6",
])
def test_chiedi_sql_resta_in_sola_lettura(dati_chiedi, query):
    """Il database e' in memoria (lo si riempie, poi si chiude): non c'e' un file da aprire con mode=ro, la sola
    lettura la fanno query_only e l'autorizzatore, che accetta solo select, letture, funzioni e ricorsione."""
    testo, errore = chiedi.esegui_strumento(dati_chiedi, "sql", {"query": query})
    assert errore and json.loads(testo)["errore"].startswith("sola lettura: qui si fanno solo domande")
    assert chiedi.sql(dati_chiedi, {"query": "select count(*) as n from risultati"})["dati"] == [{"n": 30}]
    assert leggi.sql("select count(*) as n from verdetti") == [{"n": 0}]
