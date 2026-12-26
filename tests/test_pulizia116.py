"""Pulizia della 1.1.6 (punti 88-91 della lista): i comportamenti fissati prima di toccare il codice.

- 90: lo scrittore PDF spezza le parole lunghissime in una passata sola; le righe e il PDF dei testi normali sono
  quelli di prima (impronte prese sul codice vecchio).
"""

import hashlib
import random
import time
from datetime import datetime, timezone

from tcv import esporta, pdf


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
