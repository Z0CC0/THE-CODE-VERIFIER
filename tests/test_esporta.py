"""report.txt e report.pdf dopo ogni verifica (tcv.esporta), il PDF scritto da tcv.pdf, il riepilogo dei progetti e i
comandi report.read e report.write."""

import base64
import copy
import json
import re
import time
import zlib
from pathlib import Path

import pytest

from tcv import esporta, lingua, pdf
from tcv.comandi import carica, commit, esegui
from tcv.engine import ScanResult

TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"  # finto, costruito a pezzi


# ------------------------------------------------------------------ lettura di un PDF (solo cio' che scrive tcv.pdf)
def leggi_pdf(dati: bytes) -> dict:
    """Controlla la struttura (xref con le posizioni giuste, trailer, oggetti) e restituisce pagine e testo."""
    assert dati.startswith(b"%PDF-1.")
    assert dati.rstrip().endswith(b"%%EOF")
    inizio_xref = int(re.search(rb"startxref\s+(\d+)\s+%%EOF\s*$", dati).group(1))
    assert dati[inizio_xref:inizio_xref + 4] == b"xref"
    testa = re.match(rb"xref\n0 (\d+)\n", dati[inizio_xref:])
    n = int(testa.group(1))
    righe = dati[inizio_xref + testa.end():].split(b"\n")[:n]
    assert righe[0].startswith(b"0000000000 65535 f")
    oggetti = {}
    for i, riga in enumerate(righe[1:], 1):
        pos = int(riga[:10])
        assert riga[11:16] == b"00000" and riga[17:18] == b"n", riga
        assert dati[pos:].startswith(b"%d 0 obj" % i), (i, dati[pos:pos + 20])
        fine = dati.index(b"endobj", pos)
        oggetti[i] = dati[pos:fine]
    trailer = dati[dati.index(b"trailer", inizio_xref):]
    assert int(re.search(rb"/Size (\d+)", trailer).group(1)) == n
    radice = int(re.search(rb"/Root (\d+) 0 R", trailer).group(1))
    assert b"/Type /Catalog" in oggetti[radice]
    pagine = [o for o in oggetti.values() if re.search(rb"/Type /Page[^s]", o)]
    conteggio = int(re.search(rb"/Count (\d+)", next(o for o in oggetti.values() if b"/Type /Pages" in o)).group(1))
    assert conteggio == len(pagine)
    testi = []
    for o in oggetti.values():
        if b"stream\n" not in o:
            continue
        corpo = o[o.index(b"stream\n") + 7:o.rindex(b"endstream")].strip()
        lunghezza = int(re.search(rb"/Length (\d+)", o).group(1))
        assert lunghezza == len(o[o.index(b"stream\n") + 7:o.rindex(b"\nendstream")])
        if b"/ASCII85Decode" in o:
            assert corpo.endswith(b"~>")
            corpo = zlib.decompress(base64.a85decode(corpo[:-2]))
        testi.append(corpo)
    testo = b"\n".join(_stringhe(t) for t in testi).decode("cp1252")
    return {"pagine": len(pagine), "testo": testo, "oggetti": oggetti}


def _stringhe(contenuto: bytes) -> bytes:
    """Il testo delle stringhe (…) Tj di un contenuto, con le sequenze \\ottale e \\( \\) \\\\ risolte."""
    out = []
    for m in re.finditer(rb"\(((?:\\.|[^\\)])*)\) Tj", contenuto, re.S):
        s = re.sub(rb"\\([0-7]{3})", lambda x: bytes([int(x.group(1), 8)]), m.group(1))
        out.append(re.sub(rb"\\([()\\])", rb"\1", s))
    return b"\n".join(out)


# ------------------------------------------------------------------ dati di prova
def _finding(fp, tool, rule, path, line, sev="high", cat="security", status="active", message=None, **altro):
    f = {"tool": tool, "rule_id": rule, "message": message or f"{rule} in {path}", "severity": sev,
         "category": cat, "path": path, "line": line, "cwe": ["CWE-89"], "confidence": "high", "status": status,
         "notes": [], "also_reported_by": [], "original_severity": None, "package": None, "fixed_in": None,
         "aliases": [], "snippet": [], "trace": [], "fingerprint": fp, "baseline": None, "review": None}
    f.update(altro)
    return f


def _report(root: Path, findings: list[dict]) -> dict:
    return {"schema": 1, "tool": "THE CODE VERIFIER", "version": "0", "started": "2026-12-21T09:00:00+00:00",
            "platform": "test", "root": str(root),
            "project": {"files": 2, "languages": {"python": 1}, "stack": {}, "git_repo": False, "config": None,
                        "untrusted": False},
            "scores": {"security": 61, "quality": 97, "security_weight": 8.0, "quality_weight": 0.0, "formula": ""},
            "baseline": None, "coverage_gaps": [], "warnings": [],
            "tools": [{"name": "bandit", "state": "ok", "detail": "", "findings": 2, "duration_s": 0.1,
                       "version": "1.9"},
                      {"name": "semgrep", "state": "missing", "detail": "non installato", "findings": 0,
                       "duration_s": 0, "version": None}],
            "summary": {"active": 3, "suppressed": 1, "reviews_applied": 0, "pending_review": 3, "cache_hits": 0},
            "findings": findings, "limits": []}


@pytest.fixture
def progetto(tmp_path):
    d = tmp_path / "prog"
    (d / "src").mkdir(parents=True)
    (d / "src" / "db.py").write_text(f"import sqlite3\nTOKEN = '{TOKEN}'\nq = f'SELECT {{c}} FROM t'\n",
                                     encoding="utf-8")
    findings = [
        _finding("a" * 20, "bandit", "B608", "src/db.py", 3, message="Possible SQL injection → via f-string",
                 trace=[["src/db.py", 1, "c = input()"], ["src/db.py", 3, "execute(q)"]]),
        _finding("b" * 20, "secrets", "github-token", "src/db.py", 2, cat="secret",
                 message=f"GitHub token {TOKEN}"),
        _finding("c" * 20, "osv", "vulnerable-dependency", "requirements.txt", 1, sev="medium", cat="dependency",
                 package="flask", version="0.12", fixed_in="2.2.5", aliases=["CVE-2023-30861"]),
        _finding("d" * 20, "bandit", "B101", "tests/t.py", 1, sev="low", status="suppressed",
                 notes=["Soppresso: assert nei collaudi"]),
    ]
    (d / "tcv-report").mkdir()
    (d / "tcv-report" / "report.json").write_text(json.dumps(_report(d, findings)), encoding="utf-8")
    return d


def _risultato(d: Path) -> ScanResult:
    return ScanResult.from_report(json.loads((d / "tcv-report" / "report.json").read_text(encoding="utf-8")), root=d)


# ------------------------------------------------------------------ il writer PDF
def test_pdf_struttura_valida_e_testo(tmp_path):
    doc = pdf.Pdf("Prova", "piede", pagina="{n} / {totale}")
    doc.titolo("Titolo con accento: perché")
    doc.intestazione("Una sezione")
    doc.etichetta_e_testo("HIGH", (0.7, 0.1, 0.1), "bandit/B608  src/db.py:3")
    doc.voce("una voce con un testo lungo " * 20)
    doc.coppia("Chiave", "valore → con freccia e 日本")
    for i in range(200):
        doc.testo(f"riga {i}")
    dati = doc.bytes()
    assert all(b < 128 for b in dati)  # tutto ASCII: si legge anche come testo
    letto = leggi_pdf(dati)
    assert letto["pagine"] >= 3
    assert "perché" in letto["testo"]
    assert "->" in letto["testo"] and "?" in letto["testo"]  # → sostituita, i caratteri fuori da WinAnsi diventano ?
    assert "riga 199" in letto["testo"]
    assert f"1 / {letto['pagine']}" in letto["testo"]
    assert b"/BaseFont /Helvetica-Bold" in dati and b"/BaseFont /Courier" in dati
    assert b"/Encoding /WinAnsiEncoding" in dati and b"/MediaBox [0 0 595.28 841.89]" in dati


def test_pdf_senza_compressione():
    doc = pdf.Pdf("Prova", "piede", comprimi=False)
    doc.testo("(parentesi) e \\ barra")
    letto = leggi_pdf(doc.bytes())
    assert "(parentesi) e \\ barra" in letto["testo"]


def test_a_capo_rispetta_la_larghezza():
    righe = pdf.a_capo("parola " * 80 + "x" * 300, "F1", 10, 200)
    assert len(righe) > 5
    assert all(pdf.larghezza(r, "F1", 10) <= 200.01 for r in righe)


# ------------------------------------------------------------------ report.txt e report.pdf
def test_scritti_con_ogni_scansione(progetto, tmp_path):
    from tcv.cli import write_outputs
    scritti = write_outputs(_risultato(progetto), tmp_path / "out", ["json", "html"])
    nomi = sorted(p.name for p in scritti)
    assert nomi == ["report.html", "report.json", "report.pdf", "report.txt"]
    # senza json (un altro formato chiesto a parte) niente documenti
    assert [p.name for p in write_outputs(_risultato(progetto), tmp_path / "md", ["md"])] == ["report.md"]


def test_txt_contiene_tutto_e_nessun_segreto(progetto, tmp_path):
    path = esporta.write_txt(_risultato(progetto), tmp_path / "report.txt")
    t = path.read_text(encoding="utf-8")
    assert TOKEN not in t and TOKEN[8:] not in t
    for atteso in ("THE CODE VERIFIER - report di prog", "Sicurezza: 61/100", "COSA FARE PER PRIMO",
                   "STRUMENTI", "semgrep", "RISULTATI ATTIVI (3)", "== HIGH (2) ==", "bandit/B608  src/db.py:3",
                   "CWE-89", "Percorso dei dati:", "1. src/db.py:1", "aggiornare flask almeno alla 2.2.5",
                   "SOPPRESSI CON MOTIVO (1)", "assert nei collaudi", "id " + "a" * 20, "prompt.build"):
        assert atteso in t, atteso
    assert max(len(r) for r in t.splitlines()) <= esporta.LARGO + 40  # a capo a 100 colonne (i percorsi lunghi no)


def test_pdf_del_report_leggibile(progetto, tmp_path):
    path = esporta.write_pdf(_risultato(progetto), tmp_path / "report.pdf")
    dati = path.read_bytes()
    assert TOKEN.encode() not in dati
    letto = leggi_pdf(dati)
    assert TOKEN not in letto["testo"] and TOKEN[8:] not in letto["testo"]
    for atteso in ("THE CODE VERIFIER - report di prog", "HIGH", "bandit/B608  src/db.py:3", "pagina 1 di",
                   "Percorso dei dati:", "Soppressi con motivo (1)"):
        assert atteso in letto["testo"], atteso
    # le etichette di gravita' sono colorate: il rosso di high (report.py) e' un riempimento
    r, g, b = esporta.rgb(esporta._COLORI["high"])
    assert b"%.3f %.3f %.3f rg" % (r, g, b) in b"".join(
        zlib.decompress(base64.a85decode(o[o.index(b"stream\n") + 7:o.rindex(b"~>")]))
        for o in letto["oggetti"].values() if b"/ASCII85Decode" in o)


def test_report_in_inglese(progetto, tmp_path):
    lingua.imposta("en")
    t = esporta.write_txt(_risultato(progetto), tmp_path / "report.txt").read_text(encoding="utf-8")
    assert "THE CODE VERIFIER - report of prog" in t and "ACTIVE FINDINGS (3)" in t and "Data path:" in t
    letto = leggi_pdf(esporta.write_pdf(_risultato(progetto), tmp_path / "report.pdf").read_bytes())
    assert "page 1 of" in letto["testo"]


def test_tremila_risultati_in_pochi_secondi(progetto, tmp_path):
    dati = json.loads((progetto / "tcv-report" / "report.json").read_text(encoding="utf-8"))
    base = dati["findings"][0]
    dati["findings"] = []
    for i in range(3000):
        f = copy.deepcopy(base)
        f.update(fingerprint=f"{i:020x}", line=i + 1, severity=("critical", "high", "medium", "low")[i % 4])
        dati["findings"].append(f)
    result = ScanResult.from_report(dati, root=progetto)
    t = time.perf_counter()
    esporta.write_pdf(result, tmp_path / "grande.pdf")
    esporta.write_txt(result, tmp_path / "grande.txt")
    assert time.perf_counter() - t < 8
    letto = leggi_pdf((tmp_path / "grande.pdf").read_bytes())
    assert letto["pagine"] > 100


def test_scrivi_da_json_e_file_del_report(progetto):
    scritti = esporta.scrivi_da_json(progetto, ["txt", "pdf"])
    assert sorted(p.name for p in scritti) == ["report.pdf", "report.txt"]
    file = esporta.file_del_report(progetto)
    assert file["txt"] and file["pdf"] and file["json"] and file["html"] is None


# ------------------------------------------------------------------ comandi
def test_report_read_e_write(progetto, monkeypatch):
    ctx = carica(progetto)
    r = esegui(ctx, "report.read", {})
    assert r["data"]["json"].endswith("report.json") and r["data"]["pdf"] is None
    assert r["data"]["scanned"] == "2026-12-21T09:00:00+00:00"
    r = esegui(ctx, "report.write", {"formats": "pdf"})
    assert r["data"]["txt"] is None and r["data"]["pdf"].endswith("report.pdf")
    assert not (progetto / "tcv-report" / "report.pdf").exists()  # scrive solo commit
    commit(ctx)
    assert (progetto / "tcv-report" / "report.pdf").is_file()
    assert not (progetto / "tcv-report" / "report.txt").exists()
    ctx = carica(progetto)
    assert esegui(ctx, "report.read", {})["data"]["pdf"].endswith("report.pdf")


def test_report_write_formati_sbagliati_e_senza_report(progetto, tmp_path):
    from tcv.comandi import ErroreComando
    with pytest.raises(ErroreComando, match=r"^report.write: formats: given \"docx\", accepted: txt, pdf"):
        esegui(carica(progetto), "report.write", {"formats": "docx"})
    vuota = tmp_path / "vuota"
    vuota.mkdir()
    r = esegui(carica(vuota), "report.write", {})
    assert r["data"]["files"] == [] and "scritto niente" in r["text"]


def test_progetti_read_ha_pdf_e_txt(progetto):
    from tcv import progetti
    p = progetti.nuovo(str(progetto), nome="PROG", report_dentro=True)
    progetti.scrivi_elenco([p])
    esporta.scrivi_da_json(progetto, ["txt", "pdf"])
    r = esegui(carica(progetto), "progetti.read", {"progetto": "PROG"})
    assert r["data"]["report_pdf"].endswith("report.pdf") and r["data"]["report_txt"].endswith("report.txt")


def test_riepilogo_dei_progetti(progetto, tmp_path):
    from tcv import progetti
    mai = tmp_path / "mai"
    mai.mkdir()
    elenco = [progetti.nuovo(str(progetto), nome="PROG", report_dentro=True),
              progetti.nuovo(str(mai), nome="MAI", report_dentro=True)]
    scritti = esporta.scrivi_riepilogo(elenco, {elenco[1]["id"]: "cartella vuota"})
    assert set(scritti) == {"txt", "pdf"}
    t = scritti["txt"].read_text(encoding="utf-8")
    assert "PROG" in t and "MAI" in t and "61/100" in t and TOKEN not in t
    assert scritti["txt"].parent == progetti.cartella()
    letto = leggi_pdf(scritti["pdf"].read_bytes())
    assert "riepilogo dei progetti" in letto["testo"]
    assert esporta.dati_riepilogo() == {"summary_txt": str(scritti["txt"]), "summary_pdf": str(scritti["pdf"])}


def test_report_italiano_letto_in_inglese_usa_le_traduzioni_salvate():
    """Un report scritto in italiano, riletto in inglese: messaggio, passi e motivo della soppressione in inglese."""
    from tcv import esporta, lingua
    f = {"message": "messaggio italiano", "message_en": "english message", "severity": "high", "tool": "flow",
         "rule_id": "x", "category": "security", "path": "a.py", "line": 3,
         "trace": [["a.py", 1, "entra qui"]], "trace_en": ["comes in here"],
         "notes": ["Soppresso: motivo"], "notes_en": {"Soppresso: motivo": "Suppressed: reason"}}
    lingua.imposta("en")
    try:
        righe = esporta.righe_risultato(f)
        assert righe[0] == "english message"
        assert any("comes in here" in r for r in righe) and not any("entra qui" in r for r in righe)
        assert esporta._motivo_soppressione(f) == "reason"
    finally:
        lingua.imposta(None)
    assert esporta.righe_risultato(f)[0] == "messaggio italiano"
    assert esporta._motivo_soppressione(f) == "motivo"
