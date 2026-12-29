"""Un progetto che nessuno ha guardato non mostra mai «100»: tutte le uscite che dicono il voto di sicurezza.

La scansione e' vera (tre file Go, Java e PHP, senza Opengrep), come le uscite: terminale, file del report, attestato,
storico, comandi, prompt, cruscotto, riepilogo, rapporti, giro di notte, notifica e confronto. Il voto del codice e'
messo a 64 apposta: cosi' un 100 da qualunque parte e' quello della sicurezza."""

import dataclasses
import json
import re
from datetime import datetime, timedelta, timezone

import pytest
from test_esporta import leggi_pdf

from tcv import attestato, automazione, chiedi, comandi, engine, progetti, prompt, voto
from tcv.cli import main
from tcv.comandi import carica, esegui
from tcv.history import render_dashboard
from tcv.scoring import compute

FILE = {"Main.java": "class Main { public static void main(String[] a) { System.out.println(a.length); } }\n",
        "index.php": "<?php\necho strlen('ciao');\n", "main.go": "package main\n\nfunc main() {}\n"}
CENTO = re.compile(r"(?<![\d.,#/])100(?![\d%]| / \()")  # non il 100 di «64/100» (la scala) ne' quello della formula


@pytest.fixture(autouse=True)
def _altrove(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(automazione, "_SCHTASKS", None)
    monkeypatch.setattr(automazione, "_INVIA", None)
    monkeypatch.setattr(voto, "_si_puo_avere", lambda tool: True)
    monkeypatch.setattr(engine, "compute", lambda f, c=None: dataclasses.replace(compute(f, c), quality=64))


@pytest.fixture
def progetto(tmp_path):
    d = tmp_path / "negozio"
    d.mkdir()
    for nome, testo in FILE.items():
        (d / nome).write_text(testo, encoding="utf-8")
    (d / ".tcv.toml").write_text('[scan]\ndisable = ["opengrep"]\n', encoding="utf-8")
    return d


def leggibile(testo: str) -> str:
    """Il testo che si legge di una pagina: senza stile, script e tag; dei grafici restano le etichette, tranne la
    scala (0, 25, 50, 75 e 100 a sinistra), che c'e' sempre."""
    testo = re.sub(r"<(style|script)\b.*?</\1>", " ", testo, flags=re.S)
    testo = re.sub(r"<text[^>]*>\s*\d+\s*</text>", " ", testo)
    return re.sub(r"<[^>]+>", " ", testo)


def senza_cento(dove: str, testo: str, parola="non valutabile"):
    trovato = CENTO.search(testo)
    assert not trovato, f"{dove}: {testo[max(0, trovato.start() - 80):trovato.end() + 40]!r}"
    if parola:
        assert parola in testo.lower(), f"{dove}: manca «{parola}»\n{testo[:600]}"


def test_scansione_e_file_del_report(progetto, tmp_path, capsys):
    out = tmp_path / "out"
    formati = "json,html,sarif,md,pr,review,dashboard,txt,pdf"
    assert main(["scan", str(progetto), "--format", formati, "--out", str(out)]) == 0
    senza_cento("terminale", capsys.readouterr().out)
    punteggi = json.loads((out / "report.json").read_text(encoding="utf-8"))["scores"]
    assert (punteggi["security"], punteggi["security_state"], punteggi["quality"]) == (None, "none", 64)
    assert [(v["language"], v["files"], v["missing"], v["reason"]) for v in punteggi["not_checked"]] == [
        ("go", 1, ["opengrep"], "disabled"), ("java", 1, ["opengrep"], "disabled"), ("php", 1, ["opengrep"], "disabled")]
    for nome in ("report.html", "dashboard.html", "report.md", "report-pr.md", "report.txt"):
        testo = (out / nome).read_text(encoding="utf-8")
        senza_cento(nome, leggibile(testo) if nome.endswith(".html") else testo)
    senza_cento("report.pdf", leggi_pdf((out / "report.pdf").read_bytes())["testo"].replace("\n", " "))
    assert "3 file Go, Java e PHP non controllati" in (out / "report.md").read_text(encoding="utf-8")
    senza_cento("review.md", (out / "review.md").read_text(encoding="utf-8"), parola="")

    pagina = leggibile(attestato.crea(out))
    senza_cento("attestato", pagina)
    assert "Attestato di verifica del codice, sicurezza non valutabile" in pagina


def test_comandi_storico_e_richieste_per_claude(progetto):
    for giro in (1, 2):  # due volte: anche il confronto con la volta prima
        ctx = carica(progetto)
        esito = esegui(ctx, "scans.run", {})
        comandi.commit(ctx)
        senza_cento("scans.run", json.dumps(esito, default=str), parola="security=null security_state=none")
        ctx = carica(progetto)
        elenco = esegui(ctx, "scans.list", {})
        assert [(r["security"], r["security_state"]) for r in elenco["data"]] == [(None, "none")] * giro
        senza_cento("scans.list", elenco["text"], parola="")
        if giro == 1:
            letta = esegui(ctx, "scans.read", {"scansione": elenco["data"][0]["nome"]})
            senza_cento("scans.read", json.dumps(letta, default=str), parola="")
    riassunto = esegui(ctx, "summary.read", {})
    assert (riassunto["data"]["score"], riassunto["data"]["security_state"], riassunto["data"]["state"]) == (
        None, "none", "look")
    senza_cento("summary.read", json.dumps(riassunto, default=str, ensure_ascii=False))
    storia = [json.loads(r) for r in (progetto / ".tcv-history.jsonl").read_text(encoding="utf-8").splitlines()]
    assert [(e["security"], e["security_state"]) for e in storia] == [(None, "none")] * 2
    grafico = render_dashboard("negozio", storia)
    senza_cento("storico", leggibile(grafico))
    con_voto = set()
    for a in prompt.ATTIVITA:
        if a.tipo == "main":
            testo = esegui(carica(progetto), "prompt.build", {"activity": a.id})["data"]["prompt"]
            senza_cento(f"prompt {a.id}", testo, parola="")
            con_voto |= {a.id} if "non valutabile" in testo else set()
    assert {"results", "security", "release", "handover"} <= con_voto


def test_progetti_cruscotto_e_rapporti(progetto, tmp_path, capsys):
    inviati = []
    automazione._INVIA = lambda cfg, testo: inviati.append(testo)
    automazione.scrivi_notifiche({"telegram": {"token": "123456789:" + "A" * 35, "chat": "1"}})
    assert main(["progetti", "aggiungi", str(progetto)]) == 0
    capsys.readouterr()
    assert main(["progetti", "verifica"]) == 0
    senza_cento("projects.verify", capsys.readouterr().out)
    elenco = progetti.carica()[0]
    dove = progetti.cartella()
    # la settimana prima il voto c'era ancora: il numero di allora si legge, quello di adesso no
    vecchia = automazione.istantanea(elenco, automazione.righe_cruscotto(elenco),
                                     datetime.now(timezone.utc) - timedelta(days=8))
    vecchia["progetti"][elenco[0]["id"]] |= {"sicurezza": 97, "security_state": "full"}
    automazione.salva_istantanea(vecchia)
    (automazione.cartella_rapporti() / "indice.json").unlink(missing_ok=True)
    assert main(["progetti", "notte", "--tutto"]) == 0
    senza_cento("projects.nightly", capsys.readouterr().out, parola="")
    assert main(["progetti", "settimanale"]) == 0
    capsys.readouterr()
    senza_cento("cruscotto.html", leggibile((dove / "cruscotto.html").read_text(encoding="utf-8")))
    senza_cento("riepilogo.txt", (dove / "riepilogo.txt").read_text(encoding="utf-8"))
    senza_cento("riepilogo.pdf", leggi_pdf((dove / "riepilogo.pdf").read_bytes())["testo"])
    settimanali = sorted(automazione.cartella_settimanali().glob("*.*"))
    assert {f.suffix for f in settimanali} == {".md", ".html"}
    for f in settimanali:
        senza_cento(f.name, leggibile(f.read_text(encoding="utf-8")))
    righe = automazione.righe_cruscotto(elenco)
    novita = automazione.cambi(vecchia, automazione.istantanea(elenco, righe))["progetti"][0]
    senza_cento("rapporto per la chat", automazione.rapporto_progetto(
        elenco[0], righe[elenco[0]["id"]], novita, vecchia["data"] if "data" in vecchia else None,
        datetime.now(timezone.utc)))
    snap = automazione.istantanea(elenco, righe)
    senza_cento("notifica", automazione.testo_notifica({elenco[0]["id"]: [automazione._problema("a" * 40, [
        "high", "security", "opengrep", "x", "main.go", 1, "messaggio"])]}, snap))
    ctx = carica(tmp_path)
    for comando in ("projects.list", "projects.families"):
        esito = esegui(ctx, comando, {})
        senza_cento(comando, json.dumps(esito, default=str, ensure_ascii=False), parola="")
    letto = esegui(ctx, "projects.read", {"progetto": "negozio"})
    senza_cento("projects.read", json.dumps(letto, default=str, ensure_ascii=False), parola="")
    assert all("100" not in t for t in inviati)


def test_confronto_e_domande(progetto, tmp_path, capsys):
    for nome in ("a", "b"):
        (tmp_path / nome).mkdir()
        for f, testo in FILE.items():
            (tmp_path / nome / f).write_text(testo, encoding="utf-8")
    out = tmp_path / "confronto"
    assert main(["confronta", str(tmp_path / "a"), str(tmp_path / "b"), "--path", str(progetto), "--only", "secrets",
                 "--out", str(out)]) == 0
    senza_cento("confronta", capsys.readouterr().out, parola="")
    senza_cento("confronto.html", leggibile((out / "confronto.html").read_text(encoding="utf-8")))
    senza_cento("confronto.md", (out / "confronto.md").read_text(encoding="utf-8"))
    dati = json.loads((out / "confronto.json").read_text(encoding="utf-8"))
    senza_cento("confronto.json", json.dumps(dati), parola='"security_state": "none"')
    ctx = carica(progetto)
    esegui(ctx, "scans.run", {})
    comandi.commit(ctx)
    report = json.loads((progetto / "tcv-report" / "report.json").read_text(encoding="utf-8"))
    assert report["scores"]["security"] is None and "security_state none" in json.dumps(chiedi.STRUMENTI)


def test_require_auto_ferma_la_ci(progetto, tmp_path, capsys):
    """tcv scan --require auto e [gate] require = "auto": codice 3 (copertura incompleta) col motivo."""
    base = ["scan", str(progetto), "--format", "json", "--out", str(tmp_path / "o"), "--no-history"]
    assert main(base) == 0
    assert "opengrep" not in capsys.readouterr().err
    assert main([*base, "--require", "auto"]) == 3
    testo = "".join(capsys.readouterr())
    assert "3 file Go, Java e PHP non controllati" in testo or "opengrep" in testo
    (progetto / ".tcv.toml").write_text('[scan]\ndisable = ["opengrep"]\n[gate]\nrequire = "auto"\n', encoding="utf-8")
    assert main(base) == 3
    for nome in FILE:
        (progetto / nome).unlink()
    (progetto / "LEGGIMI.md").write_text("ciao\n", encoding="utf-8")
    assert main(base) == 0  # niente codice: niente da pretendere


def test_un_progetto_guardato_ha_il_numero_senza_parole(progetto, monkeypatch, capsys, tmp_path):
    """Lo stesso progetto con un motore che lo guarda: il numero torna, senza «parziale»."""
    monkeypatch.setattr(engine, "valuta", lambda *_: voto.Copertura("full", []))
    assert main(["scan", str(progetto), "--format", "txt", "--out", str(tmp_path / "o")]) == 0
    out = capsys.readouterr().out + (tmp_path / "o" / "report.txt").read_text(encoding="utf-8")
    assert "100/100" in out and "parziale" not in out and "non valutabile" not in out
