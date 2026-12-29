"""Collaudi della 1.1.6 sui comandi e sulle due lingue (gruppo 6 della lista di lavoro, punti 72-82)."""

import json

import pytest

from tcv.comandi_cli import main as cli
from tests.test_comandi import USO, _io, dati  # noqa: F401  (dati e' la fixture dei dati di prova)


# 72. cifre che non sono 0-9: un errore per l'AI, mai una traccia Python
@pytest.mark.parametrize("argv, dove, opzione, valore", [
    (["findings.list", "--limit", "²"], "findings.list", "--limit", "²"),
    (["events", "--limit", "٣"], "events", "--limit", "٣"),      # una cifra araba: isdigit() e int() la accettano
    (["events", "--after", "³"], "events", "--after", "³"),
    (["inspect", "risultati", "--limit", "1²"], "inspect", "--limit", "1²"),
])
def test_72_limit_e_after_solo_cifre_ascii(dati, capsys, argv, dove, opzione, valore):
    assert cli(argv) == 1
    err = _io(capsys)[1]
    assert "Traceback" not in err
    assert err.strip() == f'{dove}: {opzione}: given "{valore}", accepted: an integer from 0 up'


def test_72_inspect_e_parametri_solo_cifre_ascii(dati, capsys):
    assert cli(["inspect", "risultati.²"]) == 1
    err = _io(capsys)[1]
    assert "Traceback" not in err and err.strip() == 'inspect: risultati.²: no "²" here; there is: positions 0 to 2'
    assert cli(["settings.change", "timeout=٣٠٠", "--dry-run"]) == 1
    assert _io(capsys)[1].strip() == 'settings.change: timeout: given "٣٠٠", accepted: integer'
    assert cli(["scans.dast", "indirizzo=http://localhost:3000", "minuti=²", "--dry-run"]) == 1
    assert _io(capsys)[1].strip() == 'scans.dast: minutes: given "²", accepted: integer'


def test_72_cifre():
    from tcv.letture import cifre
    assert cifre("0") and cifre("0123456789")
    assert not any(cifre(x) for x in ("", "²", "1²", "٣", "１", "-1", "+1", "1.0", " 1", None, 3))


# 81. dettagli della SPEC che check.py non controlla
def test_81_lang_sbagliata_nel_sistema_dei_comandi_e_E8(capsys):
    from tcv.cli import main
    assert main(["--lang", "xx", "status"]) == 1
    err = _io(capsys)[1].strip()
    assert err.startswith("tcv: --lang xx: ") and err.endswith(f"; {USO}")
    assert main(["findings.list", "--lang=xx", "--json"]) == 1
    assert json.loads(_io(capsys)[1])["error"].endswith(f"; {USO}")
    assert main(["--lang", "xx", "tools"]) == 2  # i sottocomandi classici restano come argparse


def test_81_py_non_accetta_json(dati, capsys, tmp_path):
    (tmp_path / "q.py").write_text("print(1)\n", encoding="utf-8")
    assert cli(["py", "q.py", "--json"]) == 1
    assert json.loads(_io(capsys)[1])["error"] == f"tcv: --json does not apply to py; {USO}"
    assert cli(["py", "q.py", "--data", str(dati)]) == 0 and _io(capsys)[0] == "1\n"


def _script(tmp_path, testo: str):
    (tmp_path / "s.jsonl").write_bytes(testo.encode("utf-8"))
    return ["run", str(tmp_path / "s.jsonl"), "--dry-run"]


def test_81_run_righe_solo_su_a_capo(dati, capsys, tmp_path):
    riga = json.dumps({"id": "verdicts.list"})
    # U+2028, U+0085, \x0c non dividono le righe e non si tolgono: la riga 1 non e' JSON (regola 106)
    for sep in ("\u2028", "\x85", "\x0c"):
        assert cli(_script(tmp_path, riga + sep + riga + "\n")) == 1
        assert _io(capsys)[1].strip() == f"line 1: tcv: la riga non e' JSON; {USO}"
    # spazi, tab e \r intorno si tolgono; \r\n vale come a capo
    assert cli(_script(tmp_path, " \t" + riga + " \r\n\r\n# c\r\n" + riga + "\r\n")) == 0
    assert _io(capsys)[0].count("ok verdicts.list: ") == 2
    assert cli(_script(tmp_path, "\u2028# commento\n")) == 1  # non e' un commento: comincia con U+2028
    assert _io(capsys)[1].startswith("line 1: tcv: la riga non e' JSON;")


@pytest.mark.parametrize("riga, cosa", [
    ('[1]', 'ogni riga e\' {"id": ..., "params": {...}}'),
    ('{"id": 5}', "«id» manca o non e' un testo"),
    ('{"params": {}}', "«id» manca o non e' un testo"),
    ('{"id": null}', "«id» manca o non e' un testo"),
    ('{"id": 5, "x": 1}', "chiave sconosciuta «x»"),       # prima la chiave sconosciuta, poi l'id (regola 106)
    ('{"id": "verdicts.list", "params": null}', "«params» deve essere un oggetto"),
    ('{"id": "verdicts.list", "params": {"verdetto": NaN}}', "la riga non e' JSON"),
    ('{"id": "verdicts.list", "params": {"n": 99999999999999999999}}', "la riga non e' JSON"),
    ('{"id": "verdicts.list", "params": {"n": 1e400}}', "la riga non e' JSON"),
    ('{"id": "verdicts.list", "params": {"n": "\\ud800"}}', "la riga non e' JSON"),
    ('{"id": "verdicts.list", "params": ' + "[" * 100 + "]" * 100 + "}", "la riga non e' JSON"),
])
def test_81_run_controlli_della_riga(dati, capsys, tmp_path, riga, cosa):
    assert cli(_script(tmp_path, riga + "\n")) == 1
    assert _io(capsys)[1].strip() == f"line 1: tcv: {cosa}; {USO}"


def test_81_numeri_enormi(dati, capsys, tmp_path):
    assert cli(["findings.list", "--limit", "99999999999999999999"]) == 1
    assert _io(capsys)[1].strip() == 'findings.list: --limit: given "99999999999999999999", accepted: an integer from 0 up'
    assert cli(["events", "--after", "9223372036854775808"]) == 1
    assert cli(["events", "--after", "9223372036854775807"]) == 0
    _io(capsys)
    assert cli(["settings.change", "timeout=99999999999999999999", "--dry-run"]) == 1
    assert _io(capsys)[1].strip() == 'settings.change: timeout: given "99999999999999999999", accepted: integer'
    assert cli(["settings.change", "--params", '{"timeout": 99999999999999999999}', "--dry-run"]) == 1
    assert _io(capsys)[1].strip() == f"tcv: --params non e' JSON; {USO}"
    (tmp_path / "p.json").write_text('{"timeout": NaN}', encoding="utf-8")
    assert cli(["settings.change", "--params-file", str(tmp_path / "p.json"), "--dry-run"]) == 1
    assert _io(capsys)[1].strip() == f"tcv: --params-file non contiene JSON; {USO}"
    assert cli(["settings.change", "escludi=[1e999]", "--dry-run"]) == 1  # una lista dal terminale: JSON rigoroso
    assert _io(capsys)[1].strip() == 'settings.change: exclude: given "[1e999]", accepted: list'


def test_81_argomenti_vuoti(dati, capsys):
    casi = [(["status", ""], '«status» non vuole argomenti, dato ""'),
            (["verdicts.list", ""], 'argomento senza «=»: ""'),
            (["verdicts.list", "a b"], 'argomento senza «=»: "a b"'),
            (["verdicts.list", "=x"], "nome vuoto prima di «=»: =x"),
            (["verdicts.list", "a..b=x"], "nome vuoto prima di «=»: a..b=x"),
            (["verdicts.list", ".a=x"], "nome vuoto prima di «=»: .a=x"),
            (["run", ""], 'il file "" non si apre')]
    for argv, cosa in casi:
        assert cli(argv) == 1, argv
        assert _io(capsys)[1].strip() == f"tcv: {cosa}; {USO}", argv


# 80. nomi della versione 7 rimasti
def test_80_niente_nomi_v7_nell_aiuto_e_nelle_pagine(capsys):
    from pathlib import Path

    from tcv import comandi
    from tcv.cli import main
    radice = Path(__file__).resolve().parents[1]
    assert "tcv stato" not in (radice / "CLAUDE.md").read_text(encoding="utf-8")
    with pytest.raises(SystemExit):
        main(["--help"])
    assert "tcv stato" not in _io(capsys)[0]
    from tcv.tools.guida import Guida
    assert "stato" not in Guida.description
    # i nomi della v8 (2.4, regola 26), con quelli di prima ancora importabili
    assert comandi.CommandError is comandi.ErroreComando and comandi.NOT_COMMANDS is comandi.NON_COMANDI


# 82. nomi fissi in inglese in tutto il registro, i nomi italiani di prima come sinonimi
_GIA_INGLESI = {  # i nomi che erano gia' inglesi prima della 1.1.6 (gli altri vengono dalle tabelle di nomi.py)
    "10", "5", "activity", "ask_first", "baseline", "batch", "bucket", "bug", "bugs", "build", "bytes", "cache", "chat",
    "ci_setup", "claude", "commit", "complexity", "confirmed", "count", "counted", "critical", "date", "dependabot",
    "dependency", "deps", "description", "en", "expert", "false_positive", "file", "fix_one", "handover", "high", "id",
    "info", "install_claude_hook", "it", "list_only", "low", "max", "max_findings", "medium", "message", "mode",
    "none", "nothing", "ok", "preferences", "proceed", "prompt", "pyright", "quality", "recheck", "release",
    "remove_claude_hook", "report", "results", "review", "runner", "schema", "scope", "secret", "simplify", "start",
    "state", "supply-chain", "timeout", "token", "uncertain", "user", "write", "xhigh"}
# i nomi nati gia' in inglese dopo la 1.1.6 (senza un nome italiano di prima, quindi non in nomi.py)
_GIA_INGLESI |= {"security_state"}  # quanto vale il voto di sicurezza (tcv.voto)
_GIA_INGLESI |= {"window"}  # preferences.change window=... (la misura della finestra, finestra/src/schermo.rs)


def _inglesi() -> set:
    from tcv import nomi
    out = set(_GIA_INGLESI) | set(nomi.PARAMETRI.values()) | set(nomi.CHIAVI.values()) | set(nomi.AREE.values())
    out |= set(nomi.TIPI.values()) | set(nomi.VALORI.values())
    for cid in nomi.COMANDI.values():
        out |= set(cid.split("."))
    return out


def _italiani() -> set:
    """I nomi italiani di prima che non sono anche nomi inglesi (come «test» o «cache»)."""
    from tcv import nomi
    vecchi = set(nomi.PARAMETRI) | set(nomi.CHIAVI) | set(nomi.AREE) | set(nomi.TIPI) | set(nomi.VALORI)
    for cid in nomi.COMANDI:
        vecchi |= set(cid.split("."))
    return vecchi - _inglesi()


def test_82_ogni_nome_del_registro_e_inglese():
    """Area, azione, parametro, tipo, valore fisso e campo: ognuno nelle tabelle di nomi.py o gia' inglese.
    Un nome nuovo in italiano fa fallire questo collaudo: va scritto in inglese o aggiunto a nomi.py."""
    from tcv.comandi import AREE, REGISTRO, RIFERIMENTI, TIPI_BASE
    inglesi, italiani = _inglesi(), _italiani()
    assert {"risultati", "gravita", "soglia", "aggiungi", "nome", "attivi"} <= italiani
    for cid, c in REGISTRO.items():
        nomi = set(cid.split(".")) | set(c.params) | set(c.fields or []) | set(c.example)
        nomi |= {s["type"] for s in c.params.values()} - set(TIPI_BASE)
        nomi |= {v for s in c.params.values() for v in s.get("values") or []}
        assert nomi <= inglesi and not nomi & italiani, (cid, sorted(nomi - inglesi), sorted(nomi & italiani))
    assert set(AREE) <= inglesi and set(RIFERIMENTI) <= inglesi and set(RIFERIMENTI.values()) <= inglesi


def test_82_i_nomi_italiani_di_prima_restano_accettati(dati):
    from tcv import nomi
    from tcv.comandi import REGISTRO, controlla, id_comando
    vecchi = dict(nomi.COMANDI)
    vecchi.update({"risultati.elenco": "findings.list", "impostazioni.leggi": "settings.read", "ci.mostra": "ci.show",
                   "impostazioni.cambia": "settings.change", "verdetti.leggi": "verdicts.read", "ci.leggi": "ci.show"})
    for vecchio, nuovo in vecchi.items():
        assert nuovo in REGISTRO and id_comando(vecchio) == nuovo, vecchio
    for cid, c in REGISTRO.items():  # ogni esempio scritto con i nomi italiani dei parametri da' gli stessi valori
        italiano = {c.interni[k]: v for k, v in c.example.items()}
        assert controlla(cid, italiano) == controlla(cid, c.example), cid
    assert controlla("risultati.list", {"stato": "attivi", "gravita": "high"}) == {"status": "active",
                                                                                  "severity": "high"}
    assert controlla("scansioni.fuzz", {"funzione": "a:b", "ingresso": "testo"})["input"] == "text"
    with pytest.raises(Exception, match="severity: given twice"):  # lo stesso parametro con i due nomi
        controlla("findings.list", {"gravita": "high", "severity": "low"})


def test_82_dalla_riga_di_comando(dati, capsys, tmp_path):
    assert cli(["risultati.list", "gravita=high", "--fields", "nome,gravita", "--json"]) == 0  # tutto italiano
    out = json.loads(_io(capsys)[0])
    assert out["id"] == "findings.list" and list(out["data"][0]) == ["id", "name", "severity"]
    assert cli(["exec", "findings.list", "--params", '{"stato": "tutti"}', "status=active", "--json"]) == 0
    assert len(json.loads(_io(capsys)[0])["data"]) == 2  # l'ultimo vince, anche con un nome di prima
    assert cli(["describe", "settings.cambia"]) == 0
    assert _io(capsys)[0].startswith("settings.change: ")
    assert cli(["inspect", "settings.soppressioni.0.regola"]) == 0 and _io(capsys)[0].strip() == '"B101"'
    script = tmp_path / "s.jsonl"
    script.write_text('{"id": "verdetti.list", "params": {"verdetto": "confirmed"}}\n'
                      '{"id": "progetti.list", "params": {}}\n', encoding="utf-8")
    assert cli(["run", str(script), "--json"]) == 0
    assert [r["id"] for r in json.loads(_io(capsys)[0])] == ["verdicts.list", "projects.list"]


@pytest.mark.parametrize("argv", [
    ["findings.read", "finding=9e6e6d85"], ["findings.list"], ["projects.list"], ["settings.read"], ["scans.list"],
    ["tools.list", "--limit", "2"], ["rules.read", "rule=bandit/B608"], ["suppressions.list"], ["verdicts.list"],
    ["inspect", "settings"], ["inspect", "projects"], ["status"]])
def test_82_chiavi_inglesi_nelle_risposte(dati, capsys, argv):
    italiane = _italiani()
    assert cli(argv + ["--json"]) == 0, _io(capsys)
    trovate = set()

    def giro(v):
        if isinstance(v, dict):
            trovate.update(k for k in v if k in italiane)
            for x in v.values():
                giro(x)
        elif isinstance(v, list):
            for x in v:
                giro(x)
    giro(json.loads(_io(capsys)[0]))
    assert not trovate, (argv, trovate)


# 81. ogni opzione dei comandi classici ha il suo aiuto, nelle due lingue
@pytest.mark.parametrize("lingua", ["it", "en"])
def test_81_ogni_opzione_ha_un_aiuto(lingua):
    import argparse

    from tcv import lingua as _lingua
    from tcv.cli import build_parser
    _lingua.imposta(lingua)
    try:
        senza = []

        def giro(p, nome):
            for a in p._actions:
                if isinstance(a, argparse._SubParsersAction):
                    for n, sp in a.choices.items():
                        giro(sp, f"{nome} {n}")
                elif a.option_strings and not isinstance(a, argparse._HelpAction) and not a.help:
                    senza.append(f"{nome} {a.option_strings[0]}")
        giro(build_parser(), "tcv")
    finally:
        _lingua.imposta("it")
    assert not senza, senza


# 81. un solo plurale sbagliato in meno: «1 correzione», non «1 correzioni» (né «1 fixes»)
def test_81_singolare_e_plurale_nei_testi():
    from tcv import lingua
    from tcv.lingua import N_, tr_n
    for lingua_, uno, tre in (("it", "applicata 1 correzione in un file", "applicate 3 correzioni in 2 file"),
                              ("en", "applied 1 fix in one file", "applied 3 fixes in 2 files")):
        lingua.imposta(lingua_)
        try:
            def testo(n, f):
                return (tr_n(N_("applicata {n} correzione"), N_("applicate {n} correzioni"), n=n)
                        + tr_n(N_(" in un file"), N_(" in {n} file"), n=f))
            assert (testo(1, 1), testo(3, 2)) == (uno, tre)
        finally:
            lingua.imposta("it")


# 75. scans.api: in inglese l'errore nomina il parametro giusto e scrive «nothing» per un valore non dato
@pytest.mark.parametrize("parametri, atteso", [
    (["schema=https://api.esempio.it/openapi.json"], "scans.api: remote: given nothing, accepted: api.esempio.it "),
    (["schema=https://api.esempio.it/openapi.json", "remote=false"], "scans.api: remote: given false, accepted: "),
    (["schema=openapi.json"], "scans.api: url: given nothing, accepted: "),
])
def test_75_scans_api_parametro_giusto_in_inglese(dati, capsys, parametri, atteso):
    from tcv.cli import main
    (dati / "openapi.json").write_text('{"openapi": "3.0.0", "paths": {}}', encoding="utf-8")
    assert main(["--lang", "en", "scans.api", *parametri, "--data", str(dati), "--json"]) == 1
    err = json.loads(_io(capsys)[1])
    assert err["error"].startswith(atteso) and err["param"] == atteso.split(": ")[1], err


# 78. niente inglese nell'uscita italiana (fuori dalle parti fisse della guida), niente italiano in quella inglese
def test_78_testi_nella_lingua_giusta(dati, capsys):
    from tcv.cli import main
    assert main(["report.write", "formats=docx", "--data", str(dati)]) == 1
    assert _io(capsys)[1].strip() == ('report.write: formats: given "docx", accepted: txt, pdf o txt,pdf '
                                      '(separati da virgola)')
    assert main(["--lang", "en", "report.write", "formats=docx", "--data", str(dati)]) == 1
    assert "accepted: txt, pdf or txt,pdf (separated by commas)" in _io(capsys)[1]
    assert main(["settings.change", 'exclude=["vendor/"]', "--data", str(dati)]) == 0
    _io(capsys)
    assert main(["inspect", "settings.exclude", "--fields", "id", "--data", str(dati)]) == 1
    assert _io(capsys)[1].startswith("tcv: --fields does not apply to inspect (qui c'e' una lista di valori semplici)")
    assert main(["--lang", "en", "inspect", "settings.fail_on", "--fields", "id", "--data", str(dati)]) == 1
    assert _io(capsys)[1].startswith("tcv: --fields does not apply to inspect (here there is a value that is not a "
                                     "list); usage: ")
    assert main(["preferences.read", "--data", str(dati)]) == 0
    assert "(da nessuna scelta, quella del sistema)" in _io(capsys)[0]


# 73. niente italiano nell'uscita inglese: testi scritti senza tr(), valori e chiavi dei dati
def test_73_niente_italiano_in_inglese(dati, capsys):
    from tcv.cli import main
    en = ["--lang", "en"]
    assert main([*en, "notifications.read", "--data", str(dati), "--json"]) == 0
    out = json.loads(_io(capsys)[0])
    assert out["data"]["telegram"] == "not configured" and out["text"].startswith("telegram: not configured\n")
    assert "\nenabled: true\n" in out["text"]
    assert main(["notifications.read", "--data", str(dati)]) == 0
    assert _io(capsys)[0].startswith("telegram: non configurata\n")
    assert main([*en, "scans.dast", "url=http://localhost:3000", "show=true", "--data", str(dati)]) == 0
    assert "<temporary folder>" in _io(capsys)[0]
    assert main([*en, "verdicts.delete", "verdict=9e6e6d85", "--data", str(dati), "--dry-run"]) == 0
    assert _io(capsys)[0].startswith('deleted 9e6e6d85 "')
    from tcv import nomi
    assert nomi.in_inglese({"codice_morto": False, "esposizione": None, "fiducia": "alta", "prima_vista": None,
                            "scade_sla": None, "esempio": False}) == {
        "dead_code": False, "exposure": None, "trust": "alta", "first_seen": None, "sla_due": None,
        "in_example": False}


# 74. il report riletto nell'altra lingua: limiti, formula del punteggio e dettagli degli strumenti
def _report_74(root):
    from tcv import scoring
    limiti = ["L'analisi statica non trova errori di logica (es. ordini rifiutati, calcoli sbagliati): servono test che "
              "eseguono il programma.", "Il punteggio e' indicativo e dipende dagli strumenti effettivamente eseguiti."]
    return {"schema": 1, "tool": "THE CODE VERIFIER", "version": "0", "started": "2026-12-26T09:00:00+00:00",
            "platform": "test", "root": str(root),
            "project": {"files": 1, "languages": {"python": 1}, "stack": {}, "git_repo": False, "config": None},
            "scores": {"security": 100, "quality": 100, "security_weight": 0.0, "quality_weight": 0.0,
                       "formula": scoring.formula()},  # in italiano
            "baseline": None, "coverage_gaps": [], "warnings": [],
            "tools": [{"name": "ruff", "state": "ok", "detail": "regole: F,E9 e 45 regole di difetti", "findings": 0,
                       "duration_s": 0.1, "version": "1"},
                      {"name": "lychee", "state": "ok", "findings": 0, "duration_s": 0.1, "version": "1",
                       "detail": "3 file Markdown; solo link locali e ancore, senza rete"}],
            "summary": {"active": 0, "suppressed": 0, "reviews_applied": 0, "pending_review": 0, "cache_hits": 0},
            "findings": [], "limits": limiti}


def test_74_report_riletto_in_inglese(tmp_path):
    from tcv import lingua
    from tcv.engine import ScanResult
    from tcv.report import render_html
    limiti_en = ["Static analysis does not find logic errors (e.g. rejected orders, wrong calculations): you need "
                 "tests that run the program.", "The score is indicative and depends on the tools that actually ran."]
    dettagli_en = ["rules: F,E9 and 45 defect rules", "3 Markdown files; local links and anchors only, no network"]
    # una scansione nuova (in italiano) salva i testi di TCV nelle due lingue
    nuova = ScanResult.from_report(_report_74(tmp_path))
    nuova.saved = None
    dati = json.loads(json.dumps(nuova.to_dict()))
    en = dati["by_language"]["en"]
    assert en["limits"] == limiti_en and en["formula"].startswith("100 / (1 + W/20), W = sum of the weights")
    assert list(en["tools"].values()) == dettagli_en
    assert dati["by_language"]["it"]["tools"]["ruff"] == "regole: F,E9 e 45 regole di difetti"
    # riletta in inglese: tutto in inglese, anche nel report HTML
    lingua.imposta("en")
    for report in (dati, _report_74(tmp_path)):  # dalla 1.1.6 con by_language, e uno di prima (dal catalogo)
        r = ScanResult.from_report(report)
        d = r.to_dict()
        assert d["limits"] == limiti_en, d["limits"]
        assert d["scores"]["formula"].startswith("100 / (1 + W/20), W = sum of the weights")
        assert [t["detail"] for t in d["tools"]] == [x.detail for x in r.runs] == dettagli_en
        html = render_html(r)
        assert "W = sum of the weights" in html and "somma dei pesi" not in html and "regole di difetti" not in html
    lingua.imposta(None)
    assert ScanResult.from_report(dati).to_dict()["scores"]["formula"].startswith("100 / (1 + W/20), W = somma")


# 76. gli esempi delle pagine delle regole in inglese: i commenti e il testo per le persone, non il codice
_PAROLE_IT = set("""il lo la gli le di del della dei degli delle che non con una uno un nel nella nei nelle dal dalla
dai sono e' c'e' senza solo quando dopo prima questo questa ogni niente anche piu' gia' ancora sotto sopra dentro fuori
tutti tutte altri altre legge scritto scritta vero vera viene resta diventa serve qui cosi' perche' oppure poi mai
sempre nessun nessuna nessuno ma se da al alla si cosa dove risposta giorni migrazione""".split())  # niente «per», «ai»


def _italiano(testo: str) -> bool:
    """Un pezzo con parole italiane comuni; i nomi delle regole fra parentesi quadre (ignore[non-literal-import]) no."""
    import re
    testo = re.sub(r"\[[^\]]*\]", "", testo)
    return any(p.lower() in _PAROLE_IT for p in re.findall(r"[A-Za-zàèéìòù]+'?", testo))


def _pezzi_degli_esempi(pagine_):
    from tcv import pagine
    for pid, p in pagine_.items():
        for campo in ("sbagliato", "corretto"):
            for riga in p[campo].splitlines():
                for inizio, fine in pagine.commenti(riga, p["linguaggio"]):
                    yield pid, campo, riga[inizio:fine]


def test_76_esempi_delle_pagine_in_inglese():
    from tcv import lingua, pagine
    it = pagine.tutte()
    lingua.imposta("en")
    en = pagine.tutte()
    assert en["lychee/ancora-rotta"]["corretto"] == (
        "## How to install (Windows)\n\nBefore you start, read [the installation](#how-to-install-windows).")
    assert en["bandit/B603"]["corretto"].endswith("# tcv: ignore[B603] program from a fixed list")
    assert 'if (ruolo !== "utente") { /* end of the admin check */ return; }' in en["testo/testo-bidi"]["sbagliato"]
    assert "Before you start" in pagine.testo(en["lychee/ancora-rotta"])
    restano = [f"{pid} {campo}: {pezzo}" for pid, campo, pezzo in _pezzi_degli_esempi(en) if _italiano(pezzo)]
    assert not restano, restano[:10]
    lingua.imposta(None)
    assert pagine.tutte() == it  # l'italiano non cambia
    assert it["bandit/B603"]["corretto"].endswith("# tcv: ignore[B603] programma da un elenco fisso")


def test_76_ogni_riga_tradotta_e_ancora_in_un_esempio():
    from tcv import pagine
    nelle_pagine = {pezzo for _, _, pezzo in _pezzi_degli_esempi(pagine.tutte())}
    assert len(pagine.esempi_en()) > 150
    vecchie = [k for k in pagine.esempi_en() if k not in nelle_pagine]
    assert not vecchie, vecchie[:10]


# 77. i file che TCV scrive nei progetti (tcv.yml, dependabot.yml, le righe aggiunte dalle correzioni) nella lingua
# in uso; il segno di TCV si riconosce nelle due lingue
def _commenti_yaml(testo: str) -> list[str]:
    from tcv import pagine
    return [riga[a:b] for riga in testo.splitlines() for a, b in pagine.commenti(riga, "yaml")]


def test_77_tcv_yml_e_dependabot_in_inglese(tmp_path):
    from tcv import __version__, ci, lingua
    lingua.imposta("en")
    for scritto in (ci.testo("a" * 40), ci.testo_riutilizzabile("a" * 40, "high")):
        assert scritto.startswith(f"# Written by THE CODE VERIFIER (tcv ci installa) {__version__}")
        restano = [c for c in _commenti_yaml(scritto) if _italiano(c)]
        assert not restano, restano
    assert "every Monday: the whole project" in ci.testo(None)
    dependabot = ci.testo_dependabot([("pip", "/"), ("npm", "/web")])
    assert dependabot.startswith(f"# Written by THE CODE VERIFIER (tcv ci dependabot) {__version__}.\n# Every week")
    assert "minor-updates:" in dependabot and not [c for c in _commenti_yaml(dependabot) if _italiano(c)]
    ci.scrivi(tmp_path, ci.testo_riutilizzabile(None))
    lingua.imposta(None)
    # scritto in inglese, riletto in italiano: e' di TCV e aggiornato (anche il riutilizzabile)
    stato = ci.stato(tmp_path)
    assert stato["di_tcv"] and stato["versione"] == __version__ and stato["aggiornato"]
    ci.controlla(tmp_path, "")  # si puo' riscrivere
    assert ci.testo("a" * 40).startswith(f"# Scritto da THE CODE VERIFIER (tcv ci installa) {__version__}.\n")
    assert ci.segno_in(dependabot, ci.SEGNO_DEPENDABOT)


def test_77_righe_aggiunte_dalle_correzioni_in_inglese(tmp_path):
    from tcv import correzioni, lingua
    for rel, testo in {"pnpm-lock.yaml": "", "pnpm-workspace.yaml": "packages:\n  - app\n",
                       "bun.lock": "", ".gitignore": "dist/\n", ".env": "TOKEN=abc\n"}.items():
        (tmp_path / rel).write_text(testo, encoding="utf-8")
    for codice, attese in (("en", ("minimumReleaseAge: 10080  # minutes: 7 days", "# seconds: 7 days")),
                           ("it", ("minimumReleaseAge: 10080  # minuti: 7 giorni", "# secondi: 7 giorni"))):
        lingua.imposta(codice)
        cs, _ = correzioni.proponi(tmp_path, regole={"dipendenze-senza-attesa"})
        nuovi = correzioni.testi_nuovi(tmp_path, cs)
        assert attese[0] in nuovi["pnpm-workspace.yaml"] and attese[1] in nuovi["bunfig.toml"], nuovi
    lingua.imposta("en")
    from tcv.correzioni import Correzione
    from tcv.correzioni_codice import sensibili
    gitignore = sensibili(tmp_path, [".env"], Correzione, [])[0]
    assert gitignore.file == ".gitignore" and "# files with secrets (tcv fix --only file-sensibili)" in gitignore.dopo
    lingua.imposta(None)


# 81. singolare e plurale anche nel riassunto di verdicts.auto (il confronto di tcv scan e' nelle impronte
# di test_complessita13); 73. le parti chiave=valore del riassunto coi nomi inglesi, come requests= e token=
def test_81_riassunto_dei_verdetti(monkeypatch):
    from tcv import comandi, lingua

    class Esito:
        errori = ("x",)
        lotti = 1

        def costo(self, modello):
            return 0.25

        def token_testo(self):
            return "token=5"

    monkeypatch.setattr(comandi, "_salva_esito", lambda ctx, esito, modello: [{"id": "a", "verdict": "false_positive"}])
    giro = comandi._GiroAI(cid="c", modello="m")
    giro.aggiungi(None, Esito(), "m", "giudicati")
    assert giro.parti[-1].startswith("giudicati 1 risultato ")
    assert "cost=$0.25" in giro.parti[-1] and giro.parti[-1].endswith("errors=1")
    lingua.imposta("en")
    try:
        giro.aggiungi(None, Esito(), "m", "judged")
        assert giro.parti[-1].startswith("judged 1 finding ")
    finally:
        lingua.imposta(None)


# 73. le parti chiave=valore scritte senza tr() coi nomi inglesi dei dati, come not_fixed= e to_choose=:
# in tools.download e in projects.verify «errori=», «invariati=» e «mancano=» restavano in italiano
def test_73_chiave_valore_coi_nomi_inglesi(monkeypatch, tmp_path):
    from tcv import download, lingua
    from tcv.comandi import carica, esegui

    def rotto(nome):
        raise download.DownloadError("rete assente")

    monkeypatch.setattr(download, "available", lambda n: True)
    monkeypatch.setattr(download, "fetch", rotto)
    lingua.imposta("en")
    try:
        res = esegui(carica(tmp_path), "tools.download", {"strumenti": "gitleaks"})
    finally:
        lingua.imposta(None)
    assert res["text"] == "downloaded tools nothing errors=1"
    import inspect

    from tcv import comandi
    sorgente = inspect.getsource(comandi)
    assert not [p for p in ('f" errori=', 'f" invariati=', 'f" mancano=') if p in sorgente]
