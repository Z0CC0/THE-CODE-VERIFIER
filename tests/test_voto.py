"""Il voto di sicurezza dice anche quanto vale: chi ha guardato il codice, linguaggio per linguaggio (tcv.voto)."""

import inspect
import re
from types import SimpleNamespace

import pytest

from tcv import lingua, sintesi, voto
from tcv.config import Config
from tcv.context import LANGUAGE_BY_EXT, build_context
from tcv.engine import ScanResult
from tcv.models import Category, Finding, Severity, ToolRun, ToolState
from tcv.non_fidati import requisiti_mancanti
from tcv.scoring import Scores, compute
from tcv.tools import all_tools, languages, semgrep

OK, MANCA, FALLITO, SALTATO = ToolState.OK, ToolState.MISSING, ToolState.FAILED, ToolState.SKIPPED
SOLO_INCLUSE = "opengrep + taint-intrafile; regole: regole incluse; " + voto.SOLO_INCLUSE.format(
    elenco="p/default", errore="rete vietata")


@pytest.fixture(autouse=True)
def _si_possono_avere(monkeypatch):
    """I collaudi non dipendono da cosa sa installare questo computer: tutto, tranne cio' che si fa a mano ovunque."""
    monkeypatch.setattr(voto, "_si_puo_avere", lambda tool: tool.name not in ("brakeman", "psalm", "pysa"))


def _progetto(tmp_path, **quanti):
    """Un progetto con `quanti` file per estensione (py=3, dart=1)."""
    for est, n in quanti.items():
        for i in range(n):
            (tmp_path / f"f{i}.{est}").write_text("x = 1\n", encoding="utf-8")
    return build_context(tmp_path)


def _valuta(ctx, cfg=None, **stati):
    """Lo stato del voto con questi strumenti: opengrep=OK, flow_js=(OK, "dettaglio")."""
    runs = []
    for nome, come in stati.items():
        stato, dettaglio = come if isinstance(come, tuple) else (come, "")
        runs.append(ToolRun(nome.replace("_", "-"), stato, dettaglio))
    return voto.valuta(ctx, ctx, cfg or Config(), runs)


def _voci(c):
    return {v["language"]: (v["state"], v["missing"], v["reason"]) for v in c.not_checked}


# ---------------------------------------------------------------- la tabella
def test_la_tabella_ha_ogni_linguaggio_e_solo_motori_di_sicurezza():
    riconosciuti = set(LANGUAGE_BY_EXT.values()) | {"powershell"}
    assert set(voto.MOTORI) == riconosciuti == set(voto.NOMI)
    motori = {m for elenco in voto.MOTORI.values() for m in elenco}
    assert motori <= {t.name for t in all_tools()}
    assert not motori & {"ruff", "mypy", "pyright", "eslint", "clippy", "shellcheck", "phpstan", "rubocop", "pmd",
                         "cppcheck", "golangci-lint"}


def test_le_frasi_riconosciute_nei_dettagli_sono_quelle_degli_strumenti():
    """voto.py riconosce dal dettaglio che opengrep ha usato solo le regole incluse e che spotbugs e' senza plugin: se
    gli strumenti cambiano frase questo collaudo se ne accorge."""
    unite = lambda modulo: re.sub(r'"\s*\n\s*"', "", inspect.getsource(modulo))
    assert voto.SOLO_INCLUSE in unite(semgrep) and voto.SENZA_PLUGIN in unite(languages)
    for codice in lingua.LINGUE:
        assert voto._dice(lingua.tr_in(codice, voto.SOLO_INCLUSE, elenco="p/default", errore="x"), voto.SOLO_INCLUSE)
        assert not voto._dice(lingua.tr_in(codice, "{motore}; regole: {elenco}", motore="opengrep", elenco="p/default"),
                              voto.SOLO_INCLUSE)


# ---------------------------------------------------------------- gli stati
def test_nessuno_ha_guardato(tmp_path):
    ctx = _progetto(tmp_path, java=1, php=1, go=1)
    c = _valuta(ctx, opengrep=MANCA, spotbugs=MANCA, gitleaks=OK)
    assert c.security_state == "none" and {v["files"] for v in c.not_checked} == {1}
    assert _voci(c) == {x: ("none", ["opengrep"], "not_installed") for x in ("java", "php", "go")}
    assert list(c.not_checked[0]) == ["language", "files", "state", "missing", "reason"]
    punteggi = compute([], c)
    assert punteggi.security is None and punteggi.quality == 100 and punteggi.to_dict()["security"] is None
    assert _valuta(ctx, opengrep=OK).security_state == "full"


def test_un_motore_previsto_manca_fallisce_o_e_spento(tmp_path):
    ctx = _progetto(tmp_path, py=3)
    assert _valuta(ctx, flow=OK, bandit=OK, opengrep=OK).not_checked == []
    for stato, motivo in ((FALLITO, "failed"), (MANCA, "not_installed")):
        c = _valuta(ctx, flow=OK, bandit=stato, opengrep=OK)
        assert c.security_state == "partial" and _voci(c) == {"python": ("partial", ["bandit"], motivo)}
    c = _valuta(ctx, Config(disable=["bandit"]), flow=OK, bandit=SALTATO, opengrep=OK)
    assert _voci(c) == {"python": ("partial", ["bandit"], "disabled")}
    assert _voci(_valuta(ctx, flow=OK)) == {"python": ("partial", ["bandit", "opengrep"], "not_selected")}
    assert _voci(_valuta(ctx, flow=OK, bandit=FALLITO)) == {"python": ("partial", ["bandit", "opengrep"], "mixed")}
    assert compute([], c).security == 100  # parziale: il numero resta


def test_lo_strumento_facoltativo_non_rende_parziale(tmp_path):
    ctx = _progetto(tmp_path, java=2)
    (tmp_path / "pom.xml").write_text("<project/>", encoding="utf-8")
    assert _valuta(ctx, opengrep=OK, spotbugs=MANCA).security_state == "full"
    assert _valuta(ctx, opengrep=OK, spotbugs=FALLITO).security_state == "full"
    # con il plugin di sicurezza SpotBugs guarda davvero, senza trova solo difetti
    assert _valuta(ctx, opengrep=MANCA, spotbugs=(OK, "con Find Security Bugs")).security_state == "partial"
    assert _valuta(ctx, opengrep=MANCA, spotbugs=(OK, voto.SENZA_PLUGIN)).security_state == "none"
    assert _valuta(ctx, opengrep=MANCA, spotbugs=(OK, "")).security_state == "none"


def test_linguaggio_senza_motore_conta_dal_dieci_per_cento(tmp_path):
    (tmp_path / "a").mkdir()
    ctx = _progetto(tmp_path / "a", rs=19, dart=1)
    c = _valuta(ctx, rust=OK)
    assert c.security_state == "full" and _voci(c) == {"dart": ("none", [], "no_engine")}  # si dice lo stesso
    assert voto.in_cento(compute([], c)) == "100/100" and "Dart" in voto.avviso(compute([], c))
    (tmp_path / "b").mkdir()
    assert _valuta(_progetto(tmp_path / "b", rs=9, dart=1), rust=OK).security_state == "partial"
    (tmp_path / "c").mkdir()
    assert _valuta(_progetto(tmp_path / "c", dart=4), rust=SALTATO).security_state == "none"


def test_da_installare_a_mano_vale_come_nessun_motore(tmp_path, monkeypatch):
    monkeypatch.setattr(voto, "_si_puo_avere", lambda tool: tool.name != "opengrep")
    ctx = _progetto(tmp_path, py=19, go=1)
    c = _valuta(ctx, flow=OK, bandit=OK, opengrep=MANCA)
    assert c.security_state == "full" and _voci(c) == {"go": ("none", ["opengrep"], "manual_install")}


def test_progetto_senza_codice_come_prima(tmp_path):
    (tmp_path / "LEGGIMI.md").write_text("ciao\n", encoding="utf-8")
    c = _valuta(build_context(tmp_path), gitleaks=OK)
    assert (c.security_state, c.not_checked) == ("full", []) and compute([], c).security == 100


def test_contano_solo_i_file_scritti_a_mano(tmp_path):
    for rel, testo in (("app.rs", "fn main() {}\n"), ("tests/prova.go", "package p\n"), ("esempi/a.php", "<?php\n"),
                       ("vendor2/b.go", "// Code generated by protoc. DO NOT EDIT.\npackage p\n"),
                       ("c.min.js", "var a=1\n")):
        (tmp_path / rel).parent.mkdir(exist_ok=True)
        (tmp_path / rel).write_text(testo, encoding="utf-8")
    c = _valuta(build_context(tmp_path), rust=OK, opengrep=MANCA, flow_js=MANCA)
    assert (c.security_state, c.not_checked) == ("full", [])


@pytest.mark.parametrize("codice", lingua.LINGUE)
def test_opengrep_senza_rete_guarda_solo_i_linguaggi_delle_regole_incluse(tmp_path, codice):
    ctx = _progetto(tmp_path, py=2, go=1)
    dettaglio = lingua.tr_in(codice, voto.SOLO_INCLUSE, elenco="p/default", errore="rete vietata")
    c = _valuta(ctx, flow=OK, bandit=OK, opengrep=(OK, dettaglio))
    assert c.security_state == "partial" and _voci(c) == {"go": ("none", ["opengrep"], "rules_not_available")}


def test_scansione_parziale_guarda_i_linguaggi_dei_file_cambiati(tmp_path):
    ctx = _progetto(tmp_path, py=2, go=1)
    ctx.limit_to({"f0.py"}, "HEAD")
    assert _valuta(ctx, flow=OK, bandit=OK, opengrep=OK).security_state == "full"
    ctx.limit_to({"f0.go"}, "HEAD")
    assert _valuta(ctx, flow=SALTATO, bandit=SALTATO, opengrep=MANCA).security_state == "none"


def test_progetto_non_fidato_gli_strumenti_saltati_apposta_non_mancano(tmp_path, monkeypatch):
    monkeypatch.setattr(voto, "_si_puo_avere", lambda tool: True)
    ctx = _progetto(tmp_path, php=1)
    (tmp_path / "psalm.xml").write_text("<psalm/>", encoding="utf-8")
    (tmp_path / "vendor").mkdir()
    (tmp_path / "vendor" / "autoload.php").write_text("<?php\n", encoding="utf-8")
    assert _valuta(ctx, opengrep=OK, psalm=MANCA).security_state == "partial"
    assert _valuta(ctx, Config(untrusted=True), opengrep=OK, psalm=SALTATO).security_state == "full"


# ---------------------------------------------------------------- le parole
def test_le_parole_nelle_due_lingue(monkeypatch):
    nessuno = Scores(None, 90, 0, 0, 0, "none", [
        {"language": x, "files": 1, "state": "none", "missing": ["opengrep"], "reason": "not_installed"}
        for x in ("java", "php", "go")])
    meta = Scores(85, 90, 0, 0, 0, "partial", [
        {"language": "python", "files": 4, "state": "partial", "missing": ["bandit", "flow"], "reason": "failed"}])
    assert voto.in_cento(nessuno) == voto.numero(nessuno) == "non valutabile"
    assert voto.avviso(nessuno) == ("Sicurezza non valutabile: 3 file Java, PHP e Go non controllati: manca opengrep.")
    assert (voto.in_cento(meta), voto.numero(meta)) == ("85/100 (parziale)", "85 (parziale)")
    assert voto.avviso(meta) == ("Voto di sicurezza parziale: 4 file Python controllati solo in parte: non sono riusciti "
                                 "bandit e flow.")
    assert voto.in_cento({"security": 70}) == "70/100" and voto.in_cento({}) == "-" and not voto.avviso({"security": 70})
    monkeypatch.setenv("TCV_LANG", "en")
    assert voto.in_cento(nessuno) == "cannot be rated" and voto.in_cento(meta) == "85/100 (partial)"
    assert voto.avviso(nessuno) == "Security cannot be rated: 3 Java, PHP and Go files not checked: opengrep is missing."


def test_un_numero_accanto_a_non_valutabile_non_si_mostra():
    """Anche se un dato scritto a mano avesse il numero, con lo stato none non si legge."""
    assert voto.valore({"security": 100, "security_state": "none"}) is None


# ---------------------------------------------------------------- report di prima
def test_un_report_di_prima_si_legge_come_prima(tmp_path):
    ctx = _progetto(tmp_path, go=1)
    r = ScanResult(tmp_path, "2026-12-01T10:00:00+00:00", ctx, Config(), [], [], compute([]))
    vecchio = r.to_dict()
    assert "security_state" not in vecchio["scores"] and "not_checked" not in vecchio["scores"]
    letto = ScanResult.from_report(vecchio, tmp_path)
    assert (letto.scores.security, letto.scores.security_state) == (100, None)
    assert voto.in_cento(letto.scores) == "100/100" and letto.to_dict()["scores"] == vecchio["scores"]


def test_un_report_non_valutabile_si_rilegge(tmp_path):
    ctx = _progetto(tmp_path, go=1)
    runs = [ToolRun("opengrep", MANCA, "")]
    r = ScanResult(tmp_path, "2026-12-01T10:00:00+00:00", ctx, Config(), runs, [],
                   compute([], voto.valuta(ctx, ctx, Config(), runs)))
    letto = ScanResult.from_report(r.to_dict(), tmp_path)
    assert letto.scores == r.scores and letto.scores.security is None
    # rifare il conto (un verdetto nuovo) non fa comparire un numero
    assert compute(letto.findings, letto.scores).security is None


# ---------------------------------------------------------------- la frase grande
def _fonte(tmp_path, punteggi, risultati=(), strumenti=(), lacune=()):
    report = {"started": "2026-12-29T10:00:00+00:00", "version": "1.2.0", "root": str(tmp_path), "scores": punteggi,
              "tools": [{"name": n, "state": s, "detail": d} for n, s, d in strumenti], "coverage_gaps": list(lacune)}
    trovati = [Finding(tool="ruff", rule_id=f"X{i}", message="m", severity=sev, category=Category.BUG,
                       path="a.py", line=i + 1).to_dict() | {"status": "active"} for i, sev in enumerate(risultati)]
    return SimpleNamespace(nome="prova", progetto=None, codice=tmp_path, dati=tmp_path, report=report, findings=trovati,
                           verdetto=lambda f: f.get("review") or {})


SENZA_GO = [{"language": "go", "files": 3, "state": "none", "missing": ["opengrep"], "reason": "not_installed"}]


@pytest.mark.parametrize("sicurezza, stato_voto, codice, trovati, stato, frase", [
    (100, "full", 90, [], "ok", "Tutto a posto: nessun problema grave"),
    (80, "full", 50, [Severity.LOW], "ok", "Tutto a posto: nessun problema grave"),
    (38, "full", 90, [Severity.MEDIUM] * 3, "look", "Nessun problema grave, ma 3 da guardare"),
    (79, "full", 90, [Severity.MEDIUM], "look", "Nessun problema grave, ma 1 da guardare"),
    (95, "full", 49, [Severity.LOW] * 2, "look", "Nessun problema grave, ma 2 da guardare"),
    (100, "partial", 90, [Severity.LOW], "look", "Nessun problema grave, ma 1 da guardare"),
    (100, "partial", 90, [], "look", "Nessun problema trovato, ma non tutto il codice è stato controllato"),
    (None, "none", 90, [Severity.LOW], "look", "Non valutabile: 3 file Go non controllati"),
    (None, "none", 90, [Severity.HIGH], "fix", "Da sistemare: 1 problema grave"),
    (20, "partial", 90, [Severity.HIGH] * 2, "fix", "Da sistemare: 2 problemi gravi"),
    (100, None, 90, [], "ok", "Tutto a posto: nessun problema grave"),               # report di prima
    (38, None, 90, [Severity.MEDIUM], "look", "Nessun problema grave, ma 1 da guardare"),
])
def test_la_frase_grande_non_contraddice_i_voti(tmp_path, sicurezza, stato_voto, codice, trovati, stato, frase):
    punteggi = {"security": sicurezza, "quality": codice}
    if stato_voto:
        punteggi |= {"security_state": stato_voto, "not_checked": [] if stato_voto == "full" else SENZA_GO}
    d = sintesi.riassunto(_fonte(tmp_path, punteggi, trovati))
    assert (d["state"], d["verdict"]) == (stato, frase)
    assert (d["score"], d["security_state"]) == (sicurezza, stato_voto)


def test_la_schermata_non_dice_due_volte_la_stessa_cosa(tmp_path):
    """Frase grande, riga dei voti e note si completano: i file scoperti una volta, il motore che manca una volta."""
    strumenti = [("opengrep", "missing", ""), ("lychee", "missing", ""), ("flow", "ok", "")]
    lacune = ["opengrep: non installato", "lychee: non installato"]
    nessuno = sintesi.riassunto(_fonte(tmp_path, {"security": None, "quality": 90, "security_state": "none",
                                                  "not_checked": SENZA_GO}, [], strumenti, lacune))
    assert "sicurezza" not in nessuno["detail"]
    assert nessuno["notes"] == ["Controllo incompleto: manca opengrep (guarda la sicurezza di Go); mancano anche lychee."]
    grave = sintesi.riassunto(_fonte(tmp_path, {"security": None, "quality": 90, "security_state": "none",
                                                "not_checked": SENZA_GO}, [Severity.HIGH], strumenti, lacune))
    assert grave["detail"].startswith("voto sicurezza non valutabile · ")
    meta = sintesi.riassunto(_fonte(tmp_path, {"security": 85, "quality": 90, "security_state": "partial",
                                               "not_checked": SENZA_GO}, [], strumenti, lacune))
    assert meta["detail"].startswith("voto sicurezza 85/100 (parziale) · ")
    assert " ".join([meta["verdict"], meta["detail"], *meta["notes"]]).count("opengrep") == 1


def test_il_linguaggio_senza_motore_si_dice_anche_col_voto_intero(tmp_path):
    poco = [{"language": "dart", "files": 1, "state": "none", "missing": [], "reason": "no_engine"}]
    d = sintesi.riassunto(_fonte(tmp_path, {"security": 100, "quality": 90, "security_state": "full",
                                            "not_checked": poco}))
    assert d["state"] == "ok" and d["notes"] == ["TCV non ha un motore di sicurezza per Dart (1 file)."]


def test_ogni_motore_con_il_suo_motivo(tmp_path):
    """Nello stesso linguaggio un motore manca e un altro e' fallito: la nota li distingue."""
    voci = [{"language": "python", "files": 3, "state": "partial", "missing": ["bandit", "opengrep"], "reason": "mixed"}]
    d = sintesi.riassunto(_fonte(tmp_path, {"security": 100, "quality": 90, "security_state": "partial",
                                            "not_checked": voci}, [],
                                 [("bandit", "failed", "x"), ("opengrep", "missing", "")]))
    assert d["notes"] == ["Controllo incompleto: non è riuscito bandit (guarda la sicurezza di Python); manca opengrep "
                          "(guarda la sicurezza di Python)."]


# ---------------------------------------------------------------- require auto
def test_require_auto_sceglie_i_motori_del_progetto():
    s = Scores(90, 90, 0, 0, 0, "partial", SENZA_GO + [
        {"language": "dart", "files": 9, "state": "none", "missing": [], "reason": "no_engine"}])
    runs = [ToolRun("flow", OK)]
    assert requisiti_mancanti(runs, ["auto"], s) == ["3 file Go non controllati: manca opengrep"]  # Dart non si puo' avere
    assert requisiti_mancanti(runs, ["auto", "gitleaks"], s)[1] == "gitleaks: non lanciato"
    assert requisiti_mancanti(runs, ["auto", "flow"], Scores(90, 90, 0, 0, 0, "full", [])) == []
    assert requisiti_mancanti(runs, ["flow"], s) == []  # senza auto conta solo cio' che e' chiesto per nome


def test_un_voto_parziale_non_e_mai_verde():
    from tcv import cruscotto, voto
    pieno, meta = {"security": 100, "security_state": "full"}, {"security": 100, "security_state": "partial"}
    assert (voto.per_colore(pieno), voto.per_colore(meta)) == (100, voto.VERDE - 1)
    assert voto.per_colore({"security": 20, "security_state": "partial"}) == 20
    assert voto.per_colore({"security": None, "security_state": "none"}) is None
    assert cruscotto._stato(pieno)[1] == "buono" and cruscotto._stato(meta)[1] == "da guardare"
