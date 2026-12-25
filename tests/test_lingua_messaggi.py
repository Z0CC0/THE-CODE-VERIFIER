"""I messaggi dei risultati scritti dai controlli di TCV in italiano e in inglese (M_, messaggio_di, percorso_di,
note_di): l'italiano resta il testo canonico, l'inglese si salva a parte e si mostra quando serve."""

from __future__ import annotations

import ast
import json
import string
import textwrap
from importlib import resources
from pathlib import Path

from tcv import lingua
from tcv.lingua import M_, messaggio_di, note_di, percorso_di, unisci
from tcv.models import Category, Finding, Severity

SORGENTE = Path(lingua.__file__).resolve().parent


# ------------------------------------------------------------------ (1) ogni modello ha la sua voce inglese
def _chiamate_m():
    """Ogni chiamata M_(...) nel codice di tcv: (file, riga, primo argomento come nodo)."""
    for f in sorted(SORGENTE.rglob("*.py")):
        albero = ast.parse(f.read_text(encoding="utf-8"))
        for nodo in ast.walk(albero):
            if isinstance(nodo, ast.Call) and isinstance(nodo.func, ast.Name) and nodo.func.id == "M_":
                yield f.relative_to(SORGENTE).as_posix(), nodo.lineno, (nodo.args[0] if nodo.args else None)


def _segnaposto(testo: str) -> set[str]:
    return {campo for _, campo, _, _ in string.Formatter().parse(testo) if campo is not None}


def test_ogni_modello_e_un_testo_fisso():
    sbagliati = [f"{f}:{n}" for f, n, primo in _chiamate_m()
                 if not (isinstance(primo, ast.Constant) and isinstance(primo.value, str))]
    assert not sbagliati, f"M_ vuole un testo fisso come primo argomento (niente f-string o variabili): {sbagliati}"


def test_ogni_modello_ha_l_inglese():
    catalogo = lingua.catalogo("en")
    modelli = {primo.value: f"{f}:{n}" for f, n, primo in _chiamate_m()
               if isinstance(primo, ast.Constant) and isinstance(primo.value, str)}
    assert len(modelli) > 20
    mancanti = {m: dove for m, dove in modelli.items() if m not in catalogo}
    assert not mancanti, f"{len(mancanti)} messaggi senza inglese in lingue/en/messaggi.json: {list(mancanti.items())[:10]}"
    diversi = [m for m in modelli if m in catalogo and _segnaposto(m) != _segnaposto(catalogo[m])]
    assert not diversi, diversi[:10]


def test_messaggi_json_senza_doppioni_con_gli_altri_cataloghi():
    cartella = resources.files("tcv") / "lingue" / "en"
    messaggi = json.loads((cartella / "messaggi.json").read_text(encoding="utf-8"))
    altri: set[str] = set()
    for f in cartella.iterdir():
        if f.name.endswith(".json") and f.name != "messaggi.json":
            altri |= set(json.loads(f.read_text(encoding="utf-8")))
    doppi = sorted(set(messaggi) & altri)
    assert not doppi, doppi[:10]
    # Ogni voce e' usata da un M_ o da un tr()/N_ del codice
    nel_codice = lingua.chiavi_del_sorgente()
    vecchie = [k for k in messaggi if k not in nel_codice]
    assert not vecchie, vecchie[:10]


# ------------------------------------------------------------------ il Testo
def test_testo_si_comporta_come_l_italiano():
    t = M_("'{nome}' ha complessita' {n} (soglia {soglia}): difficile da testare e da verificare, dividerla in parti",
           nome="f", n=20, soglia=15)
    assert isinstance(t, str) and isinstance(t, lingua.Testo)
    assert t == "'f' ha complessita' 20 (soglia 15): difficile da testare e da verificare, dividerla in parti"
    assert t.en.startswith("'f' has complexity 20 (threshold 15)")
    assert json.dumps({"m": t}) == json.dumps({"m": str(t)})
    lingua.imposta("en")  # la lingua in uso non cambia il Testo
    assert str(M_("usati qui")) == "usati qui" and M_("usati qui").en == "used here"


def test_testo_dentro_un_testo_e_unioni():
    t = M_("entra: {cosa}", cosa=M_("parametro '{nome}' della richiesta web", nome="corpo"))
    assert t == "entra: parametro 'corpo' della richiesta web"
    assert t.en == "comes in: the 'corpo' parameter of the web request"
    u = M_("usati qui") + " (x)"
    assert (str(u), u.en) == ("usati qui (x)", "used here (x)")
    v = "y: " + M_("usati qui")
    assert (str(v), v.en) == ("y: usati qui", "y: used here")
    w = unisci("; ", [M_("usati qui"), "z"])
    assert (str(w), w.en) == ("usati qui; z", "used here; z")


# ------------------------------------------------------------------ il Finding
def _finding(**kw) -> Finding:
    base = {"tool": "x", "rule_id": "r", "message": "m", "severity": Severity.LOW, "category": Category.BUG}
    return Finding(**{**base, **kw})


def test_finding_salva_l_inglese_a_parte():
    f = _finding(message=M_("usati qui"), trace=[["a.py", 1, M_("usati qui")], ["a.py", 2, "x = 1"]])
    assert type(f.message) is str and f.message == "usati qui" and f.message_en == "used here"
    assert [type(p[2]) for p in f.trace] == [str, str]
    assert f.trace_en == ["used here", "x = 1"]
    d = f.to_dict()
    assert d["message"] == "usati qui" and d["message_en"] == "used here"
    assert Finding.from_dict(json.loads(json.dumps(d))).message_en == "used here"


def test_finding_senza_traduzione_non_scrive_le_chiavi_nuove():
    d = _finding(message="testo di uno strumento esterno").to_dict()
    assert not {"message_en", "trace_en", "notes_en", "notes_it"} & set(d)


def test_imposta_messaggio():
    f = _finding(message=M_("usati qui"))
    f.imposta_messaggio("altro")
    assert (f.message, f.message_en) == ("altro", None)
    f.imposta_messaggio(M_("usati qui") + ": z")
    assert (f.message, f.message_en) == ("usati qui: z", "used here: z")
    f.imposta_messaggio(f.testo_messaggio() + " (2)")
    assert (f.message, f.message_en) == ("usati qui: z (2)", "used here: z (2)")


def test_note_nella_lingua_della_scansione_con_l_altra_a_parte():
    f = _finding()
    f.downgrade(M_("usati qui"))
    assert f.notes == ["Gravita' ridotta: usati qui"]
    assert f.notes_en == {"Gravita' ridotta: usati qui": "Severity lowered: used here"}
    assert note_di(f) == ["Gravita' ridotta: usati qui"]
    lingua.imposta("en")
    assert note_di(f) == ["Severity lowered: used here"]
    g = _finding()
    g.downgrade(M_("usati qui"))  # scansione in inglese: la nota e' in inglese, l'italiano a parte
    assert g.notes == ["Severity lowered: used here"]
    lingua.imposta("it")
    assert note_di(g) == ["Gravita' ridotta: usati qui"]


# ------------------------------------------------------------------ la visualizzazione
def test_messaggio_di_dizionario_e_finding():
    d = {"message": "usati qui", "message_en": "used here", "trace": [["a.py", 3, "usati qui"]],
         "trace_en": ["used here"]}
    assert messaggio_di(d) == "usati qui"
    assert percorso_di(d) == [["a.py", 3, "usati qui"]]
    lingua.imposta("en")
    assert messaggio_di(d) == "used here"
    assert messaggio_di(Finding.from_dict({**d, "tool": "x", "rule_id": "r", "severity": "low",
                                           "category": "bug"})) == "used here"
    assert percorso_di(d) == [["a.py", 3, "used here"]]
    assert percorso_di({**d, "trace_en": ["a", "b"]}) == [["a.py", 3, "usati qui"]]  # lunghezza diversa: l'originale


# ------------------------------------------------------------------ (2) controlli veri, in italiano e in inglese
_FLOW = {"app.py": textwrap.dedent("""
    from flask import Flask, request
    import os
    app = Flask('x')

    def esegui(c):
        os.system(c)

    @app.post('/a')
    def a():
        esegui(request.args['c'])
""")}


def _flow(lingua_scansione: str):
    from tcv.tools.flow import analyze
    lingua.imposta(lingua_scansione)
    trovati, _ = analyze(_FLOW)
    lingua.imposta(None)
    return trovati


def test_flow_italiano_invariato_e_inglese():
    it, en = _flow("it"), _flow("en")
    assert [f.to_dict() for f in it] == [f.to_dict() for f in en]  # la lingua della scansione non cambia nulla
    f = it[0]
    assert f.message.startswith("Dati esterni (richiesta web (request.args)) arrivano a un comando di sistema: ")
    assert [p[2] for p in f.trace] == ["entra: richiesta web (request.args)", "passa a esegui()", "usati qui"]
    assert f.message_en.startswith("External data (web request (request.args)) reaches a system command: ")
    assert f.trace_en == ["comes in: web request (request.args)", "passed to esegui()", "used here"]


def test_complessita_italiano_e_inglese(tmp_path):
    from tcv.config import Config
    from tcv.context import build_context
    from tcv.tools.complexity import Complexity

    corpo = "".join(f"    if x == {i}:\n        return {i}\n" for i in range(20))
    (tmp_path / "a.py").write_text(f"def esegui(x):\n{corpo}", encoding="utf-8")
    run = Complexity().execute(build_context(tmp_path), Config(), tmp_path)
    f = run.findings[0]
    assert f.message == ("'esegui' ha complessita' 21 (soglia 15): difficile da testare e da verificare, "
                         "dividerla in parti")
    assert f.message_en == "'esegui' has complexity 21 (threshold 15): hard to test and review, split it into smaller parts"


# ------------------------------------------------------------------ (3) impronte uguali in italiano e in inglese
def _scansione(root: Path, codice: str, monkeypatch) -> dict:
    from tcv.cli import main
    out = root / f"report-{codice}"
    monkeypatch.chdir(root)
    assert main(["--lang", codice, "scan", str(root / "progetto"), "--only", "flow,complexity", "--no-cache",
                 "--no-history", "--out", str(out), "--format", "json"]) in (0, 1)
    lingua.imposta(None)
    return json.loads((out / "report.json").read_text(encoding="utf-8"))


def test_impronte_uguali_tra_italiano_e_inglese(tmp_path, monkeypatch):
    progetto = tmp_path / "progetto"
    progetto.mkdir()
    for nome, testo in _FLOW.items():
        (progetto / nome).write_text(testo, encoding="utf-8")
    it = _scansione(tmp_path, "it", monkeypatch)
    en = _scansione(tmp_path, "en", monkeypatch)
    assert it["findings"] and len(it["findings"]) == len(en["findings"])
    for a, b in zip(it["findings"], en["findings"], strict=True):
        assert (a["fingerprint"], a["message"], a.get("message_en")) == (b["fingerprint"], b["message"], b.get("message_en"))
    assert any(f.get("message_en") for f in it["findings"])


# ------------------------------------------------------------------ (4) un report vecchio, senza message_en
def test_report_vecchio_senza_traduzioni(tmp_path):
    from tcv.engine import ScanResult
    vecchio = {"tool": "flow", "rule_id": "external-to-shell", "message": "Dati esterni (x) arrivano a un comando",
               "severity": "critical", "category": "security", "path": "a.py", "line": 3, "cwe": [], "confidence": None,
               "status": "active", "notes": ["una nota"], "also_reported_by": [], "original_severity": None,
               "package": None, "fixed_in": None, "aliases": [], "snippet": [], "trace": [["a.py", 1, "entra: x"]],
               "fingerprint": "f" * 40, "baseline": None, "review": None}
    f = Finding.from_dict(vecchio)
    assert f.message_en is None and f.trace_en is None
    lingua.imposta("en")
    assert messaggio_di(f) == messaggio_di(vecchio) == "Dati esterni (x) arrivano a un comando"
    assert percorso_di(vecchio) == [["a.py", 1, "entra: x"]] and note_di(vecchio) == ["una nota"]
    assert "message_en" not in f.to_dict()
    assert ScanResult  # il report si legge con le stesse funzioni di sempre (vedi test_lingua_rapporti)


# ------------------------------------------------------------------ il resto del percorso dei messaggi
def test_frase_del_percorso_nelle_due_lingue(tmp_path, monkeypatch):
    progetto = tmp_path / "progetto"
    progetto.mkdir()
    for nome, testo in _FLOW.items():
        (progetto / nome).write_text(testo, encoding="utf-8")
    it = _scansione(tmp_path, "it", monkeypatch)["findings"][0]
    en = _scansione(tmp_path, "en", monkeypatch)["findings"][0]
    assert it["notes"][0].startswith("L'input arriva da una richiesta web (request.args) in app.py alla riga 11")
    assert en["notes"][0].startswith("The input comes from web request (request.args) in app.py at line 11")
    assert it["notes_en"][it["notes"][0]] == en["notes"][0] and en["notes_it"][en["notes"][0]] == it["notes"][0]
    assert note_di(en, "it") == it["notes"] and note_di(it, "en") == en["notes"]
    lingua.imposta("en")
    assert note_di(it) == en["notes"] and messaggio_di(it) == it["message_en"]


def test_voce_risultato_in_inglese_con_le_stesse_chiavi():
    from tcv.comandi import voce_risultato
    d = _finding(message=M_("usati qui"), trace=[["a.py", 1, M_("usati qui")]]).to_dict()
    d["fingerprint"] = "a" * 40
    it = voce_risultato(d)
    assert it["message"] == "usati qui" and not {"message_en", "trace_en", "notes_en", "notes_it"} & set(it)
    lingua.imposta("en")
    en = voce_risultato(d)
    assert set(en) == set(it) and en["message"] == "used here" and en["trace"] == [["a.py", 1, "used here"]]
    vecchio = {k: v for k, v in d.items() if k not in ("message_en", "trace_en")}
    assert voce_risultato(vecchio)["message"] == "usati qui"  # report vecchio: l'italiano


def test_regole_di_tcv_per_opengrep_anche_in_inglese(tmp_path):
    import yaml

    from tcv.context import build_context
    from tcv.tools.semgrep import BUNDLED_RULES, parse
    for file in sorted(BUNDLED_RULES.glob("*.yml")):
        for regola in yaml.safe_load(file.read_text(encoding="utf-8"))["rules"]:
            assert regola["metadata"].get("message_en"), regola["id"]
    uscita = {"results": [{"check_id": "rules.tcv-python-verify-false", "path": str(tmp_path / "a.py"),
                           "start": {"line": 1}, "extra": {"message": "Verifica  del certificato\nTLS disattivata",
                                                           "severity": "WARNING",
                                                           "metadata": {"message_en": "TLS check off"}}},
                          {"check_id": "python.lang.x", "path": str(tmp_path / "a.py"), "start": {"line": 2},
                           "extra": {"message": "regola esterna", "metadata": {"message_en": "no"}}}]}
    trovati, _ = parse(json.dumps(uscita), build_context(tmp_path))
    assert (trovati[0].message, trovati[0].message_en) == ("Verifica del certificato TLS disattivata", "TLS check off")
    assert trovati[1].message_en is None  # le regole di altri restano come le scrivono


def test_segreti_coperti_anche_nelle_traduzioni():
    from tcv.enrich import ripulisci
    segreto = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    f = _finding(message=M_("usati qui") + " " + segreto, trace=[["a.py", 1, M_("usati qui") + " " + segreto]])
    f.nota(M_("Soppresso: {motivo}", motivo=segreto))
    ripulisci([f])
    testi = [f.message, f.message_en, *f.trace_en, *f.notes, *f.notes_en, *f.notes_en.values()]
    assert all(segreto not in t for t in testi) and f.message_en == "used here ghp_***"


def test_vex_legge_le_note_italiane_anche_da_una_scansione_in_inglese():
    from tcv.vex import _perche
    lingua.imposta("en")
    f = _finding(category=Category.DEPENDENCY)
    f.downgrade(M_("osv-scanner ha seguito le chiamate: la funzione vulnerabile non viene mai chiamata dal codice"))
    assert "never called" in f.notes[0]
    assert _perche(f)[0] == "vulnerable_code_not_in_execute_path"
