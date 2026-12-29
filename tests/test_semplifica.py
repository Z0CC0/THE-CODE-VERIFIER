"""Lo strumento semplifica da capo a fondo: scansione, gruppo a parte, comandi, correzioni, report, richiesta per Claude.

Le regole una per una sono in test_semplifica_python, test_semplifica_combinazioni, test_semplifica_js e
test_semplifica_gemelle; qui anche PowerShell e i suggerimenti di clippy.
"""

from __future__ import annotations

import json
import textwrap

import pytest

from tcv import correzioni_semplifica, engine, lingua, sintesi
from tcv.comandi import REPORT_DIR, carica, commit, esegui
from tcv.letture import albero_python
from tcv.models import Finding, Status
from tcv.runner import run, which
from tcv.semplificazioni import APPLICABILI, REGOLE, powershell, rust
from tcv.semplificazioni.base import CHECK, IDEA, SAFE
from tcv.semplificazioni.python import proposte

UNO = '''"""Prova."""
from __future__ import annotations

import os


def presente(voci, nome):
    trovato = False
    for v in voci:
        if v == nome:
            trovato = True
            break
    return trovato


def conta(testo):
    parole = testo.split()
    conti = {}
    for p in parole:
        if p in conti:
            conti[p] += 1
        else:
            conti[p] = 1
    return conti


def colore(nome):
    if nome == "rosso":
        return "#f00"
    if nome == "verde":
        return "#0f0"
    if nome == "blu":
        return "#00f"
    if nome == "nero":
        return "#000"
    if nome == "bianco":
        return "#fff"
    return "#888"


def separatore():
    return os.sep
'''
GEMELLA = '''

def pulisci(testo, limite):
    righe = testo.split("\\n")
    tenute = [r.strip() for r in righe if r.strip()]
    if len(tenute) > limite:
        tenute = tenute[:limite]
        tenute.append("...")
    corpo = "\\n".join(tenute)
    return corpo.replace("\\t", " ")
'''


def _progetto(cartella, **file):
    for nome, testo in ({"uno.py": UNO, "due.py": GEMELLA.lstrip(), "tre.py": GEMELLA.lstrip()} | file).items():
        (cartella / nome).parent.mkdir(parents=True, exist_ok=True)
        (cartella / nome).write_text(testo, encoding="utf-8", newline="\n")
    return cartella


@pytest.fixture
def progetto(tmp_path):
    """Un progetto controllato: quattro punti da semplificare e nessun problema."""
    d = _progetto(tmp_path / "progetto")
    rapporto = engine.scan(d, only=["semplifica"], cache=False)
    (d / REPORT_DIR).mkdir(exist_ok=True)
    (d / REPORT_DIR / "report.json").write_text(json.dumps(rapporto.to_dict()), encoding="utf-8")
    return d


def _fai(d, comando, **parametri):
    return esegui(carica(d), comando, parametri)["data"]


# ---------------------------------------------------------------- la scansione e il contratto
def test_i_risultati_e_il_voto(progetto):
    dati = json.loads((progetto / REPORT_DIR / "report.json").read_text(encoding="utf-8"))
    trovati = dati["findings"]
    assert sorted(f["rule_id"] for f in trovati) == ["any-all", "group-by", "lookup-table", "twin-functions"]
    assert {(f["tool"], f["category"], f["severity"]) for f in trovati} == {("semplifica", "quality", "info")}
    assert dati["scores"]["quality"] == 100
    assert dati["scores"]["security"] is None  # solo semplifica: nessuno ha guardato la sicurezza (tcv.voto)
    uno = next(f for f in trovati if f["rule_id"] == "any-all")["rewrite"]
    assert set(uno) == {"start", "end", "before", "after", "saved", "level", "risk", "places"}
    assert (uno["start"], uno["end"], uno["saved"], uno["level"], uno["risk"]) == (8, 13, 5, SAFE, None)
    assert uno["before"].startswith("    trovato = False\n")
    assert uno["after"] == "    return any(v == nome for v in voci)"
    assert uno["places"] == [["uno.py", 8, 13]]
    gemelle = next(f for f in trovati if f["rule_id"] == "twin-functions")["rewrite"]
    assert gemelle["level"] == IDEA and len(gemelle["places"]) == 2
    tabella = next(f for f in trovati if f["rule_id"] == "lookup-table")["rewrite"]
    assert tabella["level"] == CHECK and tabella["risk"] and tabella["risk_en"] != tabella["risk"]


def test_summary_read(progetto):
    d = _fai(progetto, "summary.read")
    s = d["simplify"]
    righe = sum(r["saved"] for r in _fai(progetto, "findings.list", bucket="simplify"))
    assert (s["key"], s["count"], s["lines"]) == ("simplify", 4, righe) and s["label"] and s["hint"]
    assert [b["key"] for b in d["buckets"]] == list(sintesi.SECCHI) and len(d["buckets"]) == 4
    assert d["active"] == 0 and all(b["count"] == 0 for b in d["buckets"])
    assert {k: n for k, n in d["not_counted"].items() if n} == {"total": 4, "simplify": 4}
    assert sum(b["count"] for b in d["buckets"]) + d["not_counted"]["total"] == d["all_active"] == 4
    lingua.imposta("en")
    assert _fai(progetto, "summary.read")["simplify"]["label"] == "Can be simplified"


def test_findings_list_dal_risparmio_piu_grande(progetto):
    elenco = _fai(progetto, "findings.list", bucket="simplify")
    risparmi = [r["saved"] for r in elenco]
    assert risparmi == sorted(risparmi, reverse=True) and min(risparmi) >= 3
    assert {r["bucket"] for r in elenco} == {"simplify"}
    assert all(r["title"] and r["where"].count(":") == 1 for r in elenco)
    letto = _fai(progetto, "findings.read", finding=elenco[0]["id"])
    assert letto["rewrite"]["saved"] == risparmi[0]


def test_un_verdetto_vale_subito_e_si_toglie_senza_un_altra_scansione(progetto):
    primo = _fai(progetto, "findings.list", bucket="simplify")[0]
    prima = _fai(progetto, "summary.read")["simplify"]
    ctx = carica(progetto)
    esegui(ctx, "verdicts.add", {"finding": primo["id"], "verdict": "false_positive", "reason": "serve cosi'"})
    commit(ctx)
    dopo = _fai(progetto, "summary.read")["simplify"]
    assert (dopo["count"], dopo["lines"]) == (prima["count"] - 1, prima["lines"] - primo["saved"])
    tutti = _fai(progetto, "findings.list", bucket="simplify", status="all")
    assert primo["id"] in {r["id"] for r in tutti} and all(r["saved"] for r in tutti)
    ctx = carica(progetto)
    esegui(ctx, "verdicts.delete", {"verdict": primo["id"]})
    commit(ctx)
    assert _fai(progetto, "summary.read")["simplify"] == prima


def test_un_report_di_prima_si_legge_come_prima(progetto):
    rapporto = progetto / REPORT_DIR / "report.json"
    dati = json.loads(rapporto.read_text(encoding="utf-8"))
    dati["findings"] = []
    rapporto.write_text(json.dumps(dati), encoding="utf-8")
    s = _fai(progetto, "summary.read")
    assert (s["simplify"]["count"], s["simplify"]["lines"]) == (0, 0) and s["not_counted"]["simplify"] == 0
    vecchio = Finding.from_dict({"tool": "ruff", "rule_id": "F401", "message": "m", "severity": "low",
                                 "category": "quality"})
    assert vecchio.rewrite is None and "rewrite" not in vecchio.to_dict()


def test_min_saved_nella_configurazione(tmp_path):
    d = _progetto(tmp_path / "p", **{".tcv.toml": "[semplifica]\nmin_saved = 5\n"})
    trovati = engine.scan(d, only=["semplifica"], cache=False).findings
    assert {f.rule_id for f in trovati} == {"any-all", "group-by", "twin-functions"}
    assert all((f.rewrite or {})["saved"] >= 5 for f in trovati)
    (d / ".tcv.toml").write_text('[scan]\ndisable = ["semplifica"]\n', encoding="utf-8")
    assert not [f for f in engine.scan(d, cache=False, only=["semplifica", "complexity"]).findings if f.tool == "semplifica"]


def test_collaudi_generati_e_un_commento_ignora(tmp_path):
    d = _progetto(tmp_path / "p", **{
        "tests/test_uno.py": UNO, "generato.py": "# Code generated by strumento. DO NOT EDIT.\n" + UNO,
        "uno.py": UNO.replace("    trovato = False\n", "    trovato = False  # tcv: ignore[any-all]\n")})
    trovati = [f for f in engine.scan(d, only=["semplifica"], cache=False).findings if f.status is Status.ACTIVE]
    assert {f.path for f in trovati} == {"uno.py", "tre.py"} and "any-all" not in {f.rule_id for f in trovati}


def test_un_segreto_nel_prima_non_si_vede(tmp_path):
    chiave = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    testo = UNO.replace('return "#f00"', f'return "{chiave}"')
    d = _progetto(tmp_path / "p", **{"uno.py": testo})
    rapporto = json.dumps(engine.scan(d, only=["semplifica", "secrets"], cache=False).to_dict())
    assert chiave not in rapporto


# ---------------------------------------------------------------- le correzioni
def test_mai_con_tutte(progetto):
    elenco = _fai(progetto, "fixes.list")
    assert {c["regola"] for c in elenco} == {"semplifica/any-all", "semplifica/group-by", "semplifica/lookup-table"}
    ctx = carica(progetto)
    r = esegui(ctx, "fixes.apply", {})
    commit(ctx)
    assert (progetto / "uno.py").read_text(encoding="utf-8") == UNO and "rules=semplifica/<regola>" in r["text"]


def test_per_regola_e_per_id_con_l_import(progetto):
    ctx = carica(progetto)
    esegui(ctx, "fixes.apply", {"rules": "semplifica/group-by"})
    commit(ctx)
    testo = (progetto / "uno.py").read_text(encoding="utf-8")
    assert "from collections import Counter\n" in testo and "return dict(Counter(parole))" in testo
    assert testo.index("from __future__") < testo.index("from collections") and "trovato = False" in testo
    assert albero_python(testo)[0] is not None
    voce = next(c for c in _fai(progetto, "fixes.list") if c["regola"] == "semplifica/lookup-table")
    ctx = carica(progetto)
    esegui(ctx, "fixes.apply", {"fixes": voce["id"]})
    commit(ctx)
    testo = (progetto / "uno.py").read_text(encoding="utf-8")
    assert '.get(nome, "#888")' in testo and "if nome ==" not in testo


def test_se_il_codice_e_cambiato_non_si_propone(progetto):
    (progetto / "uno.py").write_text(UNO.replace("v == nome", "v == nome and v"), encoding="utf-8", newline="\n")
    assert not [c for c in _fai(progetto, "fixes.list") if c["regola"] == "semplifica/any-all"]


def test_edizione_di_rust(tmp_path):
    """Il Cargo.toml piu' vicino al file; quello sopra il progetto non si guarda."""
    from tcv.correzioni_semplifica import _edizione
    p = tmp_path / "p"
    (p / "dentro" / "src").mkdir(parents=True)
    (tmp_path / "Cargo.toml").write_text('[package]\nedition = "2015"\n', encoding="utf-8")
    assert _edizione(p, "src/main.rs") == "2021"
    (p / "Cargo.toml").write_text('[package]\nedition = "2018"\n', encoding="utf-8")
    (p / "dentro" / "Cargo.toml").write_text('[package]\nedition = "2024"\n', encoding="utf-8")
    assert [_edizione(p, f) for f in ("src/main.rs", "dentro/src/lib.rs", "../fuori.rs")] == ["2018", "2024", "2021"]


def test_un_percorso_fuori_dal_progetto_non_si_tocca(progetto):
    """Un report cambiato a mano con `../` nel percorso: niente proposte, e nessun file scritto fuori dalla copia."""
    fuori = progetto.parent / "fuori.py"
    fuori.write_text(UNO, encoding="utf-8", newline="\n")
    report = progetto / "tcv-report" / "report.json"
    testo = report.read_text(encoding="utf-8")
    assert '"uno.py"' in testo
    report.write_text(testo.replace('"uno.py"', '"../fuori.py"'), encoding="utf-8")
    assert not [c for c in _fai(progetto, "fixes.list") if c["file"] != "due.js"]
    assert fuori.read_text(encoding="utf-8") == UNO
    with pytest.raises(ValueError, match="fuori"):
        correzioni_semplifica._copia("../fuori.py", UNO)


def test_una_riscrittura_che_non_si_legge_si_annulla(progetto, monkeypatch):
    from tcv.correzioni import proponi
    correzioni, _note = proponi(progetto, regole={"semplifica/any-all"})
    c, = correzioni
    note: list[str] = []
    assert correzioni_semplifica.provate(progetto, [c], note) == [c] and not note
    c.dopo = "    return any(v == nome for v in voci"
    assert correzioni_semplifica.provate(progetto, [c], note) == []
    assert "annullata" in note[0] and "non si leggerebbe" in note[0]
    c.dopo = "    voci = list(voci)\n" + c.prima
    note.clear()
    assert correzioni_semplifica.provate(progetto, [c], note) == [] and len(note) == 1


# ---------------------------------------------------------------- report, spiegazione, richiesta
def test_nei_report(progetto):
    esegui(carica(progetto), "findings.list", {})
    ctx = carica(progetto)
    esegui(ctx, "findings.export", {"formats": "html,md,sarif"})
    commit(ctx)
    cartella = progetto / REPORT_DIR
    html = (cartella / "report.html").read_text(encoding="utf-8")
    md = (cartella / "report.md").read_text(encoding="utf-8")
    for testo in (html, md):
        assert "Si puo' semplificare" in testo or "Si puo&#x27; semplificare" in testo or "Si può semplificare" in testo
    sarif = json.loads((cartella / "report.sarif").read_text(encoding="utf-8"))
    assert not [r for corsa in sarif["runs"] for r in corsa["results"] if r["ruleId"].startswith("semplifica")]


def test_findings_explain_mostra_il_dopo(progetto):
    primo = next(r for r in _fai(progetto, "findings.list", bucket="simplify") if "lookup-table" in r["nome"])
    testo = esegui(carica(progetto), "findings.explain", {"finding": primo["id"]})["text"]
    assert '.get(nome, "#888")' in testo
    assert "Da controllare: vale se `nome`" in testo


def test_la_richiesta_per_claude(progetto):
    testo = _fai(progetto, "prompt.build", activity="simplify")["prompt"]
    assert testo.index("Il codice che si scrive con meno righe") < testo.index("Le funzioni gemelle")
    assert "Prima:" in testo and "Dopo:" in testo and "Stesso risultato." in testo and "Da controllare:" in testo
    assert "In fondo una tabella: file, righe prima, righe dopo" in testo
    primi = [r["id"] for r in _fai(progetto, "findings.list", bucket="simplify")]
    solo = next(r["id"] for r in _fai(progetto, "findings.list", bucket="simplify") if "any-all" in r["nome"])
    uno = _fai(progetto, "prompt.build", activity="simplify", findings=solo)["prompt"]
    assert len(uno) < len(testo) and "trovato = True" in uno and "Le funzioni gemelle" not in uno and len(primi) == 4


# ---------------------------------------------------------------- PowerShell
PS = """function Grandi($voci) {
    $out = @()
    foreach ($v in $voci) {
        $n = $v * 2
        if ($n -gt 10) {
            $out += $n
        }
    }
    return ,$out
}
"""


def test_powershell():
    p, = powershell.proposte(PS)
    assert (p.regola, p.livello, p.inizio, p.fine, p.risparmio) == ("comprehension", CHECK, 2, 8, 6)
    assert p.dopo == "    $out = @(foreach ($v in $voci) { $n = $v * 2; if ($n -gt 10) { $n } })"
    assert "`@(...)` serve" in str(p.rischio)


@pytest.mark.parametrize("cambia", [
    ("$out += $n", "$out += $n; $altro++"),            # fa anche altro
    ("$out += $n", "$out += $n++"),                    # da solo `$n++` non scrive niente
    ("if ($n -gt 10)", "if ($out.Count -lt 10)"),      # la condizione legge la lista
    ("$out = @()", "$out = @(1)"),                     # non parte vuota
    ("function Grandi($voci) {", "$testo = @\"\nfunction Grandi($voci) {"),   # dentro un testo di piu' righe
    ("function Grandi($voci) {", "<#\nfunction Grandi($voci) {"),              # dentro un commento
])
def test_powershell_non_scatta(cambia):
    assert powershell.proposte(PS.replace(*cambia)) == []


def test_powershell_da_lo_stesso(tmp_path):
    guscio = which("pwsh") or which("powershell")
    if not guscio:
        pytest.skip("PowerShell non c'e'")
    p, = powershell.proposte(PS)
    righe = PS.split("\n")
    righe[p.inizio - 1:p.fine] = [str(p.dopo)]
    prova = ("$casi = @(@(), @(1), @(9), @(1, 6, 9, 9), @(20, $null, 'ab')); foreach ($c in $casi) { "
             "try { $r = Grandi $c; \"$($r.GetType().Name) $($r.Count) $($r -join ',')\" } catch { 'errore' } }\n")
    uscite = []
    for i, testo in enumerate((PS, "\n".join(righe))):
        script = tmp_path / f"{i}.ps1"
        script.write_text(testo + prova, encoding="utf-8")
        uscite.append(run([guscio, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)],
                          timeout=60).stdout.split("\n"))
    assert uscite[0] == uscite[1] and len(uscite[0]) >= 5


# ---------------------------------------------------------------- Rust: i suggerimenti di clippy
RS = """fn porta(testo: Option<&str>) -> u16 {
    // senza testo vale quella comune
    let valore = match testo {
        Some(valore) => valore,
        None => return 8080,
    };
    valore.parse().unwrap_or(8080)
}
"""


def _messaggio(lint="clippy::manual_let_else", nuovo="let Some(valore) = testo else { return 8080 };",
               sicuro="MachineApplicable", righe=(3, 6), colonne=(5, 7)) -> dict:
    return {"code": {"code": lint}, "message": "m", "children": [{"message": "consider writing", "spans": [
        {"file_name": "src/main.rs", "line_start": righe[0], "line_end": righe[1], "column_start": colonne[0],
         "column_end": colonne[1], "suggested_replacement": nuovo, "suggestion_applicability": sicuro}]}]}


def test_rust():
    p = rust.proposta(_messaggio(), RS.split("\n"))
    assert p is not None
    assert (p.regola, p.livello, p.rischio, p.inizio, p.fine, p.risparmio) == ("clippy-rewrite", SAFE, None, 3, 6, 3)
    assert p.dopo == "    let Some(valore) = testo else { return 8080 };"
    assert p.messaggio.endswith("(clippy manual_let_else)")
    p = rust.proposta(_messaggio(sicuro="MaybeIncorrect"), RS.split("\n"))
    assert p is not None and p.livello == CHECK and "clippy non garantisce" in str(p.rischio)


@pytest.mark.parametrize("messaggio", [
    _messaggio(lint="clippy::option_if_let_else"),                           # di gusto: non e' nell'elenco
    _messaggio(nuovo="let Some(valore) = testo else {\n        return 8080\n    };"),   # una riga sola in meno
    _messaggio(nuovo="let Some(valore) = testo else { .. };"),              # uno schema da completare
    _messaggio(nuovo="let Some(valore) = " + "a" * 120 + ";"),               # una riga troppo lunga
    _messaggio(righe=(3, 60)),                                               # il file e' cambiato
    {"code": None, "message": "m", "children": []},
])
def test_rust_non_scatta(messaggio):
    assert rust.proposta(messaggio, RS.split("\n")) is None


def test_rust_un_commento_non_si_perde():
    testo = RS.replace("        None => return 8080,", "        None => return 8080, // la comune")
    p = rust.proposta(_messaggio(), testo.split("\n"))
    assert p is None or "// la comune" in str(p.dopo)


def test_clippy_passa_i_suggerimenti_a_semplifica(tmp_path):
    from tcv.context import build_context
    from tcv.tools.clippy import parse
    d = _progetto(tmp_path / "p", **{"src/main.rs": RS, "Cargo.toml": '[package]\nname = "p"\nversion = "0.1.0"\n'})
    m = _messaggio() | {"level": "warning", "spans": [{"file_name": "src/main.rs", "line_start": 3, "line_end": 6,
                                                       "column_start": 5, "is_primary": True}]}
    uscita = json.dumps({"reason": "compiler-message", "message": m}) + '\n{"reason": "build-finished", "success": true}\n'
    ctx = build_context(d)
    trovati, errori, riuscita = parse(uscita, ctx, "", 3)
    assert [(f.tool, f.rule_id, (f.rewrite or {})["saved"]) for f in trovati] == [("semplifica", "clippy-rewrite", 3)]
    assert riuscita and not errori
    # con un minimo piu' alto il lint acceso apposta non finisce fra i difetti di clippy
    assert parse(uscita, ctx, "", 5)[0] == []


# ---------------------------------------------------------------- le pagine
def test_gli_esempi_delle_pagine_scattano():
    """Il «sbagliato» di ogni pagina Python e' davvero un caso della regola, e il «corretto» non lo e' piu'."""
    from tcv import pagine
    assert set(APPLICABILI) < set(REGOLE)
    for regola in REGOLE:
        pagina = pagine.trova("semplifica", regola)
        assert pagina and pagina["titolo"], regola
        if pagina.get("linguaggio") != "python" or regola == "twin-functions":
            continue
        def regole(testo):
            testo = textwrap.dedent(testo).strip("\n") + "\n"
            albero, errore = albero_python(testo)
            assert albero is not None, errore
            return [p.regola for p in proposte("x.py", testo, albero)]
        assert regole(pagina["sbagliato"]) == [regola]
        assert regole(pagina["corretto"]) == []
