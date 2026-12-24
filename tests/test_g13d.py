"""Gruppo 13, D: le correzioni automatiche, prima e dopo.

- Punto 1: le correzioni degli strumenti (ruff, zizmor, eslint, shellcheck, PSScriptAnalyzer, Opengrep, clippy),
  con strumenti finti dove non sono installati nei collaudi; ruff e' quello vero dell'ambiente, se c'e'.
- Punti 2-7: correzioni di sicurezza e di difetti nel codice Python e JavaScript. Le regole del gruppo B
  (confronto-non-costante, numero-nan) arrivano da risultati finti nel report.
- Punti 8 e 9: correzioni AI piu' affidabili, triage asimmetrico dei falsi positivi e modello locale facoltativo.
  Nessuna chiamata vera: client finti e un server HTTP finto su 127.0.0.1.
"""

import json
import socket
import sys
import textwrap
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

from tcv import autoreview, comandi, correzioni, correzioni_ai, correzioni_sicurezza, correzioni_strumenti
from tcv.comandi import ErroreComando, carica, commit, esegui
from tcv.runner import ProcResult, which

# ================================================================== 1. correzioni degli strumenti
S = correzioni_strumenti
RUFF = which("ruff")
serve_ruff = pytest.mark.skipif(RUFF is None, reason="ruff non installato")

PY_DIFETTI = '''import os
import sys


def f(x):
    if x is "a":
        print(f"ciao")
    return sys.argv


def g(a=[]):
    return a


def h(xs, ys):
    for i in range(3):
        pass
    return list(zip(xs, ys))
'''


def _scrivi(root, file):
    for rel, testo in file.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_bytes(testo.encode("utf-8"))
    return root


@serve_ruff
def test_ruff_sicure_e_proposte(tmp_path):
    _scrivi(tmp_path, {"src/m.py": PY_DIFETTI})
    prop, note = correzioni.proponi(tmp_path, regole={"ruff"})
    per_regola = {c.regola: c for c in prop}
    assert {r for r, c in per_regola.items() if c.sicura} == {"ruff/F401", "ruff/F541", "ruff/F632"}
    assert {r for r, c in per_regola.items() if not c.sicura} == {"ruff/B006"}
    # B905 (zip senza strict) e B007 (variabile del ciclo non usata) zittiscono soltanto: non si propongono
    assert not any(r in per_regola for r in ("ruff/B905", "ruff/B007")) and not note
    dopo = correzioni.testi_nuovi(tmp_path, [c for c in prop if c.sicura])["src/m.py"]
    assert dopo.startswith("import sys\n") and 'if x == "a":' in dopo and 'print("ciao")' in dopo
    assert "def g(a=[]):" in dopo  # la proposta non entra con le sicure
    b006 = per_regola["ruff/B006"]
    assert b006.prima == "def g(a=[]):" and b006.dopo.split("\n") == ["def g(a=None):", "    if a is None:",
                                                                       "        a = []"]
    assert "ruff B006" in b006.motivo


@serve_ruff
def test_ruff_applica_tutte_solo_sicure_poi_per_id(tmp_path):
    _scrivi(tmp_path, {"src/m.py": PY_DIFETTI})
    ctx = carica(tmp_path)
    elenco = esegui(ctx, "correzioni.list", {"regole": "ruff"})
    assert {c["sicura"] for c in elenco["data"]} == {True, False}
    res = esegui(ctx, "correzioni.applica", {"regole": "ruff"})
    commit(ctx)
    assert "da_scegliere=1" in res["text"] and [c["regola"] for c in res["data"]["da_scegliere"]] == ["ruff/B006"]
    testo = (tmp_path / "src/m.py").read_text(encoding="utf-8")
    assert "import os" not in testo and "def g(a=[]):" in testo
    ctx = carica(tmp_path)
    b006 = next(c["id"] for c in esegui(ctx, "correzioni.list", {"regole": "ruff"})["data"] if c["regola"] == "ruff/B006")
    esegui(ctx, "correzioni.applica", {"regole": "ruff", "correzioni": b006})
    commit(ctx)
    assert "def g(a=None):\n    if a is None:\n        a = []\n    return a" in (tmp_path / "src/m.py").read_text(
        encoding="utf-8")
    assert not correzioni.proponi(tmp_path, regole={"ruff"})[0]


@serve_ruff
def test_ruff_righe_decise_dall_utente_non_toccate(tmp_path):
    _scrivi(tmp_path, {"m.py": "import os  # tcv: ignore[F401] serve al plugin\nimport sys\nprint(f'x')\n"})
    prop, _note = correzioni.proponi(tmp_path, regole={"ruff"})
    assert [c.regola for c in prop] == ["ruff/F541"]
    # e ruff stesso rispetta noqa
    _scrivi(tmp_path, {"m.py": "import os  # noqa: F401\n"})
    assert correzioni.proponi(tmp_path, regole={"ruff"})[0] == []


@serve_ruff
def test_ruff_usa_la_configurazione_del_progetto(tmp_path):
    _scrivi(tmp_path, {"pyproject.toml": "[tool.ruff.lint.per-file-ignores]\n\"pkg/*\" = [\"F401\"]\n",
                       "pkg/a.py": "import os\n", "b.py": "import os\n"})
    prop, _note = correzioni.proponi(tmp_path, regole={"ruff"})
    assert [(c.file, c.regola) for c in prop] == [("b.py", "ruff/F401")]


@serve_ruff
def test_ruff_cartella_originale_mai_toccata(tmp_path):
    _scrivi(tmp_path, {"m.py": PY_DIFETTI})
    prima = {p.name for p in tmp_path.rglob("*")}
    correzioni.proponi(tmp_path, regole={"ruff"})
    assert {p.name for p in tmp_path.rglob("*")} == prima
    assert (tmp_path / "m.py").read_text(encoding="utf-8") == PY_DIFETTI


def test_prova_conti():
    from collections import Counter

    assert S._prova_conti(Counter({"F401": 2, "B006": 1}), Counter({"F401": 1, "B006": 1}), "F401") is None
    assert "compaiono" in str(S._prova_conti(Counter({"F401": 1}), Counter({"F821": 1}), "F401"))
    assert "resta" in str(S._prova_conti(Counter({"F401": 1}), Counter({"F401": 1}), "F401"))
    assert "non riverifica" in str(S._prova_conti(Counter(), None, None))
    assert S._prova_python("a.py", "def f(:\n") and S._prova_python("a.sh", "def f(:\n") is None
    assert S._prova_python("a.py", "\ufeffimport os\n") is None  # il BOM in cima va bene


def test_correzioni_dai_cambi_etichette_bom_e_doppioni(tmp_path):
    _scrivi(tmp_path, {"a.yml": "a: 1\nb: 2\nc: 3\nd: 4\ne: 5\n", "b.ps1": "\ufeffx\ny\n", "c.txt": "1\n2\n3\n"})
    cambi = [
        S.Cambio("a.yml", "a: 1\nb: 20\nc: 3\nd: 4\ne: 50\n", "zizmor", "zizmor", True,
                 [(2, "zizmor/bot-conditions", "zizmor bot-conditions: x", True)], solo_etichettate=True),
        S.Cambio("b.ps1", "\ufeffx\nY\n", "psscriptanalyzer", "PSScriptAnalyzer", False),
        S.Cambio("c.txt", "1\n2b\n3\n", "shellcheck/SC1", "uno", True),
        S.Cambio("c.txt", "1\n2b\n3\n", "shellcheck/SC1", "uno", False),  # la stessa, non sicura: via
    ]
    out = S._correzioni(tmp_path, cambi, correzioni.Correzione)
    assert [(c.file, c.riga, c.regola, c.sicura) for c in out] == [
        ("a.yml", 2, "zizmor/bot-conditions", True), ("c.txt", 2, "shellcheck/SC1", True),
        ("b.ps1", 2, "psscriptanalyzer", False)]  # e (riga 5, nessun problema accanto) lasciata
    # il BOM che PSScriptAnalyzer aggiunge non diventa una correzione
    _scrivi(tmp_path, {"d.ps1": "x\n"})
    assert S._correzioni(tmp_path, [S.Cambio("d.ps1", "\ufeffx\n", "p", "p", False)], correzioni.Correzione) == []
    # le righe con tcv: ignore si lasciano
    _scrivi(tmp_path, {"e.yml": "x: 1  # tcv: ignore[self-repository]\ny: 2\nz: 3\n"})
    assert S._correzioni(tmp_path, [S.Cambio("e.yml", "x: 2  # tcv: ignore[self-repository]\ny: 2\nz: 3\n",
                                             "zizmor", "z", False)], correzioni.Correzione) == []
    # zizmor template-injection e artipacked li corregge gia' TCV (template-injection, checkout-token)
    assert S._correzioni(tmp_path, [S.Cambio("e.yml", "x: 1  # tcv: ignore[self-repository]\ny: 20\nz: 3\n",
                                             "zizmor", "z", False, [(2, "zizmor/template-injection", "t", False)])],
                         correzioni.Correzione) == []


def test_applica_diff():
    testo = "a\nb\nc\nd\ne\n"
    diff = "--- a/x\r\n+++ b/x\r\n@@ -1,3 +1,3 @@\r\n a\r\n-b\r\n+B\r\n c\r\n@@ -4,2 +4,3 @@\r\n d\r\n e\r\n+f\r\n\r\n"
    assert S.applica_diff(testo, diff) == "a\nB\nc\nd\ne\nf\n"
    assert S.applica_diff(testo, "@@ -2,1 +2,1 @@\n-x\n+y\n") is None  # non combacia
    assert S.applica_diff("a\nb", "@@ -2 +2 @@\n-b\n\\ No newline at end of file\n+c\n") == "a\nc"
    assert S.applica_diff("a\n", "@@ -0,0 +1,1 @@\n+z\n") == "z\na\n"
    assert S.applica_diff("a\n-- b\n", "@@ -2 +2 @@\n--- b\n+-- c\n") == "a\n-- c\n"


class _Strumento:
    """Un programma finto: risponde a run() secondo gli argomenti, e puo' scrivere nella cartella (la copia)."""

    def __init__(self, monkeypatch, nome, rispondi):
        import tcv.runner

        self.chiamate: list = []
        monkeypatch.setattr(S, "_eseguibile", lambda n: nome if n == nome else None)
        vero = tcv.runner.run

        def finto(cmd, cwd=None, timeout=900, env=None):
            if cmd[0] != nome:
                return vero(cmd, cwd=cwd, timeout=timeout, env=env)
            self.chiamate.append((list(cmd), Path(cwd) if cwd else None))
            return rispondi(list(cmd), Path(cwd) if cwd else None)
        monkeypatch.setattr(tcv.runner, "run", finto)


def test_shellcheck_proposte_dal_diff_e_riverificate(tmp_path, monkeypatch):
    _scrivi(tmp_path, {"run.sh": "#!/bin/bash\nx=`date`\necho $x\ncd /tmp\n"})

    def rispondi(cmd, cwd):
        if "json1" in cmd:
            testo = (cwd / cmd[-1]).read_text(encoding="utf-8") if cwd != tmp_path else None
            commenti = []
            fix: dict = {"replacements": [{}]}
            if testo is None or "`date`" in testo:
                commenti.append({"file": "run.sh", "line": 2, "code": 2006, "message": "Usa $(...)", "fix": fix})
            if testo is None or "echo $x" in testo:
                commenti.append({"file": "run.sh", "line": 3, "code": 2086, "message": "Virgolette", "fix": fix})
            commenti.append({"file": "run.sh", "line": 4, "code": 2164, "message": "cd senza || exit", "fix": fix})
            return ProcResult(1, json.dumps({"comments": commenti}), "")
        codice = next(a for a in cmd if a.startswith("--include=")).removeprefix("--include=")
        diff = {"SC2006": "--- a/run.sh\n+++ b/run.sh\n@@ -2 +2 @@\n-x=`date`\n+x=$(date)\n\n",
                "SC2086": "@@ -3 +3 @@\n-echo $x\n+echo \"$x\"\n",
                "SC2164": "@@ -4 +4 @@\n-cd /tmp\n+cd /tmp || exit\n+exit 1\n"}[codice]
        return ProcResult(1, diff, "")

    _Strumento(monkeypatch, "shellcheck", rispondi)
    prop, note = correzioni.proponi(tmp_path, regole={"shellcheck"})
    assert [(c.regola, c.sicura) for c in prop] == [("shellcheck/SC2006", False), ("shellcheck/SC2086", False)]
    # SC2164: la riverifica (finta) dice che il problema resta: scartata con il motivo
    assert note == ["run.sh: correzione di shellcheck SC2164 scartata: SC2164 resta (1 -> 1)"]
    assert correzioni.testi_nuovi(tmp_path, prop)["run.sh"] == "#!/bin/bash\nx=$(date)\necho \"$x\"\ncd /tmp\n"


ZIZMOR_PRIMA = "on: pull_request_target\njobs:\n  a:\n    if: github.actor == 'dependabot[bot]'\n" \
               "    steps:\n      - uses: actions/checkout/./@v4\n      - run: echo ${{ github.head_ref }}\n"


def test_zizmor_sicure_e_proposte_nella_copia(tmp_path, monkeypatch):
    _scrivi(tmp_path, {".github/workflows/ci.yml": ZIZMOR_PRIMA, ".github/zizmor.yml": "rules: {}\n"})
    wf = ".github/workflows/ci.yml"

    def trovato(ident, riga, disp, titolo):
        return {"ident": ident, "desc": ident, "ignored": False,
                "fixes": [{"title": titolo, "disposition": disp}] if disp else [],
                "locations": [{"symbolic": {"kind": "Primary", "key": {"Local": {"given_path": wf}}},
                               "concrete": {"location": {"start_point": {"row": riga - 1}}}}]}

    def rispondi(cmd, cwd):
        assert cwd != tmp_path, "zizmor deve lavorare nella copia"
        testo = (cwd / wf).read_text(encoding="utf-8")
        if any(a.startswith("--fix=") for a in cmd):
            modo = next(a for a in cmd if a.startswith("--fix=")).removeprefix("--fix=")
            if modo == "safe":
                testo = testo.replace("github.actor", "github.event.pull_request.user.login")
                testo = testo.replace("checkout/./@", "checkout@")
            else:
                testo = testo.replace("echo ${{ github.head_ref }}", "echo $REF\n        env:\n          REF: x")
            (cwd / wf).write_text(testo, encoding="utf-8")
            return ProcResult(0, "", "")
        assert (cwd / ".github/zizmor.yml").is_file()  # la configurazione del progetto c'e' anche nella copia
        out = []
        if "github.actor" in testo:
            out.append(trovato("bot-conditions", 4, "safe", "replace spoofable actor context"))
        if "checkout/./@" in testo:
            out.append(trovato("obfuscation", 6, "safe", "normalize uses path"))
        if "github.head_ref" in testo:
            out.append(trovato("template-injection", 7, "unsafe", "replace expression with environment variable"))
        out.append(trovato("unpinned-uses", 6, None, ""))
        return ProcResult(0, json.dumps(out), "")

    finto = _Strumento(monkeypatch, "zizmor", rispondi)
    prop, note = correzioni.proponi(tmp_path, regole={"zizmor"})
    assert [(c.regola, c.riga, c.sicura) for c in prop] == [("zizmor/bot-conditions", 4, True),
                                                           ("zizmor/obfuscation", 6, True)]
    # template-injection (unsafe-only) lo corregge gia' TCV: il secondo giro non parte nemmeno
    assert not any("--fix=unsafe-only" in c for c, _cwd in finto.chiamate) and not note
    assert (tmp_path / wf).read_text(encoding="utf-8") == ZIZMOR_PRIMA


def test_zizmor_correzione_che_peggiora_scartata(tmp_path, monkeypatch):
    _scrivi(tmp_path, {".github/workflows/ci.yml": "on: push\njobs: {}\n"})
    wf = ".github/workflows/ci.yml"

    def rispondi(cmd, cwd):
        testo = (cwd / wf).read_text(encoding="utf-8")
        if "--fix=safe" in cmd:
            (cwd / wf).write_text(testo.replace("push", "pull_request_target"), encoding="utf-8")
            return ProcResult(0, "", "")
        loc = [{"symbolic": {"key": {"Local": {"given_path": wf}}}, "concrete": {"location": {"start_point": {"row": 0}}}}]
        if "pull_request_target" in testo:
            return ProcResult(0, json.dumps([{"ident": "dangerous-triggers", "locations": loc}]), "")
        return ProcResult(0, json.dumps([{"ident": "obfuscation", "locations": loc,
                                          "fixes": [{"title": "t", "disposition": "safe"}]}]), "")

    _Strumento(monkeypatch, "zizmor", rispondi)
    prop, note = correzioni.proponi(tmp_path, regole={"zizmor"})
    assert prop == [] and "compaiono problemi nuovi: dangerous-triggers (0 -> 1)" in note[0]


def test_eslint_suggerimenti_in_unita_utf16_e_con_bom(tmp_path):
    testo = "\ufeffconst s = \"😀\"; if (x === NaN) {}\nif (!a in b) {}\n"
    _scrivi(tmp_path, {"a.js": testo})
    ctx = SimpleNamespace(rel=lambda p: p)
    senza_bom = testo[1:]
    u16 = lambda s: len(s.encode("utf-16-le")) // 2  # noqa: E731
    a = u16(senza_bom[:senza_bom.index("x === NaN")])
    b = a + u16("x === NaN")
    c = u16(senza_bom[:senza_bom.index("!a in b")])
    voce = {"filePath": "a.js", "messages": [
        {"ruleId": "use-isnan", "line": 1, "message": "NaN", "suggestions": [
            {"desc": "Replace with Number.isNaN.", "fix": {"range": [a, b], "text": "Number.isNaN(x)"}},
            {"desc": "altro", "fix": {"range": [a, b], "text": "no"}}]},
        {"ruleId": "use-isnan", "line": 1, "message": "doppione sovrapposto",
         "suggestions": [{"desc": "x", "fix": {"range": [a + 1, b], "text": "!!"}}]},
        {"ruleId": "no-unsafe-negation", "line": 2, "message": "neg", "suggestions": [
            {"desc": "Negate 'in' expression", "fix": {"range": [c, c + u16("!a in b")], "text": "!(a in b)"}}]},
        {"ruleId": None, "line": 3, "message": "senza regola", "fatal": False}]}
    cambio = S._suggerimenti(tmp_path, ctx, voce)
    assert cambio is not None
    assert cambio.nuovo == "\ufeffconst s = \"😀\"; if (Number.isNaN(x)) {}\nif (!(a in b)) {}\n"
    assert not cambio.sicura and [e[1] for e in cambio.etichette] == ["eslint/use-isnan", "eslint/no-unsafe-negation"]


def test_eslint_con_le_regole_di_tcv_solo_suggerimenti_riverificati(tmp_path, monkeypatch):
    _scrivi(tmp_path, {"a.js": "if (x === NaN) {}\n", "b.js": "if (y === NaN) {}\n"})
    from tcv.tools import extra

    monkeypatch.setattr(extra, "_eslint_ts", lambda: None)
    monkeypatch.setattr(extra.ESLint, "executable", lambda self: "eslint")

    def rispondi(cmd, cwd):
        assert "--fix-dry-run" not in cmd and "-c" in cmd  # niente configurazione del progetto
        voci = []
        for rel in ("a.js", "b.js"):
            if cwd == tmp_path or rel in cmd:
                testo = (cwd / rel).read_text(encoding="utf-8")
                msg = []
                if "=== NaN" in testo:
                    i = testo.index(testo.split("(")[1].split(")")[0])
                    msg.append({"ruleId": "use-isnan", "line": 1, "message": "NaN", "suggestions": [
                        {"desc": "Number.isNaN", "fix": {"range": [i, i + len("x === NaN")],
                                                         "text": "Number.isNaN(x)" if rel == "a.js" else "y.z("}}]})
                if testo.count("(") != testo.count(")"):
                    msg.append({"ruleId": None, "fatal": True, "line": 1, "message": "Parsing error"})
                voci.append({"filePath": str(cwd / rel), "messages": msg})
        return ProcResult(1, json.dumps(voci), "")

    import tcv.runner
    monkeypatch.setattr(tcv.runner, "which", lambda *n: "eslint" if "eslint" in n else None)
    _Strumento(monkeypatch, "eslint", rispondi)
    prop, note = correzioni.proponi(tmp_path, regole={"eslint"})
    assert [(c.file, c.regola, c.sicura, c.dopo) for c in prop] == [
        ("a.js", "eslint/use-isnan", False, "if (Number.isNaN(x)) {}")]
    assert note == ["b.js: suggerimenti di eslint scartati: compaiono problemi nuovi: parse-error (0 -> 1)"]


def test_eslint_con_la_configurazione_del_progetto_solo_se_fidato(tmp_path, monkeypatch):
    _scrivi(tmp_path, {"a.js": "var a = 1;;\n", "eslint.config.js": "export default [];\n"})
    from tcv.tools import extra

    monkeypatch.setattr(extra.ESLint, "executable", lambda self: "eslint")
    visti = []

    def rispondi(cmd, cwd):
        visti.append(cmd)
        if "--fix-dry-run" in cmd:
            assert cmd[cmd.index("--fix-type") + 1] == "problem"
            return ProcResult(0, json.dumps([{"filePath": str(tmp_path / "a.js"), "messages": [],
                                              "output": "var a = 1;\n"}]), "")
        return ProcResult(0, json.dumps([{"filePath": str(tmp_path / "a.js"), "messages": []}]), "")

    import tcv.runner
    monkeypatch.setattr(tcv.runner, "which", lambda *n: "eslint" if "eslint" in n else None)
    _Strumento(monkeypatch, "eslint", rispondi)
    prop, _note = correzioni.proponi(tmp_path, regole={"eslint"})
    assert [(c.regola, c.sicura, c.dopo) for c in prop] == [("eslint", True, "var a = 1;")]
    visti.clear()
    assert correzioni.proponi(tmp_path, regole={"eslint"}, untrusted=True)[0] == []
    assert visti and all("--fix-dry-run" not in c and "-c" in c for c in visti)  # le regole di TCV, non le sue


def test_opengrep_dal_campo_fix(tmp_path):
    testo = "é = 1\nh = hashlib.md5(d)\nk = hashlib.md5(e)\n"
    _scrivi(tmp_path, {"a.py": testo, "b.py": "x = eval(y)\n"})
    dati_b = testo.encode("utf-8")

    def r(path, inizio, fine, fix, cid="python.lang.security.insecure-hash-md5"):
        return {"check_id": cid, "path": path, "start": {"offset": inizio}, "end": {"offset": fine},
                "extra": {"fix": fix, "message": "md5  non e' sicuro"}}
    i = dati_b.index(b"hashlib.md5(d)")
    j = dati_b.index(b"hashlib.md5(e)")
    dati = {"results": [
        r("a.py", i, i + len("hashlib.md5(d)"), "hashlib.sha256(d)"),
        r("a.py", i + 2, i + 5, "zz"),  # sovrapposto: vale il primo
        r("a.py", j, j + len("hashlib.md5(e)"), "hashlib.sha256(e)"),
        r("b.py", 4, 11, "ast.literal_eval(y", cid="x.eval"),  # rompe il file: scartata con la nota
        {"check_id": "senza-fix", "path": "a.py", "start": {"offset": 0}, "end": {"offset": 1}, "extra": {}}]}
    note: list[str] = []
    cambi = S.cambi_opengrep(tmp_path, SimpleNamespace(rel=lambda p: p), dati, note)
    assert [(c.rel, c.regola, c.sicura) for c in cambi] == [("a.py", "opengrep/insecure-hash-md5", False)]
    assert cambi[0].nuovo == "é = 1\nh = hashlib.sha256(d)\nk = hashlib.sha256(e)\n"
    assert cambi[0].motivo == "opengrep insecure-hash-md5: md5 non e' sicuro"
    assert note and note[0].startswith("b.py: correzione di opengrep x.eval scartata: il file non si legge")


def test_opengrep_e_clippy_solo_chiesti_clippy_mai_non_fidato(tmp_path, monkeypatch):
    _scrivi(tmp_path, {"Cargo.toml": "[package]\nname = \"a\"\n", "src/main.rs": "fn main() {}\n"})
    chiamati: list[str] = []

    def segna(nome):
        chiamati.append(nome)
        return []
    monkeypatch.setattr(S, "_SEMPLICI", {**S._SEMPLICI, "clippy": lambda *a: segna("clippy"),
                                         "opengrep": lambda *a: segna("opengrep")})
    correzioni.proponi(tmp_path)
    assert chiamati == []
    correzioni.proponi(tmp_path, regole={"clippy", "opengrep"})
    assert chiamati == ["opengrep", "clippy"]
    chiamati.clear()
    _prop, note = correzioni.proponi(tmp_path, regole={"clippy"}, untrusted=True)
    assert chiamati == [] and any("clippy: correzioni non calcolate, progetto non fidato" in n for n in note)


def test_psscriptanalyzer_senza_scansione_solo_se_chiesto(tmp_path, monkeypatch):
    _scrivi(tmp_path, {"a.ps1": "if ($x -eq $null) {}\n"})
    import tcv.tools.powershell as ps

    monkeypatch.setattr(ps, "_host", lambda: "powershell")

    monkeypatch.setattr(S, "_eseguibile", lambda n: "PSScriptAnalyzer.psd1" if n == "psscriptanalyzer" else None)
    import tcv.runner
    vero = tcv.runner.run
    lanciati = []

    def finto(cmd, cwd=None, timeout=900, env=None):
        if cmd[0] != "powershell":
            return vero(cmd, cwd=cwd, timeout=timeout, env=env)
        lanciati.append(cmd)
        copia = Path(cwd)
        (copia / "a.ps1").write_text("if ($null -eq $x) {}\n", encoding="utf-8-sig")  # -Fix aggiunge il BOM
        dati = {"prima": [{"RuleName": "PSPossibleIncorrectComparisonWithNull", "ScriptPath": str(copia / "a.ps1"),
                           "Line": 1, "Message": "$null a sinistra", "Correggibile": True}], "dopo": []}
        return ProcResult(0, json.dumps(dati), "")
    monkeypatch.setattr(tcv.runner, "run", finto)
    assert correzioni.proponi(tmp_path)[0] == [] and lanciati == []  # ne' scansione ne' richiesta: niente
    prop, note = correzioni.proponi(tmp_path, regole={"psscriptanalyzer"})
    assert [(c.regola, c.sicura, c.prima, c.dopo) for c in prop] == [
        ("psscriptanalyzer/PSPossibleIncorrectComparisonWithNull", False, "if ($x -eq $null) {}",
         "if ($null -eq $x) {}")] and not note
    assert (tmp_path / "a.ps1").read_text(encoding="utf-8") == "if ($x -eq $null) {}\n"


def test_clippy_suggerimenti_e_errore_dopo_le_correzioni(tmp_path):
    base = tmp_path / "copia"
    (base / "app" / "src").mkdir(parents=True)
    righe = [json.dumps({"reason": "compiler-message", "message": {
        "code": {"code": "clippy::redundant_closure"}, "message": "redundant closure",
        "spans": [{"file_name": "src/motore.rs", "line_start": 134, "is_primary": True}],
        "children": [{"spans": [{"file_name": "src/motore.rs", "line_start": 134,
                                 "suggestion_applicability": "MachineApplicable"}]}]}}),
        json.dumps({"reason": "compiler-message", "message": {
            "code": {"code": "clippy::manual_clamp"}, "message": "clamp",
            "children": [{"spans": [{"file_name": "src/a.rs", "line_start": 3,
                                     "suggestion_applicability": "MaybeIncorrect"}]}]}}),
        json.dumps({"reason": "compiler-message", "message": {
            "code": {"code": "clippy::unwrap_used"}, "message": "unwrap",
            "children": [{"spans": [{"file_name": str(tmp_path / "target" / "out" / "gen.rs"), "line_start": 1,
                                     "suggestion_applicability": "MachineApplicable"}]}]}}),
        "testo che non e' JSON"]
    assert S.suggerimenti_clippy("\n".join(righe), base / "app", base) == [
        ("app/src/motore.rs", 134, "clippy::redundant_closure", "redundant closure")]
    errore = ("warning: x\nerror: errors present after applying fixes to crate `the_quant`\n --> src\\motore.rs\n"
              "  = cause: error[E0597]: `caduto` does not live long enough\n              --> src\\motore.rs:134:24\n")
    assert S.clippy_rotto(errore) == ("src/motore.rs", 134)
    assert S.clippy_rotto("warning: niente\n") is None


def test_clippy_riprova_senza_la_regola_che_non_compila(tmp_path, monkeypatch):
    _scrivi(tmp_path, {"Cargo.toml": "[package]\nname = \"a\"\n", "src/main.rs": "fn main() {\n    a();\n    b();\n}\n"})
    msg = lambda codice, riga: json.dumps({"reason": "compiler-message", "message": {  # noqa: E731
        "code": {"code": codice}, "message": codice, "children": [{"spans": [
            {"file_name": "src/main.rs", "line_start": riga, "suggestion_applicability": "MachineApplicable"}]}]}})
    giri = []

    def rispondi(cmd, cwd):
        if "--fix" not in cmd:
            return ProcResult(0, "\n".join([msg("clippy::redundant_closure", 2), msg("clippy::let_unit_value", 3)]), "")
        giri.append(cmd)
        if "clippy::redundant_closure" not in cmd:  # il primo giro: cargo toglie tutto per un errore alla riga 2
            return ProcResult(0, "", "error: errors present after applying fixes to crate `a`\n"
                                     "  = cause: error[E0597]\n   --> src/main.rs:2:9\n")
        rs = Path(cmd[cmd.index("--manifest-path") + 1]).parent / "src" / "main.rs"
        rs.write_text(rs.read_text(encoding="utf-8").replace("    b();", "    c();"), encoding="utf-8")
        return ProcResult(0, "", "")

    _Strumento(monkeypatch, "cargo", rispondi)
    monkeypatch.setattr(S, "_eseguibile", lambda n: "cargo" if n == "clippy" else None)
    prop, note = correzioni.proponi(tmp_path, regole={"clippy"})
    assert len(giri) == 2 and giri[1][-2:] == ["-A", "clippy::redundant_closure"]
    assert [(c.regola, c.riga, c.sicura, c.dopo) for c in prop] == [("clippy/let_unit_value", 3, True, "    c();")]
    assert note == ["clippy: Cargo.toml: le correzioni di clippy::redundant_closure non compilano (src/main.rs:2), "
                    "riprovo senza"]
    assert (tmp_path / "src/main.rs").read_text(encoding="utf-8").count("b();") == 1


def test_comando_regole_strumenti_accettate():
    for nome in ("ruff", "zizmor", "eslint", "shellcheck", "psscriptanalyzer", "opengrep", "clippy"):
        assert nome in comandi.REGOLE_CORREGGIBILI
    assert "sicura" in comandi.CAMPI_CORREZIONI


@serve_ruff
def test_tcv_fix_mostra_le_proposte_a_parte(tmp_path, capsys):
    from tcv.cli import main

    _scrivi(tmp_path, {"m.py": PY_DIFETTI})
    assert main(["fix", str(tmp_path), "--yes", "--only", "ruff"]) == 0
    out = capsys.readouterr().out
    assert "ruff/B006" in out and "correzioni=<id> regole=ruff" in out
    testo = (tmp_path / "m.py").read_text(encoding="utf-8")
    assert "import os" not in testo and "def g(a=[]):" in testo


# ================================================================== 2-7. correzioni di sicurezza e difetti
def _progetto_codice(root, codice, nome="a.py", risultati=(), file=None):
    (root / nome).parent.mkdir(parents=True, exist_ok=True)
    (root / nome).write_bytes(textwrap.dedent(codice).lstrip("\n").encode("utf-8"))  # a capo \n anche su Windows
    for rel, testo in (file or {}).items():
        (root / rel).write_bytes(testo.encode("utf-8"))
    if risultati:
        (root / "tcv-report").mkdir(exist_ok=True)
        (root / "tcv-report" / "report.json").write_text(json.dumps({"findings": [
            {"tool": strumento, "rule_id": regola, "path": nome, "line": riga, "status": "active", "review": None}
            for strumento, regola, riga in risultati]}), encoding="utf-8")
    return root


def _correggi(root, *regole, nome="a.py"):
    """(correzioni proposte, note, testo dopo averle applicate tutte)."""
    prop, note = correzioni.proponi(root, regole=set(regole))
    dopo = correzioni.testi_nuovi(root, prop).get(nome)
    return prop, note, dopo


# ------------------------------------------------------------------ 2. confronto a tempo costante
def test_confronto_costante_python_solo_sulle_righe_segnalate(tmp_path):
    _progetto_codice(tmp_path, """
        import hmac


        def verifica(firma, attesa, a, b):
            if firma == attesa:
                return a == b
            return firma != attesa
    """, risultati=[("logic", "confronto-non-costante", 5), ("logic", "confronto-non-costante", 7)])
    prop, _, dopo = _correggi(tmp_path, "confronto-non-costante")
    assert {c.riga for c in prop} == {5, 7} and not any(c.sicura for c in prop)
    assert "    if hmac.compare_digest(firma, attesa):\n" in dopo
    assert "        return a == b\n" in dopo  # riga non segnalata: resta
    assert "    return not hmac.compare_digest(firma, attesa)\n" in dopo


def test_confronto_costante_aggiunge_l_import_e_le_parentesi(tmp_path):
    _progetto_codice(tmp_path, '''
        """Firme."""
        import os


        def f(firma, attesa):
            return controlla(firma != attesa) or os.sep
    ''', risultati=[("logic", "confronto-non-costante", 6)])
    prop, _, dopo = _correggi(tmp_path, "confronto-non-costante")
    assert len(prop) == 1 and prop[0].riga == 0  # import in cima e confronto: una correzione sola, mai a meta'
    assert dopo == ('"""Firme."""\nimport os\nimport hmac\n\n\ndef f(firma, attesa):\n'
                    "    return controlla(not hmac.compare_digest(firma, attesa)) or os.sep\n")


def test_confronto_costante_niente_senza_risultato_o_con_due_confronti(tmp_path):
    _progetto_codice(tmp_path, "def f(a, b, c, d):\n    return a == b and c == d\n\n\ndef g(x, y):\n    return x == y\n",
              risultati=[("logic", "confronto-non-costante", 2)])
    prop, note, _ = _correggi(tmp_path, "confronto-non-costante")
    assert prop == [] and any("piu' confronti sulla riga" in n for n in note)


def test_confronto_costante_javascript(tmp_path):
    _progetto_codice(tmp_path, """
        const crypto = require("crypto");
        function v(firma, attesa, req) {
          if (firma === attesa) return true;
          return req.headers['x-firma'] !== attesa;
        }
    """, nome="a.js", risultati=[("eslint", "confronto-non-costante", 3), ("eslint", "confronto-non-costante", 4)])
    prop, _, dopo = _correggi(tmp_path, "confronto-non-costante", nome="a.js")
    assert len(prop) == 2 and not any(c.sicura for c in prop)
    righe = dopo.splitlines()
    assert righe[2] == ('  if (typeof firma === "string" && typeof attesa === "string" && Buffer.byteLength(firma) === '
                        'Buffer.byteLength(attesa) && crypto.timingSafeEqual(Buffer.from(firma), Buffer.from(attesa))) '
                        'return true;')
    assert righe[3].startswith("  return !(typeof req.headers['x-firma'] === \"string\"") and righe[3].endswith(");")


def test_confronto_costante_javascript_senza_crypto_o_con_import(tmp_path):
    _progetto_codice(tmp_path, "function v(a, b) {\n  return a === b;\n}\n", nome="a.ts",
              risultati=[("eslint", "confronto-non-costante", 2)])
    prop, note, _ = _correggi(tmp_path, "confronto-non-costante", nome="a.ts")
    assert prop == [] and any("non usa il modulo crypto" in n for n in note)
    _progetto_codice(tmp_path, 'import { timingSafeEqual } from "node:crypto";\nexport const v = (a, b) => a === b;\n',
              nome="b.ts", risultati=[("eslint", "confronto-non-costante", 2)])
    prop, _, dopo = _correggi(tmp_path, "confronto-non-costante", nome="b.ts")
    assert "&& timingSafeEqual(Buffer.from(a), Buffer.from(b)))" in dopo


# ------------------------------------------------------------------ 3. archivi tar
TAR = """
    import tarfile
    import zipfile


    def estrai(percorso, cartella):
        with tarfile.open(percorso) as t:
            t.extractall(cartella)
        tarfile.open(percorso).extractall(path=cartella)
        zipfile.ZipFile(percorso).extractall(cartella)
        with tarfile.open(percorso) as t:
            t.extractall(cartella, filter="tar")
"""


@pytest.mark.parametrize("pyproject,avviso", [
    ('[project]\nrequires-python = ">=3.12"\n', None),
    ('[project]\nrequires-python = ">=3.11.4"\n', None),
    ('[project]\nrequires-python = ">=3.10"\n', "ATTENZIONE"),
    (None, "non dichiarata"),
])
def test_tar_con_filtro_e_versione_di_python(tmp_path, pyproject, avviso):
    _progetto_codice(tmp_path, TAR, file={"pyproject.toml": pyproject} if pyproject else None)
    prop, _, dopo = _correggi(tmp_path, "tar-senza-filtro")
    assert sorted(c.riga for c in prop) == [7, 8] and not any(c.sicura for c in prop)
    assert '        t.extractall(cartella, filter="data")\n' in dopo
    assert '    tarfile.open(percorso).extractall(path=cartella, filter="data")\n' in dopo
    assert "zipfile.ZipFile(percorso).extractall(cartella)\n" in dopo  # non e' un tar
    assert 't.extractall(cartella, filter="tar")' in dopo  # filtro scelto: resta
    if avviso:
        assert all(avviso in c.motivo for c in prop)
    else:
        assert not any("ATTENZIONE" in c.motivo or "non dichiarata" in c.motivo for c in prop)


def test_versione_minima_di_python(tmp_path):
    v = correzioni_sicurezza.versione_python_minima
    (tmp_path / "setup.cfg").write_text("[options]\npython_requires = >=3.9.17\n", encoding="utf-8")
    assert v(tmp_path) == (3, 9, 17) and correzioni_sicurezza.filtro_disponibile((3, 9, 17)) is True
    assert correzioni_sicurezza.filtro_disponibile((3, 9, 16)) is False
    (tmp_path / "pyproject.toml").write_text('[tool.poetry.dependencies]\npython = "^3.13"\n', encoding="utf-8")
    assert v(tmp_path) == (3, 13, 0)


@pytest.mark.parametrize("commento,corretta", [
    ("  # tcv: ignore[B202] membri controllati sopra", False),
    ("  # nosec B202", False),
    ("  # noqa: S202", False),
    ("  # noqa", False),
    ("  # noqa: E501", True),
    ("  # tcv: ignore[B310, external-to-code]", True),
    ("  # tcv: ignore[B310, tar-senza-filtro]", False),
])
def test_le_righe_gia_decise_non_si_toccano(tmp_path, commento, corretta):
    _progetto_codice(tmp_path, f"import tarfile\nwith tarfile.open('a') as t:\n    t.extractall('d'){commento}\n")
    prop, _, _ = _correggi(tmp_path, "tar-senza-filtro")
    assert bool(prop) is corretta


# ------------------------------------------------------------------ 4. sicurezza Python
def test_random_per_segreti_solo_dove_crittografia_vede_un_segreto(tmp_path):
    _progetto_codice(tmp_path, """
        import random
        import secrets


        def nuovo_token():
            return "".join(random.choice("abcdef") for _ in range(32))


        def password_temporanea():
            pwd = random.randint(0, 10**6)
            return pwd


        def mescola(carte):
            random.shuffle(carte)
            return random.choice(carte)
    """)
    prop, _, dopo = _correggi(tmp_path, "random-per-segreti")
    assert sorted(c.riga for c in prop) == [6, 10] and not any(c.sicura for c in prop)
    assert 'return "".join(secrets.choice("abcdef") for _ in range(32))' in dopo
    assert "pwd = random.SystemRandom().randint(0, 10**6)" in dopo
    assert "random.shuffle(carte)\n    return random.choice(carte)" in dopo  # un mazzo di carte non e' un segreto


def test_mktemp(tmp_path):
    _progetto_codice(tmp_path, """
        import tempfile
        from tempfile import mktemp

        a = tempfile.mktemp()
        b = tempfile.mktemp(".txt", dir="/tmp")
        c = mktemp()
    """)
    prop, _, dopo = _correggi(tmp_path, "mktemp")
    assert len(prop) == 3 and not any(c.sicura for c in prop)
    assert "a = tempfile.NamedTemporaryFile(delete=False).name\n" in dopo
    assert 'b = tempfile.NamedTemporaryFile(delete=False, suffix=".txt", dir="/tmp").name\n' in dopo
    assert "c = tempfile.NamedTemporaryFile(delete=False).name\n" in dopo
    _progetto_codice(tmp_path, "from tempfile import mktemp\nx = mktemp()\n", nome="b.py")
    prop, note, _ = _correggi(tmp_path, "mktemp", nome="b.py")
    assert not [c for c in prop if c.file == "b.py"] and any("b.py:2: mktemp" in n for n in note)


def test_jinja2_autoescape(tmp_path):
    _progetto_codice(tmp_path, """
        from jinja2 import Environment, FileSystemLoader

        e = Environment(loader=FileSystemLoader("modelli"))
        f = Environment(autoescape=False)
    """)
    prop, note, dopo = _correggi(tmp_path, "jinja2-autoescape")
    assert len(prop) == 1 and not prop[0].sicura
    assert dopo.startswith("from jinja2 import Environment, FileSystemLoader, select_autoescape\n")
    assert 'e = Environment(loader=FileSystemLoader("modelli"), autoescape=select_autoescape())\n' in dopo
    assert "f = Environment(autoescape=False)\n" in dopo and any("scritto apposta" in n for n in note)


def test_cookie_di_sessione(tmp_path):
    _progetto_codice(tmp_path, """
        def risposta(resp, sid):
            resp.set_cookie("session_id", sid)
            resp.set_cookie("sessionid", sid, secure=True)
            resp.set_cookie("tema", "scuro")
            resp.set_cookie(
                "auth_token",
                sid,
            )
    """)
    prop, _, dopo = _correggi(tmp_path, "cookie-insicuro")
    assert len(prop) == 3 and not any(c.sicura for c in prop)
    assert 'resp.set_cookie("session_id", sid, secure=True, httponly=True, samesite="Lax")' in dopo
    assert 'resp.set_cookie("sessionid", sid, secure=True, httponly=True, samesite="Lax")' in dopo
    assert 'resp.set_cookie("tema", "scuro")\n' in dopo  # non e' un cookie di sessione
    assert '        sid,\n        secure=True, httponly=True, samesite="Lax",\n    )' in dopo


def test_jwt_con_la_firma(tmp_path):
    _progetto_codice(tmp_path, """
        import jwt


        def leggi(t, chiave):
            a = jwt.decode(t, chiave, algorithms=["HS256"], options={"verify_signature": False})
            b = jwt.decode(t, options={"verify_signature": False})
            c = jwt.decode(t, chiave, algorithms=["HS256"], options={"verify_signature": False, "verify_exp": True})
            return a, b, c
    """)
    prop, note, dopo = _correggi(tmp_path, "jwt-senza-firma")
    assert sorted(c.riga for c in prop) == [5, 7]
    assert 'a = jwt.decode(t, chiave, algorithms=["HS256"])\n' in dopo
    assert 'c = jwt.decode(t, chiave, algorithms=["HS256"], options={"verify_exp": True})\n' in dopo
    assert 'b = jwt.decode(t, options={"verify_signature": False})' in dopo
    assert any("a.py:6: jwt-senza-firma: per verificare la firma servono la chiave" in n for n in note)


def test_send_file_solo_dove_flow_segnala(tmp_path):
    codice = """
        from flask import send_file


        def scarica(nome):
            return send_file(f"files/{nome}")


        def logo():
            return send_file(f"static/{LOGO}")


        def allegato(nome):
            return send_file(os.path.join("allegati", nome), as_attachment=True)


        def altro(p):
            return send_file(p)
    """
    _progetto_codice(tmp_path, "import os\n" + textwrap.dedent(codice).lstrip("\n"),
              risultati=[("flow", "external-to-path", r) for r in (6, 14, 18)])
    prop, note, dopo = _correggi(tmp_path, "send-file-percorso")
    assert len(prop) == 1 and not prop[0].sicura  # due chiamate e un import: una correzione sola
    assert "from flask import send_file, send_from_directory\n" in dopo
    assert "    return send_from_directory('files', nome)\n" in dopo
    assert "    return send_from_directory('allegati', nome, as_attachment=True)\n" in dopo
    assert 'return send_file(f"static/{LOGO}")' in dopo  # nessun dato esterno: resta
    assert any("a.py:18: send-file-percorso: percorso non nella forma" in n for n in note)


def test_verify_false_solo_elencato(tmp_path):
    _progetto_codice(tmp_path, 'import requests\nr = requests.get("https://192.168.1.2", verify=False, timeout=5)\n')
    prop, note, _ = _correggi(tmp_path, "certificato-non-controllato")
    assert prop == [] and any("a.py:2: certificato-non-controllato" in n for n in note)


# ------------------------------------------------------------------ 5. difetti che ruff vede ma non corregge
def test_debugger_tolto_anche_l_import_che_resta_inutile(tmp_path):
    _progetto_codice(tmp_path, """
        import pdb
        import os


        def f():
            breakpoint()
            x = os.sep
            return x


        def g():
            pdb.set_trace()


        if os.name == "nt":
            breakpoint()
    """)
    prop, _, dopo = _correggi(tmp_path, "debugger-dimenticato")
    assert len(prop) == 1 and prop[0].sicura
    assert dopo == ("import os\n\n\ndef f():\n    x = os.sep\n    return x\n\n\ndef g():\n    pass\n\n\n"
                    'if os.name == "nt":\n    pass\n')


def test_debugger_sulla_riga_con_altro_codice(tmp_path):
    _progetto_codice(tmp_path, "import pdb\n\n\ndef f():\n    x = 1; pdb.set_trace()\n    return pdb\n")
    prop, note, _ = _correggi(tmp_path, "debugger-dimenticato")
    assert prop == [] and any("divide la riga" in n for n in note)


def test_dataclass_con_default_factory(tmp_path):
    _progetto_codice(tmp_path, """
        from dataclasses import InitVar, dataclass
        from typing import ClassVar


        @dataclass
        class Conto:
            ordini: list = []
            prezzi: dict = {}
            livelli: list = [1, 2]
            visti: set = set()
            tutti: ClassVar[list] = []
            iniziale: InitVar[list] = []
    """)
    prop, _, dopo = _correggi(tmp_path, "dataclass-mutabile")
    assert len(prop) == 1 and prop[0].sicura
    assert dopo.startswith("from dataclasses import InitVar, dataclass, field\n")
    for riga in ("ordini: list = field(default_factory=list)", "prezzi: dict = field(default_factory=dict)",
                 "livelli: list = field(default_factory=lambda: [1, 2])", "visti: set = field(default_factory=set)",
                 "tutti: ClassVar[list] = []", "iniziale: InitVar[list] = []"):
        assert riga in dopo


def test_dataclass_con_il_modulo_importato(tmp_path):
    _progetto_codice(tmp_path, "import dataclasses\n\n\n@dataclasses.dataclass\nclass A:\n    x: list = []\n")
    prop, _, dopo = _correggi(tmp_path, "dataclass-mutabile")
    assert prop[0].riga == 6 and "    x: list = dataclasses.field(default_factory=list)\n" in dopo


def test_lock_creato_una_volta(tmp_path):
    _progetto_codice(tmp_path, """
        import threading


        def scrivi():
            with threading.Lock():
                pass


        class Registro:
            def aggiungi(self):
                with threading.RLock():
                    pass
    """)
    prop, _, dopo = _correggi(tmp_path, "lock-inutile")
    assert len(prop) == 1 and not prop[0].sicura
    assert dopo.startswith("import threading\n_lock_scrivi = threading.Lock()  # uno solo per tutte le chiamate")
    assert "_lock_aggiungi = threading.RLock()" in dopo
    assert "    with _lock_scrivi:\n" in dopo and "        with _lock_aggiungi:\n" in dopo


def test_confronto_con_nan(tmp_path):
    _progetto_codice(tmp_path, """
        import math

        import numpy as np


        def f(x):
            if x == np.nan:
                return 1
            if x != math.nan:
                return 2
            return x == float("nan")
    """)
    prop, _, dopo = _correggi(tmp_path, "confronto-nan")
    assert len(prop) == 3 and not any(c.sicura for c in prop)
    assert "    if np.isnan(x):\n" in dopo and "    if not math.isnan(x):\n" in dopo
    assert "    return math.isnan(x)\n" in dopo


# ------------------------------------------------------------------ 6. SQL parametrizzato
def test_sql_sqlite_con_segnaposto(tmp_path):
    _progetto_codice(tmp_path, """
        import sqlite3


        def cerca(conn, nome, eta, tabella):
            conn.execute("SELECT * FROM utenti WHERE nome = '" + nome + "'")
            conn.execute(f"SELECT * FROM utenti WHERE nome = '{nome}' AND eta = '{eta}'")
            conn.execute(f"SELECT * FROM {tabella}")
            conn.execute("SELECT * FROM utenti WHERE nome = '%s'" % nome)
    """)
    prop, note, dopo = _correggi(tmp_path, "sql-concatenato")
    assert sorted(c.riga for c in prop) == [5, 6, 8] and not any(c.sicura for c in prop)
    assert 'conn.execute("SELECT * FROM utenti WHERE nome = ?", (nome,))' in dopo
    assert 'conn.execute("SELECT * FROM utenti WHERE nome = ? AND eta = ?", (nome, eta))' in dopo
    assert 'conn.execute(f"SELECT * FROM {tabella}")' in dopo  # nome di tabella: non si tocca
    assert any("a.py:7: sql-concatenato" in n for n in note)


def test_sql_psycopg_e_sqlalchemy(tmp_path):
    _progetto_codice(tmp_path, "import psycopg2\n\n\ndef f(cur, n):\n    cur.execute(f\"DELETE FROM t WHERE n = '{n}'\")\n")
    _, _, dopo = _correggi(tmp_path, "sql-concatenato")
    assert "cur.execute(\"DELETE FROM t WHERE n = %s\", (n,))" in dopo
    _progetto_codice(tmp_path, "from sqlalchemy import text\n\n\ndef f(s, nome):\n"
                        "    s.execute(text(f\"SELECT * FROM u WHERE nome = '{nome}'\"))\n", nome="b.py")
    _, _, dopo = _correggi(tmp_path, "sql-concatenato", nome="b.py")
    assert 's.execute(text("SELECT * FROM u WHERE nome = :nome"), {"nome": nome})' in dopo


def test_sql_nota_saltata_sulle_righe_decise(tmp_path):
    _progetto_codice(tmp_path, "import sqlite3\n\n\ndef f(cx, t):\n"
                        "    cx.execute(f\"SELECT * FROM {t}\")  # nosec B608 nome di tabella da un elenco fisso\n"
                        "    cx.execute(f\"DELETE FROM {t}\")\n")
    prop, note, _ = _correggi(tmp_path, "sql-concatenato")
    assert prop == [] and [n.split(": ")[0] for n in note] == ["a.py:6"]


def test_sql_senza_driver_riconosciuto(tmp_path):
    _progetto_codice(tmp_path, "def f(cur, n):\n    cur.execute(f\"SELECT * FROM t WHERE n = '{n}'\")\n")
    prop, note, _ = _correggi(tmp_path, "sql-concatenato")
    assert prop == [] and any("driver del database non riconosciuto" in n for n in note)


# ------------------------------------------------------------------ 7. NaN dai dati esterni
def test_numero_nan_float_e_pydantic_2(tmp_path):
    _progetto_codice(tmp_path, """
        from pydantic import BaseModel, Field


        class Ordine(BaseModel):
            prezzo: float
            quantita: float = 1.0
            stop: float = Field(0.0, ge=0)
            nota: str = ""


        def leggi(v):
            x = float(v)
            return x
    """, risultati=[("logic", "numero-nan", r) for r in (5, 6, 7, 8, 12)])
    prop, note, _ = _correggi(tmp_path, "numero-nan")
    assert not any(c.sicura for c in prop)
    dopo = {c.riga: c.dopo for c in prop if c.riga}
    assert dopo[5] == "    prezzo: float = Field(allow_inf_nan=False)"
    assert dopo[6] == "    quantita: float = Field(1.0, allow_inf_nan=False)"
    assert dopo[7] == "    stop: float = Field(0.0, ge=0, allow_inf_nan=False)"
    intero = next(c for c in prop if c.riga == 0)  # float() con import math in cima: una correzione sola
    assert intero.dopo.startswith("from pydantic import BaseModel, Field\nimport math\n") and "    if not math.isfinite(x):\n" in intero.dopo
    assert 'raise ValueError(f"numero non valido: {x!r}")' in intero.dopo
    assert any("a.py:8: numero-nan: campo di tipo str" in n for n in note)


def test_numero_nan_pydantic_1(tmp_path):
    _progetto_codice(tmp_path, "from pydantic import BaseModel\n\n\nclass M(BaseModel):\n    qty: float\n",
              risultati=[("logic", "numero-nan", 5)], file={"requirements.txt": "pydantic==1.10.13\n"})
    _, _, dopo = _correggi(tmp_path, "numero-nan")
    assert dopo == "from pydantic import BaseModel, confloat\n\n\nclass M(BaseModel):\n    qty: confloat(allow_inf_nan=False)\n"


# ------------------------------------------------------------------ uso: applicare e scegliere
def test_tutte_applica_solo_le_sicure_le_altre_per_id(tmp_path):
    _progetto_codice(tmp_path, "import tarfile\n\n\ndef f(p):\n    breakpoint()\n    with tarfile.open(p) as t:\n"
                        "        t.extractall('d')\n")
    regole = "debugger-dimenticato,tar-senza-filtro"
    ctx = carica(tmp_path)
    res = esegui(ctx, "correzioni.applica", {"correzioni": "tutte", "regole": regole})
    assert "applicate 1 correzioni" in res["text"] and "da_scegliere=1" in res["text"]
    assert [c["regola"] for c in res["data"]["da_scegliere"]] == ["tar-senza-filtro"]
    commit(ctx)
    testo = (tmp_path / "a.py").read_text(encoding="utf-8")
    assert "breakpoint" not in testo and "t.extractall('d')\n" in testo
    tar = esegui(carica(tmp_path), "correzioni.list", {"regole": "tar-senza-filtro"})["data"][0]
    assert not correzioni.proponi(tmp_path, regole={"tar-senza-filtro"})[0][0].sicura
    ctx = carica(tmp_path)
    esegui(ctx, "correzioni.applica", {"correzioni": tar["id"], "regole": "tar-senza-filtro"})
    commit(ctx)
    assert "t.extractall('d', filter=\"data\")" in (tmp_path / "a.py").read_text(encoding="utf-8")


def test_un_caso_imprevisto_non_ferma_le_altre(tmp_path, monkeypatch):
    _progetto_codice(tmp_path, "import tarfile\nimport pdb\npdb.set_trace()\ntarfile.open('a').extractall('d')\n")

    def rotta(f):
        raise IndexError("prova")
    monkeypatch.setattr(correzioni_sicurezza, "_tar", rotta)
    prop, note, _ = _correggi(tmp_path, "tar-senza-filtro", "debugger-dimenticato")
    assert [c.regola for c in prop] == ["debugger-dimenticato"]
    assert any("tar-senza-filtro: caso non previsto (IndexError)" in n for n in note)


def test_file_senza_parole_chiave_non_si_legge(tmp_path, monkeypatch):
    def vietato(*a, **k):
        raise AssertionError("ast.parse non serviva")
    monkeypatch.setattr(correzioni_sicurezza, "_File", vietato)
    tutte = set(correzioni_sicurezza.REGOLE)
    assert correzioni_sicurezza.python(tmp_path, "a.py", "x = 1\n", correzioni.Correzione, [], lambda r: r in tutte,
                                       []) == []
    # un file che non si legge non rompe niente
    monkeypatch.undo()
    assert correzioni_sicurezza.python(tmp_path, "a.py", "def f(:\n    breakpoint()\n", correzioni.Correzione, [],
                                       lambda r: True, []) == []


def test_due_correzioni_con_lo_stesso_import_diventano_una(tmp_path):
    _progetto_codice(tmp_path, """
        from pydantic import BaseModel


        class Ordine(BaseModel):
            prezzo: float
            quantita: float = 1.0


        def leggi(v, w):
            x = float(v)
            y = float(w)
            return x + y
    """, risultati=[("logic", "numero-nan", r) for r in (5, 6, 10, 11)])
    prop, _, dopo = _correggi(tmp_path, "numero-nan")
    assert len(prop) == 1 and prop[0].riga == 0
    assert dopo.startswith("from pydantic import BaseModel, Field\nimport math\n")
    assert dopo.count("import math") == 1 and dopo.count("Field\n") == 1
    assert "    prezzo: float = Field(allow_inf_nan=False)\n    quantita: float = Field(1.0, allow_inf_nan=False)\n" in dopo
    assert dopo.count("if not math.isfinite(") == 2


def test_unisci_import_attaccato_a_un_cambio():
    base = "import os\nx = os.sep == a\n\n\ndef f():\n    return b == c\n"
    a = "import os\nimport hmac\nx = hmac.compare_digest(os.sep, a)\n\n\ndef f():\n    return b == c\n"
    b = "import os\nimport hmac\nx = os.sep == a\n\n\ndef f():\n    return hmac.compare_digest(b, c)\n"
    assert correzioni_sicurezza._unisci(base, a, b) == (
        "import os\nimport hmac\nx = hmac.compare_digest(os.sep, a)\n\n\ndef f():\n    return hmac.compare_digest(b, c)\n")
    assert correzioni_sicurezza._unisci(base, a, base.replace("os.sep == a", "a == os.sep")) is None


def test_javascript_righe_gia_decise(tmp_path):
    _progetto_codice(tmp_path, """
        const crypto = require("crypto");
        const a = (x, y) => x === y; // eslint-disable-line
        // eslint-disable-next-line security/detect-possible-timing-attacks
        const b = (x, y) => x === y;
        const c = (x, y) => x === y; // eslint-disable-line no-console
        const d = (x, y) => x === y; // tcv: ignore[confronto-non-costante]
    """, nome="a.js", risultati=[("eslint", "confronto-non-costante", r) for r in (2, 4, 5, 6)])
    prop, _, _ = _correggi(tmp_path, "confronto-non-costante", nome="a.js")
    assert [c.riga for c in prop] == [5]


# ================================================================== 8-9. correzioni AI e modello locale
USO = SimpleNamespace(input_tokens=1000, output_tokens=200, cache_creation_input_tokens=100,
                      cache_read_input_tokens=500)


def _finding(fp, rule, path, line, sev="high", cat="security", tool="bandit", trace=None, confidence=None,
             fiducia=None, baseline=None):
    return {"tool": tool, "rule_id": rule, "message": f"{rule} trovato", "severity": sev, "category": cat,
            "path": path, "line": line, "cwe": [], "confidence": confidence, "fiducia": fiducia, "status": "active",
            "notes": [], "also_reported_by": [], "original_severity": None, "package": None, "fixed_in": None,
            "aliases": [], "snippet": [[line, "codice"]] if line else [], "trace": trace or [], "fingerprint": fp,
            "baseline": baseline, "review": None}


def _progetto_report(cartella: Path, findings: list[dict], file: dict[str, str] | None = None) -> Path:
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
    return _progetto_report(progetto, [_finding("f" * 20, "external-to-code", "src/calc.py", 6, tool="flow",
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

    def perche(rel, prima, dopo) -> str:
        return str(correzioni_ai.guardia(rel, prima, dopo))
    assert "toglie 50 righe" in perche("a.py", lungo, "".join(f"v{i} = {i}\n" for i in range(10)))
    assert "piu' di quante ne aggiunge" in perche("a.py", lungo, "".join(f"v{i} = {i}\n" for i in range(47)))
    assert "elimina b" in perche("a.py", FUNZIONI, FUNZIONI.split("\n\n\ndef b")[0] + "\n")
    assert "toglie dei return da a" in perche("a.py", FUNZIONI, FUNZIONI.replace("        return 1\n", "        pass\n"))
    # una correzione piccola passa, anche con righe in piu'
    assert correzioni_ai.guardia("a.py", FUNZIONI, FUNZIONI.replace("return 1", "return int(1)")) is None
    assert correzioni_ai.guardia("a.py", FUNZIONI, FUNZIONI.replace("    if x:\n", "    x = bool(x)\n    if x:\n")) is None
    js = "function f(a) {\n  return a\n}\n// function finta() {}\nclass C {}\n"
    assert "elimina C" in perche("a.js", js, js.replace("class C {}\n", ""))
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
    schema: dict = autoreview.SCHEMA
    assert "falso_positivo" in schema["properties"]["verdetti"]["items"]["required"]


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
    return _progetto_report(tmp_path, findings, {"src/db.py": "import sqlite3\nq = f'SELECT {c}'\n",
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
    assert loc is not None and loc.indirizzo == "http://127.0.0.1:8091/v1" and loc.nome == "locale:Qwen3.5-9B"
    _toml(tmp_path, '[ai]\nfornitore = "anthropic"\n')
    monkeypatch.setenv("TCV_AI_FORNITORE", "locale")
    monkeypatch.setenv("TCV_AI_MODELLO", "altro")
    assert getattr(autoreview.fornitore_locale(tmp_path), "nome", None) == "locale:altro"
    monkeypatch.setenv("TCV_AI_FORNITORE", "openai")
    with pytest.raises(autoreview.ErroreRevisione, match="TCV_AI_FORNITORE"):
        autoreview.fornitore_locale(tmp_path)


def test_indirizzo_fuori_dal_pc_rifiutato(tmp_path, monkeypatch):
    monkeypatch.delenv("TCV_AI_FORNITORE", raising=False)
    _toml(tmp_path, '[ai]\nfornitore = "locale"\nindirizzo = "http://192.0.2.5:8091/v1"\n')
    with pytest.raises(autoreview.ErroreRevisione, match="non e' su questo PC"):
        autoreview.fornitore_locale(tmp_path)
    _toml(tmp_path, '[ai]\nfornitore = "locale"\nindirizzo = "http://192.0.2.5:8091/v1"\nsolo_locale = false\n')
    assert getattr(autoreview.fornitore_locale(tmp_path), "indirizzo", None) == "http://192.0.2.5:8091/v1"
    # progetto non fidato: il suo .tcv.toml non si usa (gruppo 13C), quindi niente server scelto da lui
    assert autoreview.fornitore_locale(tmp_path, untrusted=True) is None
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
    # il .tcv.toml di un progetto non fidato non si usa: nessun modello locale scelto da lui
    assert autoreview.fornitore_locale(rev, untrusted=True) is None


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
