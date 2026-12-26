"""1.1.4, meno falsi allarmi: PowerShell, C#, jscpd, binari .NET, versioni recenti, shellcheck, clippy, collaudi,
ESLint e MQL. Ogni collaudo costruisce il suo caso e controlla che il risultato vero resti (anche se piu' leggero)
e che sparisca solo cio' che e' falso."""

from __future__ import annotations

import json

from tcv.context import build_context
from tcv.models import Category, Finding, Severity, Status


# --- 43 e 63: catch vuoti su una riga (informazione) e su piu' righe (una voce per file) -------------------------

PS = (
    "function Prova {\n"
    "    try { $n = [IO.Path]::GetFileName($p) } catch { }\n"           # 2: una riga
    "    try {\n"
    "        Remove-Item $x\n"
    "    } catch { }\n"                                                  # 5: piu' righe
    "    Try { $a = Get-Item $b } Catch [System.IO.IOException], [System.UnauthorizedAccessException] {}\n"  # 6
    "    try {\n"
    "        $c = 1\n"
    "    }\n"
    "    catch {\n"
    "    }\n"                                                            # 10: piu' righe
    "    $v = 'a\x0bb'\n"                                                # un \x0b: splitlines() conterebbe una riga in piu'
    "    try { Stop-Process -Id $id } catch {}\n"                        # 13: una riga
    "}\n"
)


def _pssa(rel: str, riga: int) -> Finding:
    return Finding(tool="psscriptanalyzer", rule_id="PSAvoidUsingEmptyCatchBlock", severity=Severity.LOW,
                   category=Category.BUG, path=rel, line=riga,
                   message="Empty catch block is used. Please use Write-Error or throw statements in catch blocks.")


def test_catch_vuoti_powershell_una_riga_informazione_piu_righe_una_voce(tmp_path):
    from tcv import catch_vuoti
    (tmp_path / "a.ps1").write_text(PS, encoding="utf-8")
    trovati = [_pssa("a.ps1", n) for n in (2, 5, 6, 10, 13)]
    out = catch_vuoti.rifinisci(trovati, build_context(tmp_path))
    info = sorted(f.line for f in out if f.severity is Severity.INFO)
    assert info == [2, 6, 13]
    assert all(f.original_severity is Severity.LOW and "stessa riga del try" in f.notes[-1]
               for f in out if f.severity is Severity.INFO)
    [gruppo] = [f for f in out if f.severity is Severity.LOW]
    assert gruppo.line == 5 and gruppo.message.startswith("2 catch vuoti in questo file, alle righe 5, 10: Empty catch")
    assert gruppo.message_en.startswith("2 empty catch blocks in this file, at lines 5, 10: Empty catch")
    assert len(out) == 4


def test_catch_vuoti_csharp_dalla_scansione_dopo_i_commenti(tmp_path):
    """Dalla scansione vera (strumento interno csharp): il commento tcv: ignore sopra un catch vale ancora per quel
    catch, gli altri su piu' righe dello stesso file diventano una voce sola."""
    from tcv.engine import scan
    (tmp_path / "A.cs").write_text(
        "class A {\n"
        "  void F() {\n"
        "    try { File.Delete(tmp); } catch { }\n"                          # 3: una riga
        "    if (x) { try { m.ReleaseMutex(); } catch (Exception) { } }\n"   # 4: una riga
        "    try {\n"
        "      G();\n"
        "    }\n"
        "    catch { }\n"                                                    # 8
        "    try {\n"
        "      H();\n"
        "    } catch (IOException e) {\n"                                    # 11
        "    }\n"
        "    try {\n"
        "      K();\n"
        "    }\n"
        "    // tcv: ignore[cs-catch-vuoto] la cartella puo' non esserci\n"
        "    catch { }\n"                                                    # 17: soppresso dal commento
        "  }\n"
        "}\n", encoding="utf-8")
    r = scan(tmp_path, only=["csharp"])
    catch = [f for f in r.findings if f.rule_id == "cs-catch-vuoto"]
    assert sorted((f.line, f.severity.value, f.status.value) for f in catch) == [
        (3, "info", "active"), (4, "info", "active"), (8, "low", "active"), (17, "low", "suppressed")]
    [gruppo] = [f for f in catch if f.line == 8]
    assert gruppo.message == "2 catch vuoti in questo file, alle righe 8, 11: catch vuoto: l'errore sparisce senza traccia"


def test_catch_vuoto_da_solo_resta_com_e(tmp_path):
    from tcv import catch_vuoti
    (tmp_path / "b.ps1").write_text("try {\n  x\n} catch { }\n", encoding="utf-8")
    [f] = catch_vuoti.rifinisci([_pssa("b.ps1", 3)], build_context(tmp_path))
    assert f.severity is Severity.LOW and f.message.startswith("Empty catch") and f.original_severity is None


# --- 44: PSAvoidGlobalVars e' una regola di stile -----------------------------------------------------------------

def test_variabili_globali_powershell_informazione_di_stile(ctx):
    from tcv.tools.powershell import parse_pssa
    out = parse_pssa(json.dumps([
        {"RuleName": "PSAvoidGlobalVars", "Severity": 1, "ScriptPath": str(ctx.root / "c.ps1"), "Line": 4,
         "Message": "Found global variable 'Global:Cache'."},
        {"RuleName": "PSUseDeclaredVarsMoreThanAssignments", "Severity": 1, "ScriptPath": str(ctx.root / "c.ps1"),
         "Line": 9, "Message": "The variable 'x' is assigned but never used."}]), ctx)
    assert [(f.rule_id, f.severity, f.category, f.original_severity) for f in out] == [
        ("PSAvoidGlobalVars", Severity.INFO, Category.QUALITY, Severity.LOW),
        ("PSUseDeclaredVarsMoreThanAssignments", Severity.LOW, Category.BUG, None)]
    assert "scelta di stile" in out[0].notes[-1] and out[0].status is Status.ACTIVE


# --- 45: jscpd guarda solo il codice ------------------------------------------------------------------------------

def _doppione(formato: str, a: str, b: str, righe: int = 60) -> dict:
    return {"format": formato, "lines": righe, "tokens": 400, "firstFile": {"name": a, "start": 1, "end": righe},
            "secondFile": {"name": b, "start": 1, "end": righe}}


def test_jscpd_scarta_testi_e_dati(ctx):
    from tcv.tools.jscpd import parse_jscpd
    report = {"duplicates": [_doppione("csv", "dati/a.csv", "dati/b.csv"), _doppione("txt", "LICENSE.txt", "x/L.txt"),
                             _doppione("markdown", "README.md", "docs/README.md"),
                             _doppione("python", "a.py", "b.py"), _doppione("markup", "a.html", "b.html")]}
    assert [f.path for f in parse_jscpd(json.dumps(report), ctx)] == ["a.py", "a.html"]


def test_jscpd_non_legge_csv_txt_md(ctx, monkeypatch):
    """Il comando chiede a jscpd di saltare i file di testi e di dati (piu' veloce e senza doppioni di dati)."""
    from tcv.config import Config
    from tcv.runner import ProcResult
    from tcv.tools import jscpd
    visti = []

    def finto(cmd, cwd=None, timeout=900, **kw):
        visti.append(cmd)
        uscita = cmd[cmd.index("--output") + 1]
        from pathlib import Path
        Path(uscita).mkdir(parents=True, exist_ok=True)
        (Path(uscita) / "jscpd-report.json").write_text('{"duplicates": []}', encoding="utf-8")
        return ProcResult(0, "", "")
    monkeypatch.setattr(jscpd, "run", finto)
    jscpd.Jscpd().scan("jscpd", ctx, Config(), ctx.root / "lavoro")
    ignora = visti[0][visti[0].index("--ignore") + 1].split(",")
    assert {"**/*.csv", "**/*.txt", "**/*.md", "**/*.json"} <= set(ignora) and "**/*.py" not in ignora


def test_jscpd_vero_salta_i_dati(tmp_path, strumenti_veri):
    """Con jscpd installato (anche nella cartella degli strumenti di TCV): un csv copiato non conta, un .py si'."""
    import pytest
    from tcv.config import Config
    from tcv.tools.jscpd import Jscpd
    exe = Jscpd().executable()
    if not exe:
        pytest.skip("jscpd non installato")
    codice = "".join(f"def funzione_{i}(a, b):\n    totale = a * {i} + b - {i}\n    return totale if totale > 0 else -totale\n\n"
                     for i in range(30))
    dati = "".join(f"riga{i},{i * 3},{i * 7},valore {i}\n" for i in range(400))
    for nome, testo in (("a.py", codice), ("b.py", codice), ("x.csv", dati), ("y.csv", dati), ("n.txt", dati),
                        ("m.txt", dati)):
        (tmp_path / nome).write_text(testo, encoding="utf-8")
    lavoro = tmp_path.parent / (tmp_path.name + "-lavoro")
    lavoro.mkdir()
    out, _ = Jscpd().scan(exe, build_context(tmp_path), Config(), lavoro)
    assert out and {f.path.rsplit(".", 1)[-1] for f in out} == {"py"}


# --- 46: collaudi con nomi composti o in italiano -----------------------------------------------------------------

def test_collaudi_riconosciuti_con_regole_strette():
    from tcv.context import ProjectContext
    collaudi = ["atlas-test/run-all.sh", "atlas-test/generated/opus.it/F_codice.txt", "pkg/integration_tests/a.py",
                "web/e2e.test/login.js", "engine/collaudo.py", "engine/collaudo_campo.py", "engine/collaudi_rete.py",
                "engine/campo_collaudo.py", "moduli/Rete.Tests.ps1", "collaudi/x.py"]
    programma = ["engine/mt5/tester.py", "engine/bench.py", "contest/main.py", "latest/a.py", "pytest_plugin/a.py",
                 "engine/collaudatore.py", "engine/ricollaudo.py", "src/test-utils/a.js", "atlas-test.py",
                 "native/test-memoria.ps1", "src/attestato.py"]
    assert [p for p in collaudi if not ProjectContext.is_test_path(p)] == []
    assert [p for p in programma if ProjectContext.is_test_path(p)] == []


def test_collaudi_composti_non_contano_nella_scansione(tmp_path):
    from tcv.engine import scan
    for rel in ("atlas-test/prova.cs", "app/main.cs"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("class A { void F() { var h = MD5.Create(); } }\n", encoding="utf-8")
    r = scan(tmp_path, only=["csharp"])
    assert sorted((f.path, f.in_test) for f in r.findings) == [("app/main.cs", False), ("atlas-test/prova.cs", True)]


# --- 49: CFG non si chiede agli assembly .NET con solo codice intermedio -------------------------------------------

def _pe_dotnet(flag_clr: int) -> bytes:
    """Una libreria PE firmata senza CFG, con l'intestazione CLR (IMAGE_COR20_HEADER) e i flag dati."""
    import struct
    from tests.test_binari import pe
    clr = struct.pack("<IHHIII", 72, 2, 5, 0, 0, flag_clr) + b"\0" * 52
    dati = bytearray(pe({"mscoree.dll": ["_CorDllMain"]}, dll=True, cfg=False, firmato=True, extra=b"CLR!" + clr))
    rva = dati.index(b"CLR!") + 4 - 0x200 + 0x1000          # sezione: file 0x200 -> indirizzo 0x1000
    struct.pack_into("<II", dati, 0x58 + 112 + 8 * 14, rva, 72)  # cartella 14 dell'intestazione opzionale
    return bytes(dati)


def test_cfg_non_si_chiede_al_dotnet_solo_il():
    from tcv.binari import leggi
    from tcv.tools.binari import analizza
    solo_il, misto = _pe_dotnet(0x1), _pe_dotnet(0x0)
    assert (leggi(solo_il).dotnet, leggi(solo_il).solo_il) == (True, True)
    assert (leggi(misto).dotnet, leggi(misto).solo_il) == (True, False)
    assert analizza("lib/Gestito.dll", solo_il) == []
    [f] = analizza("lib/Misto.dll", misto)  # C++/CLI: ha codice macchina, CFG conta
    assert f.rule_id == "binario-protezioni" and f.message.endswith("protezioni spente: CFG")


# --- 50: versione recente, una voce per release (non per variante di piattaforma) e «1 giorno fa» ----------------

def _recenti(nomi: list[tuple[str, str]], path: str = "vscode/package-lock.json") -> list:
    from datetime import datetime, timedelta, timezone
    from tcv.deps import Dependency
    from tcv.tools.dependencies import _aggiungi_da_depsdev, unisci_piattaforme
    adesso = datetime(2026, 12, 26, 12, tzinfo=timezone.utc)
    out: list = []
    for nome, versione in nomi:
        info = {"published": (adesso - timedelta(days=6, hours=2)).isoformat()}
        _aggiungi_da_depsdev(Dependency(nome, versione, "npm", path), info, adesso, False, out)
    return unisci_piattaforme(out)


def test_versione_recente_una_voce_per_release():
    piattaforme = ["win32-x64", "win32-arm64", "linux-x64", "linux-arm64", "darwin-arm64", "darwin-x64", "aix-ppc64",
                   "linux-loong64", "linux-s390x", "freebsd-x64"]
    nomi = ([("typescript", "7.1.2")] + [(f"@typescript/typescript-{p}", "7.1.2") for p in piattaforme]
            + [(f"@esbuild/{p}", "0.25.1") for p in piattaforme[:4]]
            + [("is-windows", "1.0.2"), ("@img/sharp-win32-x64", "0.34.0"), ("marked", "18.4.4")])
    out = _recenti(nomi)
    assert [(f.package, f.version) for f in out] == [
        ("typescript", "7.1.2"), ("@esbuild/linux-arm64", "0.25.1"), ("is-windows", "1.0.2"),
        ("@img/sharp-win32-x64", "0.34.0"), ("marked", "18.4.4")]
    ts = out[0]
    assert ts.message.startswith("typescript 7.1.2 e' stata pubblicata 6 giorni fa")
    assert "(10)" in ts.notes[-1] and "@typescript/typescript-win32-x64" in ts.notes[-1]
    assert "(3)" in out[1].notes[-1] and "@esbuild/win32-x64" in out[1].notes[-1]
    assert not out[2].notes and not out[3].notes  # una variante da sola resta com'e'


def test_versione_recente_stessa_radice_in_altri_file_o_versioni_resta_divisa():
    out = _recenti([("@esbuild/win32-x64", "0.25.1"), ("@esbuild/linux-x64", "0.24.0")])
    assert len(out) == 2
    out = _recenti([("esbuild", "0.25.1")], "a/package-lock.json") + _recenti([("@esbuild/win32-x64", "0.25.1")],
                                                                              "b/package-lock.json")
    assert len(out) == 2


def test_versione_recente_singolare_e_meno_di_un_giorno():
    from datetime import datetime, timedelta, timezone
    from tcv.deps import Dependency
    from tcv.tools.dependencies import _aggiungi_da_depsdev
    adesso = datetime(2026, 12, 26, 12, tzinfo=timezone.utc)
    testi = []
    for ore in (30, 5):
        out: list = []
        _aggiungi_da_depsdev(Dependency("axios", "1.23.0", "npm", "package-lock.json"),
                             {"published": (adesso - timedelta(hours=ore)).isoformat()}, adesso, False, out)
        testi.append((out[0].message, out[0].message_en))
    assert testi[0][0].startswith("axios 1.23.0 e' stata pubblicata 1 giorno fa:")
    assert testi[0][1].startswith("axios 1.23.0 was published 1 day ago:")
    assert testi[1][0].startswith("axios 1.23.0 e' stata pubblicata meno di un giorno fa:")
    assert testi[1][1].startswith("axios 1.23.0 was published less than a day ago:")


def test_controllo_dipendenze_singolare(monkeypatch):
    from tcv import controllo
    r = {"ecosistema": "npm", "pacchetto": "axios", "versione": "1.23.0", "verdetto": "attenzione", "motivi": [],
         "eta_giorni": 1, "scorecard": None, "repository": None, "note": []}
    assert "(uscita 1 giorno fa)" in controllo.testo(r)
    assert "(uscita meno di un giorno fa)" in controllo.testo({**r, "eta_giorni": 0})
    motivi: list = []
    adesso = __import__("datetime").datetime.now(__import__("datetime").UTC)
    monkeypatch.setattr(controllo, "_giorni", lambda _v: 1)
    controllo._motivi_versione({"published": adesso.isoformat()}, [], motivi)
    assert motivi[0].startswith("versione uscita 1 giorno fa: i pacchetti compromessi")


# --- 59: shellcheck SC1017 (righe con CR) una voce per file, low se in git il file ha LF ---------------------------

def _git_con_fine_riga(tmp_path):
    """Un repository: a.sh con LF in git e CRLF nella copia (come lo lascia core.autocrlf=true), b.sh con CRLF anche
    in git, c.sh non tracciato con CRLF."""
    import subprocess
    import pytest
    from tcv.runner import which
    git = which("git")
    if not git:
        pytest.skip("git non installato")
    script = "#!/bin/bash\necho uno\necho due\n"
    (tmp_path / "a.sh").write_bytes(script.encode())
    (tmp_path / "b.sh").write_bytes(script.replace("\n", "\r\n").encode())
    subprocess.run([git, "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run([git, "-c", "core.autocrlf=false", "add", "a.sh", "b.sh"], cwd=tmp_path, check=True)
    (tmp_path / "a.sh").write_bytes(script.replace("\n", "\r\n").encode())
    (tmp_path / "c.sh").write_bytes(script.replace("\n", "\r\n").encode())
    return build_context(tmp_path)


def test_sc1017_una_voce_per_file_e_low_se_git_ha_lf(tmp_path):
    from tcv.tools.extra import fine_riga_cr, fine_riga_in_git, parse_shellcheck
    ctx = _git_con_fine_riga(tmp_path)
    assert fine_riga_in_git(ctx, ["a.sh", "b.sh", "c.sh"]) == {"a.sh": "lf", "b.sh": "crlf"}
    commenti = [{"file": f, "line": n, "code": 1017, "level": "error",
                 "message": "Literal carriage return. Run script through tr -d '\\r' ."}
                for f in ("a.sh", "b.sh", "c.sh") for n in (1, 2, 3)]
    commenti.append({"file": "b.sh", "line": 2, "code": 2086, "level": "info", "message": "Double quote"})
    out = fine_riga_cr(parse_shellcheck(json.dumps({"comments": commenti}), ctx), ctx)
    cr = {f.path: f for f in out if f.rule_id == "SC1017"}
    assert len(out) == 4 and set(cr) == {"a.sh", "b.sh", "c.sh"}
    assert cr["a.sh"].severity is Severity.LOW and cr["a.sh"].original_severity is Severity.HIGH
    assert cr["a.sh"].message.startswith("3 righe finiscono con CR solo nella copia di lavoro")
    assert "core.autocrlf" in cr["a.sh"].message and ".gitattributes" in cr["a.sh"].message
    for rel in ("b.sh", "c.sh"):
        assert cr[rel].severity is Severity.HIGH and cr[rel].line == 1
        assert cr[rel].message.startswith("3 righe finiscono con CR (il fine riga di Windows), dalla riga 1")


def test_sc1017_shellcheck_vero(tmp_path, strumenti_veri):
    """Con shellcheck installato: dalla scansione vera una voce per file, non una per riga."""
    import pytest
    from tcv.config import Config
    from tcv.tools.extra import ShellCheck
    exe = ShellCheck().executable()
    if not exe:
        pytest.skip("shellcheck non installato")
    ctx = _git_con_fine_riga(tmp_path)
    out, _ = ShellCheck().scan(exe, ctx, Config(), tmp_path)
    cr = sorted((f.path, f.severity.value) for f in out if f.rule_id == "SC1017")
    assert cr == [("a.sh", "low"), ("b.sh", "high"), ("c.sh", "high")]


# --- 61: clippy, percorsi relativi al progetto anche con il crate in una sottocartella -----------------------------

def _clippy_msg(file_name: str, riga: int) -> str:
    return json.dumps({"reason": "compiler-message", "message": {
        "level": "warning", "message": "needless return", "code": {"code": "clippy::needless_return"},
        "spans": [{"file_name": file_name, "line_start": riga, "is_primary": True}],
        "children": [{"message": "`#[warn(clippy::style)]` on by default"}]}})


def test_clippy_percorsi_dal_crate_in_sottocartella(tmp_path):
    from tcv.tools import clippy
    for rel in ("desktop/Cargo.toml", "desktop/src/main.rs", "desktop/crates/motore/src/lib.rs", "src/lib.rs",
                "condiviso/src/lib.rs"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("\n", encoding="utf-8")
    ctx = build_context(tmp_path)
    uscita = "\n".join([_clippy_msg("src/main.rs", 3),                  # il crate desktop/
                        _clippy_msg("crates/motore/src/lib.rs", 7),     # un membro del workspace desktop/
                        _clippy_msg("../condiviso/src/lib.rs", 2),      # una dipendenza per percorso, fuori da desktop/
                        _clippy_msg(str(tmp_path / "desktop" / "src" / "main.rs"), 9),  # percorso assoluto
                        _clippy_msg("src/nuovo.rs", 4),                 # file che non c'e': dalla cartella del manifest
                        json.dumps({"reason": "build-finished", "success": True})])
    trovati, errori, ok = clippy.parse(uscita, ctx, "desktop")
    assert ok and not errori
    assert [(f.path, f.line) for f in trovati] == [
        ("desktop/src/main.rs", 3), ("desktop/crates/motore/src/lib.rs", 7), ("condiviso/src/lib.rs", 2),
        ("desktop/src/main.rs", 9), ("desktop/src/nuovo.rs", 4)]
    # il crate nella cartella del progetto (o una chiamata senza cartella) resta com'era
    assert [f.path for f in clippy.parse(_clippy_msg("src/lib.rs", 1), ctx, ".")[0]] == ["src/lib.rs"]
    assert [f.path for f in clippy.parse(_clippy_msg("src/lib.rs", 1), ctx)[0]] == ["src/lib.rs"]


def test_clippy_scan_passa_la_cartella_del_manifest(tmp_path, monkeypatch):
    from tcv.config import Config
    from tcv.runner import ProcResult
    from tcv.tools import clippy
    (tmp_path / "finestra" / "src").mkdir(parents=True)
    (tmp_path / "finestra" / "Cargo.toml").write_text('[package]\nname = "f"\nversion = "0.1.0"\n', encoding="utf-8")
    (tmp_path / "finestra" / "src" / "bottoni.rs").write_text("\n", encoding="utf-8")
    uscita = "\n".join([_clippy_msg("src/bottoni.rs", 5), json.dumps({"reason": "build-finished", "success": True})])
    monkeypatch.setattr(clippy, "run", lambda *a, **k: ProcResult(0, uscita, ""))
    trovati, _ = clippy.Clippy().scan("cargo", build_context(tmp_path), Config(), tmp_path / "lavoro")
    assert [(f.path, f.line) for f in trovati] == [("finestra/src/bottoni.rs", 5)]


# --- 63: ESLint no-unsafe-declaration-merging e MQL mql-esito-ignorato --------------------------------------------

_FUSIONI_TS = """\
export interface VolumeDati { id: string; total: number; free: number; }
export interface Volume extends VolumeDati {}
export class Volume {
  constructor(d: VolumeDati) { Object.assign(this, d); }
  get used(): number { return this.total - this.free; }
}
interface Pigro { nome: string; }
class Pigro {
  saluta(): string { return this.nome.toUpperCase(); }
}
class Altro { constructor(d: object) { Object.assign(this, d); } }
interface Copiata { nome: string; }
class Copiata {
  constructor({ nome }: { nome: string }) { if (nome) { this.avvia(); } }
  aggiorna(d: object) { Object.assign(this, d); }
  avvia() {}
}
"""


def test_eslint_fusione_di_dichiarazioni_una_voce_e_idioma_object_assign(tmp_path):
    from tcv.tools.extra import parse_eslint
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "tipi.ts").write_text(_FUSIONI_TS, encoding="utf-8")
    ctx = build_context(tmp_path)
    regola = "@typescript-eslint/no-unsafe-declaration-merging"
    messaggi = [{"ruleId": regola, "severity": 1, "line": n, "message": "Unsafe declaration merging between classes "
                 "and interfaces."} for n in (2, 3, 7, 8, 12, 13)]
    messaggi.append({"ruleId": "no-unused-vars", "severity": 1, "line": 11, "message": "x"})
    uscita = json.dumps([{"filePath": str(tmp_path / "src" / "tipi.ts"), "messages": messaggi}])
    out = parse_eslint(uscita, ctx)
    fusioni = [(f.line, f.severity.value, f.category.value) for f in out if f.rule_id == regola]
    # una per coppia, alla riga della classe; Object.assign fuori dal costruttore non basta
    assert fusioni == [(3, "info", "quality"), (8, "low", "bug"), (13, "low", "bug")]
    volume, pigro, _copiata = (f for f in out if f.rule_id == regola)
    assert volume.original_severity is Severity.LOW and any("Object.assign(this" in n for n in volume.notes)
    assert any("anche alla riga 2" in n for n in volume.notes) and any("anche alla riga 7" in n for n in pigro.notes)
    assert len(out) == 4


def test_mql_modifica_senza_esito_low_chiusura_medium():
    from tcv.tools.mql import analizza
    ea = """#include <Trade/Trade.mqh>
CTrade trade;
void OnTick() {
   for(int i = PositionsTotal() - 1; i >= 0; i--) {
      trade.PositionModify(PositionGetTicket(i), sl, tp);
      trade.PositionClose(PositionGetTicket(i));
   }
   OrderModify(ticket, prezzo, sl, tp, 0);
   if(!trade.PositionModify(ticket, sl, tp)) Print(trade.ResultRetcode());
}
"""
    esiti = [(f.line, f.severity.value, f.message.split("(")[0]) for f in analizza("ea.mq5", ea)
             if f.rule_id == "mql-esito-ignorato"]
    assert esiti == [(5, "low", "trade.PositionModify"), (6, "medium", "trade.PositionClose"), (8, "low", "OrderModify")]
    modifica = next(f for f in analizza("ea.mq5", ea) if f.line == 5)
    assert "l'ordine resta com'era" in modifica.message and "the order stays as it was" in modifica.message_en
