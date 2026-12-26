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
