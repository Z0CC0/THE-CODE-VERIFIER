"""Strumento interno `csharp`: difetti e punti pericolosi nel codice C#, senza compilare.

Gli analizzatori di .NET (strumento `dotnet`) vogliono una build; queste regole leggono i file:
- deserializzazione pericolosa (BinaryFormatter, TypeNameHandling, NetDataContractSerializer...);
- certificati accettati comunque;
- SQL costruito con + o $"..." in SqlCommand / CommandText;
- P/Invoke e LoadLibrary di DLL non di sistema per nome: Windows le cerca anche nella cartella
  del programma e in quella corrente (DLL hijacking), se manca DefaultDllImportSearchPaths;
- `async void` fuori dai gestori di eventi (un'eccezione chiude il programma);
- `.Result` e `.Wait()` sui Task (blocchi nelle interfacce);
- catch vuoti; MD5 e SHA1.
"""

from __future__ import annotations

import re
from pathlib import Path

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.tools.base import Tool
from tcv.lingua import M_, N_, tr

# DLL di sistema: Windows le prende da System32 (KnownDLLs o cartella di sistema), il nome da solo va bene
SISTEMA = {
    "kernel32", "user32", "gdi32", "advapi32", "shell32", "ole32", "oleaut32", "ntdll", "comctl32", "comdlg32",
    "winmm", "ws2_32", "iphlpapi", "dwmapi", "uxtheme", "shlwapi", "psapi", "version", "setupapi", "wtsapi32",
    "crypt32", "secur32", "netapi32", "winspool.drv", "userenv", "bcrypt", "ncrypt", "dbghelp", "imm32", "hid",
    "winhttp", "wininet", "urlmon", "powrprof", "mpr", "rpcrt4", "combase", "d3d11", "d3d12", "dxgi", "msvcrt",
    "wlanapi", "dnsapi", "avrt", "mfplat", "shcore", "dbgeng", "wintrust", "credui", "cfgmgr32", "kernelbase",
    "msi", "propsys", "wevtapi", "taskschd", "sspicli", "normaliz", "dwrite", "d2d1", "windowscodecs", "xinput1_4",
    "xinput9_1_0", "opengl32", "glu32", "ucrtbase", "api-ms-win-core-synch-l1-2-0", "pdh", "wbemuuid", "srclient",
    "fltlib", "virtdisk", "dxva2", "mmdevapi", "audioses", "ntoskrnl.exe",
}
_REGOLE = [
    (re.compile(r"\bnew\s+(?:BinaryFormatter|NetDataContractSerializer|LosFormatter|ObjectStateFormatter|SoapFormatter)\b"),
     "cs-deserializzazione", M_("deserializzazione che crea qualsiasi tipo: con dati da fuori esegue codice"),
     Severity.HIGH, Category.SECURITY, ["CWE-502"]),
    (re.compile(r"TypeNameHandling\s*=\s*TypeNameHandling\.(?:All|Auto|Objects|Arrays)\b"),
     "cs-deserializzazione",
     M_("Json.NET con TypeNameHandling: il JSON sceglie i tipi da creare (esecuzione di codice)"),
     Severity.HIGH, Category.SECURITY, ["CWE-502"]),
    (re.compile(r"Server(?:Certificate)?(?:Custom)?ValidationCallback\s*=\s*(?:\([^)]*\)|\w+)\s*=>\s*true\b"
                r"|Server(?:Certificate)?(?:Custom)?ValidationCallback\s*=\s*delegate[^{]*\{\s*return\s+true;"),
     "cs-certificati", M_("certificati accettati comunque: chi sta in mezzo alla rete legge e cambia il traffico"),
     Severity.HIGH, Category.SECURITY, ["CWE-295"]),
    (re.compile(r"\b(?:new\s+(?:Sql|Sqlite|MySql|Npgsql|OleDb|Odbc)Command\s*\(\s*\$\"|new\s+(?:Sql|Sqlite|MySql|Npgsql"
                r"|OleDb|Odbc)Command\s*\([^;]*\"\s*\+|\.CommandText\s*=\s*\$\"|\.CommandText\s*=[^;]*\"\s*\+)"),
     "cs-sql", M_("query SQL costruita con + o $\"...\": un valore da fuori cambia la query; usare i parametri"),
     Severity.MEDIUM, Category.SECURITY, ["CWE-89"]),
    (re.compile(r"\basync\s+void\s+(?!\w*(?:_Click|_Changed|_Loaded|_Tick|Handler|_Load|_Closing|_Closed)\b)\w+\s*\("
                r"(?![^)]*\b(?:object|EventArgs|RoutedEventArgs)\b)"),
     "cs-async-void", M_("async void fuori da un gestore di eventi: un'eccezione non si puo' prendere e chiude il "
                         "programma; usare async Task"), Severity.MEDIUM, Category.BUG, []),
    (re.compile(r"\w+Async\([^;]*\)\s*\.(?:Result\b|Wait\(\))|\.GetAwaiter\(\)\.GetResult\(\)"),
     "cs-blocco-task", M_("aspetta un Task in modo sincrono: in un'interfaccia o in ASP.NET puo' bloccarsi per sempre"),
     Severity.LOW, Category.BUG, []),
    (re.compile(r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}"), "cs-catch-vuoto",
     M_("catch vuoto: l'errore sparisce senza traccia"), Severity.LOW, Category.BUG, ["CWE-390"]),
    (re.compile(r"\b(?:MD5|SHA1)\.Create\(\)|\bnew\s+(?:MD5|SHA1)CryptoServiceProvider\b"), "cs-hash-debole",
     M_("MD5/SHA1: non vanno bene per password o firme"), Severity.LOW, Category.SECURITY, ["CWE-328"]),
]
_DLLIMPORT = re.compile(r"\[\s*(?:DllImport|LibraryImport)\s*\(\s*\"(?P<dll>[^\"]+)\"")
_LOADLIBRARY = re.compile(r"\bLoadLibrary(?:Ex)?[AW]?\s*\(\s*@?\"(?P<dll>[^\"]+)\"")


def _di_sistema(nome: str) -> bool:
    base = nome.lower().replace("\\\\", "\\").rsplit("\\", 1)[-1].removesuffix(".dll")
    return base in SISTEMA or base.startswith("api-ms-win-") or base.startswith("ext-ms-")


def analizza(rel: str, testo: str) -> list[Finding]:
    out = []

    def f(regola, msg, pos, sev, cat, cwe):
        out.append(Finding(tool="csharp", rule_id=regola, message=msg, severity=sev, category=cat, path=rel,
                           line=testo.count("\n", 0, pos) + 1, cwe=list(cwe)))

    for schema, regola, msg, sev, cat, cwe in _REGOLE:
        for m in schema.finditer(testo):
            f(regola, msg, m.start(), sev, cat, cwe)
    protetto = "DefaultDllImportSearchPaths" in testo
    for schema in (_DLLIMPORT, _LOADLIBRARY):
        for m in schema.finditer(testo):
            dll = m.group("dll")
            if _di_sistema(dll) or re.match(r"^[A-Za-z]:[\\/]|^\\\\", dll) or (protetto and schema is _DLLIMPORT):
                continue
            f("cs-dll-per-nome", M_("{dll} caricata per nome: Windows la cerca anche nella cartella del programma e "
                                    "in quella corrente, dove un'altra DLL con lo stesso nome prende il suo posto; "
                                    "usare un percorso completo o [DefaultDllImportSearchPaths(DllImportSearchPath."
                                    "AssemblyDirectory | System32)]", dll=dll),
              m.start(), Severity.MEDIUM, Category.SECURITY, ["CWE-427"])
    return out


class CSharp(Tool):
    name = "csharp"
    description = N_("Interno: C# senza compilare, deserializzazione, certificati, SQL, DLL per nome, async void, catch vuoti")
    builtin = True
    cacheable = True

    def applicable(self, ctx: ProjectContext):
        return any(f.lower().endswith(".cs") for f in ctx.files), tr("nessun file C#")

    def relevant(self, ctx: ProjectContext) -> bool:
        return ctx.touches([f for f in ctx.files if f.lower().endswith(".cs")])

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        out: list[Finding] = []
        file = [f for f in ctx.scan_files if f.lower().endswith(".cs")]
        for rel in file:
            try:
                testo = (ctx.root / rel).read_text(encoding="utf-8-sig", errors="replace")
            except OSError:
                continue
            out += analizza(rel, testo)
        return out, tr("{n} file", n=len(file))
