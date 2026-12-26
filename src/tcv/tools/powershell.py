"""PowerShell: regole interne di TCV e PSScriptAnalyzer di Microsoft.

Lo strumento interno `powershell` cerca cio' che fanno anche i malware: scaricare ed eseguire
codice (`iex (iwr ...)`), spegnere Windows Defender o aggiungergli eccezioni, spegnere il
firewall o il controllo dell'account, accettare qualsiasi certificato, password in chiaro.

`psscriptanalyzer` (Microsoft) aggiunge le sue regole di difetti e di sicurezza, senza quelle
di stile. TCV lo scarica dal PowerShell Gallery controllando l'impronta SHA-512 pubblicata.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.runner import first_line, run, which
from tcv.tools.base import Tool, ToolFailure, elenco_parziale
from tcv.lingua import M_, N_, tr

_PS = (".ps1", ".psm1", ".psd1")
_PSSA = (".ps1", ".psm1")  # gli script che PSScriptAnalyzer analizza
_REGOLE = [
    (re.compile(r"(?:\biex\b|Invoke-Expression)[^\n]*(?:DownloadString|Invoke-WebRequest|\biwr\b|Invoke-RestMethod|\birm\b"
                r"|Net\.WebClient)|(?:DownloadString|Invoke-WebRequest|\biwr\b|Invoke-RestMethod|\birm\b)[^\n]*\|\s*"
                r"(?:\biex\b|Invoke-Expression)", re.I),
     "ps-scarica-esegue", M_("scarica codice da internet e lo esegue subito: se il sito cambia, gira quello che "
                             "c'e' adesso"), Severity.HIGH, ["CWE-494"]),
    (re.compile(r"Set-MpPreference[^\n]*-Disable\w*\s+(?:\$true|1)", re.I), "ps-defender",
     M_("spegne una protezione di Windows Defender"), Severity.HIGH, ["CWE-693"]),
    (re.compile(r"Add-MpPreference[^\n]*-Exclusion(?:Path|Process|Extension)", re.I), "ps-defender",
     M_("aggiunge un'eccezione a Windows Defender: quella cartella o quel programma non viene piu' controllato"),
     Severity.MEDIUM, ["CWE-693"]),
    (re.compile(r"Set-NetFirewallProfile[^\n]*-Enabled\s+(?:False|\$false|0)|netsh\s+advfirewall\s+set\s+\w+\s+state\s+off",
                re.I), "ps-firewall", M_("spegne il firewall di Windows"), Severity.HIGH, ["CWE-693"]),
    (re.compile(r"EnableLUA[^\n]*(?:-Value\s+0|\b0\b)", re.I), "ps-uac",
     M_("spegne il controllo dell'account utente (UAC)"), Severity.HIGH, ["CWE-693"]),
    (re.compile(r"ServerCertificateValidationCallback\s*=\s*\{\s*\$true\s*\}", re.I), "ps-certificati",
     M_("accetta qualsiasi certificato: chi sta in mezzo alla rete legge e cambia il traffico"), Severity.HIGH,
     ["CWE-295"]),
    (re.compile(r"(?:Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b)[^\n]*-SkipCertificateCheck\b(?!\s*:\s*\$false)"
                r"|\$PSDefaultParameterValues\[['\"][^'\"]*:SkipCertificateCheck['\"]\]\s*=\s*\$true", re.IGNORECASE),
     "ps-certificati", M_("-SkipCertificateCheck: il certificato del server non viene controllato, chi sta in mezzo "
                          "alla rete legge e cambia il traffico"), Severity.MEDIUM, ["CWE-295"]),
    (re.compile(r"SecurityProtocol\s*=\s*[^\n]*(?:\bSsl3\b|\]::Tls\b(?!1)|['\"]Tls['\"]|\bTls11?\b(?!\d))", re.IGNORECASE),
     "ps-tls-vecchio", M_("imposta un protocollo vecchio (SSL 3, TLS 1.0 o 1.1) per le connessioni: ha difetti noti "
                          "che permettono di decifrare il traffico; usare Tls12 o Tls13"), Severity.MEDIUM, ["CWE-326"]),
    (re.compile(r"ConvertTo-SecureString\s+(?:-String\s+)?['\"][^'\"]+['\"][^\n]*-AsPlainText", re.I),
     "ps-password-in-chiaro", M_("una password scritta nello script"), Severity.MEDIUM, ["CWE-798"]),
    (re.compile(r"(?:Invoke-Expression|\biex\b)\s+\$", re.I), "ps-invoke-expression",
     M_("Invoke-Expression su un testo in una variabile: se il testo viene da fuori, esegue qualsiasi comando"),
     Severity.MEDIUM, ["CWE-78"]),
    (re.compile(r"Set-ExecutionPolicy\s+(?:-ExecutionPolicy\s+)?(?:Unrestricted|Bypass)(?![^\n]*-Scope\s+Process)",
                re.I), "ps-execution-policy",
     M_("cambia la politica di esecuzione per tutto il sistema o l'utente, non solo per questo processo"),
     Severity.LOW, ["CWE-693"]),
]


def analizza(rel: str, testo: str) -> list[Finding]:
    out = []
    righe_viste = set()
    for schema, regola, msg, sev, cwe in _REGOLE:
        for m in schema.finditer(testo):
            riga = testo.count("\n", 0, m.start()) + 1
            if (regola, riga) in righe_viste:
                continue
            righe_viste.add((regola, riga))
            out.append(Finding(tool="powershell", rule_id=regola, message=msg, severity=sev,
                               category=Category.SECURITY, path=rel, line=riga, cwe=list(cwe)))
    return out


class PowerShell(Tool):
    name = "powershell"
    description = N_("Interno: script PowerShell che scaricano ed eseguono, spengono Defender, firewall o UAC")
    builtin = True
    cacheable = True

    def applicable(self, ctx: ProjectContext):
        return any(f.lower().endswith(_PS) for f in ctx.files), tr("nessuno script PowerShell")

    def relevant(self, ctx: ProjectContext) -> bool:
        return ctx.touches([f for f in ctx.files if f.lower().endswith(_PS)])

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        out: list[Finding] = []
        file = [f for f in ctx.scan_files if f.lower().endswith(_PS)]
        for rel in file:
            try:
                raw = (ctx.root / rel).read_bytes()
            except OSError:
                continue
            testo = raw.decode("utf-16") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("utf-8", "replace")
            out += analizza(rel, testo)
        return out, tr("{n} script", n=len(file))


# ---------------------------------------------------------------- PSScriptAnalyzer
_STILE = ["PSAvoidUsingWriteHost", "PSUseShouldProcessForStateChangingFunctions", "PSUseSingularNouns",
          "PSUseApprovedVerbs", "PSAvoidUsingCmdletAliases", "PSAvoidUsingPositionalParameters",
          "PSUseBOMForUnicodeEncodedFile", "PSAvoidTrailingWhitespace", "PSProvideCommentHelp",
          "PSUseOutputTypeCorrectly", "PSAvoidDefaultValueSwitchParameter", "PSUseConsistentIndentation",
          "PSUseConsistentWhitespace", "PSPlaceOpenBrace", "PSPlaceCloseBrace", "PSAlignAssignmentStatement",
          "PSAvoidUsingDoubleQuotesForConstantString", "PSUseCorrectCasing", "PSAvoidLongLines"]
_SICUREZZA = {"PSAvoidUsingInvokeExpression", "PSAvoidUsingPlainTextForPassword",
              "PSAvoidUsingConvertToSecureStringWithPlainText", "PSAvoidUsingUsernameAndPasswordParams",
              "PSAvoidUsingComputerNameHardcoded", "PSAvoidUsingAllowUnencryptedAuthentication",
              "PSUsePSCredentialType", "PSAvoidUsingBrokenHashAlgorithms"}
_GRAVITA = {"error": Severity.MEDIUM, "parseerror": Severity.MEDIUM, "warning": Severity.LOW,
            "information": Severity.INFO}
# Regole vere ma di stile: il risultato resta nel report come informazione (categoria qualita'), con il motivo.
# PSAvoidGlobalVars: $global: serve spesso apposta, per una cache o uno stato condiviso fra script caricati con
# il dot-sourcing (. .\comune.ps1); conta solo se due script usano lo stesso nome per cose diverse.
_DI_STILE = {
    "PSAvoidGlobalVars": M_("variabile globale ($global:): di solito voluta, per una cache o uno stato condiviso fra "
                            "script caricati con il dot-sourcing; e' una scelta di stile, non un difetto"),
}


def parse_pssa(testo: str, ctx: ProjectContext) -> list[Finding]:
    testo = (testo or "").strip()
    if not testo:
        return []
    try:
        dati = json.loads(testo)
    except json.JSONDecodeError as exc:
        raise ToolFailure(tr("output non JSON: {errore}", errore=exc)) from exc
    dati = [dati] if isinstance(dati, dict) else dati or []
    out = []
    for d in dati:
        regola = str(d.get("RuleName") or "?")
        sev = d.get("Severity")
        sev = {0: "information", 1: "warning", 2: "error", 3: "parseerror"}.get(sev, str(sev)) if sev is not None else ""
        f = Finding(tool="psscriptanalyzer", rule_id=regola, message=str(d.get("Message") or regola),
                    severity=_GRAVITA.get(str(sev).lower(), Severity.LOW),
                    category=Category.SECURITY if regola in _SICUREZZA else Category.BUG,
                    path=ctx.rel(str(d.get("ScriptPath") or "")), line=d.get("Line"))
        if regola in _DI_STILE:
            f.category = Category.QUALITY
            if f.severity is not Severity.INFO:
                f.downgrade(_DI_STILE[regola], steps=f.severity.rank - Severity.INFO.rank)
        out.append(f)
    return out


def _host() -> str | None:
    return which("pwsh") or which("powershell")


class PSScriptAnalyzer(Tool):
    name = "psscriptanalyzer"
    description = N_("PowerShell: le regole di difetti e sicurezza di Microsoft (senza lo stile)")
    cacheable = True
    license = "MIT"
    install = {"any": N_("tcv setup --only psscriptanalyzer (dal PowerShell Gallery, impronta SHA-512 controllata)")}

    def executable(self):
        from tcv.download import find
        modulo = find("psscriptanalyzer")
        return modulo if modulo and _host() else None

    def version(self, exe):
        """ModuleVersion del manifesto del modulo (PSScriptAnalyzer.psd1): la cartella non dice la versione quando
        il modulo e' quello scaricato da TCV (strumenti\\psscriptanalyzer)."""
        try:
            testo = Path(exe).read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            return None
        m = re.search(r"""ModuleVersion\s*=\s*['"]([^'"]+)['"]""", testo)
        return m.group(1) if m else None

    def applicable(self, ctx: ProjectContext):
        return any(f.lower().endswith(_PSSA) for f in ctx.files), tr("nessuno script PowerShell")

    def relevant(self, ctx: ProjectContext) -> bool:
        return ctx.touches([f for f in ctx.files if f.lower().endswith(_PSSA)])

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        host = _host()
        if not host:
            raise ToolFailure(tr("serve PowerShell (powershell o pwsh)"))
        q = lambda s: "'" + str(s).replace("'", "''") + "'"  # noqa: E731
        # Sempre le impostazioni di TCV (-Settings): senza, Invoke-ScriptAnalyzer legge il
        # PSScriptAnalyzerSettings.psd1 del progetto, che con CustomRulePath carica (esegue) un modulo del progetto e
        # con ExcludeRules spegne le regole di sicurezza.
        impostazioni = "@{ExcludeRules=@(" + ",".join(q(r) for r in _STILE) + ")}"
        elenco = elenco_parziale(ctx, _PSSA)  # scansione parziale: uno script alla volta, solo quelli dati
        if elenco is None:
            analisi = f"$r = Invoke-ScriptAnalyzer -Path {q(ctx.root)} -Recurse -Settings {impostazioni}; "
        else:
            percorsi = ",".join(q(ctx.root / f) for f in elenco)
            analisi = (f"$r = @(foreach ($p in @({percorsi})) {{ Invoke-ScriptAnalyzer -Path $p -Settings "
                       f"{impostazioni} }}); ")
        script = (f"Import-Module {q(exe)} -ErrorAction Stop; {analisi}"
                  "$r | Select-Object RuleName,Severity,ScriptPath,Line,Message | ConvertTo-Json -Depth 3 -Compress")
        # -ExecutionPolicy Bypass vale solo per questo processo: serve a caricare il modulo firmato da Microsoft
        # anche dove la politica del sistema e' Restricted (il predefinito di Windows)
        res = run([host, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
                  cwd=workdir, timeout=cfg.timeout)
        if res.timed_out:
            raise ToolFailure("timeout")
        if res.returncode != 0:
            raise ToolFailure(first_line(res.stderr) or first_line(res.stdout) or f"exit code {res.returncode}")
        return parse_pssa(res.stdout, ctx), ""
