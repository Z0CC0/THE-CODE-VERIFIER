"""Swift (SwiftLint) e Kotlin (detekt): solo le regole che trovano difetti, niente stile.

Tutti e due si possono scaricare da TCV (`tcv setup`): SwiftLint ha binari per Windows,
Linux e macOS; detekt e' un jar che vuole Java. Le regole di stile (lunghezza delle
righe, nomi, spazi) non partono: la configurazione la scrive TCV, con l'elenco delle
regole qui sotto, cosi' il risultato e' lo stesso su ogni progetto.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import shutil

from tcv.context import DEFAULT_EXCLUDED_DIRS, ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.runner import first_line, run, which
from tcv.tools.base import Tool, ToolFailure, current_os
from tcv.lingua import N_, tr
from tcv.letture import cifre

# ----------------------------------------------------------------- SwiftLint
# regola -> gravita'. Tutte nella categoria «probabili difetti».
SWIFTLINT_RULES: dict[str, Severity] = {
    "force_cast": Severity.MEDIUM,                    # as! va in crash se il tipo e' diverso
    "force_try": Severity.MEDIUM,                     # try! va in crash al primo errore
    "force_unwrapping": Severity.LOW,                 # ! su un valore che puo' mancare
    "implicitly_unwrapped_optional": Severity.LOW,
    "weak_delegate": Severity.MEDIUM,                 # delegate forte: ciclo di riferimenti
    "unowned_variable_capture": Severity.LOW,
    "discarded_notification_center_observer": Severity.MEDIUM,
    "notification_center_detachment": Severity.LOW,
    "duplicate_conditions": Severity.MEDIUM,
    "duplicate_enum_cases": Severity.MEDIUM,
    "duplicated_key_in_dictionary_literal": Severity.MEDIUM,
    "identical_operands": Severity.MEDIUM,
    "self_in_property_initialization": Severity.MEDIUM,
    "unused_setter_value": Severity.MEDIUM,
    "unhandled_throwing_task": Severity.MEDIUM,       # errori persi dentro un Task
    "class_delegate_protocol": Severity.LOW,
    "compiler_protocol_init": Severity.LOW,
    "discouraged_direct_init": Severity.LOW,
    "strong_iboutlet": Severity.LOW,
    "valid_ibinspectable": Severity.LOW,
    "lower_acl_than_parent": Severity.INFO,
    "invalid_swiftlint_command": Severity.LOW,
    "blanket_disable_command": Severity.INFO,
}


def _swiftlint_config(workdir: Path, exclude: list[str]) -> Path:
    escludi = sorted({*DEFAULT_EXCLUDED_DIRS, *(e.rstrip("/") for e in exclude), "Pods", "Carthage", ".build"})
    righe = ["only_rules:", *(f"  - {r}" for r in SWIFTLINT_RULES), "excluded:",
             *(f"  - {json.dumps(e)}" for e in escludi)]
    path = workdir / "swiftlint.yml"
    path.write_text("\n".join(righe) + "\n", encoding="utf-8")
    return path


class SwiftLint(Tool):
    name = "swiftlint"
    description = N_("Swift: crash probabili (as!, try!), cicli di riferimenti, condizioni doppie (senza lo stile)")
    executables = ("swiftlint",)
    cacheable = True
    license = "MIT"
    install = {"macos": "brew install swiftlint", "any": "tcv setup --only swiftlint"}

    @staticmethod
    def _senza_sourcekit() -> bool:
        """Su Windows senza la toolchain di Swift (sourcekitdInProc.dll) SwiftLint va in crash appena carica
        SourceKit: con --disable-sourcekit non lo carica, e le regole di TCV non lo usano (`swiftlint rules`,
        colonna «uses sourcekit»: no per tutte e 23)."""
        return current_os() == "windows" and not shutil.which("sourcekitdInProc.dll")

    def applicable(self, ctx):
        return ctx.has_language("swift"), tr("nessun file Swift")

    def version(self, exe):
        res = run([exe, "version"], timeout=60)
        return first_line(res.stdout, 40) or None

    def scan(self, exe, ctx, cfg, workdir):
        config = _swiftlint_config(workdir, cfg.exclude)
        senza = self._senza_sourcekit()
        res = run([exe, "lint", "--reporter", "json", "--quiet", "--no-cache", "--config", str(config),
                   *(["--disable-sourcekit"] if senza else [])], cwd=ctx.root, timeout=cfg.timeout)
        if res.timed_out:
            raise ToolFailure("timeout")
        if res.returncode not in (0, 2) or not res.stdout.strip().startswith("["):
            errore = first_line(res.stderr) or first_line(res.stdout) or f"exit code {res.returncode}"
            if senza and ("disable-sourcekit" in errore or "sourcekitdInProc" in (res.stderr or "")):
                # una SwiftLint vecchia (senza --disable-sourcekit) o costruita per la toolchain
                raise ToolFailure(tr("questa SwiftLint ({exe}) vuole la toolchain di Swift (sourcekitdInProc.dll): "
                                     "tcv setup --only swiftlint scarica quella ufficiale per Windows, che parte "
                                     "senza", exe=exe))
            libreria = re.search(r"loading shared libraries: (\S+?):", errore)
            if libreria:  # il binario per Linux vuole librerie di sistema (libxml2.so.2, libcurl)
                errore = tr("manca la libreria di sistema {libreria} (su Debian/Ubuntu: apt install {pacchetto}); "
                            "oppure l'immagine Docker di TCV", libreria=libreria.group(1),
                            pacchetto=libreria.group(1).split('.so')[0])
            raise ToolFailure(errore)
        return parse_swiftlint(res.stdout, ctx), tr("{n} regole di difetti", n=len(SWIFTLINT_RULES))


def parse_swiftlint(text: str, ctx: ProjectContext) -> list[Finding]:
    try:
        data = json.loads(text or "[]")
    except json.JSONDecodeError as exc:
        raise ToolFailure(tr("output non JSON: {errore}", errore=exc)) from exc
    out = []
    for v in data or []:
        rule = str(v.get("rule_id") or "?")
        sev = SWIFTLINT_RULES.get(rule, Severity.LOW)
        if str(v.get("severity", "")).lower() == "error" and sev.rank < Severity.MEDIUM.rank:
            sev = Severity.MEDIUM
        line = v.get("line")
        out.append(Finding(tool="swiftlint", rule_id=rule, message=str(v.get("reason") or v.get("type") or rule),
                           severity=sev, category=Category.BUG, path=ctx.rel(v.get("file")),
                           line=int(line) if isinstance(line, int) or cifre(str(line)) else None))
    return out


# -------------------------------------------------------------------- detekt
# Le serie di regole di detekt che trovano difetti; style, naming, complexity e comments no.
DETEKT_SETS: dict[str, tuple[Category, Severity]] = {
    "potential-bugs": (Category.BUG, Severity.MEDIUM),
    "exceptions": (Category.BUG, Severity.LOW),
    "coroutines": (Category.BUG, Severity.MEDIUM),
    "performance": (Category.QUALITY, Severity.LOW),
    "empty-blocks": (Category.QUALITY, Severity.LOW),
}


class Detekt(Tool):
    name = "detekt"
    description = N_("Kotlin: probabili difetti, eccezioni e coroutine (senza lo stile)")
    executables = ("detekt", "detekt-cli")
    needs = ("java",)
    cacheable = True
    license = "Apache-2.0"
    install = {"macos": "brew install detekt", "any": N_("tcv setup --only detekt (serve Java)")}

    def applicable(self, ctx):
        return ctx.has_language("kotlin"), tr("nessun file Kotlin")

    def _cmd(self, exe: str) -> list[str]:
        if exe.lower().endswith(".jar"):
            java = which("java")
            if not java:
                raise ToolFailure(tr("detekt e' un jar: serve Java"))
            return [java, "-jar", exe]
        return [exe]

    def version(self, exe):
        try:
            res = run([*self._cmd(exe), "--version"], timeout=120)
        except ToolFailure:
            return None
        return first_line(res.stdout, 40) or None

    def scan(self, exe, ctx, cfg, workdir):
        report = workdir / "detekt.sarif"
        escludi = ",".join(f"**/{d}/**" for d in sorted({*DEFAULT_EXCLUDED_DIRS, "build", ".gradle",
                                                          *(e.rstrip("/") for e in cfg.exclude)}))
        res = run([*self._cmd(exe), "--input", str(ctx.root), "--report", f"sarif:{report}", "--excludes", escludi],
                  cwd=ctx.root, timeout=cfg.timeout)
        if res.timed_out:
            raise ToolFailure("timeout")
        # 0 = niente, 2 = problemi oltre la soglia (il report c'e' lo stesso)
        if res.returncode not in (0, 2) or not report.is_file():
            raise ToolFailure(first_line(res.stderr) or first_line(res.stdout) or f"exit code {res.returncode}")
        return (parse_detekt(report.read_text(encoding="utf-8", errors="replace"), ctx),
                tr("solo difetti, eccezioni, coroutine"))


def parse_detekt(text: str, ctx: ProjectContext) -> list[Finding]:
    try:
        data = json.loads(text or "{}")
    except json.JSONDecodeError as exc:
        raise ToolFailure(tr("SARIF non valido: {errore}", errore=exc)) from exc
    out = []
    for run_ in data.get("runs") or []:
        for r in run_.get("results") or []:
            rid = str(r.get("ruleId") or "?")              # detekt.potential-bugs.UnsafeCallOnNullableType
            parti = rid.split(".")
            serie = parti[1] if len(parti) >= 3 else ""
            if serie not in DETEKT_SETS:
                continue
            cat, sev = DETEKT_SETS[serie]
            if str(r.get("level", "")).lower() == "error" and sev.rank < Severity.MEDIUM.rank:
                sev = Severity.MEDIUM
            loc = ((r.get("locations") or [{}])[0].get("physicalLocation") or {})
            uri = (loc.get("artifactLocation") or {}).get("uri") or ""
            uri = re.sub(r"^file:/+", "/" if not re.match(r"^file:/+[A-Za-z]:", uri) else "", uri)
            line = (loc.get("region") or {}).get("startLine")
            out.append(Finding(tool="detekt", rule_id=parti[-1], message=((r.get("message") or {}).get("text") or rid),
                               severity=sev, category=cat, path=ctx.rel(uri) if uri else None,
                               line=int(line) if isinstance(line, int) else None))
    return out
