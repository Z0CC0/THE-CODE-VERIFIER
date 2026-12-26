"""Adapters for Java, PHP, Ruby, C# and an extra C/C++ scanner.

Taken from CodeGuard Scanner and adapted to THE CODE VERIFIER: only probable
defects and security problems (no code style), paths relative to the project,
and the tools that load code of the project are skipped with --untrusted.
"""

from __future__ import annotations

import json
import os
import re
import xml.etree.ElementTree as ET  # tcv: ignore[B405] legge solo l'XML prodotto in locale da PMD e SpotBugs
from pathlib import Path
from urllib.parse import unquote, urlparse

from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.runner import first_line, run, safe_arg, which
from tcv.tools.base import Tool, ToolFailure, current_os
from tcv.lingua import N_, tr


def _json(text: str, default):
    text = (text or "").strip()
    if not text:
        return default
    start = min((i for i in (text.find("{"), text.find("[")) if i >= 0), default=-1)
    if start < 0:
        raise ToolFailure(tr("output non JSON: {errore}", errore=first_line(text)))
    try:
        return json.loads(text[start:])
    except json.JSONDecodeError as exc:
        raise ToolFailure(tr("output non JSON: {errore}", errore=exc)) from exc


def _xml(text: str, tool: str):
    start = text.find("<")
    if start < 0:
        raise ToolFailure(tr("{strumento}: nessun report XML", strumento=tool))
    try:
        # tcv: ignore[B314] XML scritto dallo strumento sul computer locale
        return ET.fromstring(text[start:])
    except ET.ParseError as exc:
        raise ToolFailure(tr("{strumento}: XML non valido: {errore}", strumento=tool, errore=exc)) from exc


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _project_bin(ctx: ProjectContext, *parts: str) -> str | None:
    """An executable installed inside the project (vendor/bin, node_modules/.bin)."""
    base = ctx.root.joinpath(*parts)
    for cand in (base, base.with_suffix(".bat"), base.with_suffix(".cmd")):
        if cand.is_file() and (current_os() == "windows" or os.access(cand, os.X_OK)):
            return str(cand)
    return None


def _fail_unless(res, ok_codes, output: str):
    if res.timed_out:
        raise ToolFailure("timeout")
    if res.returncode not in ok_codes or not output.strip():
        raise ToolFailure(first_line(res.stderr) or first_line(res.stdout) or f"exit code {res.returncode}")


# ---------------------------------------------------------------------- PMD
# Only rule categories that find defects; Code Style, Design and Documentation
# are style and are not run.
PMD_RULESETS = ("category/java/errorprone.xml", "category/java/multithreading.xml",
                "category/java/security.xml", "category/java/bestpractices.xml",
                "category/java/performance.xml")
_PMD_SEV = {"1": Severity.HIGH, "2": Severity.MEDIUM, "3": Severity.LOW, "4": Severity.LOW, "5": Severity.INFO}


class PMD(Tool):
    name = "pmd"
    needs = ("java",)
    description = N_("Java: errori probabili, concorrenza, sicurezza (senza lo stile)")
    executables = ("pmd",)
    cacheable = True
    license = "BSD-style"
    install = {"macos": "brew install pmd",
               "any": N_("distribuzione da https://pmd.github.io (richiede Java), poi la cartella bin nel PATH")}

    def applicable(self, ctx):
        return ctx.has_language("java"), tr("nessun file Java")

    def version(self, exe):
        res = run([exe, "--version"], timeout=60)
        m = re.search(r"PMD\s+(\d+\.\d+(?:\.\d+)?)", res.stdout + res.stderr)
        return f"PMD {m.group(1)}" if m else None

    def scan(self, exe, ctx, cfg, workdir):
        report = workdir / "pmd.xml"
        cmd = [exe, "check", "--format", "xml", "--rulesets", ",".join(PMD_RULESETS),
               "--no-progress", "--no-fail-on-violation", "--report-file", str(report), "--dir", "."]
        for e in cfg.exclude:
            cmd += ["--exclude", safe_arg(e.rstrip("/"), "[scan].exclude")]
        res = run(cmd, cwd=ctx.root, timeout=cfg.timeout)
        # 0 = ok, 4 = violations, 5 = some files could not be analysed (report still written)
        text = report.read_text(encoding="utf-8", errors="replace") if report.exists() else ""
        _fail_unless(res, (0, 4, 5), text)
        detail = tr("alcuni file non analizzati (errori di parsing)") if res.returncode == 5 else ""
        return parse_pmd(text, ctx), detail


def parse_pmd(text: str, ctx: ProjectContext) -> list[Finding]:
    root = _xml(text, "pmd")
    out = []
    for node in root.iter():
        if _local(node.tag) != "file":
            continue
        path = ctx.rel(node.get("name"))
        for v in node:
            if _local(v.tag) != "violation":
                continue
            ruleset = (v.get("ruleset") or "").lower()
            sev = _PMD_SEV.get(v.get("priority", "3"), Severity.LOW)
            if "security" in ruleset:
                cat = Category.SECURITY
            elif "error" in ruleset or "multithreading" in ruleset:
                cat = Category.BUG
            else:
                cat, sev = Category.QUALITY, min(sev, Severity.LOW, key=lambda s: s.rank)
            line = v.get("beginline")
            out.append(Finding(
                tool="pmd", rule_id=v.get("rule", "?"), message=" ".join((v.text or "").split()),
                severity=sev, category=cat, path=path,
                line=int(line) if line and line.isdigit() else None,
            ))
    return out


# ----------------------------------------------------------------- SpotBugs
_SPOT_SEV = {"1": Severity.HIGH, "2": Severity.MEDIUM, "3": Severity.LOW}
_SPOT_CLASSES = ("target/classes", "build/classes/java/main", "build/classes/kotlin/main", "out/production")


class SpotBugs(Tool):
    name = "spotbugs"
    description = N_("Java compilato: difetti e, con Find Security Bugs, vulnerabilita'")
    executables = ("spotbugs",)
    needs = ("java",)
    version_args = ("-version",)
    cacheable = True
    license = "LGPL-2.1"
    install = {"macos": "brew install spotbugs",
               "any": N_("distribuzione da https://spotbugs.github.io (richiede Java), poi la cartella bin nel PATH")}

    def _targets(self, ctx, cfg) -> list[Path]:
        wanted = cfg.spotbugs_classes or [c for c in _SPOT_CLASSES if (ctx.root / c).exists()]
        out = []
        for value in wanted:
            path = (ctx.root / safe_arg(value, "[spotbugs].classes")).resolve()
            if ctx.root.resolve() not in (path, *path.parents):
                raise ValueError(f"[spotbugs].classes deve stare dentro il progetto: {value}")
            if path.is_dir() or path.suffix.lower() in (".jar", ".war", ".ear"):
                out.append(path)
        return out

    def applicable(self, ctx):
        if not (ctx.has_language("java") or ctx.has_marker("maven") or ctx.has_marker("gradle")):
            return False, tr("nessun progetto Java")
        return True, ""

    def cache_options(self, cfg):
        return {"classes": cfg.spotbugs_classes, "plugin": cfg.spotbugs_plugin}

    def scan(self, exe, ctx, cfg, workdir):
        targets = self._targets(ctx, cfg)
        if not targets:
            return [], tr("nessuna classe compilata (target/classes, build/classes...): compilare il "
                          "progetto o indicare [spotbugs] classes")
        report = workdir / "spotbugs.xml"
        cmd = [exe, "-textui", "-effort:default", "-low", "-xml:withMessages", "-output", str(report)]
        plugin = cfg.spotbugs_plugin or os.environ.get("TCV_FINDSECBUGS_JAR")
        if plugin:
            jar = Path(safe_arg(plugin, "[spotbugs].findsecbugs_jar")).expanduser()
            if not jar.is_file() or jar.suffix.lower() != ".jar":
                raise ValueError(f"[spotbugs].findsecbugs_jar non e' un file .jar: {plugin}")
            cmd += ["-pluginList", str(jar)]
        res = run(cmd + [str(t) for t in targets], cwd=ctx.root, timeout=cfg.timeout)
        text = report.read_text(encoding="utf-8", errors="replace") if report.exists() else ""
        _fail_unless(res, (0, 1), text)
        detail = tr("con Find Security Bugs") if plugin else tr("senza Find Security Bugs: solo difetti")
        return parse_spotbugs(text, ctx), detail


def _source_path(ctx: ProjectContext, sourcepath: str | None) -> str | None:
    """SpotBugs reports paths relative to the source root (com/x/A.java)."""
    if not sourcepath:
        return None
    suffix = "/" + sourcepath.replace("\\", "/").lstrip("/")
    matches = [f for f in ctx.files if ("/" + f).endswith(suffix)]
    return matches[0] if len(matches) == 1 else sourcepath


def parse_spotbugs(text: str, ctx: ProjectContext) -> list[Finding]:
    root = _xml(text, "spotbugs")
    cwe_by_type = {p.get("type"): p.get("cweid") for p in root.iter() if _local(p.tag) == "BugPattern"}
    out = []
    for bug in root.iter():
        if _local(bug.tag) != "BugInstance":
            continue
        btype = bug.get("type", "?")
        short, long, source = _spotbugs_testi(bug)
        line = source.get("start") if source is not None else None
        cat, sev = _spotbugs_categoria(bug)
        cwe = cwe_by_type.get(btype)
        out.append(Finding(
            tool="spotbugs", rule_id=btype, message=long or short or btype, severity=sev, category=cat,
            path=_source_path(ctx, source.get("sourcepath") if source is not None else None),
            line=int(line) if line and line.isdigit() and int(line) > 0 else None,
            cwe=[f"CWE-{cwe}"] if cwe and cwe.isdigit() and cwe != "0" else [],
        ))
    return out


def _spotbugs_testi(bug) -> tuple[str, str, object]:
    """Messaggio breve, messaggio lungo e la prima SourceLine (figlia diretta, se no una qualunque dentro)."""
    short = long = ""
    source = None
    for child in bug:
        tag = _local(child.tag)
        if tag == "ShortMessage":
            short = (child.text or "").strip()
        elif tag == "LongMessage":
            long = (child.text or "").strip()
        elif tag == "SourceLine" and source is None:
            source = child
    if source is None:
        source = next((n for n in bug.iter() if _local(n.tag) == "SourceLine"), None)
    return short, long, source


def _spotbugs_categoria(bug) -> tuple[Category, Severity]:
    """Sicurezza e correttezza restano tali; il resto e' qualita', di un livello piu' basso."""
    kind = (bug.get("category") or "").upper()
    sev = _SPOT_SEV.get(bug.get("priority", "3"), Severity.LOW)
    if kind in ("SECURITY", "MALICIOUS_CODE"):
        return Category.SECURITY, sev
    if kind in ("CORRECTNESS", "MT_CORRECTNESS"):
        return Category.BUG, sev
    return Category.QUALITY, sev.lowered()


# ------------------------------------------------------------------ PHPStan
_PHPSTAN_RUNTIME = ("method.notFound", "function.notFound", "class.notFound", "staticMethod.notFound",
                    "property.notFound", "variable.undefined", "constant.notFound", "arguments.count",
                    "offsetAccess.notFound", "nullsafe", "method.nonObject", "property.nonObject")


class PHPStan(Tool):
    name = "phpstan"
    description = N_("PHP: errori di tipo e chiamate a cose inesistenti")
    executables = ("phpstan",)
    needs = ("php",)
    runs_project_code = True  # loads phpstan.neon, bootstrap files and extensions of the project
    cacheable = True
    license = "MIT"
    install = {"macos": "brew install phpstan", "any": "composer global require phpstan/phpstan"}

    def applicable(self, ctx):
        self._local = _project_bin(ctx, "vendor", "bin", "phpstan")
        return ctx.has_language("php"), tr("nessun file PHP")

    def executable(self):
        return getattr(self, "_local", None) or which("phpstan")

    def cache_options(self, cfg):
        return {"level": cfg.phpstan_level}

    def scan(self, exe, ctx, cfg, workdir):
        cmd =[exe, "analyse", "--error-format=json", "--no-progress", "--no-interaction",
               "--memory-limit=2G"]
        configured = any((ctx.root / n).is_file() for n in ("phpstan.neon", "phpstan.neon.dist", "phpstan.dist.neon"))
        if not configured:
            cmd += ["--level", str(cfg.phpstan_level), "."]
        res = run(cmd, cwd=ctx.root, timeout=cfg.timeout)
        _fail_unless(res, (0, 1), res.stdout)
        note = "" if configured else tr("livello {livello} (nessun phpstan.neon)", livello=cfg.phpstan_level)
        return parse_phpstan(res.stdout, ctx), note


def parse_phpstan(text: str, ctx: ProjectContext) -> list[Finding]:
    data = _json(text, {})
    out = []
    for path, report in (data.get("files") or {}).items():
        for m in report.get("messages") or []:
            ident = m.get("identifier") or "phpstan"
            out.append(Finding(
                tool="phpstan", rule_id=ident, message=str(m.get("message", "")),
                severity=Severity.MEDIUM if ident.startswith(_PHPSTAN_RUNTIME) else Severity.LOW,
                category=Category.BUG, path=ctx.rel(path), line=m.get("line") or None,
            ))
    return out


# -------------------------------------------------------------------- Psalm
class Psalm(Tool):
    name = "psalm"
    description = N_("PHP: tipi e percorso dei dati esterni (taint) fino ai punti pericolosi")
    executables = ("psalm",)
    needs = ("php",)
    runs_project_code = True  # loads psalm.xml and its plugins
    cacheable = True
    license = "MIT"
    install = {"any": N_("composer global require vimeo/psalm (poi la cartella vendor/bin globale nel PATH)")}

    def applicable(self, ctx):
        self._local = _project_bin(ctx, "vendor", "bin", "psalm")
        if not ctx.has_language("php"):
            return False, tr("nessun file PHP")
        config = next((ctx.root / n for n in ("psalm.xml", "psalm.xml.dist") if (ctx.root / n).is_file()), None)
        if config is None:
            return False, tr("il progetto non ha psalm.xml (crearlo con: psalm --init)")
        try:
            autoloader = "autoloader=" in config.read_text(encoding="utf-8", errors="replace")
        except OSError:
            autoloader = False
        if not autoloader and not (ctx.root / "vendor" / "autoload.php").is_file():
            return False, tr("manca vendor/autoload.php: eseguire prima 'composer install'")
        return True, ""

    def executable(self):
        return getattr(self, "_local", None) or which("psalm")

    def scan(self, exe, ctx, cfg, workdir):
        base =[exe, "--output-format=json", "--no-progress", "--no-cache", f"--root={ctx.root}"]
        res = run(base, cwd=ctx.root, timeout=cfg.timeout)
        _fail_unless(res, (0, 2), res.stdout)  # 2 = issues found
        findings = parse_psalm(res.stdout, ctx)
        ver = self.version(exe) or ""
        m = re.search(r"(\d+)\.\d+", ver)
        if m and int(m.group(1)) < 6:  # older versions run taint analysis only on request
            taint = run(base + ["--taint-analysis"], cwd=ctx.root, timeout=cfg.timeout)
            _fail_unless(taint, (0, 2), taint.stdout)
            findings += parse_psalm(taint.stdout, ctx)
        return findings, ""


def parse_psalm(text: str, ctx: ProjectContext) -> list[Finding]:
    data = _json(text, [])
    issues = data if isinstance(data, list) else data.get("issues", [])
    out = []
    for i in issues:
        if not isinstance(i, dict):
            continue
        itype = str(i.get("type") or "PsalmIssue")
        security = i.get("is_security") is True or itype.startswith("Tainted")
        level = str(i.get("severity") or "").lower()
        if security:
            sev, cat = Severity.HIGH, Category.SECURITY
        else:
            sev, cat = (Severity.LOW if level == "info" else Severity.MEDIUM), Category.BUG
        cwe = []
        for c in i.get("cwe_ids") or ([i["cwe"]] if i.get("cwe") else []):
            m = re.search(r"(\d+)", str(c))
            if m:
                cwe.append(f"CWE-{m.group(1)}")
        trace = []
        for node in i.get("taint_trace") or []:
            if isinstance(node, dict) and node.get("file_name"):
                trace.append([ctx.rel(node.get("file_path") or node.get("file_name")),
                              node.get("line_from"), str(node.get("label", ""))[:200]])
        out.append(Finding(
            tool="psalm", rule_id=itype, message=str(i.get("message", itype)), severity=sev, category=cat,
            path=ctx.rel(i.get("file_path") or i.get("file_name")), line=i.get("line_from") or None,
            cwe=sorted(set(cwe)), trace=trace,
        ))
    return out


# ------------------------------------------------------------------ RuboCop
_RUBOCOP_SEV = {"fatal": Severity.HIGH, "error": Severity.MEDIUM, "warning": Severity.LOW,
                "convention": Severity.INFO, "refactor": Severity.INFO, "info": Severity.INFO}


class RuboCop(Tool):
    name = "rubocop"
    description = N_("Ruby: errori probabili e sicurezza (reparti Lint e Security, senza lo stile)")
    executables = ("rubocop",)
    runs_project_code = True  # .rubocop.yml can `require` Ruby code of the project
    cacheable = True
    license = "MIT"
    install = {"any": "gem install rubocop"}

    def applicable(self, ctx):
        return ctx.has_language("ruby"), tr("nessun file Ruby")

    def scan(self, exe, ctx, cfg, workdir):
        res = run([exe, "--format", "json", "--only", "Lint,Security", "--force-exclusion",
                   "--no-color", "--cache", "false", "."], cwd=ctx.root, timeout=cfg.timeout)
        _fail_unless(res, (0, 1), res.stdout)
        return parse_rubocop(res.stdout, ctx), ""


def parse_rubocop(text: str, ctx: ProjectContext) -> list[Finding]:
    out = []
    for f in _json(text, {}).get("files", []):
        for o in f.get("offenses", []):
            cop = o.get("cop_name", "?")
            sec = cop.startswith("Security/")
            sev = _RUBOCOP_SEV.get(str(o.get("severity")).lower(), Severity.LOW)
            out.append(Finding(
                tool="rubocop", rule_id=cop, message=o.get("message", ""),
                severity=max(sev, Severity.MEDIUM, key=lambda s: s.rank) if sec else sev,
                category=Category.SECURITY if sec else Category.BUG,
                path=ctx.rel(f.get("path")), line=(o.get("location") or {}).get("start_line"),
            ))
    return out


# ----------------------------------------------------------------- Brakeman
_BRAKEMAN_SEV = {"high": Severity.HIGH, "medium": Severity.MEDIUM, "weak": Severity.LOW}


class Brakeman(Tool):
    name = "brakeman"
    description = N_("Ruby on Rails: SQL injection, XSS, redirect e altre vulnerabilita'")
    executables = ("brakeman",)
    cacheable = True
    license = "Brakeman Public Use License (non OSI: verificarla per l'uso commerciale)"
    install = {"macos": "brew install brakeman", "any": "gem install brakeman"}

    def applicable(self, ctx):
        if not (ctx.root / "config" / "routes.rb").is_file():
            return False, tr("non e' un'applicazione Rails (manca config/routes.rb)")
        return True, ""

    def scan(self, exe, ctx, cfg, workdir):
        res = run([exe, "-q", "--no-pager", "--no-exit-on-warn", "--no-exit-on-error",
                   "-f", "json", "."], cwd=ctx.root, timeout=cfg.timeout)
        _fail_unless(res, (0, 3, 4), res.stdout)
        return parse_brakeman(res.stdout, ctx), ""


def parse_brakeman(text: str, ctx: ProjectContext) -> list[Finding]:
    out = []
    for w in _json(text, {}).get("warnings", []):
        conf = str(w.get("confidence", "")).lower()
        cwe = w.get("cwe_id") or []
        out.append(Finding(
            tool="brakeman", rule_id=w.get("check_name") or w.get("warning_type", "?"),
            message=f"{w.get('warning_type', '')}: {w.get('message', '')}".strip(": "),
            severity=_BRAKEMAN_SEV.get(conf, Severity.MEDIUM), category=Category.SECURITY,
            path=ctx.rel(w.get("file")), line=w.get("line"),
            cwe=[f"CWE-{c}" for c in (cwe if isinstance(cwe, list) else [cwe])],
            confidence={"high": "high", "medium": "medium", "weak": "low"}.get(conf),
        ))
    return out


# --------------------------------------------------------------- Flawfinder
_CWE_RE = re.compile(r"CWE-(\d+)", re.I)
_C_EXT = (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh")


class Flawfinder(Tool):
    name = "flawfinder"
    description = N_("C/C++: funzioni di libreria rischiose (strcpy, sprintf, system...)")
    executables = ("flawfinder",)
    cacheable = True
    license = "GPL-2.0"
    install = {"macos": "brew install flawfinder", "any": "pip install flawfinder"}

    def applicable(self, ctx):
        return ctx.has_language("c") or ctx.has_language("cpp"), tr("nessun file C/C++")

    def cache_options(self, cfg):
        return {"minlevel": cfg.flawfinder_minlevel}

    def scan(self, exe, ctx, cfg, workdir):
        files = [f for f in ctx.scan_files if f.lower().endswith(_C_EXT)]
        out = []
        # --neverignore con --untrusted: i commenti "flawfinder: ignore" del progetto non nascondono niente;
        # -- prima dei file: un file che comincia con - non diventa un'opzione
        mai = ["--neverignore"] if cfg.untrusted else []
        for i in range(0, len(files), 200):  # stay below the command-line length limit
            res = run([exe, "--sarif", "--falsepositive", "--minlevel", str(cfg.flawfinder_minlevel), *mai, "--",
                       *files[i:i + 200]], cwd=ctx.root, timeout=cfg.timeout)
            _fail_unless(res, (0, 1), res.stdout)
            out += parse_flawfinder(res.stdout, ctx)
        return out, tr("livello minimo {livello}, falsi positivi probabili esclusi", livello=cfg.flawfinder_minlevel)


def parse_flawfinder(text: str, ctx: ProjectContext) -> list[Finding]:
    data = _json(text, {})
    out = []
    sev = {"error": Severity.MEDIUM, "warning": Severity.LOW, "note": Severity.INFO, "none": Severity.INFO}
    for run_ in data.get("runs", []):
        rules = {r.get("id"): r for r in ((run_.get("tool") or {}).get("driver") or {}).get("rules") or []}
        for r in run_.get("results") or []:
            rid = str(r.get("ruleId") or "flawfinder")
            rule = rules.get(rid, {})
            loc = ((r.get("locations") or [{}])[0].get("physicalLocation") or {})
            uri = str((loc.get("artifactLocation") or {}).get("uri") or "")
            if uri.startswith("file:"):
                uri = unquote(urlparse(uri).path)
                if re.match(r"^/[A-Za-z]:", uri):
                    uri = uri[1:]
            text_cwe = json.dumps(rule.get("relationships") or []) + json.dumps(rule.get("properties") or {})
            name = ((rule.get("shortDescription") or {}).get("text") or rid)
            out.append(Finding(
                tool="flawfinder", rule_id=rid,
                message=str((r.get("message") or {}).get("text") or name),
                severity=sev.get(str(r.get("level", "warning")).lower(), Severity.LOW),
                category=Category.SECURITY, path=ctx.rel(uri) if uri else None,
                line=(loc.get("region") or {}).get("startLine"),
                cwe=sorted({f"CWE-{m}" for m in _CWE_RE.findall(text_cwe + rid)}),
            ))
    return out


# ------------------------------------------------------------------ .NET
_DOTNET_DIAG = re.compile(
    r"^(?P<file>.+?)\((?P<line>\d+),(?P<col>\d+)\): (?P<sev>error|warning|info) (?P<rule>[A-Za-z]+\d+): "
    r"(?P<msg>.*?)(?: \[[^\]]+\])?$")
# Not about the code: restore, MSBuild and SDK problems.
_DOTNET_TOOLING = ("NU", "MSB", "NETSDK", "CS2001", "CS0006")
# Security and reliability rule sets of the .NET analyzers; style and naming stay off.
_DOTNET_PROPS = ["-p:EnableNETAnalyzers=true", "-p:AnalysisModeSecurity=All",
                 "-p:AnalysisModeReliability=Recommended", "-p:TreatWarningsAsErrors=false"]


class Dotnet(Tool):
    name = "dotnet"
    description = N_("C#/.NET: compilazione con gli analizzatori di sicurezza e affidabilita' (senza lo stile)")
    executables = ("dotnet",)
    versione_ricordabile = False  # lanciatore che resta uguale quando si aggiorna il programma vero
    runs_project_code = True  # MSBuild targets, source generators and analyzers of the project
    license = "MIT"
    install = {"windows": "winget install Microsoft.DotNet.SDK.8", "macos": "brew install --cask dotnet-sdk",
               "any": N_(".NET SDK da https://dotnet.microsoft.com/download")}

    def _projects(self, ctx):
        return ctx.markers.get("dotnet", [])

    def applicable(self, ctx):
        return bool(self._projects(ctx)), tr("nessun progetto .NET (.sln/.csproj)")

    def scan(self, exe, ctx, cfg, workdir):
        projects = self._projects(ctx)
        sln = [p for p in projects if p.endswith(".sln")]
        out, failures = [], []
        for i, proj in enumerate(sln or projects):
            # --artifacts-path: bin/ and obj/ go to the work folder, the project stays untouched
            res = run([exe, "build", proj, "--artifacts-path", str(workdir / f"artifacts{i}"), "-nologo",
                       "-v:q", *_DOTNET_PROPS], cwd=ctx.root, timeout=cfg.timeout,
                      env={"DOTNET_CLI_TELEMETRY_OPTOUT": "1", "DOTNET_NOLOGO": "1"})
            if res.timed_out:
                raise ToolFailure("timeout")
            text = res.stdout + "\n" + res.stderr
            found = parse_dotnet(text, ctx)
            if res.returncode != 0 and not any(f.rule_id.startswith("CS") for f in found):
                tooling = [m.group("rule") + ": " + m.group("msg") for m in map(_DOTNET_DIAG.match, text.splitlines())
                           if m and m.group("rule").startswith(_DOTNET_TOOLING)]
                failures.append(f"{proj}: {tooling[0] if tooling else first_line(res.stderr) or res.returncode}")
            out += found
        if failures and not out:
            raise ToolFailure("; ".join(failures)[:300])
        return out, "; ".join(failures)[:300]


def parse_dotnet(text: str, ctx: ProjectContext) -> list[Finding]:
    out, seen = [], set()
    for line in text.splitlines():
        m = _DOTNET_DIAG.match(line.strip())
        if not m:
            continue
        rule = m.group("rule")
        if rule.startswith("IDE") or rule.startswith(_DOTNET_TOOLING):  # style, or not about the code
            continue
        key = (m.group("file"), m.group("line"), rule)
        if key in seen:  # MSBuild repeats warnings in the summary
            continue
        seen.add(key)
        base = {"error": Severity.MEDIUM, "warning": Severity.LOW, "info": Severity.INFO}[m.group("sev")]
        if rule.startswith(("CA2100", "CA3", "CA5")):
            sev, cat = max(base, Severity.MEDIUM, key=lambda s: s.rank), Category.SECURITY
        elif rule.startswith("CA1"):  # design, naming, globalization, performance
            sev, cat = base.lowered(), Category.QUALITY
        else:  # CS compiler errors, CA2xxx reliability, third-party analyzers
            sev, cat = base, Category.BUG
        out.append(Finding(
            tool="dotnet", rule_id=rule, message=m.group("msg"), severity=sev, category=cat,
            path=ctx.rel(m.group("file")), line=int(m.group("line")),
        ))
    return out
