"""Additional scanner adapters.

Parsers are covered by unit tests with representative samples and, in the
"Strumenti reali" workflow, by the real tools (tests/test_real_tools.py).
"""

from __future__ import annotations

import copy
import json
import os
import re
import tempfile
import xml.etree.ElementTree as ET  # tcv: ignore[B405] legge solo l'XML prodotto da cppcheck in locale
from functools import lru_cache
from pathlib import Path, PurePosixPath

from tcv.context import NON_LETTO_ALTRO, ProjectContext
from tcv.letture import leggi_come_testo, leggi_testo, multibyte, percorso_lungo, cifre
from tcv.models import Category, Finding, Severity
from tcv.runner import cerca, first_line, run, safe_arg, which
from tcv.tools.base import Tool, ToolFailure, come_argomenti, current_os, elenco_parziale
from tcv.lingua import M_, N_, tr


def _load_json(text: str, default):
    text = (text or "").strip()
    if not text:
        return default
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise ToolFailure(tr("output non JSON: {errore}", errore=exc)) from exc


def _why(res) -> str:
    """The useful line of an error: for a Python traceback it is the last one."""
    lines = [x for x in (res.stderr or res.stdout).splitlines() if x.strip()]
    if any(x.startswith("Traceback") for x in lines):
        return lines[-1].strip()[:300]
    return first_line(res.stderr) or first_line(res.stdout) or f"exit code {res.returncode}"


def _check(res, ok_codes=(0, 1), output: str | None = None):
    """Raise unless the tool completed. Exit code 1 means "findings" for most
    tools but also "crashed": all of them print a report even when it is empty,
    so no report means the tool did not run."""
    if res.timed_out:
        raise ToolFailure("timeout")
    if res.returncode not in ok_codes or not (res.stdout if output is None else output).strip():
        raise ToolFailure(_why(res))


def _files(ctx: ProjectContext, pred) -> list[str]:
    return [f for f in ctx.scan_files if pred(f)]


def dependency_files(ctx) -> list[str]:
    names = ("package.json", "go.mod", "Cargo.toml", "composer.json", "Gemfile", "pom.xml", "build.gradle")
    return ctx.lockfiles + ctx.requirement_files + [f for f in ctx.files if PurePosixPath(f).name in names]


# --------------------------------------------------------------- shellcheck
class ShellCheck(Tool):
    name = "shellcheck"
    description = N_("Script sh/bash: errori e problemi di quoting")
    executables = ("shellcheck",)
    cacheable = True
    install = {"windows": "winget install koalaman.shellcheck", "macos": "brew install shellcheck",
               "linux": "apt install shellcheck"}

    def applicable(self, ctx):
        return bool(self._targets(ctx)), tr("nessuno script shell")

    def _targets(self, ctx):
        return _files(ctx, lambda f: f.endswith((".sh", ".bash")))

    def scan(self, exe, ctx, cfg, workdir):
        # --norc con --untrusted: i .shellcheckrc del progetto spegnerebbero i controlli; -- prima dei file: un file
        # che comincia con - non diventa un'opzione
        res = run([exe, "-f", "json1", *(["--norc"] if cfg.untrusted else []), "--", *self._targets(ctx)], cwd=ctx.root)
        _check(res)
        return fine_riga_cr(parse_shellcheck(res.stdout, ctx), ctx), ""


_SC_SEV = {"error": Severity.HIGH, "warning": Severity.MEDIUM, "info": Severity.LOW, "style": Severity.INFO}


# Non sono difetti dello script: shellcheck non sa leggere quella shell (zsh, fish...) e lo dice.
_SC_NON_ANALIZZATO = {1071, 1008}


def parse_shellcheck(text, ctx):
    data = _load_json(text, {"comments": []})
    comments = data.get("comments", data) if isinstance(data, dict) else data
    out = []
    for c in comments:
        if c.get("code") in _SC_NON_ANALIZZATO:
            out.append(Finding(
                tool="shellcheck", rule_id=f"SC{c.get('code')}", severity=Severity.INFO, category=Category.QUALITY,
                message=M_("shellcheck non analizza questa shell (es. zsh): lo script non e' stato controllato"),
                path=ctx.rel(c.get("file")), line=c.get("line")))
            continue
        out.append(Finding(
            tool="shellcheck", rule_id=f"SC{c.get('code')}", message=c.get("message", ""),
            severity=_SC_SEV.get(c.get("level"), Severity.LOW), category=Category.BUG,
            path=ctx.rel(c.get("file")), line=c.get("line"),
            cwe=["CWE-78"] if c.get("code") in (2086, 2046, 2091) else []))
    return out


def fine_riga_in_git(ctx: ProjectContext, file: list[str]) -> dict[str, str]:
    """Il fine riga dei file com'e' nell'indice di git (git ls-files --eol): "lf", "crlf", "mixed", "none"...; i
    file non tracciati, o un progetto senza git, non ci sono."""
    git = which("git")
    if not git or not file:
        return {}
    res = run([git, "ls-files", "--eol", "-z", "--", *file], cwd=ctx.root, timeout=60)
    if res.returncode != 0:
        return {}
    out = {}
    for voce in res.stdout.split("\0"):
        info, tab, rel = voce.partition("\t")
        m = re.match(r"i/(\S*)", info)
        if tab and m and m.group(1):
            out[rel] = m.group(1)
    return out


def fine_riga_cr(trovati: list[Finding], ctx: ProjectContext, in_git: dict[str, str] | None = None) -> list[Finding]:
    """SC1017 (una riga che finisce con CR, il fine riga di Windows) shellcheck lo dice per ogni riga: diventa una
    voce per file. Se in git il file ha i fine riga LF, i CR li ha messi git estraendo i file (core.autocrlf=true):
    lo script nel repository e' giusto e si rompe solo questa copia se finisce su Linux, quindi la voce e' low."""
    per_file: dict[str, list[Finding]] = {}
    for f in trovati:
        if f.rule_id == "SC1017" and f.path:
            per_file.setdefault(f.path, []).append(f)
    if not per_file:
        return trovati
    if in_git is None:
        in_git = fine_riga_in_git(ctx, sorted(per_file))
    via: set[int] = set()
    for rel, voci in per_file.items():
        voci.sort(key=lambda f: f.line or 0)
        primo = voci[0]
        if in_git.get(rel) in ("lf", "none"):
            primo.imposta_messaggio(M_(
                "{n} righe finiscono con CR solo nella copia di lavoro: in git lo script ha i fine riga LF, i CR li "
                "aggiunge git quando estrae i file (core.autocrlf=true). Si rompe se questa copia finisce su Linux, in "
                "un container o in un archivio (bash: $'\\r': command not found); perche' non dipenda dalla "
                "configurazione di git: *.sh text eol=lf in .gitattributes", n=len(voci)))
            if primo.severity.rank > Severity.LOW.rank:
                primo.downgrade(M_("in git il file ha i fine riga LF: i CR sono solo nella copia di lavoro"),
                                steps=primo.severity.rank - Severity.LOW.rank)
        else:
            primo.imposta_messaggio(M_(
                "{n} righe finiscono con CR (il fine riga di Windows), dalla riga {riga}: bash legge il CR come parte "
                "del comando e lo script si rompe ($'\\r': command not found); salvarlo con i fine riga LF e "
                "aggiungere *.sh text eol=lf in .gitattributes", n=len(voci), riga=primo.line))
        via.update(id(f) for f in voci[1:])
    return [f for f in trovati if id(f) not in via]


# ----------------------------------------------------------------- hadolint
class Hadolint(Tool):
    name = "hadolint"
    description = N_("Dockerfile: buone pratiche e sicurezza")
    executables = ("hadolint",)
    cacheable = True
    install = {"windows": "winget install hadolint.hadolint", "macos": "brew install hadolint",
               "linux": N_("binario da https://github.com/hadolint/hadolint/releases")}

    def _targets(self, ctx):
        return _files(ctx, lambda f: PurePosixPath(f).name == "Dockerfile" or f.endswith(".Dockerfile"))

    def applicable(self, ctx):
        return bool(self._targets(ctx)), tr("nessun Dockerfile")

    def scan(self, exe, ctx, cfg, workdir):
        opzioni = []
        if cfg.untrusted:  # ne' il .hadolint.yaml (ignored) ne' i commenti # hadolint ignore= del progetto
            from tcv.non_fidati import file_di_tcv
            opzioni = ["--config", str(file_di_tcv(workdir, "hadolint-tcv.yaml", "ignored: []\n")),
                       "--disable-ignore-pragma"]
        res = run([exe, "-f", "json", "--no-fail", *opzioni, "--", *self._targets(ctx)], cwd=ctx.root)
        _check(res)
        return parse_hadolint(res.stdout, ctx), ""


def parse_hadolint(text, ctx):
    sev = {"error": Severity.MEDIUM, "warning": Severity.LOW, "info": Severity.INFO, "style": Severity.INFO}
    return [Finding(
        tool="hadolint", rule_id=r.get("code", "?"), message=r.get("message", ""),
        severity=sev.get(r.get("level"), Severity.LOW), category=Category.SUPPLY_CHAIN,
        path=ctx.rel(r.get("file")), line=r.get("line"),
    ) for r in _load_json(text, [])]


# ------------------------------------------------------------------ checkov
_IAC_EXT = (".tf", ".tfvars", ".yaml", ".yml", ".json", ".bicep")


class Checkov(Tool):
    name = "checkov"
    description = N_("Infrastruttura come codice: Terraform, Kubernetes, Docker, CI")
    executables = ("checkov",)
    install = {"any": "pip install checkov"}

    @staticmethod
    def _command(exe: str) -> list[str]:
        """On Windows pip installs checkov.cmd, which only works when .py files
        are associated with the right Python: call that Python directly."""
        folder = Path(exe).parent
        if exe.lower().endswith(".cmd"):
            for python in (folder / "python.exe", folder.parent / "python.exe"):
                if python.exists():
                    return [str(python), "-m", "checkov.main"]
        return [exe]

    @staticmethod
    def _protetto(cmd: list[str]) -> list[str]:
        """`python -m checkov.main` mette la cartella corrente in testa a sys.path: un yaml.py del progetto verrebbe
        importato al posto di PyYAML. Con -P (Python 3.11 o piu') no."""
        if len(cmd) > 2 and cmd[1] == "-m" and _python_accetta_P(cmd[0]):
            return [cmd[0], "-P", *cmd[1:]]
        return cmd

    def version(self, exe):
        with tempfile.TemporaryDirectory(prefix="tcv-checkov-") as vuota:  # mai dalla cartella del progetto
            res = run([*self._protetto(self._command(exe)), "--version"], cwd=Path(vuota), timeout=60)
        return first_line(res.stdout, 80) or None

    def applicable(self, ctx):
        iac = ctx.iac or [f for f in ctx.files if "k8s" in f or "helm" in f]
        return bool(iac), tr("nessun file di infrastruttura")

    def relevant(self, ctx):
        return ctx.touches([f for files in ctx.iac.values() for f in files]) or bool(
            _files(ctx, lambda f: "k8s" in f or "helm" in f))

    def scan(self, exe, ctx, cfg, workdir):
        comando = self._protetto(self._command(exe))
        radice = str(Path(ctx.root).resolve())
        if cfg.untrusted:
            # Ne' .checkov.yaml del progetto (external-checks-dir fa girare Python del progetto, skip-check zittisce i
            # controlli) ne' la cartella del progetto come cartella corrente. checkov cerca la configurazione nella
            # cartella data con "-d X" o "--directory X", non in "--directory=X": provato con checkov 3.4.
            cartella, cwd = [f"--directory={radice}"], workdir
        elif comando[1:2] == ["-P"] or comando == [exe]:
            cartella, cwd = ["-d", "."], ctx.root  # la configurazione del progetto vale, con i suoi percorsi relativi
        else:  # un Python senza -P: mai dalla radice del progetto
            cartella, cwd = ["-d", radice], workdir
        cmd = [*comando, *cartella, "-o", "json", "--quiet", "--compact", "--soft-fail"]
        for e in cfg.exclude:
            cmd += ["--skip-path", e.rstrip("/")]
        res = run(cmd, cwd=cwd, timeout=cfg.timeout)
        _check(res)
        return parse_checkov(res.stdout, ctx), (tr("progetto non fidato: senza la configurazione checkov del progetto")
                                               if cfg.untrusted else "")


@lru_cache
def _python_accetta_P(python: str) -> bool:
    return run([python, "-P", "-c", "pass"], timeout=60).returncode == 0


def parse_checkov(text, ctx):
    data = _load_json(text, [])
    reports = data if isinstance(data, list) else [data]
    out = []
    for rep in reports:
        for c in (rep.get("results") or {}).get("failed_checks", []):
            rng = c.get("file_line_range") or [None]
            out.append(Finding(
                tool="checkov", rule_id=c.get("check_id", "?"), message=c.get("check_name", ""),
                severity=Severity.parse(c.get("severity"), Severity.MEDIUM),
                category=Category.SECURITY,
                path=ctx.rel(str(c.get("file_path", "")).lstrip("/")) or None, line=rng[0],
            ))
    return out


# -------------------------------------------------------------- osv-scanner
class OsvScanner(Tool):
    name = "osv-scanner"
    description = N_("Vulnerabilita' note nelle dipendenze (database OSV di Google)")
    executables = ("osv-scanner",)
    install = {"windows": "winget install Google.OSVScanner", "macos": "brew install osv-scanner",
               "linux": N_("binario da https://github.com/google/osv-scanner/releases")}

    def applicable(self, ctx):
        return bool(ctx.lockfiles or ctx.requirement_files), tr("nessun file di dipendenze")

    def relevant(self, ctx):
        return ctx.touches(dependency_files(ctx))

    def scan(self, exe, ctx, cfg, workdir):
        recente, altre = _osv_non_fidato(workdir) if cfg.untrusted else ([], [])
        testo = _osv(exe, ctx.root, workdir / "osv.json", cfg.timeout, recente, altre)
        trovati = parse_osv(testo, ctx) if testo is not None else []
        # osv-scanner salta senza dirlo i file di dipendenze in UTF-16 (`pip freeze >` in Windows PowerShell 5.1):
        # li legge da una copia in UTF-8, con gli stessi percorsi relativi
        copie = _copie_utf8(ctx, dependency_files(ctx), workdir / "utf8")
        if copie:
            try:
                testo_copie = _osv(exe, workdir / "utf8", workdir / "osv-utf8.json", cfg.timeout, recente, altre)
            except ToolFailure as exc:
                for rel in copie:
                    ctx.segna_non_letto(self.name, rel, NON_LETTO_ALTRO, str(exc)[:200])
            else:
                if testo_copie is not None:
                    vista = copy.copy(ctx)
                    vista.root = workdir / "utf8"
                    trovati += parse_osv(testo_copie, vista)
        dettaglio = [tr("letti da una copia in UTF-8: {file}", file=", ".join(copie))] if copie else []
        if testo is None and not trovati:
            dettaglio.insert(0, tr("nessun pacchetto riconosciuto"))
        return trovati, "; ".join(dettaglio)


def _osv(exe: str, cartella: Path, out_file: Path, timeout: int, recente: list[str] | tuple = (),
         altre: list[str] | tuple = ()) -> str | None:
    """Il JSON di osv-scanner sulla cartella, None se non ha riconosciuto pacchetti. Prova la v2 recente
    (--output-file, --all-vulns: anche le funzioni mai chiamate, che TCV mostra a low con il perche'), poi le v2 piu'
    vecchie e la v1. `recente` e `altre`: le opzioni di --untrusted (_osv_non_fidato)."""
    for cmd in ([exe, "scan", "source", "-r", "--all-vulns", *recente, "--format", "json", "--output-file",
                 str(out_file), "."],
                [exe, "scan", "source", "-r", *altre, "--format", "json", "--output", str(out_file), "."],
                [exe, "-r", *altre, "--format", "json", "--output", str(out_file), "."]):
        res = run(cmd, cwd=cartella, timeout=timeout)
        if res.timed_out:
            raise ToolFailure("timeout")
        # 0 = clean, 1 = vulnerabilities found, 128 = no packages found
        if res.returncode == 128:
            return None
        if res.returncode in (0, 1) and out_file.exists():
            return out_file.read_text(encoding="utf-8")
        out_file.unlink(missing_ok=True)
    raise ToolFailure(first_line(res.stderr) or f"exit code {res.returncode}")


def _copie_utf8(ctx, files: list[str], dest: Path) -> list[str]:
    """Copia in UTF-8 sotto `dest`, con lo stesso percorso relativo, dei file in UTF-16 o UTF-32 (con BOM) fra
    `files`; ritorna i loro percorsi relativi."""
    copiati = []
    for rel in dict.fromkeys(files):
        sorgente = ctx.root / rel
        try:
            with open(percorso_lungo(sorgente), "rb") as fh:
                if not multibyte(fh.read(4)):
                    continue
            testo = leggi_come_testo(sorgente)
        except OSError:
            continue
        copia = dest / rel
        copia.parent.mkdir(parents=True, exist_ok=True)
        copia.write_text(testo, encoding="utf-8")
        copiati.append(rel)
    return copiati


def _osv_non_fidato(workdir: Path) -> tuple[list[str], list[str]]:
    """Con --untrusted: (opzioni per osv-scanner recente, per le versioni piu' vecchie). Una configurazione vuota di
    TCV al posto degli osv-scanner.toml del progetto ([[IgnoredVulns]] nasconderebbe ogni vulnerabilita') e anche i
    file elencati nel .gitignore (un file di dipendenze aggiunto li' sparirebbe), senza le cartelle che TCV salta
    sempre (node_modules, .venv...)."""
    from tcv.context import DEFAULT_EXCLUDED_DIRS
    from tcv.non_fidati import file_di_tcv
    altre = ["--config", str(file_di_tcv(workdir, "osv-scanner-tcv.toml")), "--no-ignore"]
    return altre + [x for d in sorted(DEFAULT_EXCLUDED_DIRS) for x in ("--x-exclude", d)], altre


def _cvss_to_sev(score) -> Severity:
    try:
        s = float(score)
    except (TypeError, ValueError):
        return Severity.parse(score, Severity.MEDIUM)
    if s >= 9:
        return Severity.CRITICAL
    if s >= 7:
        return Severity.HIGH
    if s >= 4:
        return Severity.MEDIUM
    return Severity.LOW if s > 0 else Severity.INFO


def _numeri(v: str) -> tuple[int, ...]:
    from tcv.correzioni_dipendenze import numeri
    return numeri(v)


def _osv_fixed(vulns: list[dict], name: str, version: str) -> str | None:
    """La prima versione corretta dopo quella installata, dagli intervalli `affected` dei record OSV."""
    cur = _numeri(version)
    fixed = []
    for v in vulns:
        for a in v.get("affected") or []:
            if ((a.get("package") or {}).get("name") or "").lower() != (name or "").lower():
                continue
            for r in a.get("ranges") or []:
                for e in r.get("events") or []:
                    if e.get("fixed") and _numeri(e["fixed"]) > cur:
                        fixed.append(e["fixed"])
    return min(fixed, key=_numeri) if fixed else None


def _osv_avviso(v: dict) -> str:
    """Il tipo di avviso informativo del record ("unmaintained"...), anche dentro affected[] come in RUSTSEC."""
    specifici = [v.get("database_specific") or {}, *((a.get("database_specific") or {})
                                                      for a in v.get("affected") or [])]
    return next((str(d.get("informational")).lower() for d in specifici
                 if isinstance(d, dict) and d.get("informational")), "")


def _osv_riduci(f: Finding, g: dict, ids: list, avviso: str) -> None:
    """Gravita' fino a low se la funzione vulnerabile non e' mai chiamata o se e' solo un avviso di abbandono."""
    if f.category is Category.SUPPLY_CHAIN:      # pacchetto malevolo: nessuno sconto
        return
    # osv-scanner 2.x scrive experimental_analysis, la 1.x experimentalAnalysis.
    analisi = g.get("experimental_analysis") or g.get("experimentalAnalysis") or {}
    voci = [analisi[i] or {} for i in ids if i in analisi]
    if voci and f.severity.rank > Severity.LOW.rank:
        if all(not v.get("called", True) for v in voci):
            f.downgrade(M_("osv-scanner ha seguito le chiamate: la funzione vulnerabile non viene mai chiamata "
                           "dal codice"), steps=f.severity.rank - Severity.LOW.rank)
        elif all(v.get("unimportant") for v in voci):
            f.downgrade(M_("la distribuzione la giudica poco importante (unimportant)"),
                        steps=f.severity.rank - Severity.LOW.rank)
    if avviso == "unmaintained" and f.severity.rank > Severity.LOW.rank:
        f.downgrade(M_("non e' una vulnerabilita': la libreria non e' piu' mantenuta (da sostituire quando "
                       "capita)"), steps=f.severity.rank - Severity.LOW.rank)


def _osv_principale(ids: list, vulns: dict) -> tuple[str, dict]:
    """L'id con cui si mostra il gruppo (GHSA se c'e') e il suo record."""
    main = next((i for i in ids if i.startswith("GHSA")), ids[0] if ids else "?")
    v: dict = vulns.get(main) or next((vulns[i] for i in ids if i in vulns), {})
    return main, v


def _osv_specifici(v: dict) -> list:
    """Le parti database_specific di un record OSV: la sua e quelle dentro affected[]."""
    parti = [v.get("database_specific"), *(a.get("database_specific") for a in v.get("affected") or []
                                            if isinstance(a, dict))]
    return [d for d in parti if isinstance(d, dict)]  # un record mal fatto non deve fermare la lettura


def _osv_cwe_grezzi(d: dict) -> list:
    """I CWE scritti in una parte database_specific (cwe_ids, o cwes[].cweId), cosi' come sono."""
    return [*(d.get("cwe_ids") or []), *((c or {}).get("cweId") for c in d.get("cwes") or [])]


def _osv_malevolo(ids: list, gruppo: list[dict]) -> bool:
    """Pacchetto malevolo: id MAL- (OpenSSF malicious-packages) o CWE-506 (codice malevolo incorporato)."""
    if any(str(i).startswith("MAL-") for i in ids):
        return True
    for v in gruppo:
        for d in _osv_specifici(v):
            if "CWE-506" in _osv_cwe_grezzi(d):
                return True
    return False


MALEVOLO = M_("pacchetto MALEVOLO: va tolto subito. Chi l'ha installato puo' aver gia' eseguito il suo codice "
              "(script di installazione): considerare compromessi i computer dove e' stato installato, cambiare "
              "password e chiavi usate li', e controllare che non ritorni con un aggiornamento")


def _osv_cwe(gruppo: list[dict]) -> list[str]:
    """I CWE dei record (database_specific.cwe_ids, anche dentro affected[]), per esempio CWE-1333 (ReDoS)."""
    out: list[str] = []
    for v in gruppo:
        for d in _osv_specifici(v):
            if not isinstance(d, dict):
                continue
            for c in _osv_cwe_grezzi(d):
                if isinstance(c, str) and c.startswith("CWE-") and c not in out:
                    out.append(c)
    return out


def _osv_cvss(gruppo: list[dict]) -> str | None:
    """Il vettore CVSS (prima la versione 3, poi la 4) dei record: dice per esempio se l'attacco arriva dalla rete."""
    vettori = [str(s.get("score") or "") for v in gruppo for s in v.get("severity") or [] if isinstance(s, dict)]
    vettori = [x for x in vettori if x.startswith("CVSS:")]
    return next((x for x in vettori if x.startswith("CVSS:3")), vettori[0] if vettori else None)


def _osv_gruppo(g: dict, vulns: dict, info, path) -> Finding:
    """Un risultato per un gruppo di record OSV che parlano della stessa vulnerabilita' (GHSA, CVE, PYSEC...)."""
    ids = g.get("ids") or []
    main, v = _osv_principale(ids, vulns)
    aliases = sorted(set(ids) | set(v.get("aliases") or []) | set(g.get("aliases") or []))
    gruppo = [vulns[i] for i in ids if i in vulns] or [v]
    fixed = _osv_fixed(gruppo, info.get("name"), str(info.get("version") or ""))
    avviso = _osv_avviso(v)
    msg = f"{info.get('name')} {info.get('version')}: {v.get('summary') or main}"
    if fixed:
        msg = msg + M_(" (corretto in {versione})", versione=fixed)
    f = Finding(
        tool="osv-scanner", rule_id=main, message=msg,
        severity=_cvss_to_sev(g.get("max_severity") or (v.get("database_specific") or {}).get("severity")),
        category=Category.DEPENDENCY, path=path,
        package=info.get("name"), version=info.get("version"), fixed_in=fixed,
        aliases=[a for a in aliases if a != main], cwe=_osv_cwe(gruppo), cvss=_osv_cvss(gruppo),
    )
    if _osv_malevolo(ids, gruppo):
        f.severity, f.category, f.fixed_in = Severity.CRITICAL, Category.SUPPLY_CHAIN, None
        f.imposta_messaggio(f"{info.get('name')} {info.get('version')}: " + MALEVOLO + f" ({main})")
    _osv_riduci(f, g, ids, avviso)
    return f


def _osv_colpiti(gruppo: list[dict], nome: str) -> tuple[list[str], list[str]]:
    """Le funzioni colpite (RustSec: affected[].ecosystem_specific.affects.functions, es. memoffset::offset_of) e i
    pacchetti Go colpiti (affected[].ecosystem_specific.imports[].path), se il record li dice."""
    funzioni: list[str] = []
    importi: list[str] = []
    for v in gruppo:
        for a in v.get("affected") or []:
            f, i = _osv_colpiti_voce(a, nome)
            funzioni += f
            importi += i
    return funzioni, importi


def _osv_colpiti_voce(a: dict, nome: str) -> tuple[list[str], list[str]]:
    """Funzioni e pacchetti Go colpiti di una voce affected[], se e' quella del pacchetto `nome`."""
    if ((a.get("package") or {}).get("name") or "").lower() != (nome or "").lower():
        return [], []
    es = a.get("ecosystem_specific") or {}
    if not isinstance(es, dict):
        return [], []
    return ([str(x) for x in ((es.get("affects") or {}).get("functions") or []) if x],
            [str(i["path"]) for i in es.get("imports") or [] if isinstance(i, dict) and i.get("path")])


def _dirette(ctx) -> dict[str, set[str]]:
    """Le dipendenze scritte dal progetto stesso: crate nei Cargo.toml, moduli Go non `// indirect` nei go.mod."""
    import tomllib
    crate: set[str] = set()
    moduli: set[str] = set()

    def tabelle(d: dict):
        for k, v in d.items():
            if isinstance(v, dict):
                if k.endswith("dependencies"):
                    for nome, spec in v.items():
                        vero = spec.get("package") if isinstance(spec, dict) else None
                        crate.add(str(vero or nome).replace("-", "_").lower())
                else:
                    tabelle(v)

    for rel in ctx.files:
        nome = PurePosixPath(rel).name
        try:
            if nome == "Cargo.toml":
                tabelle(tomllib.loads((ctx.root / rel).read_text(encoding="utf-8", errors="replace")))
            elif nome == "go.mod":
                for m in re.finditer(r"^\s*(?:require\s+)?([\w.\-/]+\.[\w.\-/]+)\s+v\S+(.*)$",
                                     (ctx.root / rel).read_text(encoding="utf-8", errors="replace"), re.M):
                    if "// indirect" not in m.group(2):
                        moduli.add(m.group(1))
        except (OSError, ValueError):
            continue
    return {"crates.io": crate, "Go": moduli}


def _nominati(ctx, estensione: str, schema: re.Pattern) -> bool:
    for rel in ctx.files:
        if rel.endswith(estensione):
            try:
                if schema.search((ctx.root / rel).read_text(encoding="utf-8", errors="replace")):
                    return True
            except OSError:
                continue
    return False


def _osv_raggiungibile(f: Finding, g: dict, gruppo: list[dict], ecosistema: str, ctx, dirette: dict) -> None:
    """Rust e Go senza compilare: se il record dice quali funzioni (o pacchetti Go) sono colpiti e nessun file del
    progetto li nomina, un gradino in meno (mai sotto low). Solo per le dipendenze scritte dal progetto: una
    dipendenza indiretta puo' chiamarle per conto suo. Se osv-scanner ha gia' seguito le chiamate vale la sua."""
    if not _osv_da_stimare(f, g, ctx):
        return
    funzioni, importi = _osv_colpiti(gruppo, f.package or "")
    nome = (f.package or "").replace("-", "_").lower() if ecosistema == "crates.io" else (f.package or "")
    if ecosistema not in dirette or nome not in dirette[ecosistema]:
        return
    if ecosistema == "crates.io" and funzioni:
        _osv_funzioni_non_nominate(f, ctx, funzioni)
    elif ecosistema == "Go" and importi:
        _osv_pacchetti_non_importati(f, ctx, importi)


def _osv_da_stimare(f: Finding, g: dict, ctx) -> bool:
    """Una dipendenza vulnerabile sopra low di cui osv-scanner non ha gia' seguito le chiamate."""
    return not (f.category is not Category.DEPENDENCY or f.severity.rank <= Severity.LOW.rank or ctx is None
                or g.get("experimental_analysis") or g.get("experimentalAnalysis"))


def _osv_funzioni_non_nominate(f: Finding, ctx, funzioni: list[str]) -> None:
    ultimi = sorted({x.rsplit("::", 1)[-1] for x in funzioni})
    if _nominati(ctx, ".rs", re.compile(r"\b(?:" + "|".join(map(re.escape, ultimi)) + r")\b")):
        return
    quali = ", ".join(funzioni[:3]) + (" ..." if len(funzioni) > 3 else "")
    f.downgrade(M_("nessun file .rs nomina le funzioni colpite ({quali}): e' una stima senza compilare, un'altra "
                   "libreria potrebbe chiamarle", quali=quali))


def _osv_pacchetti_non_importati(f: Finding, ctx, importi: list[str]) -> None:
    if _nominati(ctx, ".go", re.compile("|".join(f'"{re.escape(i)}"' for i in sorted(set(importi))))):
        return
    quali = ", ".join(sorted(set(importi))[:3])
    f.downgrade(M_("nessun file .go importa i pacchetti colpiti ({quali}): e' una stima senza compilare, un'altra "
                   "libreria potrebbe usarli", quali=quali))


def parse_osv(text, ctx):
    data = _load_json(text, {})
    out = []
    dirette: dict = {}  # le dipendenze dirette di Rust e Go, lette alla prima che serve
    for res in data.get("results") or []:
        path = ctx.rel((res.get("source") or {}).get("path"))
        for pkg in res.get("packages") or []:
            out += _osv_pacchetto(pkg, path, ctx, dirette)
    return out


def _osv_pacchetto(pkg: dict, path, ctx, dirette: dict) -> list[Finding]:
    """I risultati di un pacchetto del rapporto di osv-scanner, uno per gruppo di record."""
    info = pkg.get("package") or {}
    vulns = {v.get("id"): v for v in pkg.get("vulnerabilities") or []}
    groups = pkg.get("groups") or [{"ids": [i]} for i in vulns]
    out = []
    for g in groups:
        f = _osv_gruppo(g, vulns, info, path)
        ecosistema = str(info.get("ecosystem") or "")
        if ecosistema in ("crates.io", "Go") and getattr(ctx, "root", None) is not None:
            if not dirette:
                dirette.update(_dirette(ctx))
            gruppo = [vulns[i] for i in g.get("ids") or [] if i in vulns]
            _osv_raggiungibile(f, g, gruppo, ecosistema, ctx, dirette)
        out.append(f)
    return out


# ---------------------------------------------------------------- pip-audit
class PipAudit(Tool):
    name = "pip-audit"
    description = N_("Vulnerabilita' note nei pacchetti Python (database PyPA)")
    executables = ("pip-audit",)
    install = {"any": "pip install pip-audit"}

    def _targets(self, ctx):
        return [r for r in ctx.requirement_files
                if PurePosixPath(r).name.startswith("requirements") and r.endswith(".txt")]

    def applicable(self, ctx):
        return bool(self._targets(ctx)), tr("nessun requirements*.txt")

    def relevant(self, ctx):
        return ctx.touches(self._targets(ctx))

    def scan(self, exe, ctx, cfg, workdir):
        out, saltate = [], 0
        for i, req in enumerate(self._targets(ctx)):
            if cfg.untrusted:
                # pip-audit con pip installa i requisiti in un ambiente provvisorio: una riga "./cartella" (o un
                # pacchetto sorgente) esegue il setup.py del progetto. Qui solo le versioni esatte, in una copia
                # scritta da TCV, senza pip e senza risolvere le dipendenze.
                righe, scartate = requisiti_esatti(ctx.root, req)
                saltate += scartate
                if not righe:
                    continue
                copia = workdir / f"requisiti-{i}.txt"
                copia.write_text("\n".join(righe) + "\n", encoding="utf-8")
                res = run([exe, "-r", str(copia), "-f", "json", "--progress-spinner", "off", "--no-deps",
                           "--disable-pip"], cwd=workdir, timeout=cfg.timeout)
            else:
                res = run([exe, "-r", req, "-f", "json", "--progress-spinner", "off"], cwd=ctx.root,
                          timeout=cfg.timeout)
            _check(res)
            start = res.stdout.find("{")
            out += parse_pip_audit(res.stdout[start:] if start >= 0 else "", ctx, req)
        if not cfg.untrusted:
            return out, tr("risolve le dipendenze: richiede rete")
        nota = tr("progetto non fidato: solo le versioni esatte (==), senza installare nulla")
        if saltate:
            nota += tr("; {n} righe non controllate (percorsi, indirizzi, opzioni o versioni non esatte)", n=saltate)
        return out, nota


# Un requisito con la versione esatta: nome[extra]==versione, con eventuali marcatori (; python_version < "3.12").
_REQ_ESATTO = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?(?:\[[A-Za-z0-9._,\s-]*\])?\s*==\s*"
                         r"[A-Za-z0-9][A-Za-z0-9.+!_-]*(?:\s*;[^@]*)?$")
_INCLUDE = re.compile(r"^(?:-r|--requirement|-c|--constraint)(?:\s+|=)(?P<file>\S.*)$")


def requisiti_esatti(root: Path, req: str, _visti: set | None = None) -> tuple[list[str], int]:
    """Le righe di un requirements*.txt che si possono controllare senza installare nulla: solo nome==versione
    (le opzioni --hash tolte), seguendo -r e -c solo verso file dentro il progetto. Restituisce anche quante righe
    sono state scartate: percorsi, indirizzi, -e, opzioni come --index-url, versioni non esatte, inclusioni fuori."""
    visti = set() if _visti is None else _visti
    radice = Path(root).resolve()
    percorso = (radice / req).resolve()
    if percorso in visti or not percorso.is_relative_to(radice) or not percorso.is_file() or len(visti) > 20:
        return [], 1
    visti.add(percorso)
    try:
        testo = percorso.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return [], 1
    righe, scartate = [], 0
    for riga in re.sub(r"\\\r?\n", " ", testo).splitlines():  # le righe che finiscono con \ continuano sotto
        riga = re.sub(r"(?:^|\s)#.*$", "", riga).strip()
        if not riga:
            continue
        incluso = _INCLUDE.match(riga)
        if incluso:
            dentro = (percorso.parent / incluso.group("file").strip()).resolve()
            if dentro.is_relative_to(radice):
                altre, perse = requisiti_esatti(radice, dentro.relative_to(radice).as_posix(), visti)
                righe += altre
                scartate += perse
            else:
                scartate += 1
            continue
        requisito = re.split(r"\s--?[A-Za-z]", " " + riga, maxsplit=1)[0].strip()  # via --hash=... e simili
        if riga.startswith("-") or not _REQ_ESATTO.match(requisito):
            scartate += 1
            continue
        righe.append(requisito)
    return righe, scartate


def parse_pip_audit(text, ctx, req):
    data = _load_json(text, {})
    deps = data.get("dependencies", data) if isinstance(data, dict) else data
    out = []
    for d in deps or []:
        for v in d.get("vulns") or []:
            fixes = v.get("fix_versions") or []
            msg = (f"{d.get('name')} {d.get('version')}: {(v.get('description') or v.get('id'))[:200]}"
                   + (M_(" (corretto in {versione})", versione=", ".join(fixes)) if fixes
                      else M_(" (nessuna versione corretta)")))
            out.append(Finding(
                tool="pip-audit", rule_id=v.get("id", "?"), message=msg,
                severity=Severity.MEDIUM, category=Category.DEPENDENCY, path=req,
                package=d.get("name"), version=d.get("version"), aliases=list(v.get("aliases") or []),
                fixed_in=fixes[0] if fixes else None,
            ))
    return out


# ------------------------------------------------------------------- eslint
_ESLINT_CONFIGS = ("eslint.config.js", "eslint.config.mjs", "eslint.config.cjs", "eslint.config.ts",
                   ".eslintrc", ".eslintrc.js", ".eslintrc.cjs", ".eslintrc.json", ".eslintrc.yml",
                   ".eslintrc.yaml")


TCV_ESLINT = Path(__file__).resolve().parent.parent / "rules" / "eslint-difetti.mjs"
_JS_PURO = (".js", ".mjs", ".cjs", ".jsx")
_TS = (".ts", ".tsx", ".mts", ".cts")
# Le regole di TCV per TypeScript: quelle per JavaScript con il parser di typescript-eslint, meno le tre che
# TypeScript fa gia' meglio, piu' sei di typescript-eslint che trovano difetti (nessuna di stile, nessuna che
# vuole i tipi del progetto).
_CONFIG_TS = """// Scritto da THE CODE VERIFIER: le sue regole di difetti anche per TypeScript.
import {{ createRequire }} from "node:module";
import {{ pathToFileURL }} from "node:url";
import base from "{base}";

// Questo file sta nella cartella di lavoro della scansione: i pacchetti si cercano nella cartella degli strumenti di TCV.
const cerca = createRequire({pacchetti});
const carica = async (nome) => {{ const m = await import(pathToFileURL(cerca.resolve(nome)).href); return m.default ?? m; }};
const tseslint = await carica("typescript-eslint");{importa}

export default [
  ...base,
  {{
    files: ["**/*.ts", "**/*.tsx", "**/*.mts", "**/*.cts"],
    ignores: base[0].ignores,
    languageOptions: {{ parser: tseslint.parser, ecmaVersion: "latest", sourceType: "module",
                       parserOptions: {{ ecmaFeatures: {{ jsx: true }} }} }},
    plugins: {{ "@typescript-eslint": tseslint.plugin }},
    linterOptions: {{ reportUnusedDisableDirectives: "off" }},
    rules: {{
      ...base[0].rules,
      "no-dupe-class-members": "off",
      "no-redeclare": "off",
      "no-undef": "off",
      "no-import-assign": "off",  // con import type lo stesso nome puo' essere anche un valore; TypeScript lo controlla
      "@typescript-eslint/no-dupe-class-members": "error",
      "@typescript-eslint/no-misused-new": "error",
      "@typescript-eslint/no-duplicate-enum-values": "error",
      "@typescript-eslint/no-unsafe-declaration-merging": "warn",
      "@typescript-eslint/no-extra-non-null-assertion": "error",
      "@typescript-eslint/no-non-null-asserted-optional-chain": "warn",
    }},
  }},{sanifica}
];
"""
# Con eslint-plugin-no-unsanitized (tcv setup --only eslint): HTML costruito con dati non fissi in innerHTML,
# outerHTML, insertAdjacentHTML, document.write, createContextualFragment. Non sta in eslint-difetti.mjs perche'
# quel file vale anche con un ESLint installato altrove, dove il plugin non c'e'.
_PLUGIN_HTML = "eslint-plugin-no-unsanitized"
_CONFIG_HTML = """
  {{
    files: ["**/*.js", "**/*.mjs", "**/*.cjs", "**/*.jsx", "**/*.ts", "**/*.tsx", "**/*.mts", "**/*.cts"],
    ignores: base[0].ignores,
    plugins: {{ "no-unsanitized": nounsanitized }},
    rules: {{ "no-unsanitized/method": "error", "no-unsanitized/property": "error" }},
  }},"""


def _eslint_ts() -> str | None:
    """L'ESLint installato da TCV con typescript-eslint (tcv setup --only eslint), o None."""
    from tcv.setup import node_dir
    cartella = node_dir("eslint")
    if not (cartella / "node_modules" / "typescript-eslint").is_dir():
        return None
    return cerca("eslint", [str(cartella / "node_modules" / ".bin")])


def _eslint_html() -> bool:
    """C'e' eslint-plugin-no-unsanitized accanto all'ESLint di TCV."""
    from tcv.setup import node_dir
    return (node_dir("eslint") / "node_modules" / _PLUGIN_HTML).is_dir()


def _config_ts(workdir: Path) -> Path:
    """La configurazione di ESLint per TypeScript, scritta nella cartella di lavoro di questa scansione: mai nella
    cartella degli strumenti, condivisa da tutte le copie di TCV (e che puo' essere in sola lettura). I pacchetti
    (typescript-eslint, il plugin dell'HTML) li cerca nella cartella degli strumenti con createRequire."""
    from tcv.setup import node_dir
    html = _eslint_html()
    testo = _CONFIG_TS.format(base=TCV_ESLINT.as_uri(),
                              pacchetti=json.dumps(str(node_dir("eslint") / "package.json")),
                              importa=f'\nconst nounsanitized = await carica("{_PLUGIN_HTML}");' if html else "",
                              sanifica=_CONFIG_HTML.format() if html else "")
    config = workdir / "eslint-tcv-ts.config.mjs"
    config.write_text(testo, encoding="utf-8")
    return config


class ESLint(Tool):
    name = "eslint"
    description = (N_("JavaScript/TypeScript: con la configurazione ESLint del progetto, o con le regole di difetti "
                   "di TCV se il progetto non ne ha una (o non e' fidato)"))
    executables = ("eslint",)
    install = {"any": N_("tcv setup --only eslint (npm install --global eslint), oppure nel progetto")}
    # La configurazione del progetto e' codice del progetto: con --untrusted si usa quella di TCV (scan). E anche
    # l'ESLint in node_modules\.bin del progetto e' codice del progetto: con --untrusted non parte mai, neanche
    # per chiedergli la versione.

    def execute(self, ctx, cfg, workdir, cache=None):
        self._non_fidato = cfg.untrusted  # applicable() non riceve la configurazione
        return super().execute(ctx, cfg, workdir, cache)

    def executable(self):
        # dopo applicable(): il programma che scan lancera' davvero (la versione si chiede a lui)
        return getattr(self, "_programma", None) or getattr(self, "_local", None) or which("eslint")

    def da_completare(self) -> bool:
        return _eslint_ts() is None or not _eslint_html()

    def applicable(self, ctx):
        if not (ctx.has_language("javascript") or ctx.has_language("typescript")):
            return False, tr("nessun file JS/TS")
        self._propria = any((ctx.root / c).exists() for c in _ESLINT_CONFIGS)
        if not self._propria and not any(f.lower().endswith(_JS_PURO) for f in ctx.files) and not _eslint_ts():
            return False, (tr("solo TypeScript e nessuna configurazione ESLint: tcv setup --only eslint installa "
                           "typescript-eslint per le regole di TCV"))
        non_fidato = getattr(self, "_non_fidato", False)
        self._local = self._programma = None
        if not non_fidato:
            local = ctx.root / "node_modules" / ".bin" / "eslint"
            for cand in (local, local.with_suffix(".cmd")):
                if cand.exists():
                    self._local = str(cand)
        if not (self._propria and not non_fidato):  # regole di TCV: lo stesso programma che scegliera' scan
            con_ts = _eslint_ts()
            ts = any(f.lower().endswith(_TS) for f in ctx.files)
            if con_ts and (ts or _eslint_html()):
                self._programma = con_ts
            else:
                self._programma = which("eslint") or self._local
        return True, ""

    def scan(self, exe, ctx, cfg, workdir):
        propria = getattr(self, "_propria", False) and not cfg.untrusted
        # Scansione parziale: solo i file dati. Con la configurazione nuova (eslint.config.*, e quella di TCV) un file
        # che la configurazione non copre o esclude e' solo "ignorato", come nella cartella; con quella vecchia
        # (.eslintrc) un file passato per nome si leggerebbe anche se la cartella lo salta: li' tutto, come prima.
        elenco = elenco_parziale(ctx)
        if elenco == []:
            return [], ""
        if elenco is not None and propria and not any(
                (ctx.root / c).exists() for c in _ESLINT_CONFIGS if c.startswith("eslint.config.")):
            elenco = None
        bersagli = ["."] if elenco is None else come_argomenti(elenco)
        if propria:
            res = run([self.executable() or exe, "-f", "json", *bersagli], cwd=ctx.root, timeout=cfg.timeout)
            _check(res)
            return parse_eslint(res.stdout, ctx, senza_ignorati=elenco is not None), ""
        ts = any(f.lower().endswith(_TS) for f in ctx.files)
        con_ts = _eslint_ts()
        html = bool(con_ts) and _eslint_html()
        if con_ts and not ts and not html:
            con_ts = None  # solo JavaScript: le regole del plugin dell'HTML sono l'unico motivo per usare questo
        eseguibile = con_ts or which("eslint") or exe
        _eslint_almeno_9(eseguibile)
        config = _config_ts(workdir) if con_ts else TCV_ESLINT
        # con --untrusted i commenti /* eslint-disable */ del progetto non spengono le regole di TCV
        inline = ["--no-inline-config"] if cfg.untrusted else []
        res = run([*_eslint_comando_tcv(eseguibile, config, cfg.exclude), *inline, *bersagli], cwd=ctx.root,
                  timeout=cfg.timeout)
        _check(res)
        perche = (tr("progetto non fidato") if getattr(self, "_propria", False)
                  else tr("il progetto non ha una configurazione"))
        return (parse_eslint(res.stdout, ctx, solo_regole=True),
                tr("regole di difetti di TCV ({perche}; {quali})", perche=perche,
                   quali=_eslint_quali(con_ts, ts, html)))


def _eslint_almeno_9(eseguibile: str) -> None:
    versione = run([eseguibile, "--version"], timeout=60).stdout.strip().lstrip("v")
    if cifre(versione.split(".")[0]) and int(versione.split(".")[0]) < 9:
        raise ToolFailure(tr("le regole di TCV vogliono ESLint 9 o piu' (c'e' la {versione}): "
                             "npm install --global eslint@latest", versione=versione))


def _eslint_comando_tcv(eseguibile: str, config: Path, exclude: list[str]) -> list[str]:
    cmd = [eseguibile, "-f", "json", "-c", str(config), "--no-warn-ignored"]
    for e in exclude:
        cmd += ["--ignore-pattern", safe_arg(e.rstrip("/") + ("/**" if e.endswith("/") else ""), "[scan].exclude")]
    return cmd


def _eslint_quali(con_ts, ts: bool, html: bool) -> str:
    """Quali file e regole controlla ESLint con la configurazione di TCV, per la nota del risultato."""
    quali = tr("JavaScript e TypeScript") if con_ts and ts else "JavaScript" if con_ts else tr("solo JavaScript")
    if con_ts and html:
        quali += tr(", HTML costruito con dati non fissi")
    return quali


def parse_eslint(text, ctx, solo_regole=False, senza_ignorati=False):
    out = []
    for f in _load_json(text, []):
        for m in f.get("messages", []):
            if solo_regole and not m.get("ruleId"):
                continue  # con le regole di TCV un file che non si legge (TypeScript in un .js, JSX strano) non conta
            if senza_ignorati and not m.get("ruleId") and str(m.get("message") or "").startswith("File ignored"):
                continue  # un file dato per nome che la configurazione esclude: nella cartella non si vedrebbe
            rid = m.get("ruleId") or "parse-error"
            sec = rid.startswith(("security/", "no-eval", "no-implied-eval", "no-new-func", "no-unsanitized/"))
            out.append(Finding(
                tool="eslint", rule_id=rid, message=m.get("message", ""),
                severity=Severity.MEDIUM if m.get("severity") == 2 else Severity.LOW,
                category=Category.SECURITY if sec else Category.BUG,
                path=ctx.rel(f.get("filePath")), line=m.get("line"),
                cwe=["CWE-79"] if rid.startswith("no-unsanitized/") else [],
            ))
    return fusioni_di_dichiarazioni(out, ctx)


FUSIONE = "@typescript-eslint/no-unsafe-declaration-merging"
_DICHIARATO = re.compile(r"\b(interface|class)\s+([A-Za-z_$][\w$]*)")


def _corpo_della_classe(righe: list[str], da: int) -> str:
    """Il testo della classe dichiarata alla riga `da` (contata da 0), dalla prima graffa alla sua chiusa."""
    testo, livello, aperta = [], 0, False
    for riga in righe[da:da + 3000]:
        testo.append(riga)
        for c in riga:
            if c == "{":
                livello, aperta = livello + 1, True
            elif c == "}":
                livello -= 1
        if aperta and livello <= 0:
            break
    return "\n".join(testo)


def _costruttore(classe: str) -> str:
    """Il corpo del costruttore nel testo di una classe ("" se non c'e'): dopo le parentesi dei parametri (che
    possono avere graffe, constructor({ a }: T)), dalla graffa aperta alla sua chiusa."""
    m = re.search(r"\bconstructor\s*\(", classe)
    if not m:
        return ""
    i, livello = m.end(), 1
    while i < len(classe) and livello:
        livello += {"(": 1, ")": -1}.get(classe[i], 0)
        i += 1
    inizio = classe.find("{", i)
    if inizio < 0:
        return ""
    livello = 0
    for j in range(inizio, len(classe)):
        livello += {"{": 1, "}": -1}.get(classe[j], 0)
        if livello == 0:
            return classe[inizio:j + 1]
    return classe[inizio:]


def fusioni_di_dichiarazioni(trovati: list[Finding], ctx) -> list[Finding]:
    """no-unsafe-declaration-merging: interfaccia e classe con lo stesso nome, cosi' la classe dichiara i campi
    dell'interfaccia senza che TypeScript controlli che li assegni. ESLint lo dice due volte, alla riga
    dell'interfaccia e a quella della classe: resta una voce, alla classe. Se il costruttore li copia tutti con
    Object.assign(this, ...) e' l'idioma per dare a una classe i campi di un tipo di dati: i campi ci sono, resta
    un'informazione di stile."""
    fusioni = [f for f in trovati if f.rule_id == FUSIONE and f.path and f.line]
    if not fusioni:
        return trovati
    righe_di: dict[str, list[str]] = {}
    gruppi: dict[tuple[str, str], list[tuple[Finding, str]]] = {}
    for f in fusioni:
        if f.path not in righe_di:
            testo = leggi_testo(ctx.root / f.path, 5_000_000) or ""
            righe_di[f.path] = testo.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        righe = righe_di[f.path]
        m = _DICHIARATO.search(righe[f.line - 1]) if f.line <= len(righe) else None
        if m:
            gruppi.setdefault((f.path, m.group(2)), []).append((f, m.group(1)))
    via: set[int] = set()
    for (rel, _nome), voci in gruppi.items():
        tenuta = next((f for f, tipo in voci if tipo == "class"), voci[0][0])
        altre = [f for f, _tipo in voci if f is not tenuta]
        for f in altre:
            tenuta.nota(M_("ESLint lo segnala anche alla riga {riga} (l'altra meta' della stessa fusione): una voce "
                           "sola", riga=f.line))
        via.update(id(f) for f in altre)
        if any(tipo == "class" for _f, tipo in voci) and re.search(
                r"\bObject\.assign\(\s*this\s*,", _costruttore(_corpo_della_classe(righe_di[rel], tenuta.line - 1))):
            tenuta.category = Category.QUALITY
            if tenuta.severity.rank > Severity.INFO.rank:
                tenuta.downgrade(M_("il costruttore copia i campi con Object.assign(this, ...): l'interfaccia "
                                    "con lo stesso nome serve a dare alla classe i campi di un tipo di dati, "
                                    "che ci sono; e' una scelta di stile, non un difetto"),
                                 steps=tenuta.severity.rank - Severity.INFO.rank)
    return [f for f in trovati if id(f) not in via]


# ----------------------------------------------------------------- cppcheck
@lru_cache
def _cppcheck_works(exe: str) -> bool:
    """False for a copy without its "cfg" folder (bundled with other programs):
    it answers --version but cannot analyse anything."""
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "a.c").write_text("int a;\n", encoding="utf-8")
        return run([exe, "--quiet", "a.c"], cwd=Path(tmp), timeout=60).returncode == 0


_INTESTAZIONI = (".h", ".hpp", ".hh", ".hxx", ".h++")
_C_CPP = (".c", ".cpp", ".cc", ".cxx", ".c++", ".tpp", ".txx", ".ipp", *_INTESTAZIONI)  # i file di cppcheck


class Cppcheck(Tool):
    name = "cppcheck"
    description = N_("C/C++: comportamenti indefiniti, errori di memoria")
    executables = ("cppcheck",)
    cacheable = True
    install = {"windows": "winget install Cppcheck.Cppcheck", "macos": "brew install cppcheck",
               "linux": "apt install cppcheck"}

    def executable(self):
        # The Windows installer does not add its folder to PATH.
        # Una copia nel PATH senza la cartella cfg (Strawberry Perl ne ha una) non deve nascondere quella
        # scaricata da TCV ne' quella installata.
        from tcv.download import find
        installed = Path(os.environ.get("ProgramFiles", "")) / "Cppcheck" / "cppcheck.exe"
        candidates = [which("cppcheck"), find("cppcheck"),
                      str(installed) if current_os() == "windows" and installed.is_file() else None]
        return next((c for c in candidates if c and _cppcheck_works(c)), None)

    def applicable(self, ctx):
        return ctx.has_language("c") or ctx.has_language("cpp"), tr("nessun file C/C++")

    def scan(self, exe, ctx, cfg, workdir):
        cmd = [exe, "--enable=warning,portability,performance", "--xml", "--xml-version=2", "--quiet"]
        if not cfg.untrusted:  # i commenti cppcheck-suppress di un progetto non fidato non nascondono niente
            cmd.append("--inline-suppr")
        for e in cfg.exclude:
            cmd += ["-i", e.rstrip("/")]
        # scansione parziale: solo i file sorgente dati. Un'intestazione (.h) cppcheck la legge dai file che la
        # includono: se ne e' cambiata una, tutto il progetto come prima
        elenco = elenco_parziale(ctx, _C_CPP)
        if elenco and any(f.lower().endswith(_INTESTAZIONI) for f in elenco):
            elenco = None
        if elenco == []:
            return [], ""
        res = run(cmd + (["."] if elenco is None else come_argomenti(elenco)), cwd=ctx.root, timeout=cfg.timeout)
        _check(res, ok_codes=(0,), output=res.stderr[max(res.stderr.find("<?xml"), 0):] if "<?xml" in res.stderr else "")
        return parse_cppcheck(res.stderr, ctx), ""


_CPP_SEV = {"error": Severity.HIGH, "warning": Severity.MEDIUM, "portability": Severity.LOW,
            "performance": Severity.LOW, "style": Severity.INFO, "information": Severity.INFO}


def parse_cppcheck(xml_text, ctx):
    start = xml_text.find("<?xml")
    if start < 0:
        return []
    try:
        # tcv: ignore[B314] XML generato da cppcheck sul computer locale, non ricevuto dall'esterno
        root = ET.fromstring(xml_text[start:])
    except ET.ParseError as exc:
        raise ToolFailure(tr("output XML non valido: {errore}", errore=exc)) from exc
    out = []
    for err in root.iter("error"):
        if err.get("severity") == "information":
            continue
        loc = err.find("location")
        cwe = err.get("cwe")
        out.append(Finding(
            tool="cppcheck", rule_id=err.get("id", "?"), message=err.get("msg", ""),
            severity=_CPP_SEV.get(err.get("severity") or "", Severity.LOW), category=Category.BUG,
            path=ctx.rel(loc.get("file")) if loc is not None else None,
            line=int(loc.get("line") or 0) if loc is not None and loc.get("line") else None,
            cwe=[f"CWE-{cwe}"] if cwe else [],
        ))
    return out


# ------------------------------------------------------------ golangci-lint
class GolangciLint(Tool):
    name = "golangci-lint"
    description = N_("Go: linter standard + gosec per la sicurezza")
    executables = ("golangci-lint",)
    needs = ("go",)
    install = {"windows": "winget install GolangCI.golangci-lint", "macos": "brew install golangci-lint",
               "linux": "https://golangci-lint.run/welcome/install/"}

    def applicable(self, ctx):
        return any(PurePosixPath(f).name == "go.mod" for f in ctx.files), tr("nessun go.mod")

    def relevant(self, ctx):
        return ctx.has_language("go") or ctx.touches([f for f in ctx.files if f.endswith(("go.mod", "go.sum"))])

    def scan(self, exe, ctx, cfg, workdir):
        ver = self.version(exe) or ""
        v2 = bool(re.search(r"version v?2\.", ver))
        cmd = [exe, "run", "--output.json.path=stdout", "--show-stats=false"] if v2 else \
              [exe, "run", "--out-format", "json"]
        if cfg.untrusted:  # il .golangci.yml del progetto puo' spegnere i linter o caricare plugin (codice)
            cmd.append("--no-config")
        res = run(cmd + ["./..."], cwd=ctx.root, timeout=cfg.timeout)
        _check(res)
        start = res.stdout.find("{")
        return parse_golangci(res.stdout[start:] if start >= 0 else "", ctx), ""


def parse_golangci(text, ctx):
    data = _load_json(text, {})
    out = []
    for i in data.get("Issues") or []:
        linter = i.get("FromLinter", "")
        pos = i.get("Pos") or {}
        sec = linter == "gosec"
        out.append(Finding(
            tool="golangci-lint", rule_id=f"{linter}", message=i.get("Text", ""),
            severity=Severity.MEDIUM if sec else Severity.LOW,
            category=Category.SECURITY if sec else Category.BUG,
            path=ctx.rel(pos.get("Filename")), line=pos.get("Line"),
        ))
    return out
