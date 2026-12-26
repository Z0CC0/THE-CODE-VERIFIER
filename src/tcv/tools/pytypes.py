"""Whole-project Python analysis: type checking (mypy, pyright) and dead code (vulture).

mypy reads every module of the project together, so it catches errors that
cross file boundaries: a function called with the wrong arguments from
another file, a value that may be None used as a number, a missing attribute.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
from pathlib import Path

from tcv import cache_strumenti
from tcv.config import Config
from tcv.context import DEFAULT_EXCLUDED_DIRS, NON_LETTO_ALTRO, ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.runner import first_line, run, which
from tcv.tools.base import Tool, ToolFailure
from tcv.tools.tests_runner import project_python
from tcv.lingua import M_, N_, tr

# mypy error codes that usually mean a real runtime failure.
LIKELY_RUNTIME = {"union-attr", "operator", "attr-defined", "call-arg", "arg-type", "index",
                  "return-value", "call-overload", "has-type", "func-returns-value",
                  "name-defined", "assignment", "list-item", "dict-item", "typeddict-item"}
# mypy error codes that ask for an annotation instead of pointing at a defect: info (quality).
ANNOTAZIONE = {"var-annotated"}


class Mypy(Tool):
    name = "mypy"
    solo_progetto_intero = True
    description = N_("Controllo dei tipi su tutto il progetto Python (errori tra file diversi, None usati come valori)")
    executables = ("mypy",)
    install = {"any": "pip install mypy"}

    def applicable(self, ctx):
        return ctx.has_language("python"), tr("nessun file Python")

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        # la cache di mypy resta fra una scansione e l'altra (cache_strumenti): ricontrolla solo i moduli cambiati
        lavoro, stabile = cache_strumenti.per_scansione("mypy", ctx, cfg, workdir)
        try:
            return self._controlla(exe, ctx, cfg, workdir, lavoro)
        finally:
            if stabile:
                cache_strumenti.rispetta_tetto("mypy", tenere=lavoro)

    def _controlla(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path, lavoro: Path):
        cmd = [exe, "-O", "json", "--no-error-summary", "--show-error-codes",
               "--ignore-missing-imports", "--cache-dir", str(lavoro / "mypy-cache"),
               "--python-executable", project_python(ctx.root, cfg.untrusted),
               "--exclude", "|".join(re.escape(d) for d in sorted(DEFAULT_EXCLUDED_DIRS)
                                     + [e.rstrip("/") for e in cfg.exclude])]
        if cfg.types_check_untyped:
            cmd.append("--check-untyped-defs")
        if cfg.untrusted:  # mypy plugins named in the project's config are Python code
            empty = workdir / "mypy.ini"
            empty.write_text("[mypy]\n", encoding="utf-8")
            cmd += ["--config-file", str(empty)]
        mode = "anche funzioni senza annotazioni" if cfg.types_check_untyped else "solo funzioni annotate"
        res = run([*cmd, "."], cwd=ctx.root, timeout=cfg.timeout)
        if _moduli_doppi(res, "found twice under different module names") or _moduli_doppi(res, _DOPPIO):
            # tests/ senza __init__.py importati anche come tests.x, o due main.py in cartelle diverse: nomi dei
            # moduli dai percorsi, con src/ come radice se il progetto la usa
            radici = [d for d in ("src",) if (ctx.root / d).is_dir()]
            res = run([*cmd, "--explicit-package-bases", "."], cwd=ctx.root, timeout=cfg.timeout,
                      env={"MYPYPATH": os.pathsep.join(radici)} if radici else None)
        if _moduli_doppi(res, _DOPPIO):  # ancora due moduli con lo stesso nome: una passata per gruppo di cartelle
            return self._a_gruppi(cmd, ctx, cfg, lavoro), "; ".join([mode, tr("a gruppi di cartelle (moduli con lo "
                                                                     "stesso nome in cartelle diverse)")])
        return parse_mypy(_uscita_mypy(res), ctx), mode

    def _a_gruppi(self, cmd: list[str], ctx: ProjectContext, cfg: Config, lavoro: Path) -> list[Finding]:
        """mypy una volta per cartella principale (e una per i file nella radice): due `main.py` in cartelle senza
        `__init__.py` non fanno piu' fallire tutto. Un gruppo che fallisce lo stesso finisce fra le lacune."""
        file_py = [f for f in ctx.files if f.endswith((".py", ".pyi"))]
        gruppi = sorted({f.split("/", 1)[0] for f in file_py if "/" in f})
        nella_radice = sorted(f for f in file_py if "/" not in f)
        passate = [([g], {"MYPYPATH": g} if g == "src" else None, g + "/") for g in gruppi]
        if nella_radice:
            passate.append((nella_radice, None, "."))
        out: list[Finding] = []
        visti: set[tuple] = set()
        riuscite = 0
        for bersagli, env, nome in passate:
            # una cache per passata: con lo stesso nome di modulo mypy prenderebbe per gia' controllato l'altro file
            # (e non ne direbbe gli errori). Il nome viene dal gruppo, non dal posto nell'elenco: con la cache che resta
            # fra le scansioni un gruppo nuovo non prende quella di un altro
            gruppo = hashlib.sha256(nome.encode("utf-8", "surrogateescape")).hexdigest()[:12]
            res = run([*cmd, "--explicit-package-bases", "--cache-dir", str(lavoro / f"mypy-cache-{gruppo}"),
                       *bersagli],
                      cwd=ctx.root, timeout=cfg.timeout, env=env)
            try:
                trovati = parse_mypy(_uscita_mypy(res), ctx)
            except ToolFailure as exc:
                ctx.segna_non_letto(self.name, nome, NON_LETTO_ALTRO, str(exc)[:200])
                continue
            riuscite += 1
            for f in trovati:
                chiave = (f.path, f.line, f.rule_id, f.message)
                if chiave not in visti:
                    visti.add(chiave)
                    out.append(f)
        if not riuscite:
            raise ToolFailure(tr("nessuna cartella controllata: moduli con lo stesso nome in cartelle diverse"))
        return out


_DOPPIO = "Duplicate module named"


def _moduli_doppi(res, testo: str) -> bool:
    return res.returncode == 2 and testo in res.stdout + res.stderr


def _uscita_mypy(res) -> str:
    """Le righe JSON di mypy, o ToolFailure se mypy non ha finito (timeout, errore di configurazione)."""
    if res.timed_out:
        raise ToolFailure("timeout")
    if res.returncode not in (0, 1):
        raise ToolFailure(first_line(res.stderr) or first_line(res.stdout) or f"exit code {res.returncode}")
    if res.returncode == 1 and not res.stdout.lstrip().startswith("{"):
        # e.g. "duplicate module named": a configuration problem, not findings
        raise ToolFailure(first_line(res.stdout) or first_line(res.stderr))
    return res.stdout


def parse_mypy(text: str, ctx: ProjectContext) -> list[Finding]:
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            r = json.loads(line)
        except json.JSONDecodeError:
            continue
        if r.get("severity") != "error":
            continue
        code = r.get("code") or "error"
        msg = r.get("message", "")
        if r.get("hint"):
            msg += f" ({r['hint'].splitlines()[0]})"
        if code in ANNOTAZIONE:
            gravita, categoria = Severity.INFO, Category.QUALITY
        else:
            gravita, categoria = (Severity.MEDIUM if code in LIKELY_RUNTIME else Severity.LOW), Category.BUG
        out.append(Finding(
            tool="mypy", rule_id=code, message=msg, severity=gravita,
            category=categoria, path=ctx.rel(r.get("file")), line=r.get("line"),
        ))
    return out


# ---------------------------------------------------------------------------------------------------- pyright
# Le regole di pyright che di solito vogliono dire un errore quando il programma gira (come LIKELY_RUNTIME di mypy).
PYRIGHT_RUNTIME = {
    "reportAttributeAccessIssue", "reportOptionalMemberAccess", "reportOptionalSubscript", "reportOptionalIterable",
    "reportOptionalCall", "reportOptionalOperand", "reportOptionalContextManager", "reportCallIssue",
    "reportArgumentType", "reportIndexIssue", "reportReturnType", "reportOperatorIssue", "reportUndefinedVariable",
    "reportPossiblyUnbound", "reportPossiblyUnboundVariable", "reportAssignmentType", "reportAbstractUsage",
    "reportUnhashable", "reportTypedDictNotRequiredAccess", "reportUnusedCoroutine", "reportNoOverloadImplementation",
}
# Errori che vengono da cio' che manca intorno al codice (librerie non installate qui), non dal codice.
_PYRIGHT_AMBIENTE = {"reportMissingImports", "reportMissingModuleSource", "reportMissingTypeStubs"}


def usa_pyright(root: Path) -> bool:
    """Il progetto configura pyright: pyrightconfig.json o [tool.pyright] in pyproject.toml."""
    if (root / "pyrightconfig.json").is_file():
        return True
    try:
        return "[tool.pyright" in (root / "pyproject.toml").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False


class Pyright(Tool):
    name = "pyright"
    solo_progetto_intero = True
    description = (N_("Controllo dei tipi Python con pyright (vede errori che mypy non vede): parte se il progetto lo "
                   "configura o se lo si chiede"))
    executables = ("pyright",)
    license = "MIT"
    install = {"any": N_("tcv setup --only pyright (npm in una cartella di TCV, senza script)")}

    _chiesto = False

    def execute(self, ctx, cfg, workdir, cache=None):
        # applicable() non riceve la configurazione: prima si guarda se e' stato chiesto
        self._chiesto = cfg.types_pyright or self.name in cfg.richiesti
        return super().execute(ctx, cfg, workdir, cache)

    def applicable(self, ctx):
        if not ctx.has_language("python"):
            return False, tr("nessun file Python")
        if not (self._chiesto or usa_pyright(ctx.root)):
            return False, (tr("il progetto non configura pyright (pyrightconfig.json, [tool.pyright]): si chiede con "
                           "--only pyright o [types] pyright = true"))
        return True, ""

    @staticmethod
    def _comando(exe: str) -> list[str]:
        """Su Windows npm mette pyright.cmd, che passa da cmd.exe: meglio node con lo script di pyright."""
        if exe.lower().endswith((".cmd", ".ps1")):
            script = Path(exe).parent.parent / "pyright" / "index.js"
            node = which("node")
            if script.is_file() and node:
                return [node, str(script)]
        return [exe]

    def version(self, exe):
        res = run([*self._comando(exe), "--version"], timeout=60)
        return first_line(res.stdout or res.stderr, 80) or None

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        propria = usa_pyright(ctx.root) and not cfg.untrusted
        cmd = [*self._comando(exe), "--outputjson",
               "--pythonpath", project_python(ctx.root, cfg.untrusted)]
        if not propria:
            # Configurazione di TCV in una cartella sua: quella del progetto manca, o il progetto non e' fidato
            # (venvPath nella sua configurazione farebbe partire un Python scelto dal progetto).
            radice = ctx.root.resolve().as_posix()
            escludi = [f"**/{d}" for d in sorted(DEFAULT_EXCLUDED_DIRS)] + ["**/.*"] + [
                f"{radice}/{e.rstrip('/')}" for e in cfg.exclude]
            config = {"exclude": escludi, "extraPaths": [radice] + ([f"{radice}/src"] if (ctx.root / "src").is_dir()
                                                                    else []),
                      "typeCheckingMode": "standard",
                      **{r: "none" for r in ("reportMissingImports", "reportMissingModuleSource")}}
            cartella = workdir / "pyright"
            cartella.mkdir(parents=True, exist_ok=True)
            (cartella / "pyrightconfig.json").write_text(json.dumps(config), encoding="utf-8")
            cmd += ["-p", str(cartella / "pyrightconfig.json"), str(ctx.root)]
        # piu' thread: su THE-QUANT da 11,8 a 6,4 secondi con 8 (oltre non migliora)
        res = run([*cmd, "--threads", str(min(8, os.cpu_count() or 1))], cwd=ctx.root, timeout=cfg.timeout)
        if res.returncode == 4:  # un pyright vecchio, senza --threads
            res = run(cmd, cwd=ctx.root, timeout=cfg.timeout)
        if res.timed_out:
            raise ToolFailure("timeout")
        # 0 nessun errore, 1 errori trovati; 2 errore fatale, 3 configurazione illeggibile, 4 opzioni sbagliate
        if res.returncode not in (0, 1) or not res.stdout.lstrip().startswith("{"):
            raise ToolFailure(first_line(res.stderr) or first_line(res.stdout) or f"exit code {res.returncode}")
        quale = "configurazione del progetto" if propria else "configurazione di TCV (standard)"
        return senza_conteggi_sbagliati(parse_pyright(res.stdout, ctx), ctx), quale


_POSIZIONALI = re.compile(r"^Expected \d+ positional arguments?$")


def _chiamate_spacchettate(testo: str) -> list[tuple[int, int]]:
    """Righe (da, a) delle chiamate con un argomento `*qualcosa`."""
    try:
        albero = ast.parse(testo)
    except (SyntaxError, ValueError):
        return []
    return [(n.lineno, n.end_lineno or n.lineno) for n in ast.walk(albero)
            if isinstance(n, ast.Call) and any(isinstance(a, ast.Starred) for a in n.args)]


def senza_conteggi_sbagliati(findings: list[Finding], ctx: ProjectContext) -> list[Finding]:
    """pyright non sa quanti valori da' `*qualcosa()` e conta gli argomenti come se fosse uno solo: "Expected 36
    positional arguments" dentro una chiamata con lo spacchettamento non e' un errore (19 chiamate su THE-QUANT)."""
    chiamate: dict[str, list[tuple[int, int]]] = {}
    out = []
    for f in findings:
        if f.rule_id == "reportCallIssue" and _POSIZIONALI.match(f.message) and f.path and f.line:
            if f.path not in chiamate:
                try:
                    chiamate[f.path] = _chiamate_spacchettate(
                        (ctx.root / f.path).read_text(encoding="utf-8", errors="replace"))
                except OSError:
                    chiamate[f.path] = []
            riga = f.line
            if any(da <= riga <= a for da, a in chiamate[f.path]):
                continue
        out.append(f)
    return out


def parse_pyright(text: str, ctx: ProjectContext) -> list[Finding]:
    try:
        data = json.loads(text or "{}")
    except json.JSONDecodeError as exc:
        raise ToolFailure(tr("output non JSON: {errore}", errore=exc)) from exc
    out = []
    for d in data.get("generalDiagnostics") or []:
        sev, regola = d.get("severity"), d.get("rule") or "error"
        if sev not in ("error", "warning") or regola in _PYRIGHT_AMBIENTE:
            continue
        riga = ((d.get("range") or {}).get("start") or {}).get("line")
        msg = " ".join(str(d.get("message", "")).split())
        if regola in PYRIGHT_RUNTIME:
            gravita = Severity.MEDIUM if sev == "error" else Severity.LOW
        else:
            gravita = Severity.LOW if sev == "error" else Severity.INFO
        out.append(Finding(tool="pyright", rule_id=regola, message=msg[:500], severity=gravita,
                           category=Category.BUG, path=ctx.rel(d.get("file")),
                           line=riga + 1 if isinstance(riga, int) else None))
    return out


_VULTURE_RE = re.compile(r"^(?P<path>.+?):(?P<line>\d+): (?P<msg>.+?) \((?P<conf>\d+)% confidence")

# Funzioni che chiama il framework, non il codice del progetto: vulture non vede chi le usa e le darebbe per morte
# (route web, proprieta', fixture di pytest, comandi da terminale, validatori, eventi). Schemi di --ignore-decorators
# (fnmatch sul nome del decoratore, senza gli argomenti: `@app.get("/x")` e' `@app.get`).
DECORATORI_DEL_FRAMEWORK = (
    "@app.*", "@router.*", "@*.get", "@*.post", "@*.put", "@*.patch", "@*.delete", "@*.head", "@*.options",
    "@*.route", "@*.api_route", "@*.websocket", "@*.on_event", "@*.middleware", "@*.exception_handler",
    "@property", "@cached_property", "@functools.cached_property", "@pytest.fixture", "@fixture",
    "@*.command", "@*.group", "@*.callback", "@validator", "@root_validator", "@field_validator",
    "@model_validator", "@*.validator", "@receiver", "@*.event", "@*.listener", "@*.hookimpl",
)


def _decoratori_del_progetto(root: Path) -> list[str]:
    """ignore_decorators di [tool.vulture] nel pyproject.toml del progetto: la riga di comando li sostituirebbe."""
    import tomllib
    try:
        dati = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return []
    valori = ((dati.get("tool") or {}).get("vulture") or {}).get("ignore_decorators")
    return [str(v) for v in valori] if isinstance(valori, list) else []


class Vulture(Tool):
    name = "vulture"
    solo_progetto_intero = True
    description = N_("Codice morto Python: codice irraggiungibile, funzioni e classi mai usate")
    executables = ("vulture",)
    install = {"any": "pip install vulture"}

    def applicable(self, ctx):
        return ctx.has_language("python"), tr("nessun file Python")

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        excludes = ",".join(f"*/{d}/*" for d in sorted(DEFAULT_EXCLUDED_DIRS)) + "," + \
                   ",".join(e.rstrip("/") for e in cfg.exclude)
        # con --untrusted non il [tool.vulture] del pyproject.toml del progetto (ignore_names, exclude)
        from tcv.non_fidati import file_di_tcv
        config = ["--config", str(file_di_tcv(workdir, "vulture-tcv.toml", "[tool.vulture]\n"))] if cfg.untrusted else []
        decoratori = list(DECORATORI_DEL_FRAMEWORK)
        if not cfg.untrusted:
            decoratori += [d for d in _decoratori_del_progetto(ctx.root) if d not in decoratori]
        res = run([exe, ".", "--min-confidence", "60", "--exclude", excludes.strip(","),
                   "--ignore-decorators", ",".join(decoratori), *config], cwd=ctx.root, timeout=cfg.timeout)
        if res.timed_out:
            raise ToolFailure("timeout")
        # 0 = nothing, 3 = dead code found; 1/2 = errors
        if res.returncode not in (0, 3):
            raise ToolFailure(first_line(res.stderr) or first_line(res.stdout) or f"exit code {res.returncode}")
        return parse_vulture(res.stdout, ctx), ""


def parse_vulture(text: str, ctx: ProjectContext) -> list[Finding]:
    out = []
    for line in text.splitlines():
        m = _VULTURE_RE.match(line.strip())
        if not m:
            continue
        msg, conf, path = m.group("msg"), int(m.group("conf")), ctx.rel(m.group("path"))
        if ctx.is_test_path(path):
            continue
        if msg.startswith("unreachable code"):
            rule, sev, cat = "unreachable-code", Severity.MEDIUM, Category.BUG
            msg = M_("codice irraggiungibile: {msg}", msg=msg)
        elif msg.startswith(("unused import", "unused variable", "unused argument")):
            continue  # already covered by ruff, and function arguments are often required
        else:
            rule = "unused-" + msg.split()[1] if len(msg.split()) > 1 else "unused"
            sev, cat = Severity.INFO, Category.QUALITY
            msg = M_("{msg} (probabilita' {conf}%: verificare usi dinamici prima di rimuovere)", msg=msg, conf=conf)
        out.append(Finding(tool="vulture", rule_id=rule, message=msg, severity=sev, category=cat,
                           path=path, line=int(m.group("line"))))
    return out
