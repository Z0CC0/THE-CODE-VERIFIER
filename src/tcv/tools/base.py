"""Base class for scanner adapters."""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import threading
import time
from abc import ABC, abstractmethod
from pathlib import Path

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.lingua import tr
from tcv.models import Finding, ToolRun, ToolState
from tcv.runner import first_line, run, which


def current_os() -> str:
    if sys.platform.startswith("win"):
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return "linux"


# un numero di versione: 1.9.4, v10.17.0, 2.0.0-alpha.8; non dentro un'altra parola (go1.27.4, python3.12)
_VERSIONE = re.compile(r"(?<![\w.])v?(\d+\.\d+(?:\.\d+)*(?:-[0-9A-Za-z][0-9A-Za-z.]*)?)(?![\w.]*\w)")


def numero_versione(testo: str | None) -> str | None:
    """Il numero di versione in cio' che un programma dice con --version, senza il nome del programma ne'
    l'estensione: «bandit.EXE 1.9.4» -> 1.9.4, «Version: 0.77.0» -> 0.77.0, «golangci-lint has version 2.16.0
    built with go1.27.4» -> 2.16.0; ShellCheck lo scrive alla seconda riga. None se non c'e' un numero."""
    m = _VERSIONE.search(testo or "")
    return m.group(1) if m else None


# Scansioni parziali: l'elenco dei file va sulla riga di comando dello strumento al posto della cartella intera.
# Oltre questa lunghezza (Windows accetta 32767 caratteri in tutto) lo strumento analizza il progetto intero come
# prima, e dei risultati restano quelli dei file dati.
MAX_ELENCO_CARATTERI = 16000


def elenco_parziale(ctx: ProjectContext, estensioni: tuple[str, ...] | None = None) -> list[str] | None:
    """Scansione parziale (--files, --changed, --staged): i file da passare allo strumento al posto della cartella
    intera, con `estensioni` solo quelli che finiscono cosi' (minuscole). None in una scansione completa o se
    l'elenco e' troppo lungo per la riga di comando: allora lo strumento analizza tutto, come prima."""
    if ctx.changed is None:
        return None
    file = [f for f in ctx.scan_files if estensioni is None or f.lower().endswith(estensioni)]
    return file if sum(len(f) + 3 for f in file) <= MAX_ELENCO_CARATTERI else None


def come_argomenti(file: list[str]) -> list[str]:
    """I file sulla riga di comando con ./ davanti: un file che comincia con - non diventa un'opzione."""
    return [f"./{f}" for f in file]


# La versione di un programma esterno si ricorda (versione_ricordata) per non chiederla a ogni scansione: semgrep e i
# programmi Python impiegano fino a 2 secondi solo per dirla. Vale finche' il file del programma non cambia, e al
# massimo per queste ore.
VERSIONE_ORE = 6
_VERSIONI_LUCCHETTO = threading.Lock()


def _file_versioni() -> Path:
    from tcv import luoghi
    return luoghi.cache() / "versioni.json"


def _firma_programma(exe: str) -> list | None:
    """Percorso vero, dimensione e data di modifica del programma: un aggiornamento (pip, npm, tcv setup, un nuovo
    collegamento di Homebrew) ne cambia almeno uno."""
    try:
        vero = os.path.realpath(exe)
        info = os.stat(vero)
    except OSError:
        return None
    return [os.path.normcase(vero), info.st_size, info.st_mtime_ns]


def versione_ricordata(tool: Tool, exe: str) -> str | None:
    """Cio' che il programma dice di se' (Tool.version), ricordato nella cartella cache di TCV finche' il programma
    non cambia (_firma_programma) e per non piu' di VERSIONE_ORE. Gli strumenti che passano da un lanciatore che non
    cambia quando cambia il programma vero (cargo di rustup, dotnet) la chiedono ogni volta."""
    firma = _firma_programma(exe) if tool.versione_ricordabile and not tool.builtin else None
    if firma is None:
        return tool.version(exe)
    chiave = f"{tool.name}|{os.path.normcase(exe)}"
    with _VERSIONI_LUCCHETTO:
        try:
            ricordate = json.loads(_file_versioni().read_text(encoding="utf-8"))
        except (OSError, ValueError):
            ricordate = {}
        voce = ricordate.get(chiave) if isinstance(ricordate, dict) else None
        if (isinstance(voce, dict) and voce.get("firma") == firma
                and 0 <= time.time() - float(voce.get("quando") or 0) < VERSIONE_ORE * 3600):
            return voce.get("versione")
    detto = tool.version(exe)
    if detto is None:
        return None  # forse il programma non ha risposto (occupato, tempo scaduto): si richiede la prossima volta
    with _VERSIONI_LUCCHETTO:
        try:
            ricordate = json.loads(_file_versioni().read_text(encoding="utf-8"))
            ricordate = ricordate if isinstance(ricordate, dict) else {}
        except (OSError, ValueError):
            ricordate = {}
        ricordate[chiave] = {"firma": firma, "versione": detto, "quando": time.time()}
        try:
            _file_versioni().parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=_file_versioni().parent, prefix=".tcv-versioni-", suffix=".tmp")
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(ricordate, fh)
            os.replace(tmp, _file_versioni())
        except OSError:
            pass  # e' solo un risparmio di tempo: la prossima volta la si richiede
    return detto


class _Descrizione:
    """La descrizione di uno strumento (testo segnato con N_ nella classe): letta da un'istanza esce nella lingua
    in uso. Un'istanza che ne assegna una sua (plugin, strumenti esterni) la tiene cosi' com'e'."""

    def __init__(self, testo: str):
        self.testo = testo

    def __get__(self, obj, cls=None):
        return self.testo if obj is None else tr(self.testo)


class Tool(ABC):
    name: str = ""
    description: str = ""
    executables: tuple[str, ...] = ()
    version_args: tuple[str, ...] = ("--version",)
    versione_di: str = ""  # di chi e' la versione, se non dello strumento (flow-js: @babel/parser)
    # Per-OS install hints; key "any" is used as fallback.
    install: dict[str, str] = {}
    # Platforms where the tool does not run natively.
    unsupported_os: tuple[str, ...] = ()
    builtin: bool = False
    # The tool loads or runs code of the scanned project (build scripts, config
    # files written in a programming language, plugins, the test suite).
    # Skipped with --untrusted.
    runs_project_code: bool = False
    # Same input, same tool version -> same output (no network, no database
    # updated on its own): the result can be reused by the cache.
    cacheable: bool = False
    license: str = ""
    # Programs the tool needs to run (golangci-lint calls go, phpstan is a PHP script, PMD runs on Java).
    needs: tuple[str, ...] = ()
    # `tcv setup` completes the tool (see da_completare) even without --only: what is missing removes checks.
    completa_sempre: bool = False
    # Ha senso solo su tutto il progetto (tipi, codice morto, doppioni, la guida del programma): nelle scansioni
    # parziali (--files, --changed, --staged) non gira, salvo che sia chiesto per nome (--only) o obbligatorio
    # ([gate] require).
    solo_progetto_intero: bool = False
    # La versione detta dal programma si puo' ricordare fra una scansione e l'altra (versione_ricordata): no per i
    # lanciatori che restano uguali quando cambia il programma vero (cargo di rustup, dotnet).
    versione_ricordabile: bool = True

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        if isinstance(cls.__dict__.get("description"), str):
            cls.description = _Descrizione(cls.__dict__["description"])

    def executable(self) -> str | None:
        if self.builtin:
            return sys.executable
        return which(*self.executables)

    def install_hint(self) -> str:
        """Come installarlo: prima `tcv setup --only <nome>` se TCV sa farlo da solo su questo computer (scaricato,
        pip, npm...), poi gli altri modi scritti in `install`."""
        from tcv.setup import consiglio
        return consiglio(self.name, tr(self.install.get(current_os()) or self.install.get("any", "")))

    def version(self, exe: str) -> str | None:
        """Cio' che il programma dice di se': la prima riga con un numero di versione (ShellCheck lo scrive alla
        seconda), se no la prima riga. Fa parte della chiave della cache; nel report va versione_corta()."""
        if self.builtin:
            return None
        res = run([exe, *self.version_args], timeout=30)
        testo = res.stdout or res.stderr
        con_numero = next((r for r in testo.splitlines() if numero_versione(r)), "")
        return first_line(con_numero or testo, 80) or None

    def versione_corta(self, detto: str | None) -> str | None:
        """Il numero di versione senza il nome del programma ne' l'estensione («bandit.EXE 1.9.4» -> 1.9.4); con
        `versione_di` davanti il componente di cui e' la versione, se non e' lo strumento stesso."""
        numero = numero_versione(detto)
        if not numero:
            return detto
        return f"{self.versione_di} {numero}" if self.versione_di else numero

    def availability(self) -> tuple[ToolState, str]:
        if current_os() in self.unsupported_os:
            return ToolState.SKIPPED, tr("non supportato su {sistema}", sistema=current_os())
        if self.executable() is None:
            return ToolState.MISSING, self.install_hint()
        manca = [n for n in self.needs if not which(n)]
        if manca:
            return ToolState.MISSING, tr("c'e' ma per funzionare serve {programmi}", programmi=", ".join(manca))
        return ToolState.OK, ""

    def applicable(self, ctx: ProjectContext) -> tuple[bool, str]:
        return True, ""

    def da_completare(self) -> bool:
        """C'e', ma `tcv setup` ha ancora qualcosa da installare per lui (es. typescript-eslint per ESLint)."""
        return False

    def relevant(self, ctx: ProjectContext) -> bool:
        """With --changed: can the changed files produce findings for this tool?"""
        return True

    def cache_options(self, cfg: Config) -> dict:
        """Settings that change this tool's output (part of the cache key)."""
        return {}

    @abstractmethod
    def scan(self, exe: str, ctx: ProjectContext, cfg: Config,
             workdir: Path) -> tuple[list[Finding], str]:
        """Run the tool. Return findings and an optional detail string.

        Raise ToolFailure when the tool itself failed; a failure must never
        be turned into findings.
        """

    def execute(self, ctx: ProjectContext, cfg: Config, workdir: Path, cache=None) -> ToolRun:
        saltato = self._motivo_per_saltare(ctx, cfg)
        if saltato is not None:
            return saltato
        state, detail = self.availability()
        if state is not ToolState.OK:
            return ToolRun(self.name, state, detail)
        exe = self.executable()
        if exe is None:
            return ToolRun(self.name, ToolState.MISSING, self.install_hint())
        start = time.monotonic()
        # con la cache spenta (--no-cache, TCV_CACHE=0) si richiede anche la versione
        detto = versione_ricordata(self, exe) if cache is not None else self.version(exe)
        version = self.versione_corta(detto)
        key = None
        if cache is not None and self.cacheable:
            # con --untrusted alcuni strumenti ignorano i commenti di soppressione: risultati diversi
            key = cache.key(self.name, detto, exe, {**self.cache_options(cfg), "non_fidato": cfg.untrusted})
            hit = cache.get(key)
            if hit is not None:
                findings, detail = hit
                return ToolRun(self.name, ToolState.OK, _join(detail, tr("dalla cache")), findings,
                               time.monotonic() - start, version)
        findings, detail, state = self._scan_senza_eccezioni(exe, ctx, cfg, workdir)
        if key is not None and state is ToolState.OK:
            cache.put(key, findings, detail)
        return ToolRun(
            name=self.name,
            state=state,
            detail=detail,
            findings=findings,
            duration_s=time.monotonic() - start,
            version=version,
        )

    def _motivo_per_saltare(self, ctx: ProjectContext, cfg: Config) -> ToolRun | None:
        """Il motivo per non far girare lo strumento (spento, progetto non fidato, non applicabile, scansione
        parziale), o None se va fatto girare."""
        if self.name in cfg.disable:
            return ToolRun(self.name, ToolState.SKIPPED, tr("disattivato in .tcv.toml"))
        if cfg.untrusted and self.runs_project_code:
            return ToolRun(self.name, ToolState.SKIPPED,
                           tr("progetto non fidato: questo strumento esegue codice del progetto"))
        ok, reason = self._applicabile_qui(ctx)
        if not ok:
            return ToolRun(self.name, ToolState.SKIPPED, reason)
        if (ctx.changed is not None and self.solo_progetto_intero
                and self.name not in {*(cfg.richiesti or ()), *(cfg.gate_require or ())}):  # chiesto o obbligatorio
            return ToolRun(self.name, ToolState.SKIPPED,
                           tr("ha senso solo su tutto il progetto: nelle scansioni parziali gira solo se chiesto per "
                              "nome (--only {nome})", nome=self.name))
        return None

    def _applicabile_qui(self, ctx: ProjectContext) -> tuple[bool, str]:
        """applicable(), e in una scansione parziale anche relevant(): il motivo dice «tra i file cambiati»."""
        ok, reason = self.applicable(ctx)
        if ok and ctx.changed is not None and not self.relevant(ctx):
            ok, reason = False, tr("nessun file cambiato che lo riguardi")
        if not ok and ctx.changed is not None and reason and "cambiat" not in reason and "changed" not in reason:
            reason += tr(" tra i file cambiati")
        return ok, reason

    def _scan_senza_eccezioni(self, exe: str, ctx: ProjectContext, cfg: Config,
                              workdir: Path) -> tuple[list[Finding], str, ToolState]:
        """scan(); un suo errore diventa lo stato FAILED con il motivo, mai un'eccezione che ferma la scansione."""
        try:
            findings, detail = self.scan(exe, ctx, cfg, workdir)
            state = ToolState.OK
        except ToolFailure as exc:
            findings, detail, state = [], str(exc), ToolState.FAILED
        except ValueError as exc:  # invalid setting for this tool
            findings, detail, state = [], tr("configurazione non valida: {errore}", errore=exc), ToolState.FAILED
        except Exception as exc:  # adapter bug: report it, never crash the scan
            findings, detail, state = [], tr("errore interno dell'adattatore: {errore!r}", errore=exc), ToolState.FAILED
        return findings, detail, state


def _join(*parts: str) -> str:
    return "; ".join(p for p in parts if p)


class ToolFailure(Exception):
    """The scanner could not complete (crash, timeout, build failure...)."""
