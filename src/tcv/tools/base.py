"""Base class for scanner adapters."""

from __future__ import annotations

import sys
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
        if self.builtin:
            return None
        res = run([exe, *self.version_args], timeout=30)
        return first_line(res.stdout or res.stderr, 80) or None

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
        if self.name in cfg.disable:
            return ToolRun(self.name, ToolState.SKIPPED, tr("disattivato in .tcv.toml"))
        if cfg.untrusted and self.runs_project_code:
            return ToolRun(self.name, ToolState.SKIPPED,
                           tr("progetto non fidato: questo strumento esegue codice del progetto"))
        ok, reason = self.applicable(ctx)
        if ok and ctx.changed is not None and not self.relevant(ctx):
            ok, reason = False, tr("nessun file cambiato che lo riguardi")
        if not ok:
            if ctx.changed is not None and reason and "cambiat" not in reason and "changed" not in reason:
                reason += tr(" tra i file cambiati")
            return ToolRun(self.name, ToolState.SKIPPED, reason)
        state, detail = self.availability()
        if state is not ToolState.OK:
            return ToolRun(self.name, state, detail)
        exe = self.executable()
        if exe is None:
            return ToolRun(self.name, ToolState.MISSING, self.install_hint())
        start = time.monotonic()
        version = self.version(exe)
        key = None
        if cache is not None and self.cacheable:
            # con --untrusted alcuni strumenti ignorano i commenti di soppressione: risultati diversi
            key = cache.key(self.name, version, exe, {**self.cache_options(cfg), "non_fidato": cfg.untrusted})
            hit = cache.get(key)
            if hit is not None:
                findings, detail = hit
                return ToolRun(self.name, ToolState.OK, _join(detail, tr("dalla cache")), findings,
                               time.monotonic() - start, version)
        try:
            findings, detail = self.scan(exe, ctx, cfg, workdir)
            state = ToolState.OK
        except ToolFailure as exc:
            findings, detail, state = [], str(exc), ToolState.FAILED
        except ValueError as exc:  # invalid setting for this tool
            findings, detail, state = [], tr("configurazione non valida: {errore}", errore=exc), ToolState.FAILED
        except Exception as exc:  # adapter bug: report it, never crash the scan
            findings, detail, state = [], tr("errore interno dell'adattatore: {errore!r}", errore=exc), ToolState.FAILED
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


def _join(*parts: str) -> str:
    return "; ".join(p for p in parts if p)


class ToolFailure(Exception):
    """The scanner could not complete (crash, timeout, build failure...)."""
