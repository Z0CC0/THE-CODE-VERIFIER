"""Base class for scanner adapters."""

from __future__ import annotations

import sys
import time
from abc import ABC, abstractmethod
from pathlib import Path

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Finding, ToolRun, ToolState
from tcv.runner import first_line, run, which


def current_os() -> str:
    if sys.platform.startswith("win"):
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return "linux"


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

    def executable(self) -> str | None:
        if self.builtin:
            return sys.executable
        return which(*self.executables)

    def install_hint(self) -> str:
        return self.install.get(current_os()) or self.install.get("any", "")

    def version(self, exe: str) -> str | None:
        if self.builtin:
            return None
        res = run([exe, *self.version_args], timeout=30)
        return first_line(res.stdout or res.stderr, 80) or None

    def availability(self) -> tuple[ToolState, str]:
        if current_os() in self.unsupported_os:
            return ToolState.SKIPPED, f"non supportato su {current_os()}"
        if self.executable() is None:
            return ToolState.MISSING, self.install_hint()
        return ToolState.OK, ""

    def applicable(self, ctx: ProjectContext) -> tuple[bool, str]:
        return True, ""

    @abstractmethod
    def scan(self, exe: str, ctx: ProjectContext, cfg: Config,
             workdir: Path) -> tuple[list[Finding], str]:
        """Run the tool. Return findings and an optional detail string.

        Raise ToolFailure when the tool itself failed; a failure must never
        be turned into findings.
        """

    def execute(self, ctx: ProjectContext, cfg: Config, workdir: Path) -> ToolRun:
        if self.name in cfg.disable:
            return ToolRun(self.name, ToolState.SKIPPED, "disattivato in .tcv.toml")
        ok, reason = self.applicable(ctx)
        if not ok:
            return ToolRun(self.name, ToolState.SKIPPED, reason)
        state, detail = self.availability()
        if state is not ToolState.OK:
            return ToolRun(self.name, state, detail)
        exe = self.executable()
        if exe is None:
            return ToolRun(self.name, ToolState.MISSING, self.install_hint())
        start = time.monotonic()
        try:
            findings, detail = self.scan(exe, ctx, cfg, workdir)
            state = ToolState.OK
        except ToolFailure as exc:
            findings, detail, state = [], str(exc), ToolState.FAILED
        except Exception as exc:  # adapter bug: report it, never crash the scan
            findings, detail, state = [], f"errore interno dell'adattatore: {exc!r}", ToolState.FAILED
        return ToolRun(
            name=self.name,
            state=state,
            detail=detail,
            findings=findings,
            duration_s=time.monotonic() - start,
            version=self.version(exe),
        )


class ToolFailure(Exception):
    """The scanner could not complete (crash, timeout, build failure...)."""
