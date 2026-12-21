"""Scan orchestration."""

from __future__ import annotations

import platform
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from tcv import __version__
from tcv.config import Config, load_config
from tcv.context import ProjectContext, build_context
from tcv.dedup import deduplicate
from tcv.filters import triage
from tcv.models import Finding, Status, ToolRun, ToolState
from tcv.scoring import Scores, compute
from tcv.tools import Tool, all_tools


@dataclass
class ScanResult:
    root: Path
    started: str
    context: ProjectContext
    config: Config
    runs: list[ToolRun]
    findings: list[Finding]
    scores: Scores
    platform: str = field(default_factory=lambda: f"{platform.system()} {platform.machine()}")

    @property
    def active(self) -> list[Finding]:
        return [f for f in self.findings if f.status is Status.ACTIVE]

    @property
    def suppressed(self) -> list[Finding]:
        return [f for f in self.findings if f.status is Status.SUPPRESSED]

    def coverage_gaps(self) -> list[str]:
        gaps = []
        for r in self.runs:
            if r.state is ToolState.FAILED:
                gaps.append(f"{r.name}: fallito ({r.detail})")
            elif r.state is ToolState.MISSING:
                gaps.append(f"{r.name}: non installato")
        return gaps

    def to_dict(self) -> dict:
        ctx = self.context
        return {
            "tool": "THE CODE VERIFIER",
            "version": __version__,
            "started": self.started,
            "platform": self.platform,
            "root": str(self.root),
            "project": {
                "files": len(ctx.files),
                "languages": ctx.languages,
                "python_imports_detected": sorted(ctx.python_imports)[:200],
                "git_repo": ctx.is_git_repo,
                "config": str(ctx.root / ".tcv.toml") if self.config.source else None,
            },
            "scores": self.scores.to_dict(),
            "coverage_gaps": self.coverage_gaps(),
            "tools": [r.to_dict() for r in self.runs],
            "summary": {
                "active": len(self.active),
                "suppressed": len(self.suppressed),
            },
            "findings": [f.to_dict() for f in sorted(
                self.findings,
                key=lambda f: (f.status.value, -f.severity.rank, f.path or "", f.line or 0),
            )],
            "limits": [
                "L'analisi statica non trova errori di logica (es. ordini rifiutati, "
                "calcoli sbagliati): servono test che eseguono il programma.",
                "Il punteggio e' indicativo e dipende dagli strumenti effettivamente eseguiti.",
            ],
        }


def select_tools(only: list[str] | None, skip: list[str] | None) -> list[Tool]:
    tools = all_tools()
    names = {t.name for t in tools}
    for n in (only or []) + (skip or []):
        if n not in names:
            raise ValueError(f"strumento sconosciuto: {n} (disponibili: {', '.join(sorted(names))})")
    if only:
        tools = [t for t in tools if t.name in only]
    if skip:
        tools = [t for t in tools if t.name not in skip]
    return tools


def scan(root: Path, only: list[str] | None = None, skip: list[str] | None = None,
         progress=None) -> ScanResult:
    root = root.resolve()
    if not root.is_dir():
        raise ValueError(f"cartella non trovata: {root}")
    cfg = load_config(root)
    ctx = build_context(root, exclude=cfg.exclude)
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    runs: list[ToolRun] = []
    with tempfile.TemporaryDirectory(prefix="tcv-") as tmp:
        for tool in select_tools(only, skip):
            if progress:
                progress(tool.name)
            runs.append(tool.execute(ctx, cfg, Path(tmp)))
    findings = [f for r in runs for f in r.findings]
    findings = triage(findings, ctx, cfg)
    findings = deduplicate(findings)
    return ScanResult(root, started, ctx, cfg, runs, findings, compute(findings))
