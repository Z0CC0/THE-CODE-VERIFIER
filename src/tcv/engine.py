"""Scan orchestration."""

from __future__ import annotations

import os
import platform
import tempfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from tcv import __version__
from tcv.baseline import BaselineDiff, compare, load_report
from tcv.config import Config, load_config
from tcv.context import ProjectContext, build_context
from tcv.dedup import deduplicate
from tcv.enrich import SourceCache, apply_inline_suppressions, assign_fingerprints, attach_snippets
from tcv.filters import triage
from tcv.review import apply_reviews, load_reviews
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
    baseline: BaselineDiff | None = None
    reviews_applied: int = 0
    source: object = None  # SourceCache, used by the review document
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
            "baseline": self.baseline.to_dict() if self.baseline else None,
            "coverage_gaps": self.coverage_gaps(),
            "tools": [r.to_dict() for r in self.runs],
            "summary": {
                "active": len(self.active),
                "suppressed": len(self.suppressed),
                "reviews_applied": self.reviews_applied,
                "pending_review": sum(1 for f in self.active if not f.review),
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


def default_jobs() -> int:
    return max(1, min(4, (os.cpu_count() or 2)))


def scan(root: Path, only: list[str] | None = None, skip: list[str] | None = None,
         progress=None, jobs: int | None = None, baseline_path: Path | None = None) -> ScanResult:
    root = root.resolve()
    if not root.is_dir():
        raise ValueError(f"cartella non trovata: {root}")
    cfg = load_config(root)
    baseline_data = load_report(baseline_path) if baseline_path else None
    ctx = build_context(root, exclude=cfg.exclude)
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    tools = select_tools(only, skip)
    with tempfile.TemporaryDirectory(prefix="tcv-") as tmp:
        def job(tool: Tool) -> ToolRun:
            workdir = Path(tmp) / tool.name
            workdir.mkdir(exist_ok=True)
            run_ = tool.execute(ctx, cfg, workdir)
            if progress:
                progress(tool.name, run_)
            return run_

        with ThreadPoolExecutor(max_workers=jobs or default_jobs()) as pool:
            runs = list(pool.map(job, tools))

    src = SourceCache(ctx)
    findings = [f for r in runs for f in r.findings]
    findings = triage(findings, ctx, cfg)
    apply_inline_suppressions(findings, src)
    findings = deduplicate(findings)
    attach_snippets(findings, src)
    assign_fingerprints(findings, src)
    applied = apply_reviews(findings, load_reviews(root))
    diff = compare(findings, baseline_data, str(baseline_path)) if baseline_data else None
    return ScanResult(root, started, ctx, cfg, runs, findings, compute(findings), diff,
                      reviews_applied=applied, source=src)


def gate_failures(result: ScanResult, fail_on: str | None, only_new: bool) -> list[Finding]:
    """Active security findings at or above `fail_on` (only new ones if requested)."""
    from tcv.models import SECURITY_CATEGORIES, Severity

    if not fail_on:
        return []
    threshold = Severity(fail_on)
    hits = [f for f in result.active
            if f.category in SECURITY_CATEGORIES and f.severity.rank >= threshold.rank]
    if only_new and result.baseline is not None:
        hits = [f for f in hits if f.baseline == "new"]
    return hits
