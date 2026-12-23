"""Rust linting with cargo clippy.

Key rule learnt from the CodeGuard report: if the crate does not compile on
this machine (e.g. a Windows-only Tauri window scanned on a Mac), that is a
tool failure, not a list of defects.
"""

from __future__ import annotations

import fnmatch
import json
import re
import tomllib
from pathlib import Path, PurePosixPath

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.runner import run
from tcv.tools.base import Tool, ToolFailure, current_os

_TARGET_CFG_RE = re.compile(r"\[target\.['\"]?cfg\(\s*(windows|unix|target_os\s*=\s*\"(\w+)\")")

_LINT_SEVERITY = {
    "clippy::correctness": Severity.HIGH,
    "clippy::suspicious": Severity.MEDIUM,
}


def platform_constraints(manifest_text: str) -> set[str]:
    """Platforms named in [target.'cfg(...)'] sections of Cargo.toml."""
    out = set()
    for m in _TARGET_CFG_RE.finditer(manifest_text):
        out.add(m.group(2) or m.group(1))
    return out


def top_level_manifests(manifests: list[str], read) -> list[str]:
    """Drop members of a cargo workspace already covered by its root."""
    covered: set[str] = set()
    for m in manifests:
        try:
            data = tomllib.loads(read(m))
        except tomllib.TOMLDecodeError:
            continue
        members = (data.get("workspace") or {}).get("members") or []
        base = PurePosixPath(m).parent
        for other in manifests:
            if other == m:
                continue
            rel_dir = PurePosixPath(other).parent
            for pat in members:
                full = (base / pat).as_posix()
                if fnmatch.fnmatch(rel_dir.as_posix(), full.removeprefix("./")):
                    covered.add(other)
    return [m for m in manifests if m not in covered]


class Clippy(Tool):
    name = "clippy"
    description = "Linter Rust (cargo clippy), consapevole della piattaforma"
    executables = ("cargo",)
    runs_project_code = True  # build.rs and procedural macros run during the build
    install = {"any": "installa Rust da https://rustup.rs, poi: rustup component add clippy"}

    def applicable(self, ctx: ProjectContext):
        return (bool(ctx.cargo_manifests), "nessun Cargo.toml")

    def relevant(self, ctx: ProjectContext):
        return ctx.has_language("rust") or ctx.touches(ctx.cargo_manifests)

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        read = lambda rel: (ctx.root / rel).read_text(encoding="utf-8", errors="replace")
        findings: list[Finding] = []
        failures: list[str] = []
        notes: list[str] = []
        for manifest in top_level_manifests(ctx.cargo_manifests, read):
            constraints = platform_constraints(read(manifest))
            if constraints:
                notes.append(f"{manifest}: codice specifico per {', '.join(sorted(constraints))}")
            # cargo writes Cargo.lock next to the manifest when it is missing:
            # remove it afterwards so the scan leaves the project untouched.
            lock = (ctx.root / manifest).parent / "Cargo.lock"
            had_lock = lock.exists()
            try:
                res = run([exe, "clippy", "--manifest-path", str(ctx.root / manifest),
                           "--message-format=json", "--quiet",
                           "--target-dir", str(workdir / "cargo-target")],
                          cwd=ctx.root, timeout=cfg.timeout)
            finally:
                if not had_lock and lock.exists():
                    lock.unlink()
            if res.timed_out:
                failures.append(f"{manifest}: timeout")
                continue
            lints, compile_errors, build_ok = parse(res.stdout, ctx)
            # Deny-by-default lints (the most serious ones) make the build fail
            # too: only a failure without lints means "does not compile here".
            if compile_errors or (not build_ok and not lints):
                why = compile_errors[0] if compile_errors else "build fallita"
                hint = ""
                if constraints and current_os() not in constraints:
                    hint = f" (probabile causa: il crate richiede {', '.join(sorted(constraints))}, qui e' {current_os()})"
                failures.append(f"{manifest}: non compila su questa macchina: {why}{hint}")
                continue
            findings.extend(lints)
        if failures and not findings:
            raise ToolFailure("; ".join(failures + notes))
        return findings, "; ".join(failures + notes)


def parse(stdout: str, ctx: ProjectContext) -> tuple[list[Finding], list[str], bool]:
    """Return (lint findings, compile error messages, build succeeded)."""
    findings: list[Finding] = []
    errors: list[str] = []
    build_ok = True
    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        reason = msg.get("reason")
        if reason == "build-finished":
            build_ok = bool(msg.get("success"))
            continue
        if reason != "compiler-message":
            continue
        m = msg.get("message") or {}
        level = m.get("level")
        code = ((m.get("code") or {}).get("code")) or ""
        text = m.get("message", "")
        if level == "error" and not code and text.startswith("aborting due to"):
            continue  # summary line of the errors already listed
        if level == "error" and not code.startswith("clippy::"):
            errors.append(text)
            continue
        if not code.startswith("clippy::") or level not in ("warning", "error"):
            continue
        span = next((s for s in m.get("spans", []) if s.get("is_primary")), None)
        group = _lint_group(m)
        findings.append(Finding(
            tool="clippy",
            rule_id=code,
            message=text,
            severity=_LINT_SEVERITY.get(group or "", Severity.HIGH if level == "error" else Severity.LOW),
            category=Category.BUG,
            path=ctx.rel(span.get("file_name")) if span else None,
            line=span.get("line_start") if span else None,
        ))
    return findings, errors, build_ok


def _lint_group(m: dict) -> str | None:
    # Clippy adds a note like "`#[warn(clippy::correctness)]` on by default".
    for child in m.get("children", []):
        text = child.get("message", "")
        g = re.search(r"clippy::(correctness|suspicious|style|complexity|perf|pedantic|nursery)", text)
        if g:
            return f"clippy::{g.group(1)}"
    return None
