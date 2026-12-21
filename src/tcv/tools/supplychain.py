"""Built-in supply-chain checks (no external tool needed)."""

from __future__ import annotations

import re
from pathlib import Path, PurePosixPath

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.tools.base import Tool

_REQ_SKIP = re.compile(r"^\s*(#|-r|-c|--|-e|$)")
_PINNED = re.compile(r"===?\s*[\w.*+!-]+")
_USES = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)", re.M)
_SHA = re.compile(r"@[0-9a-f]{40}$")
_FROM = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", re.M | re.I)

_LOCK_FOR = {
    "package.json": ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb"),
    "Cargo.toml": ("Cargo.lock",),
}


class SupplyChain(Tool):
    name = "supplychain"
    description = "Controlli interni: versioni non fissate, lockfile mancanti, azioni CI e immagini Docker non bloccate"
    builtin = True

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        read = lambda rel: (ctx.root / rel).read_text(encoding="utf-8", errors="replace")
        out: list[Finding] = []
        for rel in ctx.files:
            name = PurePosixPath(rel).name
            if name.startswith("requirements") and name.endswith(".txt"):
                out += check_requirements(rel, read(rel))
            elif rel.startswith(".github/workflows/") and name.endswith((".yml", ".yaml")):
                out += check_workflow(rel, read(rel))
            elif name == "Dockerfile" or name.endswith(".Dockerfile"):
                out += check_dockerfile(rel, read(rel))
        out += check_lockfiles(ctx)
        return out, ""


def check_requirements(rel: str, text: str) -> list[Finding]:
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        if _REQ_SKIP.match(line) or "@" in line or "://" in line:
            continue
        spec = line.split("#")[0].split(";")[0].strip()
        if spec and not _PINNED.search(spec):
            out.append(Finding(
                tool="supplychain", rule_id="unpinned-requirement",
                message=f"Versione non fissata: '{spec}' (usare ==)",
                severity=Severity.LOW, category=Category.SUPPLY_CHAIN,
                path=rel, line=i, cwe=["CWE-1104"],
            ))
    return out


def check_workflow(rel: str, text: str) -> list[Finding]:
    out = []
    for m in _USES.finditer(text):
        ref = m.group(1).strip("'\"")
        if ref.startswith("./") or ref.startswith("docker://"):
            continue
        if not _SHA.search(ref):
            line = text.count("\n", 0, m.start()) + 1
            out.append(Finding(
                tool="supplychain", rule_id="unpinned-action",
                message=f"Azione CI non bloccata a uno SHA: {ref}",
                severity=Severity.LOW, category=Category.SUPPLY_CHAIN,
                path=rel, line=line, cwe=["CWE-829", "CWE-1357"],
            ))
    return out


def check_dockerfile(rel: str, text: str) -> list[Finding]:
    out = []
    for m in _FROM.finditer(text):
        image = m.group(1)
        if image.lower() == "scratch" or "@sha256:" in image or image.startswith("$"):
            continue
        tag = image.rsplit("/", 1)[-1].partition(":")[2]
        if not tag or tag == "latest":
            line = text.count("\n", 0, m.start()) + 1
            out.append(Finding(
                tool="supplychain", rule_id="unpinned-base-image",
                message=f"Immagine base senza versione fissa: {image}",
                severity=Severity.LOW, category=Category.SUPPLY_CHAIN,
                path=rel, line=line, cwe=["CWE-1104"],
            ))
    return out


def check_lockfiles(ctx: ProjectContext) -> list[Finding]:
    out = []
    present = {PurePosixPath(p).as_posix() for p in ctx.lockfiles}
    for rel in ctx.files:
        p = PurePosixPath(rel)
        locks = _LOCK_FOR.get(p.name)
        if not locks:
            continue
        if p.name == "Cargo.toml" and not any(
            (p.parent / l).as_posix() in present for l in locks
        ):
            # Library crates legitimately omit Cargo.lock; only flag binaries.
            text = (ctx.root / rel).read_text(encoding="utf-8", errors="replace")
            if "[[bin]]" not in text and not (ctx.root / p.parent / "src" / "main.rs").exists():
                continue
        dirs = {p.parent, *p.parents}  # lockfile may live at a workspace root
        if not any((d / l).as_posix() in present for d in dirs for l in locks):
            out.append(Finding(
                tool="supplychain", rule_id="missing-lockfile",
                message=f"Nessun lockfile per {rel}: le dipendenze possono cambiare a ogni installazione",
                severity=Severity.LOW, category=Category.SUPPLY_CHAIN,
                path=rel, cwe=["CWE-1104"],
            ))
    return out
