"""Built-in supply-chain checks (no external tool needed)."""

from __future__ import annotations

import json
import re
from pathlib import Path, PurePosixPath

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.tools.base import Tool

_REQ_SKIP = re.compile(r"^\s*(#|-r|-c|--|-e|$)")
_PINNED = re.compile(r"===?\s*[\w.*+!-]+")
_USES = re.compile(r"^[ \t]*-?[ \t]*uses:[ \t]*([^\s#]+)", re.M)  # [ \t]: \s andrebbe a capo e sbaglierebbe la riga
_UFFICIALI = ("actions/", "github/")  # le azioni di GitHub stesso
_SHA = re.compile(r"@[0-9a-f]{40}$")
# FROM [--platform=...] image [AS name]
_FROM = re.compile(r"^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?", re.M | re.I)
_COMPOSE_IMAGE = re.compile(r"^\s*image:\s*[\"']?([^\s\"'#]+)", re.M)

# manifest -> lockfiles that pin it (lockfile may live in a parent folder: workspaces)
_LOCK_FOR = {
    "package.json": ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock",
                     "npm-shrinkwrap.json"),
    "Cargo.toml": ("Cargo.lock",),
    "composer.json": ("composer.lock",),
    "Gemfile": ("Gemfile.lock",),
    "go.mod": ("go.sum",),
    "Pipfile": ("Pipfile.lock",),
}


class SupplyChain(Tool):
    name = "supplychain"
    description = ("Controlli interni: versioni non fissate, lockfile mancanti, azioni CI e immagini Docker "
                   "non bloccate")
    builtin = True
    cacheable = True

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        read = lambda rel: (ctx.root / rel).read_text(encoding="utf-8", errors="replace")
        out: list[Finding] = []
        compose = set(ctx.iac.get("compose", []))
        for rel in ctx.scan_files:
            name = PurePosixPath(rel).name
            if name.startswith("requirements") and name.endswith(".txt"):
                out += check_requirements(rel, read(rel))
            elif is_workflow(rel):
                out += check_workflow(rel, read(rel))
            elif name == "Dockerfile" or name.endswith(".Dockerfile") or name.startswith("Dockerfile."):
                out += check_dockerfile(rel, read(rel))
            elif rel in compose:
                out += check_compose(rel, read(rel))
        out += check_lockfiles(ctx)
        return out, ""


def is_workflow(rel: str) -> bool:
    """A GitHub Actions workflow, or the action.yml of a composite action."""
    name = PurePosixPath(rel).name
    return (rel.startswith(".github/workflows/") and name.endswith((".yml", ".yaml"))) or name in ("action.yml",
                                                                                                    "action.yaml")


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
            line = text.count("\n", 0, m.start(1)) + 1
            ufficiale = ref.lower().startswith(_UFFICIALI)
            out.append(Finding(
                tool="supplychain", rule_id="unpinned-action",
                message=(f"Azione CI non bloccata a uno SHA: {ref}"
                         + (" (azione di GitHub stesso)" if ufficiale else
                            ": chi controlla quel repository puo' cambiare il codice che gira nella tua CI, "
                            "con i suoi segreti (come tj-actions/changed-files nel 2025)")
                         + "; tcv fix la blocca allo SHA di oggi"),
                severity=Severity.LOW if ufficiale else Severity.MEDIUM, category=Category.SUPPLY_CHAIN,
                path=rel, line=line, cwe=["CWE-829", "CWE-1357"],
            ))
    return out


def _unpinned_image(image: str) -> bool:
    if image.lower() == "scratch" or "@sha256:" in image or "$" in image:
        return False
    tag = image.rsplit("/", 1)[-1].partition(":")[2]
    return not tag or tag == "latest"


def check_dockerfile(rel: str, text: str) -> list[Finding]:
    out = []
    stages: set[str] = set()
    for m in _FROM.finditer(text):
        image, alias = m.group(1), m.group(2)
        if image.lower() in stages:  # FROM builder: an earlier stage of this file
            if alias:
                stages.add(alias.lower())
            continue
        if alias:
            stages.add(alias.lower())
        if _unpinned_image(image):
            line = text.count("\n", 0, m.start()) + 1
            out.append(Finding(
                tool="supplychain", rule_id="unpinned-base-image",
                message=f"Immagine base senza versione fissa: {image}",
                severity=Severity.LOW, category=Category.SUPPLY_CHAIN,
                path=rel, line=line, cwe=["CWE-1104"],
            ))
    return out


def check_compose(rel: str, text: str) -> list[Finding]:
    out = []
    for m in _COMPOSE_IMAGE.finditer(text):
        image = m.group(1)
        if _unpinned_image(image):
            out.append(Finding(
                tool="supplychain", rule_id="unpinned-compose-image",
                message=f"Immagine senza versione fissa nel file compose: {image}",
                severity=Severity.LOW, category=Category.SUPPLY_CHAIN,
                path=rel, line=text.count("\n", 0, m.start()) + 1, cwe=["CWE-1104"],
            ))
    return out


def _needs_lock(ctx: ProjectContext, rel: str, name: str) -> bool:
    """False for manifests that legitimately have nothing to lock."""
    try:
        text = (ctx.root / rel).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    if name in ("package.json", "composer.json"):
        try:
            data = json.loads(text)
        except ValueError:
            return True
        keys = ("dependencies", "devDependencies") if name == "package.json" else ("require", "require-dev")
        return bool(isinstance(data, dict) and any(data.get(k) for k in keys))
    if name == "go.mod":
        return re.search(r"^\s*require\b", text, re.M) is not None
    if name == "Cargo.toml":
        # Library crates legitimately omit Cargo.lock; only flag binaries.
        return "[[bin]]" in text or (ctx.root / rel).parent.joinpath("src", "main.rs").exists()
    return True


def check_lockfiles(ctx: ProjectContext) -> list[Finding]:
    out = []
    present = {PurePosixPath(p).as_posix() for p in ctx.lockfiles}
    for rel in ctx.files:
        p = PurePosixPath(rel)
        locks = _LOCK_FOR.get(p.name)
        if p.name == "pyproject.toml":
            try:
                text = (ctx.root / rel).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if "[tool.poetry]" not in text:
                continue
            locks = ("poetry.lock",)
        if not locks:
            continue
        dirs = {p.parent, *p.parents}  # lockfile may live at a workspace root
        if any((d / l).as_posix() in present for d in dirs for l in locks):
            continue
        if not _needs_lock(ctx, rel, p.name):
            continue
        out.append(Finding(
            tool="supplychain", rule_id="missing-lockfile",
            message=f"Nessun lockfile per {rel} ({' / '.join(locks[:3])}): le dipendenze possono cambiare a "
                    "ogni installazione",
            severity=Severity.LOW, category=Category.SUPPLY_CHAIN,
            path=rel, cwe=["CWE-1104"],
        ))
    return out
