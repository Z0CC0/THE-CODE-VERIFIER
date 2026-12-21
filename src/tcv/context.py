"""Project context: what the scanned code actually is and uses.

Generic scanners judge single lines. The context lets the filters ask
questions such as "does this project import sqlalchemy at all?" or
"is this file a test?" before trusting a finding.
"""

from __future__ import annotations

import ast
import os
import re
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

DEFAULT_EXCLUDED_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env", ".env",
    "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox",
    "target", "dist", "build", ".idea", ".vscode", "site-packages",
    "tcv-report",
}

LANGUAGE_BY_EXT = {
    ".py": "python", ".pyw": "python",
    ".rs": "rust",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript",
    ".go": "go",
    ".java": "java",
    ".c": "c", ".h": "c", ".cpp": "cpp", ".hpp": "cpp", ".cc": "cpp",
    ".cs": "csharp",
    ".php": "php",
    ".rb": "ruby",
    ".sh": "shell", ".bash": "shell",
    ".mq4": "mql", ".mq5": "mql", ".mqh": "mql",
}

_TEST_DIR_NAMES = {"tests", "test", "testing", "__tests__", "spec"}
_TEST_FILE_RE = re.compile(
    r"(^test_.*\.py$|.*_test\.py$|^conftest\.py$|.*\.(test|spec)\.[jt]sx?$|.*_test\.go$)"
)
_IMPORT_RE = re.compile(r"^\s*(?:from\s+([\w.]+)\s+import|import\s+([\w.]+))", re.M)

LOCKFILES = {
    "poetry.lock", "Pipfile.lock", "uv.lock", "pdm.lock",
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock", "npm-shrinkwrap.json",
    "Cargo.lock", "go.sum", "composer.lock", "Gemfile.lock",
}

# Build files that tell which ecosystems a project uses (lower-case names).
MARKERS = {
    "pom.xml": "maven", "build.gradle": "gradle", "build.gradle.kts": "gradle",
    "composer.json": "composer", "gemfile": "bundler", "go.mod": "go",
    "cargo.toml": "cargo", "package.json": "npm", "pyproject.toml": "python",
}
MARKER_SUFFIXES = {".csproj": "dotnet", ".sln": "dotnet", ".fsproj": "dotnet"}

# Infrastructure as code. The kind of a YAML file is read from its first bytes.
_SNIFF_BYTES = 8192
_K8S_API = re.compile(r"^apiVersion:\s*\S+", re.M)
_K8S_KIND = re.compile(r"^kind:\s*\S+", re.M)
_ANSIBLE_PLAY = re.compile(r"^-\s+(hosts|import_playbook):\s*\S+", re.M)
_COMPOSE = re.compile(r"^(docker-)?compose(\.[\w.-]+)?\.ya?ml$")


@dataclass
class ProjectContext:
    root: Path
    files: list[str] = field(default_factory=list)          # posix, relative to root
    languages: dict[str, int] = field(default_factory=dict)  # language -> file count
    python_imports: set[str] = field(default_factory=set)    # top-level module names
    cargo_manifests: list[str] = field(default_factory=list)
    requirement_files: list[str] = field(default_factory=list)
    lockfiles: list[str] = field(default_factory=list)
    is_git_repo: bool = False
    excluded: list[str] = field(default_factory=list)
    markers: dict[str, list[str]] = field(default_factory=dict)  # ecosystem -> build files
    iac: dict[str, list[str]] = field(default_factory=dict)      # technology -> files

    def has_language(self, lang: str) -> bool:
        return self.languages.get(lang, 0) > 0

    def has_marker(self, name: str) -> bool:
        return bool(self.markers.get(name))

    def stack(self) -> dict:
        """What the project is made of, as shown in the reports."""
        return {
            "languages": dict(sorted(self.languages.items(), key=lambda kv: -kv[1])),
            "build": {k: v[:5] for k, v in sorted(self.markers.items())},
            "infrastructure": {k: v[:5] for k, v in sorted(self.iac.items())},
        }

    def imports_module(self, name: str) -> bool:
        return name.lower() in self.python_imports

    def rel(self, path: str | os.PathLike | None) -> str | None:
        """Normalise a path reported by a tool to posix, relative to root."""
        if path is None:
            return None
        p = Path(path)
        if p.is_absolute():
            try:
                p = p.resolve().relative_to(self.root.resolve())
            except ValueError:
                return PurePosixPath(*p.parts).as_posix()
        s = p.as_posix()
        return s[2:] if s.startswith("./") else s

    @staticmethod
    def is_test_path(path: str | None) -> bool:
        if not path:
            return False
        parts = PurePosixPath(path).parts
        if any(part.lower() in _TEST_DIR_NAMES for part in parts[:-1]):
            return True
        return bool(_TEST_FILE_RE.match(parts[-1])) if parts else False


def _excluded(rel: str, patterns: list[str]) -> bool:
    from fnmatch import fnmatch

    for pat in patterns:
        pat = pat.replace("\\", "/")
        if pat.endswith("/"):
            if rel == pat[:-1] or rel.startswith(pat):
                return True
        elif fnmatch(rel, pat):
            return True
    return False


def _python_imports(source: str) -> set[str]:
    names: set[str] = set()
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        for m in _IMPORT_RE.finditer(source):
            mod = m.group(1) or m.group(2)
            names.add(mod.split(".")[0].lower())
        return names
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                names.add(alias.name.split(".")[0].lower())
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names.add(node.module.split(".")[0].lower())
    return names


def build_context(root: Path, exclude: list[str] | None = None,
                  max_python_bytes: int = 2_000_000) -> ProjectContext:
    root = root.resolve()
    ctx = ProjectContext(root=root, excluded=list(exclude or []))
    ctx.is_git_repo = (root / ".git").exists()
    patterns = list(exclude or [])

    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        rel_dir = "" if rel_dir == "." else rel_dir
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in DEFAULT_EXCLUDED_DIRS
            and not _excluded(f"{rel_dir}/{d}/".lstrip("/"), patterns)
        )
        for name in sorted(filenames):
            rel = f"{rel_dir}/{name}" if rel_dir else name
            if _excluded(rel, patterns):
                continue
            ctx.files.append(rel)
            ext = os.path.splitext(name)[1].lower()
            lang = LANGUAGE_BY_EXT.get(ext)
            if lang:
                ctx.languages[lang] = ctx.languages.get(lang, 0) + 1
            if name == "Cargo.toml":
                ctx.cargo_manifests.append(rel)
            if name in LOCKFILES:
                ctx.lockfiles.append(rel)
            if (name.startswith("requirements") and name.endswith(".txt")) or name in (
                "pyproject.toml", "Pipfile", "setup.py", "setup.cfg"
            ):
                ctx.requirement_files.append(rel)
            lower = name.lower()
            marker = MARKERS.get(lower) or MARKER_SUFFIXES.get(ext)
            if marker:
                ctx.markers.setdefault(marker, []).append(rel)
            _classify_iac(ctx, Path(dirpath) / name, rel, lower, ext)
            if lang == "python":
                full = Path(dirpath) / name
                try:
                    if full.stat().st_size <= max_python_bytes:
                        text = full.read_text(encoding="utf-8", errors="replace")
                        ctx.python_imports |= _python_imports(text)
                except OSError:
                    pass
    return ctx


def _sniff(path: Path) -> str:
    try:
        if path.stat().st_size > 1_000_000:
            return ""
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            return fh.read(_SNIFF_BYTES)
    except OSError:
        return ""


def _classify_iac(ctx: ProjectContext, full: Path, rel: str, lower: str, ext: str) -> None:
    def add(tech: str) -> None:
        ctx.iac.setdefault(tech, []).append(rel)

    if lower in ("dockerfile", "containerfile") or lower.startswith("dockerfile.") or ext == ".dockerfile":
        add("docker")
    elif _COMPOSE.match(lower):
        add("compose")
    elif ext in (".tf", ".tfvars"):
        add("terraform")
    elif ext == ".bicep":
        add("bicep")
    elif lower == ".gitlab-ci.yml":
        add("gitlab_ci")
    elif lower == "chart.yaml":
        add("helm")
    elif ext in (".yml", ".yaml"):
        if rel.startswith(".github/workflows/"):
            add("github_actions")
            return
        head = _sniff(full)
        if not head:
            return
        if "AWSTemplateFormatVersion" in head or ("Resources:" in head and "AWS::" in head):
            add("cloudformation")
        elif _K8S_API.search(head) and _K8S_KIND.search(head):
            add("kubernetes")
        elif _ANSIBLE_PLAY.search(head):
            add("ansible")
