"""Source-aware post-processing: inline suppressions, code snippets,
stable fingerprints."""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict

from tcv.context import ProjectContext
from tcv.models import Category, Finding, Status

# `# tcv: ignore[B608] reason`, `// tcv: ignore[rule1, rule2] reason`, `tcv: ignore[*] reason`
INLINE_RE = re.compile(r"tcv:\s*ignore\[([^\]]+)\]\s*[:\-]?\s*(.*)", re.I)
SNIPPET_CONTEXT = 2
MAX_LINE_CHARS = 240


class SourceCache:
    def __init__(self, ctx: ProjectContext):
        self.ctx = ctx
        self._cache: dict[str, list[str] | None] = {}

    def lines(self, path: str | None) -> list[str] | None:
        if not path:
            return None
        if path not in self._cache:
            try:
                full = self.ctx.root / path
                if full.stat().st_size > 5_000_000:
                    self._cache[path] = None
                else:
                    self._cache[path] = full.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                self._cache[path] = None
        return self._cache[path]

    def line(self, path: str | None, n: int | None) -> str:
        lines = self.lines(path)
        if not lines or not n or n < 1 or n > len(lines):
            return ""
        return lines[n - 1]


def _rule_matches(token: str, f: Finding) -> bool:
    token = token.strip()
    if not token:
        return False
    if token == "*":  # tcv: ignore[B105] carattere jolly delle regole, non una password
        return True
    t = token.lower()
    rid = f.rule_id.lower()
    return (rid == t or rid.endswith("." + t) or t in (c.lower() for c in f.cwe)
            or t == f"{f.tool}:{rid}" or t == f.tool)


def apply_inline_suppressions(findings: list[Finding], src: SourceCache) -> None:
    """A directive on the finding's line or on the line just above it."""
    for f in findings:
        if f.status is Status.SUPPRESSED or not f.line:
            continue
        for n in (f.line, f.line - 1):
            m = INLINE_RE.search(src.line(f.path, n))
            if not m:
                continue
            if not any(_rule_matches(tok, f) for tok in m.group(1).split(",")):
                continue
            reason = m.group(2).strip().rstrip("*/").strip()
            if reason:
                f.suppress(f"commento nel codice (riga {n}): {reason}")
            else:
                f.notes.append(
                    f"Commento tcv: ignore alla riga {n} senza motivo: ignorato "
                    "(il motivo e' obbligatorio)"
                )
            break


def attach_snippets(findings: list[Finding], src: SourceCache) -> None:
    for f in findings:
        # Never copy code around a secret into the report.
        if f.category is Category.SECRET or not f.line:
            continue
        lines = src.lines(f.path)
        if not lines:
            continue
        lo = max(1, f.line - SNIPPET_CONTEXT)
        hi = min(len(lines), f.line + SNIPPET_CONTEXT)
        f.snippet = [[n, lines[n - 1][:MAX_LINE_CHARS]] for n in range(lo, hi + 1)]


def _topic(f: Finding) -> str:
    if f.category is Category.DEPENDENCY:
        return f"dep:{(f.package or '').lower()}:{f.rule_id}"
    return sorted(f.cwe)[0] if f.cwe else f"{f.tool}:{f.rule_id}"


def assign_fingerprints(findings: list[Finding], src: SourceCache) -> None:
    """Stable across line shifts: based on rule topic, file and the
    normalised text of the flagged line (plus an occurrence counter)."""
    seen: dict[str, int] = defaultdict(int)
    for f in sorted(findings, key=lambda x: (x.path or "", x.line or 0, x.tool, x.rule_id)):
        if f.category is Category.SECRET:
            text = f.rule_id  # do not hash secret material
        else:
            text = " ".join(src.line(f.path, f.line).split())
        base = f"{_topic(f)}|{f.path or ''}|{text}"
        seen[base] += 1
        digest = hashlib.sha256(f"{base}|{seen[base]}".encode("utf-8")).hexdigest()
        f.fingerprint = digest[:20]
