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


# Lo stesso problema ha nomi diversi in strumenti diversi: un commento per la regola di bandit vale anche per
# quella di ruff (S al posto di B) e per quella di Opengrep/Semgrep sulla stessa riga, e viceversa.
EQUIVALENTI: list[set[str]] = [
    {"b102", "exec-detected", "exec-use"},
    {"b307", "eval-detected", "eval-use"},
    {"b310", "dynamic-urllib-use-detected"},
    {"b202", "tarfile-extractall-traversal"},
    {"b608", "formatted-sql-query", "sqlalchemy-execute-raw-query", "tainted-sql-string"},
    {"b301", "b403", "avoid-pickle", "avoid-cpickle"},
    {"b602", "b605", "subprocess-shell-true", "dangerous-system-call", "dangerous-subprocess-use"},
    {"b324", "b303", "insecure-hash-algorithm-md5", "insecure-hash-algorithm-sha1", "md5-used-as-password"},
    {"b506", "avoid-pyyaml-load"},
    {"b113", "s113", "request-without-timeout"},
    {"unpinned-action", "unpinned-uses", "github-actions-mutable-action-tag"},  # TCV, zizmor, Opengrep: azione non bloccata a uno SHA
    {"template-injection", "github-expression-injection"},
    {"excessive-permissions", "permessi-workflow"},
]


def _nome(rid: str) -> str:
    """b102 per B102, S102 e per le regole di Opengrep l'ultimo pezzo dell'id (python.lang...exec-detected)."""
    rid = rid.lower()
    if len(rid) == 4 and rid[0] in "bs" and rid[1:].isdigit():
        return "b" + rid[1:]
    return rid.rsplit(".", 1)[-1]


def _rule_matches(token: str, f: Finding) -> bool:
    token = token.strip()
    if not token:
        return False
    if token == "*":  # tcv: ignore[B105] carattere jolly delle regole, non una password
        return True
    t = token.lower()
    rid = f.rule_id.lower()
    if (rid == t or rid.endswith("." + t) or t in (c.lower() for c in f.cwe)
            or t == f"{f.tool}:{rid}" or t == f.tool):
        return True
    a, b = _nome(t), _nome(rid)
    return a == b or any(a in gruppo and b in gruppo for gruppo in EQUIVALENTI)


def apply_inline_suppressions(findings: list[Finding], src: SourceCache, root=None) -> None:
    """A directive on the finding's line or on the line just above it. `(fino al 2027-03-31)` or
    `(fino alla 2.0)` in the reason makes it expire."""
    from tcv.scadenze import da_commento, scaduta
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
            scadenza = da_commento(reason) if reason else None
            passata = scaduta(scadenza, root) if scadenza and root is not None else None
            if passata:
                f.notes.append(f"Commento tcv: ignore alla riga {n} {passata}: l'avviso e' tornato")
            elif reason:
                f.suppress(f"commento nel codice (riga {n}): {reason}")
            else:
                f.notes.append(
                    f"Commento tcv: ignore alla riga {n} senza motivo: ignorato "
                    "(il motivo e' obbligatorio)"
                )
            break


def attach_snippets(findings: list[Finding], src: SourceCache) -> None:
    from tcv.tools.secrets import maschera, valori_nudi
    for f in findings:
        # Never copy code around a secret into the report.
        if f.category is Category.SECRET or not f.line:
            continue
        lines = src.lines(f.path)
        if not lines:
            continue
        lo = max(1, f.line - SNIPPET_CONTEXT)
        hi = min(len(lines), f.line + SNIPPET_CONTEXT)
        nudi = valori_nudi(f.path)
        # una chiave nella riga accanto a un altro risultato: coperta come in un risultato di tipo segreto
        f.snippet = [[n, maschera(lines[n - 1][:MAX_LINE_CHARS], nudi)] for n in range(lo, hi + 1)]


def ripulisci(findings: list[Finding]) -> int:
    """Copre i segreti nei testi che finiscono nei report: messaggio, note, passi del percorso dei dati (alcuni
    strumenti ci copiano la riga di codice). Restituisce quanti testi sono cambiati."""
    from tcv.tools.secrets import maschera
    cambiati = 0
    for f in findings:
        nuovo = maschera(f.message)
        if nuovo != f.message:
            f.message, cambiati = nuovo, cambiati + 1
        note = [maschera(n) for n in f.notes]
        if note != f.notes:
            f.notes, cambiati = note, cambiati + 1
        for passo in f.trace:
            if len(passo) >= 3 and isinstance(passo[2], str):
                testo = maschera(passo[2])
                if testo != passo[2]:
                    passo[2], cambiati = testo, cambiati + 1
    return cambiati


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
