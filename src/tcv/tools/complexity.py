"""Built-in cyclomatic complexity for Python (no external tool).

Complexity = 1 + number of decision points (if/elif, loops, except,
boolean operators, conditional expressions, comprehension filters,
match cases, assert). Functions above the threshold are hard to test and
to review, which is where logic errors hide.
"""

from __future__ import annotations

import ast
from pathlib import Path

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.letture import albero_python, leggi_testo
from tcv.models import Category, Finding, Severity
from tcv.tools.base import Tool
from tcv.lingua import M_, N_, tr


def _own_nodes(func: ast.AST):
    """Walk a function without descending into nested functions/classes."""
    stack = list(ast.iter_child_nodes(func))
    while stack:
        n = stack.pop()
        yield n
        if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            stack.extend(ast.iter_child_nodes(n))


def function_complexities(source: str) -> list[tuple[str, int, int]]:
    """Return (qualified name, line, complexity) for every function."""
    return [(n, line, score) for n, line, _end, score in function_spans(source)]


def function_spans(source: str) -> list[tuple[str, int, int, int]]:
    """Return (qualified name, first line, last line, complexity) for every function."""
    tree, _riga = albero_python(source)
    return [] if tree is None else spans_of_tree(tree)


def spans_of_tree(tree: ast.Module) -> list[tuple[str, int, int, int]]:
    """Like function_spans, from a tree already parsed."""
    out = []

    def visit(node, prefix=""):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                name = f"{prefix}{child.name}"
                score = 1
                for n in _own_nodes(child):
                    if isinstance(n, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.IfExp,
                                      ast.ExceptHandler, ast.Assert, ast.match_case)):
                        score += 1
                    elif isinstance(n, ast.BoolOp):
                        score += len(n.values) - 1
                    elif isinstance(n, ast.comprehension):
                        score += 1 + len(n.ifs)
                out.append((name, child.lineno, child.end_lineno or child.lineno, score))
                visit(child, f"{name}.")
            elif isinstance(child, ast.ClassDef):
                visit(child, f"{prefix}{child.name}.")
            else:
                visit(child, prefix)

    visit(tree)
    return out


def severity_for(score: int, threshold: int) -> Severity:
    """Low sopra la soglia, medium dal doppio in su. Mai grave: una funzione lunga e' difficile da capire e da
    correggere, non e' un difetto che fa sbagliare il programma (la complessita' resta scritta nel messaggio)."""
    if score >= threshold * 2:
        return Severity.MEDIUM
    return Severity.LOW


class Complexity(Tool):
    name = "complexity"
    description = N_("Interno: complessita' ciclomatica delle funzioni Python")
    builtin = True
    cacheable = True

    def applicable(self, ctx):
        return ctx.has_language("python"), tr("nessun file Python")

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        out = []
        limit = cfg.complexity_threshold
        for rel in ctx.scan_files:
            if not rel.endswith((".py", ".pyw")) or ctx.is_test_path(rel):
                continue
            text = leggi_testo(ctx.root / rel)
            if text is None:
                ctx.segna_non_testo(self.name, rel)
                continue
            tree, riga = albero_python(text)
            if tree is None:  # sintassi di un Python piu' nuovo: si dice, non si salta in silenzio
                ctx.segna_sintassi(self.name, rel, riga)
                continue
            for name, line, _end, score in spans_of_tree(tree):
                if score > limit:
                    out.append(Finding(
                        tool="complexity", rule_id="high-complexity",
                        message=M_("'{nome}' ha complessita' {n} (soglia {soglia}): difficile da testare e da "
                                   "verificare, dividerla in parti", nome=name, n=score, soglia=limit),
                        severity=severity_for(score, limit), category=Category.QUALITY,
                        path=rel, line=line,
                    ))
        return out, tr("soglia {soglia}", soglia=limit)
