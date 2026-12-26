"""Built-in checks for common Python logic errors that linters miss.

- result-discarded: the return value of a pure function/method is thrown
  away (`s.strip()` on its own line does nothing: strings are immutable).
- float-equality: `==`/`!=` against a float literal (rounding makes it
  unreliable: use a tolerance, math.isclose or Decimal for money). Not 0.0:
  zero is exact, and `x != 0.0` guards a division.
- mutated-while-iterating: a list/dict/set is modified inside a `for` loop
  over the same object.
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

PURE_METHODS = {
    "strip", "lstrip", "rstrip", "replace", "lower", "upper", "title", "capitalize",
    "casefold", "swapcase", "zfill", "center", "ljust", "rjust", "removeprefix",
    "removesuffix", "split", "rsplit", "splitlines", "join", "format", "encode", "decode",
    "expandtabs", "translate", "partition", "rpartition",
    "astype", "round", "abs", "fillna", "dropna", "drop_duplicates", "sort_values",
    "reset_index",  # pandas: return a new object unless inplace=True
}
# Same names with side effects elsewhere: only flag them when the call shape
# matches the pure version (str.replace(old, new), sep.join(items)).
MIN_ARGS = {"replace": 2, "join": 1}
SIDE_EFFECT_MODULES = {"os", "shutil", "pathlib", "subprocess", "threading"}
# int()/float()/str() alone are a common validation idiom: not included.
PURE_FUNCTIONS = {"sorted", "reversed", "round", "abs", "min", "max", "sum", "len", "map",
                  "filter"}
MUTATORS = {"append", "remove", "pop", "insert", "clear", "extend", "add", "discard",
            "update", "popitem", "setdefault"}


def _name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _name(node.value)
        return f"{base}.{node.attr}" if base else None
    return None


def _has_inplace_true(call: ast.Call) -> bool:
    return any(k.arg == "inplace" and isinstance(k.value, ast.Constant) and k.value.value is True
               for k in call.keywords)


def _leaves_loop_after(loop: ast.AST, line: int) -> bool:
    """True when the statement at `line` is followed by break/return/raise in
    its own block: the loop never continues on the modified collection."""
    for node in ast.walk(loop):
        for block in (getattr(node, name, None) for name in ("body", "orelse", "finalbody")):
            if not isinstance(block, list):
                continue
            for i, stmt in enumerate(block):
                if (stmt.lineno <= line <= (stmt.end_lineno or stmt.lineno)
                        and not hasattr(stmt, "body")):
                    return any(isinstance(s, (ast.Break, ast.Return, ast.Raise)) for s in block[i:])
    return False


Risultato = tuple[str, int, str, Severity]


def _scartato(node: ast.AST) -> Risultato | None:
    """1. il risultato di una funzione pura buttato via."""
    if not (isinstance(node, ast.Expr) and isinstance(node.value, ast.Call)):
        return None
    call = node.value
    f = call.func
    if (isinstance(f, ast.Attribute) and f.attr in PURE_METHODS
            and not _has_inplace_true(call)
            and len(call.args) >= MIN_ARGS.get(f.attr, 0)
            and (_name(f.value) or "").split(".")[0] not in SIDE_EFFECT_MODULES):
        return ("result-discarded", node.lineno,
                M_("il risultato di .{metodo}() viene scartato: la chiamata non modifica l'oggetto originale "
                   "(assegnare il risultato)", metodo=f.attr), Severity.MEDIUM)
    if isinstance(f, ast.Name) and f.id in PURE_FUNCTIONS:
        return ("result-discarded", node.lineno,
                M_("il risultato di {funzione}() viene scartato: la riga non ha effetto", funzione=f.id),
                Severity.MEDIUM)
    return None


def _float_uguale(node: ast.AST) -> Risultato | None:
    """2. == o != con un numero decimale scritto nel codice. Lo zero no: e' esatto in virgola mobile, e `x == 0.0`
    o `x != 0.0` e' la guardia contro la divisione per zero."""
    if not isinstance(node, ast.Compare):
        return None
    operands = [node.left, *node.comparators]
    for op, left, right in zip(node.ops, operands, operands[1:], strict=False):
        if isinstance(op, (ast.Eq, ast.NotEq)) and any(
            isinstance(x, ast.Constant) and isinstance(x.value, float) and x.value != 0.0 for x in (left, right)
        ):
            return ("float-equality", node.lineno,
                    M_("confronto esatto con un numero decimale: gli arrotondamenti lo rendono inaffidabile "
                       "(usare una tolleranza, math.isclose o Decimal)"), Severity.LOW)
    return None


def _modificato_nel_ciclo(node: ast.AST) -> Risultato | None:
    """3. la collezione su cui gira il for cambia dentro il ciclo."""
    if not isinstance(node, (ast.For, ast.AsyncFor)):
        return None
    target = _name(node.iter)
    if not target:
        return None
    for inner in ast.walk(node):
        if (isinstance(inner, ast.Call) and isinstance(inner.func, ast.Attribute)
                and inner.func.attr in MUTATORS and _name(inner.func.value) == target
                and not _leaves_loop_after(node, inner.lineno)):
            return ("mutated-while-iterating", inner.lineno,
                    M_("'{nome}' viene modificato mentre lo si scorre con for: elementi saltati o errori (scorrere "
                       "una copia: list(...))", nome=target), Severity.MEDIUM)
        if (isinstance(inner, ast.Delete) and any(
                isinstance(t, ast.Subscript) and _name(t.value) == target for t in inner.targets)
                and not _leaves_loop_after(node, inner.lineno)):
            return ("mutated-while-iterating", inner.lineno,
                    M_("elementi di '{nome}' cancellati mentre lo si scorre con for", nome=target), Severity.MEDIUM)
    return None


_CONTROLLI = (_scartato, _float_uguale, _modificato_nel_ciclo)


def check_source(source: str) -> list[Risultato]:
    tree, _riga = albero_python(source)
    return [] if tree is None else check_tree(tree)


def check_tree(tree: ast.Module) -> list[Risultato]:
    return [r for node in ast.walk(tree) for controllo in _CONTROLLI if (r := controllo(node)) is not None]


class Logic(Tool):
    name = "logic"
    description = N_("Interno: errori di logica Python (risultati scartati, float ==, modifiche durante i cicli)")
    builtin = True
    cacheable = True

    def applicable(self, ctx):
        return ctx.has_language("python"), tr("nessun file Python")

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        out = []
        for rel in ctx.scan_files:
            if not rel.endswith((".py", ".pyw")):
                continue
            text = leggi_testo(ctx.root / rel)
            if text is None:
                ctx.segna_non_testo(self.name, rel)
                continue
            tree, riga = albero_python(text)
            if tree is None:  # sintassi di un Python piu' nuovo: si dice, non si salta in silenzio
                ctx.segna_sintassi(self.name, rel, riga)
                continue
            for rule, line, msg, sev in check_tree(tree):
                out.append(Finding(tool="logic", rule_id=rule, message=msg, severity=sev,
                                   category=Category.BUG, path=rel, line=line))
        return out, ""
