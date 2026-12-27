"""Scrivere il «dopo» in Python con le parole di chi ha scritto il «prima».

Un'espressione viaggia in coppia: il testo (preso dal file, cosi' virgolette e forme restano quelle) e l'albero che
quel testo deve avere. Alla fine il testo si rilegge e si confronta con l'albero: se una parentesi manca o una riga
unita male cambia il significato, la proposta non esce.
"""

from __future__ import annotations

import ast
from collections.abc import Sequence
import copy
from dataclasses import dataclass

from tcv.semplificazioni.base import MAX_LOGICI
from tcv.semplificazioni.py_modulo import COMPRENSIONI, Modulo

# quanto lega un'espressione: chi lega meno di dove va messo vuole le parentesi
_WALRUS, _LAMBDA, _TERNARIO, _OR, _AND, _NOT, _CONFRONTO, _CONTO, _ATOMO = range(9)

_CONTRARI = {ast.Eq: ast.NotEq, ast.NotEq: ast.Eq, ast.In: ast.NotIn, ast.NotIn: ast.In, ast.Is: ast.IsNot,
             ast.IsNot: ast.Is}
_SEGNI = {ast.Eq: "==", ast.NotEq: "!=", ast.In: "in", ast.NotIn: "not in", ast.Is: "is", ast.IsNot: "is not"}

PURE = {"len", "int", "str", "float", "bool", "abs", "sorted", "tuple", "list", "dict", "set", "frozenset", "repr",
        "round", "ord", "chr", "isinstance", "issubclass", "type", "getattr", "hasattr", "min", "max", "sum", "zip",
        "range", "enumerate", "reversed", "format", "hash", "id", "callable", "Path", "PurePosixPath"}
METODI_PURI = {"strip", "lstrip", "rstrip", "lower", "upper", "title", "casefold", "capitalize", "split", "rsplit",
               "splitlines", "partition", "rpartition", "startswith", "endswith", "removeprefix", "removesuffix",
               "replace", "join", "format", "get", "items", "keys", "values", "group", "groups", "groupdict", "start",
               "end", "count", "index", "find", "rfind", "isdigit", "isalpha", "isalnum", "isspace", "isupper",
               "islower", "encode", "decode", "zfill", "ljust", "rjust", "copy", "as_posix", "match", "search",
               "fullmatch", "findall", "finditer", "sub", "with_suffix", "with_name", "relative_to", "total_seconds",
               "isoformat", "strftime"}


class NonSiPuo(Exception):
    """Questo pezzo non si riscrive: la proposta si lascia cadere."""


@dataclass
class E:
    """Un'espressione: il testo su una riga e il suo albero."""

    testo: str
    nodo: ast.expr


def forza(nodo: ast.AST) -> int:
    if isinstance(nodo, ast.NamedExpr):
        return _WALRUS
    if isinstance(nodo, (ast.Lambda, ast.Yield, ast.YieldFrom, ast.Starred)):
        return _LAMBDA
    if isinstance(nodo, ast.IfExp):
        return _TERNARIO
    if isinstance(nodo, ast.BoolOp):
        return _OR if isinstance(nodo.op, ast.Or) else _AND
    if isinstance(nodo, ast.UnaryOp) and isinstance(nodo.op, ast.Not):
        return _NOT
    if isinstance(nodo, ast.Compare):
        return _CONFRONTO
    return _CONTO if isinstance(nodo, (ast.BinOp, ast.UnaryOp, ast.Await)) else _ATOMO


def con_forza(e: E, minima: int) -> str:
    gia = isinstance(e.nodo, ast.NamedExpr) and e.testo.startswith("(")
    return e.testo if gia or forza(e.nodo) >= minima else f"({e.testo})"


def rilegge(testo: str, nodo: ast.AST) -> bool:
    """Il testo, letto come espressione, da' proprio quell'albero."""
    try:
        return ast.dump(ast.parse(testo, mode="eval").body) == ast.dump(nodo)
    except (SyntaxError, ValueError):
        return False


def _unisci(testo: str) -> str:
    """Un'espressione scritta su piu' righe, su una sola."""
    if "\n" not in testo:
        return testo
    pezzi = [r.strip() for r in testo.split("\n")]
    out = pezzi[0]
    for p in pezzi[1:]:
        attaccato = not p or not out or out[-1] in "([{" or p[0] in ")]}."
        if p[:1] in tuple(")]}") and out.endswith(","):
            out = out[:-1]
        out += p if attaccato else " " + p
    return out


def _fine(nodo: ast.expr) -> tuple[int, int]:
    return nodo.end_lineno or 0, nodo.end_col_offset or 0


def _testo_lungo(nodo: ast.AST) -> bool:
    """Dentro c'e' un testo su piu' righe."""
    return any(isinstance(n, ast.Constant) and isinstance(n.value, str) and "\n" in n.value for n in ast.walk(nodo))


class Scrittore:
    """Prende le espressioni dal file e ne fa di nuove, sempre in coppia testo + albero."""

    def __init__(self, mod: Modulo):
        self.mod = mod
        self.unite = 0  # righe risparmiate solo perche' un'espressione su piu' righe e' finita su una

    def grezzo(self, da: tuple[int, int], a: tuple[int, int]) -> str:
        """Il testo del file fra due posizioni (riga da 1, colonna in byte come nell'albero)."""
        r = [x.encode() for x in self.mod.righe[da[0] - 1:a[0]]]
        r[-1] = r[-1][:a[1]]
        r[0] = r[0][da[1]:]
        return b"\n".join(r).decode(errors="replace")

    def di(self, nodo: ast.expr, cambi: dict[int, E] | None = None) -> E:
        """L'espressione `nodo` del file, con al posto dei nodi in `cambi` (per identita') altre espressioni."""
        dentro = {id(n) for n in ast.walk(nodo)}
        cambi = {k: v for k, v in (cambi or {}).items() if k in dentro}
        nuovo = _Sostituto(cambi).visit(nodo) if cambi else nodo
        self.unite += (nodo.end_lineno or nodo.lineno) - nodo.lineno
        testo = self._con_cambi(nodo, cambi)
        if testo is None or not rilegge(testo, nuovo):
            if _testo_lungo(nodo):
                raise NonSiPuo  # riscriverlo con \n si legge peggio
            testo = ast.unparse(nuovo)
        if "\n" in testo:
            raise NonSiPuo
        if isinstance(nodo, ast.Tuple) and nodo.elts and not (testo.startswith("(") and self._chiusa(testo)):
            testo = f"({testo})"
        return E(testo, nuovo)

    @staticmethod
    def _chiusa(testo: str) -> bool:
        """La prima parentesi del testo si chiude proprio in fondo: `(a, b)` si', `(a), (b)` no."""
        try:
            ast.parse(testo[1:-1].rstrip().removesuffix(","), mode="eval")
        except SyntaxError:
            return False
        return True

    def _con_cambi(self, nodo: ast.expr, cambi: dict[int, E]) -> str | None:
        da, out = (nodo.lineno, nodo.col_offset), ""
        tocca = sorted((n for n in ast.walk(nodo) if id(n) in cambi and isinstance(n, ast.expr)), key=lambda n: (n.lineno, n.col_offset))
        for n in tocca:
            if any(isinstance(p, ast.JoinedStr) for p in self.mod.antenati(n)):
                raise NonSiPuo  # dentro una f-string la posizione dei nodi cambia fra una versione di Python e l'altra
            e = cambi[id(n)]
            out += self.grezzo(da, (n.lineno, n.col_offset)) + (con_forza(e, _ATOMO) if n is not nodo else e.testo)
            da = _fine(n)
        out += self.grezzo(da, _fine(nodo))
        return None if "#" in out and "\n" in out else _unisci(out)


class _Sostituto(ast.NodeTransformer):
    """Una copia dell'albero con i nodi scelti cambiati: l'originale resta com'e'."""

    def __init__(self, cambi: dict[int, E]):
        self.cambi = cambi

    def visit(self, nodo):
        if id(nodo) in self.cambi:
            return self.cambi[id(nodo)].nodo
        copia = copy.copy(nodo)
        for campo, valore in ast.iter_fields(nodo):
            if isinstance(valore, ast.AST):
                setattr(copia, campo, self.visit(valore))
            elif isinstance(valore, list):
                setattr(copia, campo, [self.visit(v) if isinstance(v, ast.AST) else v for v in valore])
        return copia


# ---------------------------------------------------------------- comporre condizioni
def nome(testo: str) -> E:
    return E(testo, ast.Name(testo, ast.Load()))


def negata(e: E) -> E:
    """`not e`, scritto come lo scriverebbe una persona: `x not in y`, `a != b`, `not a or not b`."""
    n = e.nodo
    if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.Not):
        dentro = _sotto_testo(e, n.operand)
        if dentro is not None:
            return dentro
    if isinstance(n, ast.Compare) and len(n.ops) == 1 and type(n.ops[0]) in _CONTRARI:
        nuovo = ast.Compare(n.left, [_CONTRARI[type(n.ops[0])]()], n.comparators)
        testo = _confronto_girato(e.testo, n)
        if testo and rilegge(testo, nuovo):
            return E(testo, nuovo)
        return E(ast.unparse(nuovo), nuovo)
    if isinstance(n, ast.BoolOp):
        parti = _parti_logiche(e)
        if parti and sum(_gia_negata(p) for p in parti) * 2 >= len(parti):
            return unite(ast.And if isinstance(n.op, ast.Or) else ast.Or, [negata(p) for p in parti])
    return E("not " + con_forza(e, _NOT), ast.UnaryOp(ast.Not(), n))


def _gia_negata(e: E) -> bool:
    n = e.nodo
    return (isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.Not)
            or isinstance(n, ast.Compare) and len(n.ops) == 1 and type(n.ops[0]) in _CONTRARI)


def _sotto_testo(e: E, dentro: ast.expr) -> E | None:
    """`not (a or b)` -> `a or b`: cio' che resta tolto il `not`."""
    testo = e.testo.removeprefix("not").strip()
    if rilegge(testo, dentro):
        if testo.startswith("(") and testo.endswith(")") and rilegge(testo[1:-1].strip(), dentro):
            testo = testo[1:-1].strip()
        return E(testo, dentro)
    return None


def _confronto_girato(testo: str, n: ast.Compare) -> str | None:
    """`a == b` -> `a != b`: si cambia il segno fuori da parentesi e virgolette."""
    segno, nuovo = _SEGNI[type(n.ops[0])], _SEGNI[_CONTRARI[type(n.ops[0])]]
    parola = segno if segno in ("==", "!=") else f" {segno} "
    i = testo.find(parola)
    while i != -1:
        prova = testo[:i] + (nuovo if parola == segno else f" {nuovo} ") + testo[i + len(parola):]
        if rilegge(prova, ast.Compare(n.left, [_CONTRARI[type(n.ops[0])]()], n.comparators)):
            return prova
        i = testo.find(parola, i + 1)
    return None


def _parti_logiche(e: E) -> list[E] | None:
    """`a or b or c` -> le tre parti, ognuna con il suo testo."""
    n = e.nodo
    try:
        letto = ast.parse(e.testo, mode="eval").body
    except SyntaxError:
        return None
    if not isinstance(letto, ast.BoolOp) or not isinstance(n, ast.BoolOp) or len(letto.values) != len(n.values):
        return None
    grezzo = e.testo.encode()
    out = []
    for v, vero in zip(letto.values, n.values, strict=True):
        testo = grezzo[v.col_offset:v.end_col_offset].decode()
        if not rilegge(testo, vero):
            return None
        out.append(E(testo, vero))
    return out


def unite(op: type, parti: list[E]) -> E:
    """`a and b and c` (o con or), appiattendo le parti che sono gia' della stessa specie."""
    if len(parti) == 1:
        return parti[0]
    piatte: list[E] = []
    for p in parti:
        dentro = _parti_logiche(p) if isinstance(p.nodo, ast.BoolOp) and isinstance(p.nodo.op, op) else None
        piatte += dentro or [p]
    minima = (_AND if op is ast.And else _OR) + 1
    parola = " and " if op is ast.And else " or "
    return E(parola.join(con_forza(p, minima) for p in piatte), ast.BoolOp(op(), [p.nodo for p in piatte]))


# ---------------------------------------------------------------- che cosa fa un'espressione
def semplice(nodo: ast.AST) -> bool:
    """Leggerla prima o dopo non cambia niente: nomi, valori fissi, attributi e indici di nomi."""
    return all(isinstance(n, (ast.Name, ast.Constant, ast.Attribute, ast.Subscript, ast.UnaryOp, ast.unaryop,
                              ast.expr_context, ast.Slice)) for n in ast.walk(nodo))


def senza_effetti(nodo: ast.AST) -> bool:
    """Non chiama niente che possa cambiare qualcosa: solo conti, confronti e funzioni note che leggono e basta."""
    for n in ast.walk(nodo):
        if isinstance(n, (ast.Await, ast.Yield, ast.YieldFrom, ast.NamedExpr)):
            return False
        if isinstance(n, ast.Call):
            f = n.func
            if isinstance(f, ast.Name) and f.id not in PURE:
                return False
            if isinstance(f, ast.Attribute) and f.attr not in METODI_PURI:
                return False
            if not isinstance(f, (ast.Name, ast.Attribute)):
                return False
    return True


def logici(nodo: ast.AST) -> int:
    return sum(len(n.values) - 1 for n in ast.walk(nodo) if isinstance(n, ast.BoolOp))


def leggibile(*nodi: ast.AST) -> bool:
    """Si legge ancora bene dentro una comprensione: niente condizionali o comprensioni annidate, pochi and/or."""
    tutti = [n for nodo in nodi for n in ast.walk(nodo)]
    return (sum(isinstance(n, ast.IfExp) for n in tutti) <= 1
            and not any(isinstance(n, (*COMPRENSIONI, ast.Lambda)) for n in tutti)
            and all(logici(nodo) <= MAX_LOGICI for nodo in nodi))


def spostabile(nodo: ast.AST) -> bool:
    """Si puo' scrivere dentro una comprensione o un generatore senza cambiare senso."""
    for n in ast.walk(nodo):
        if isinstance(n, (ast.Await, ast.Yield, ast.YieldFrom, ast.NamedExpr)):
            return False
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and (
                n.func.id in ("super", "locals", "vars", "eval", "exec") or n.func.id == "next" and len(n.args) < 2):
            return False
    return True


def letta_una_volta_subito(espr: ast.expr | ast.keyword, bersaglio: ast.Name) -> bool:
    """`bersaglio` si legge sempre e prima di ogni altra cosa che conti: mettere li' il valore non cambia l'ordine."""
    if espr is bersaglio:
        return True
    for figlio in _in_ordine(espr):
        if any(n is bersaglio for n in ast.walk(figlio)):
            return letta_una_volta_subito(figlio, bersaglio)
        if not semplice(figlio):
            return False
    return False


def _in_ordine(n: ast.AST) -> Sequence[ast.expr | ast.keyword]:
    """I figli valutati sempre, nell'ordine in cui Python li valuta."""
    if isinstance(n, ast.BoolOp):
        return n.values[:1]
    if isinstance(n, ast.IfExp):
        return [n.test]
    if isinstance(n, ast.Compare):
        return [n.left, n.comparators[0]]
    if isinstance(n, ast.Dict):
        return [x for k, v in zip(n.keys, n.values, strict=True) for x in (k, v) if x is not None]
    if isinstance(n, COMPRENSIONI):
        return [n.generators[0].iter]
    if isinstance(n, (ast.Lambda, ast.JoinedStr)):
        return []
    return [f for f in ast.iter_child_nodes(n) if isinstance(f, (ast.expr, ast.keyword))]


def primo_letto(espr: ast.expr) -> ast.expr:
    """L'operando che una condizione legge per primo: `m` in `not m`, `m and ...`, `m not in visti`."""
    while True:
        if isinstance(espr, ast.BoolOp):
            espr = espr.values[0]
        elif isinstance(espr, ast.UnaryOp) and isinstance(espr.op, ast.Not):
            espr = espr.operand
        elif isinstance(espr, ast.Compare):
            espr = espr.left
        else:
            return espr
