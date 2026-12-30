"""Le parti di base dell'analisi `flow`: i valori con la loro origine, i riassunti delle funzioni, la lettura
delle espressioni regolari e dei testi scritti nel codice. Le usano anche `flow_controlli`, `flow_js` e le prove.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from typing import TypeVar

from tcv.tools.flow_deboli import (
    NON_ASSOLUTO,
    SENZA_PUNTI,
    comuni,
    debole,
    sito_in_espressione,
    unite,
)

MAX_TRACE = 12
KINDS = ("shell", "code", "template", "deserialization", "sql", "path", "url", "redirect", "html", "regex")


ALL = frozenset(KINDS)
ALTRI = "*"     # fra le chiavi di un dizionario: cio' che c'e' sotto tutte le altre
SQL_TEXT = re.compile(r"\b(?:select\s.+\sfrom|insert\s+into|update\s.+\sset|delete\s+from|drop\s+table|create\s+table"
                      r"|alter\s+table|where\s.+=|pragma)\b", re.IGNORECASE | re.DOTALL)


# Symbols that, next to letters and digits, still leave a text harmless ("path" is in _safe_with).
EXTRA_CHARS = {"shell": set("@+=:,./-_"), "sql": set("_."), "code": set("_"), "url": set("_-"), "deserialization": set(),
               "redirect": set("_-"), "html": set("@+=:,./-_ !?#%()[]{}*$~^|"),
               "template": set("@+=:,./-_ !?()*'\"&;~"), "regex": set("@=:,./-_ !#%&\"'<>;~`")}


ONE_CHAR = re.compile(r"(?:\[\^?(?:\\.|[^\]\\])+\]|\\[WD])\+?")


@dataclass(frozen=True)
class Source:
    who: str
    what: str
    path: str
    line: int


@dataclass(frozen=True)
class Param:
    name: str


Step = tuple[str, int, str]


Origin = Source | Param


@dataclass(frozen=True)
class Parte:
    """Il valore e' un pezzo di un indirizzo (`urlsplit(url).hostname`): un controllo su di lui parla dell'indirizzo.
    `di`: le variabili da cui viene, con le origini che avevano allora (se cambiano, il legame non vale piu')."""
    che: str   # indirizzo, host, schema, percorso, ip
    di: tuple[tuple[str, frozenset], ...]


@dataclass
class Value:
    """Origins of a value: origin -> (operations it is safe for, steps so far)."""
    labels: dict[Origin, tuple[frozenset, tuple[Step, ...]]] = field(default_factory=dict)
    cls: str | None = None      # project class the value is an instance of
    sql: bool = False           # a piece of it is written like SQL
    items: tuple[Value, ...] | None = None  # elements of a tuple, one by one
    keys: Value | None = None   # keys of a dict (iterating it gives these, not the values)
    fields: dict[str, Value] | None = None  # values of a dict under text keys written in the code
    html: bool = False          # a piece of it is written like HTML
    parte: Parte | None = None  # a piece of an address: which one, and of which variables

    def cleaned(self, kinds: Iterable[str]) -> Value:
        kinds = frozenset(kinds)
        return self.map(lambda o, c, t: (o, unite(c, kinds), t))

    def map(self, change) -> Value:
        """Apply `change(origin, clean, trace)` to every origin; None drops it."""
        labels = {r[0]: (r[1], r[2]) for o, (c, t) in self.labels.items() if (r := change(o, c, t))}
        return Value(labels, self.cls, self.sql, tuple(v.map(change) for v in self.items) if self.items else None,
                     self.keys.map(change) if self.keys else None,
                     {k: v.map(change) for k, v in self.fields.items()} if self.fields is not None else None,
                     self.html, self.parte)

    def prove(self, cambia: Callable[[frozenset], frozenset]) -> Value:
        """Le prove di ogni dato, cambiate."""
        return self.map(lambda o, c, t: (o, cambia(c), t))

    def dice_qualcosa(self) -> bool:
        return bool(self.labels or self.cls or self.sql or self.html or self.items or self.keys or self.parte
                    or self.fields is not None)

    def plain(self) -> Value:
        """The value once it is mixed into something else."""
        extra = self.keys.labels if self.keys else {}
        return Value({**extra, **self.labels}, None, self.sql, html=self.html)

    def iterated(self) -> Value:
        return self.keys or (join(self.items) if self.items else replace(self, cls=None))


def join(values: Iterable[Value]) -> Value:
    values = [v for v in values if v.dice_qualcosa()]
    if not values:
        return Value()
    if len(values) == 1:   # il caso di quasi sempre: una copia
        v = values[0]
        return Value(dict(v.labels), v.cls, v.sql, v.items or None, v.keys, None if v.fields is None else dict(v.fields),
                     v.html, v.parte)
    out = Value(_join_labels(values), next((v.cls for v in values if v.cls), None), any(v.sql for v in values),
                html=any(v.html for v in values))
    known = [v for v in values if v.labels or v.items or v.keys or v.fields is not None]
    out.items, out.keys = _join_shapes(known)
    out.fields = _join_fields(known)
    parti = [v.parte for v in values if v.labels or v.parte]
    out.parte = parti[0] if parti and all(p == parti[0] for p in parti) else None
    return out


def _join_labels(values: list[Value]) -> dict[Origin, tuple[frozenset, tuple[Step, ...]]]:
    out: dict[Origin, tuple[frozenset, tuple[Step, ...]]] = {}
    for v in values:
        for origin, (clean, trace) in v.labels.items():
            old = out.get(origin)
            out[origin] = (clean, trace) if old is None else (comuni(clean, old[0]), old[1])
    return out


def _join_fields(known: list[Value]) -> dict[str, Value] | None:
    """Values under the keys of dicts written in the code; a key missing on one side: what that side may hold."""
    if all(v.fields is None for v in known):
        return None
    names = {k for v in known for k in (v.fields or {})}
    return {k: _join_dentro([_field(v, k) for v in known]) for k in names}


def _piano(v: Value, piani: int = 4) -> Value:
    """Il valore con al massimo `piani` dizionari uno dentro l'altro: `lhs = {"op": op, "lhs": lhs}` in un ciclo ne
    aggiunge uno a ogni giro, e il tempo raddoppiava ogni volta. Piu' in fondo restano le origini, non le chiavi."""
    if v.fields is None:
        return v
    if piani <= 1:
        return replace(v, fields=None)
    dentro = {k: _piano(x, piani - 1) for k, x in v.fields.items()}
    return v if all(dentro[k] is x for k, x in v.fields.items()) else replace(v, fields=dentro)


def _join_dentro(values: list[Value]) -> Value:
    """`join` di pezzi dentro altri valori: se sono tutti lo stesso oggetto non c'e' niente da unire (ne' da copiare, e i
    dizionari dentro altri dizionari a ogni passaggio si ricopiavano per intero)."""
    primo = values[0]
    return primo if all(v is primo for v in values) else join(values)


def _join_shapes(known: list[Value]) -> tuple[tuple[Value, ...] | None, Value | None]:
    """Element-by-element tuples and dict keys survive a join only if every value has them."""
    if not known:
        return None, None
    items = None
    if all(v.items and len(v.items) == len(known[0].items or ()) for v in known):
        items = tuple(_join_dentro(list(x)) for x in zip(*(v.items or () for v in known), strict=True))
    keys = _join_dentro([v.keys for v in known if v.keys]) if all(v.keys for v in known) else None
    return items, keys


@dataclass
class Summary:
    returns: Value = field(default_factory=Value)
    # (parameter, kind, path, line) -> steps from the parameter to the operation, weak checks met on the way
    sinks: dict[tuple[str, str, str, int], tuple[tuple[Step, ...], frozenset]] = field(default_factory=dict)
    # (parameter, class, attribute) -> operations it is safe for
    stores: dict[tuple[str, str, str], frozenset] = field(default_factory=dict)

    # parameter -> what is proven about it when the function answers yes / no, and when it returns without raising
    vero: dict[str, frozenset] | None = None
    falso: dict[str, frozenset] | None = None
    passa: dict[str, frozenset] | None = None

    def key(self):
        return _shape(self.returns), set(self.sinks), dict(self.stores), self.vero, self.falso, self.passa


@dataclass
class Function:
    qual: str
    module: Module
    node: ast.FunctionDef | ast.AsyncFunctionDef
    cls: str | None
    outer: str | None
    summary: Summary = field(default_factory=Summary)
    valori: dict[str, list[ast.expr | None]] | None = None  # name -> what the function assigns to it (letto se serve)
    riga_di_comando: set[str] | None = None   # vedi _riga_di_comando (letta una volta sola)

    @property
    def params(self) -> list[str]:
        a = self.node.args
        return [x.arg for x in (*a.posonlyargs, *a.args, *a.kwonlyargs)]


@dataclass
class Module:
    path: str
    name: str
    tree: ast.Module
    package: bool
    imports: dict[str, str] = field(default_factory=dict)
    texts: dict[str, str] = field(default_factory=dict)  # constant strings of the module
    valori: dict[str, list[ast.expr | None]] = field(default_factory=dict)  # top level: everything a name is assigned
    chiamate: list[ast.Call] = field(default_factory=list)  # le chiamate con almeno un valore, in tutto il file


@dataclass
class Class:
    qual: str
    module: Module
    bases: list[ast.expr]
    node: ast.ClassDef | None = None
    valori: dict[str, list[ast.expr | None]] | None = None   # nome -> cio' che gli si assegna nel corpo (letto se serve)


def _shape(v: Value):
    return ({o: c for o, (c, _) in v.labels.items()}, v.cls, v.sql, v.html,
            [_shape(x) for x in v.items] if v.items else None, _shape(v.keys) if v.keys else None,
            sorted((k, _shape(x)) for k, x in v.fields.items()) if v.fields else None)


def _key(e: ast.expr | None) -> str | None:
    return e.value if isinstance(e, ast.Constant) and isinstance(e.value, str) and "[" not in e.value else None


def _field(v: Value, key: str) -> Value:
    """`d["key"]`: the value stored under that key if known; for a parameter, a label of its own (`p[key]`), so
    that the caller can pass the value of that key only."""
    if v.fields is not None and (key in v.fields or key and ALTRI in v.fields):
        return v.fields[key if key in v.fields else ALTRI]
    if not key:   # l'oggetto prima che gli si cambiasse un campo: qui non gliene e' stato cambiato nessuno
        return replace(v, fields=None)
    if any(isinstance(o, Param) for o in v.labels):
        # with some keys assigned here (p["a"] = ...), the other keys come from the parameter itself only
        labels: dict[Origin, tuple[frozenset, tuple[Step, ...]]] = {}
        for o, x in v.labels.items():
            if not isinstance(o, Param):
                labels[o] = x
            elif v.fields is None or "[" not in o.name:
                labels[Param(f"{o.name}[{key}]")] = x
        return Value(labels, sql=v.sql)
    return Value(v.labels, sql=v.sql)


def _bound(bound: dict[str, Value], name: str) -> Value | None:
    """The value passed for a parameter, or for one key of it (`stato[log]`, see _field)."""
    base, _, rest = name.partition("[")
    v = bound.get(base)
    if v is None or not rest:
        return v
    for key in re.findall(r"([^\[\]]*)\]", rest):
        if v.fields is None or not (key in v.fields or ALTRI in v.fields):
            break
        v = v.fields[key if key in v.fields else ALTRI]
    return v


_FOGLIE = {ast.Constant, ast.Name, ast.Load, ast.Store, ast.Del, ast.Pass, ast.alias}   # sotto non hanno niente da leggere


def nodi(radice: ast.AST) -> list[ast.AST]:
    """Il nodo e tutti quelli sotto, nell'ordine di ast.walk: gli alberi interi si percorrono spesso, e cosi' costa la
    meta'."""
    out = [radice]
    letti = 0
    while letti < len(out):   # la lista cresce mentre la si legge
        n = out[letti]
        letti += 1
        if type(n) in _FOGLIE:
            continue
        for campo in n._fields:
            x = getattr(n, campo, None)
            if isinstance(x, list):
                out.extend([y for y in x if isinstance(y, ast.AST)])
            elif isinstance(x, ast.AST):
                out.append(x)
    return out


def _riga_di_comando(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    """I parametri che stanno al posto di sys.argv: `def main(argv=None)` con `argv = sys.argv[1:] if argv is None else
    argv`, `argv or sys.argv[1:]`, `parser.parse_args(argv)`. Chi li riempie da' una riga di comando al programma: aprire
    il file che chiede e' cio' che il programma fa, come quando la scrive l'utente."""
    args = fn.args
    vuoti = {a.arg for a, d in zip(reversed([*args.posonlyargs, *args.args]), reversed(args.defaults), strict=False)
             if isinstance(d, ast.Constant) and d.value is None}

    def parla(dove: Iterable[ast.AST], cosa: str) -> bool:
        return any(_dotted(x) == cosa for n in dove for x in nodi(n) if isinstance(x, (ast.Name, ast.Attribute)))

    out: set[str] = set()
    dove: list
    for n in nodi(fn) if vuoti else ():
        if isinstance(n, ast.IfExp):
            nome, dove = n.test, [n.body, n.orelse]
        elif isinstance(n, ast.BoolOp) and isinstance(n.op, ast.Or):
            nome, dove = n.values[0], n.values[1:]
        elif isinstance(n, ast.If):
            nome, dove = n.test, [x for x in n.body if isinstance(x, ast.Assign)]
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.args \
                and n.func.attr in ("parse_args", "parse_known_args", "parse_intermixed_args"):
            out |= {v for v in vuoti if isinstance(n.args[0], ast.Name) and n.args[0].id == v}
            continue
        else:
            continue
        if parla(dove, "sys.argv"):
            out |= {v for v in vuoti if parla([nome], v)}
    return out


def _dotted(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else None
    if isinstance(node, ast.Call):  # requests.Session().get
        return _dotted(node.func)
    return None


Env = dict[str, Value]


V = TypeVar("V")


def merge_envs(envs: list[dict[str, V] | None], joiner: Callable[[list[V]], V]) -> dict[str, V] | None:
    """The variables after branches that meet again (None: a branch that does not arrive)."""
    alive = [e for e in envs if e is not None]
    if not alive:
        return None
    if len(alive) == 1:
        return dict(alive[0])
    out: dict[str, V] = {}
    for n in {n for e in alive for n in e}:
        values = [e[n] for e in alive if n in e]
        # the same value on every branch (the usual case) is kept as it is: joining it would give an equal copy
        out[n] = values[0] if all(v is values[0] for v in values) else joiner(values)
    return out


def _merge_env(envs: list[Env | None]) -> Env | None:
    out = merge_envs(envs, join)
    if out is not None:  # `link.url` controllato su una strada sola: sulle altre vale ancora il valore di prima
        vive = [e for e in envs if e is not None]
        for n in [] if len(vive) == 1 else [n for n in out if not n.isidentifier() and any(n not in e for e in vive)]:
            del out[n]
    return out


def _decorated(node, name: str) -> bool:
    return any(_dotted(d) == name for d in node.decorator_list)


def _letters(e: ast.Tuple | ast.List | ast.Set) -> str | None:
    """`c in ("-", "_")`: the characters, if every element is one character."""
    items = [x.value if isinstance(x, ast.Constant) else None for x in e.elts]
    letters = [x for x in items if isinstance(x, str) and len(x) == 1]
    return "".join(letters) if len(letters) == len(items) else None


def _risolve(e: ast.Call) -> bool:
    """realpath(p), abspath(p), normpath(p), p.resolve(), str(p.resolve())."""
    while isinstance(e.func, ast.Name) and e.func.id == "str" and e.args and isinstance(e.args[0], ast.Call):
        e = e.args[0]
    return (_dotted(e.func) or "").split(".")[-1] in ("realpath", "abspath", "normpath", "resolve")


def _is_constant(e: ast.expr) -> bool:
    """A literal, a tuple of literals or an UPPER_CASE name."""
    return isinstance(e, ast.Constant) or _constant_list(e) or (_dotted(e) or "x").split(".")[-1].isupper()


def _cut(trace: tuple[Step, ...]) -> tuple[Step, ...]:
    return trace if len(trace) <= MAX_TRACE else (*trace[:MAX_TRACE // 2], *trace[-MAX_TRACE // 2:])


def anchored_chars(pattern: str) -> str | None:
    """Characters a regular expression lets through when it covers the whole text (`^[a-z0-9_-]+$`): None if it is
    not anchored at both ends or accepts any character (., \\S, [^...])."""
    for first, last in (("^", "$"), ("\\A", "\\Z"), ("\\A", "\\z")):
        if pattern.startswith(first) and pattern.endswith(last) and not pattern.endswith("\\" + last):
            body = pattern[len(first):-len(last)]
            break
    else:
        return None
    chars: set[str] = set()
    depth = i = 0
    while i < len(body):
        got, i, depth = _regex_atom(body, i, depth)
        if got is None:
            return None
        chars |= got
    return "".join(sorted(chars))


def _regex_atom(body: str, i: int, depth: int) -> tuple[set[str] | None, int, int]:
    """One piece of a regular expression: the characters it accepts (None: any or almost any), where the next
    piece starts, how many groups are open."""
    c = body[i]
    if c == "[":
        end = _class_end(body, i)
        return (None if body.startswith("[^", i) else _chars_of(body[i:end + 1])), end + 1, depth
    if c == "\\" and i + 1 < len(body):
        return (None if body[i + 1] in "SWDpPbB" else _chars_of(body[i:i + 2])), i + 2, depth
    if c == "{":
        end = body.find("}", i)
        return set(), (end + 1 if end > 0 else len(body)), depth
    if c in "()":
        return set(), i + (3 if body.startswith("(?:", i) else 1), depth + (1 if c == "(" else -1)
    if c == "|":
        return (None if depth == 0 else set()), i + 1, depth  # ^a|b$ anchors only one side of each alternative
    if c in "?*+":
        return set(), i + 1, depth
    return (None if c == "." else {c}), i + 1, depth


def _class_end(body: str, i: int) -> int:
    """Where the character class opened at `i` closes (`[]a]` and `[a\\]]` included)."""
    end = i + 1
    while end < len(body) and (body[end] != "]" or end == i + 1):
        end += 2 if body[end] == "\\" else 1
    return end


def _unquoted(node: ast.expr | None) -> ast.expr | None:
    """An annotation written as text ("Model") read as code."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        try:
            return ast.parse(node.value, mode="eval").body
        except (SyntaxError, ValueError):
            return None
    return node


def _chars_of(atom: str) -> set[str] | None:
    try:
        rx = re.compile(atom)
    except re.error:
        return None
    return {c for c in map(chr, range(32, 127)) if rx.fullmatch(c)}


def _is_none_type(e: ast.expr) -> bool:
    return (isinstance(e, ast.Constant) and e.value is None) or _dotted(e) in ("None", "NoneType")


def _call_name(e: ast.Call) -> str:
    return (_dotted(e.func) or "").split(".")[-1]


def _testo_html(e: ast.expr) -> bool:
    """Un testo costruito li' con un pezzo di HTML: f"<h1>{x}</h1>", "<b>" + x, "<p>%s</p>" % x, "<p>{}".format(x)."""
    if isinstance(e, ast.Tuple) and e.elts:  # return pagina, 200
        return _testo_html(e.elts[0])
    if isinstance(e, ast.Call) and isinstance(e.func, ast.Attribute) and e.func.attr == "format":
        e = e.func.value
    if not isinstance(e, (ast.JoinedStr, ast.BinOp, ast.Constant)):
        return False
    return any(isinstance(c, ast.Constant) and isinstance(c.value, str) and re.search(r"<[a-zA-Z/!]", c.value)
               for c in ast.walk(e))


def solo_calcoli(simboli: str) -> frozenset:
    """Cifre, parentesi e operatori, senza lettere: eseguito come codice e' solo un calcolo."""
    calcolo = any(c.isdigit() for c in simboli) and all(c.isdigit() or c in "+-*/%(). ,<>=" for c in simboli)
    return frozenset({"code"}) if calcolo else frozenset()


def _safe_with(chars: str) -> frozenset:
    """Operations that are safe for a text made of letters, digits and these characters."""
    extra = {c for c in chars if not c.isalnum()}
    return frozenset(k for k, allowed in EXTRA_CHARS.items() if extra <= allowed) | solo_calcoli(chars) | (
        frozenset() if extra & set("/\\:") else frozenset({"path"}))


def _left_by_sub(pattern: ast.expr, new: ast.expr) -> str | None:
    """Symbols that survive `re.sub("[^a-z]", "_", text)`; None if the pattern is not a set of characters."""
    if not (isinstance(pattern, ast.Constant) and isinstance(new, ast.Constant)
            and isinstance(pattern.value, str) and isinstance(new.value, str) and "\\" not in new.value
            and ONE_CHAR.fullmatch(pattern.value)):
        return None
    try:
        rx = re.compile(pattern.value)
    except re.error:
        return None
    return new.value + "".join(c for c in map(chr, range(128)) if not rx.search(c))


def _constant_list(e: ast.expr) -> bool:
    return isinstance(e, (ast.Tuple, ast.List, ast.Set)) and all(isinstance(x, ast.Constant) for x in e.elts)


def _is_none(e: ast.expr) -> bool:
    return isinstance(e, ast.Constant) and e.value in (None, "", 0)


def _leading_text(e: ast.expr) -> str:
    """Constant text at the start of a composed string."""
    if isinstance(e, ast.Constant) and isinstance(e.value, str):
        return e.value
    if isinstance(e, ast.BinOp) and isinstance(e.op, ast.Add):
        return _leading_text(e.left)
    if isinstance(e, ast.JoinedStr):
        return "".join(str(x.value) if isinstance(x, ast.Constant) else " x " for x in e.values)
    return ""


# ------------------------------------------------------------------ cosa prova un'espressione regolare
def _ancore(modello: str) -> tuple[str, bool, bool]:
    """(il corpo, comincia dall'inizio del testo, arriva alla fine)."""
    inizio = next((a for a in ("^", "\\A") if modello.startswith(a)), "")
    fine = next((z for z in ("\\Z", "\\z", "$") if modello.endswith(z) and not modello.endswith("\\" + z)), "")
    return modello[len(inizio):len(modello) - len(fine)], bool(inizio), bool(fine)


def _alternative_fuori(corpo: str) -> bool:
    """Un `|` fuori dai gruppi: `^a|b$` ancora solo un lato di ogni alternativa."""
    profondita = i = 0
    while i < len(corpo):
        c = corpo[i]
        if c == "\\":
            i += 2
            continue
        if c == "[":
            i = _class_end(corpo, i) + 1
            continue
        profondita += (c == "(") - (c == ")")
        if c == "|" and profondita == 0:
            return True
        i += 1
    return False


def _gruppo(corpo: str) -> int:
    """Dove si chiude il gruppo aperto dal primo carattere."""
    aperti = i = 0
    while i < len(corpo):
        if corpo[i] == "[":
            i = _class_end(corpo, i)
        elif corpo[i] == "\\":
            i += 1
        aperti += (corpo[i] == "(") - (corpo[i] == ")")
        if not aperti:
            return i
        i += 1
    return len(corpo)


def _alternative(corpo: str) -> list[str]:
    """I pezzi divisi dai `|` fuori dai gruppi e dalle classi."""
    out, i, da = [], 0, 0
    while i < len(corpo):
        if corpo[i] == "(":
            i += _gruppo(corpo[i:])
        elif corpo[i] == "[":
            i = _class_end(corpo, i)
        elif corpo[i] == "\\":
            i += 1
        elif corpo[i] == "|":
            out.append(corpo[da:i])
            da = i + 1
        i += 1
    return [*out, corpo[da:]]


def _primi(corpo: str) -> set[str] | None:
    """I caratteri con cui puo' cominciare un testo riconosciuto; None se non si sa (`.`, `[^...]`, testo vuoto)."""
    out: set[str] = set()
    for pezzo in _alternative(corpo):
        if not pezzo or pezzo.startswith(("(?=", "(?!", "(?<", "\\b", "\\B")):
            return None
        if pezzo[0] == "(":
            fine = _gruppo(pezzo)
            primi = _primi(re.sub(r"^\((?:\?(?:P?<\w+>|:))?", "", pezzo[:fine]))
            fine += 1
        else:
            primi, fine, _ = _regex_atom(pezzo, 0, 1)
        if not primi:
            return None
        out |= primi
        if pezzo.startswith(("?", "*", "{0"), fine):    # puo' mancare: allora comincia da cio' che viene dopo
            resto = _primi(re.sub(r"^(?:[?*]|\{[^}]*\})\??", "", pezzo[fine:]))
            if resto is None:
                return None
            out |= resto
    return out


def caratteri_ammessi(corpo: str) -> str:
    """I caratteri stampabili che un'espressione lascia passare, compresi `.` e `[^...]` (che ne lasciano tanti)."""
    ammessi: set[str] = set()
    i = 0
    corpo = re.sub(r"\(\?[:=!<][=!]?|\(\?P?<\w+>", "(", corpo)
    while i < len(corpo):
        c = corpo[i]
        if c == "[":
            fine = _class_end(corpo, i) + 1
            ammessi |= _chars_of(corpo[i:fine]) or set()
        elif c == "\\" and i + 1 < len(corpo):
            fine = i + 2
            ammessi |= (_chars_of(corpo[i:fine]) or set()) if corpo[i + 1] not in "bB" else set()
        elif c == "{":
            fine = corpo.find("}", i) + 1 or len(corpo)
        else:
            fine = i + 1
            ammessi |= set() if c in "()|?*+^$" else (_chars_of(".") or set()) if c == "." else {c}
        i = fine
    return "".join(sorted(ammessi))


_RADICE_SOLA = re.compile(r"^\\?/(?:\(\?!\[?(?:\\?/)|\[\^[^\]]*/|\[(?!\^)[^\]/]*\]|[\w])")   # ^/(?!/), ^/[^/], ^/[a-z], ^/ordini


def _un_segno_vietato(modello: str, file: str, riga: int,
                      sicuri: Callable[[str], frozenset]) -> tuple[frozenset, frozenset]:
    """`re.search(r"[;&|]", x)`: se non lo trova restano tutti gli altri segni."""
    try:
        rx = re.compile(modello)
    except re.error:
        return frozenset(), frozenset()
    resto = "".join(c for c in map(chr, range(32, 127)) if not rx.search(c))
    return frozenset(), sicuri(resto) | {debole("elenco-vietati", file, riga)}


def _estremi(modello: str, copre: str) -> tuple[str, bool, bool]:
    """L'espressione senza ^ e $, e se il testo e' guardato dall'inizio e fino in fondo."""
    corpo, inizio, fine = _ancore(modello)
    if copre != "tutto" and (inizio or fine) and _alternative_fuori(corpo):
        inizio = fine = False
    return corpo, inizio or copre in ("tutto", "inizio"), fine or copre == "tutto"


def espressione(modello: str, copre: str, piu_righe: bool, file: str, riga: int,
                sicuri: Callable[[str], frozenset]) -> tuple[frozenset, frozenset]:
    """Cosa si sa del testo quando l'espressione regolare lo trova e quando non lo trova. `copre`: "tutto"
    (fullmatch), "inizio" (match) o "pezzo" (search, test). `sicuri(simboli)`: le operazioni per cui un testo di
    lettere, cifre e quei simboli e' innocuo."""
    if copre == "pezzo" and ONE_CHAR.fullmatch(modello):
        return _un_segno_vietato(modello, file, riga, sicuri)
    corpo, inizio, fine = _estremi(modello, copre)
    falso = frozenset() if inizio or fine else frozenset({debole("elenco-vietati", file, riga)})
    vero: frozenset = frozenset()
    if inizio and piu_righe and copre == "pezzo":
        return frozenset({debole("piu-righe", file, riga)}), falso
    if inizio:
        vero |= sito_in_espressione("^" + corpo + ("$" if fine else ""), file, riga) or frozenset()
        if _RADICE_SOLA.match(re.sub(r"^(?:\((?:\?:)?)+(?!\?)", "", corpo)):
            vero |= {"redirect", "url"}
    if not (inizio and fine):
        return vero | {debole("non-ancorata", file, riga)}, falso
    if piu_righe and copre != "tutto":
        return vero | {debole("piu-righe", file, riga)}, falso
    ammessi = caratteri_ammessi(corpo)
    vero |= sicuri(ammessi)
    if "." not in ammessi:
        vero |= {SENZA_PUNTI}
    primi = _primi(corpo)
    if primi and not primi & {"/", "\\"} and ":" not in ammessi:   # ne' /etc ne' C:
        vero |= {NON_ASSOLUTO}
    return vero | {debole("lascia-passare", file, riga)}, falso


# ------------------------------------------------------------------ dove finisce un pezzo dentro un testo
TAG = re.compile(r"<[a-zA-Z/!]")
_BLOCCHI = re.compile(r"<!--.*?-->|<(script|style|textarea|title|template|iframe)\b.*?</\1\s*>", re.IGNORECASE | re.DOTALL)


def contesto_html(prima: str) -> tuple[str, str, str]:
    """Dove finisce un pezzo messo dopo `prima`: ("testo", "", ""), ("attributo", nome, valore fin li') solo se tra
    virgolette, ("altro", "", "") dentro <script>, un commento, un tag o un attributo senza virgolette."""
    resto = _BLOCCHI.sub("", prima)
    if re.search(r"<(?:script|style|textarea|title|template|iframe)\b|<!--", resto, re.IGNORECASE):
        return "altro", "", ""
    i = resto.rfind("<")
    while i >= 0 and not re.match(r"</?[A-Za-z!]", resto[i:]) and i + 1 < len(resto):
        i = resto.rfind("<", 0, i)
    if i < 0:
        return "testo", "", ""
    tag, nome, aperta, inizio = resto[i:], "", "", 0
    for j, c in enumerate(tag):
        if aperta:
            aperta = "" if c == aperta else aperta
        elif c in "\"'":
            m = re.search(r"([\w:@.-]+)\s*=\s*$", tag[:j])
            if not m:
                return "altro", "", ""
            aperta, nome, inizio = c, m.group(1), j + 1
        elif c == ">":
            return ("testo", "", "") if "<" not in tag[j + 1:] else ("altro", "", "")
    return ("attributo", nome, tag[inizio:]) if aperta else ("altro", "", "")


def fra_virgolette(prima: str) -> str:
    """La virgoletta ancora aperta alla fine di `prima` (un pezzo di SQL o di comando), o un testo vuoto."""
    aperta = ""
    salta = False
    for c in prima:
        if salta:
            salta = False
        elif c == "\\" and aperta != "'":
            salta = True
        elif aperta:
            aperta = "" if c == aperta else aperta
        elif c in "\"'":
            aperta = c
    return aperta
