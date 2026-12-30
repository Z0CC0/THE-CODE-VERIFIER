"""Le parti di base dell'analisi `flow-js`: i valori con la loro origine, i riassunti delle funzioni, la lettura
dei nodi scritti da flow-js.mjs. Le usano `flow_js`, `flow_js_controlli` e `flow_js_operazioni`.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

from tcv.lingua import M_
from tcv.tools.flow_base import ONE_CHAR, Source, solo_calcoli
from tcv.tools.flow_deboli import comuni, unite

MAX_PARAMS = 10
KINDS = ("shell", "code", "module", "template", "deserialization", "sql", "nosql", "path", "url", "redirect", "html",
         "external", "prototype", "regex")
ALL = frozenset(KINDS)
HTML_TEXT = re.compile(r"<\s*/?\s*[a-zA-Z!][\w:-]*")
GLOBAL_OBJECTS = ("window", "globalThis", "self", "global", "top", "parent")
HTML_HELPER = re.compile(r"^(?:escape(?:html|xml|attr|attribute|entities)?|sanitize(?:html)?|encodehtml|"
                         r"htmlescape|esc|encodeentities|escapehtmlentities|purify)$", re.IGNORECASE)
VALIDATOR_CALLS = {"isInteger", "isSafeInteger", "isFinite", "isUUID", "isInt", "isNumeric", "isAlphanumeric",
                   "isAlpha", "isHexadecimal", "isMongoId", "isISO8601", "isDate", "isBoolean", "isPort", "isIP",
                   "isFloat", "isDecimal", "isHexColor", "isMD5", "isSlug"}
EXTRA_CHARS = {"shell": set("@+=:,./-_"), "sql": set("_."), "code": set("_"), "module": set("_-"), "url": set("_-"),
               "redirect": set("_-"), "external": set("_-"), "html": set("@+=:,./-_ ;!?#%()*[]{}|~$^"),
               "template": set("@+=:,./-_ !?()*'\"&;~"), "deserialization": set(), "regex": set("@=:,/-_ !#%&\"'<>;~`"),
               "nosql": set(map(chr, range(128)))}
Step = tuple[str, int, str]
Node = Any


@dataclass
class Value:
    """What is known about a value: origins (origin -> (operations it is safe for, steps so far)), the project
    functions or class it may be, the library name it stands for, known properties and elements."""
    labels: dict = field(default_factory=dict)
    funcs: frozenset = frozenset()
    name: str | None = None
    cls: str | None = None      # instance of a project class
    ctor: str | None = None     # the project class itself
    props: dict | None = None
    items: tuple | None = None
    sql: bool = False
    html: bool = False

    def cleaned(self, kinds: Iterable[str]) -> Value:
        kinds = frozenset(kinds)
        if not kinds:
            return self
        return self.map(lambda o, c, t: (o, unite(c, kinds), t))

    def prove(self, cambia: Callable[[frozenset], frozenset]) -> Value:
        """Le stesse origini con altre prove."""
        return self.map(lambda o, c, t: (o, cambia(c), t)) if self.labels or self.props or self.items else self

    def map(self, change) -> Value:
        labels = {}
        for o, (c, t) in self.labels.items():
            r = change(o, c, t)
            if r:
                labels[r[0]] = (r[1], r[2])
        props = {k: v.map(change) for k, v in self.props.items()} if self.props else self.props
        items = tuple(v.map(change) for v in self.items) if self.items else self.items
        return Value(labels, self.funcs, self.name, self.cls, self.ctor, props, items, self.sql, self.html)

    def plain(self) -> Value:
        """The value once it is mixed into a text or a bigger value."""
        return Value(dict(self.labels), sql=self.sql, html=self.html)

    def iterated(self) -> Value:
        if self.items:
            return join(self.items)
        if self.props and ELEM in self.props:
            return self.props[ELEM]
        return Value(dict(self.labels), funcs=self.funcs, sql=self.sql, html=self.html)

    def sources(self) -> Value:
        """Only the external origins (what may leave the function)."""
        return self.map(lambda o, c, t: (o, c, t) if isinstance(o, Source) else None)


def join(values: Iterable[Value | None]) -> Value:
    vs = [v for v in values if v is not None]
    if not vs:
        return Value()
    if len(vs) == 1:
        return vs[0]
    labels = _join_labels(vs)
    props = _join_props(vs) if any(v.props for v in vs) else None  # le due funzioni solo se servono: join e'
    items = _join_items(vs) if any(v.items for v in vs) else None  # chiamata molto spesso
    name, cls, ctor = _join_names(vs)
    return Value(labels, frozenset().union(*(v.funcs for v in vs)), name, cls, ctor, props, items,
                 any(v.sql for v in vs), any(v.html for v in vs))


def _join_labels(vs: list[Value]) -> dict:
    """Ogni origine una volta: sicura solo per le operazioni per cui lo e' in tutti i valori, con i passi del primo."""
    labels: dict = {}
    for v in vs:
        for o, (c, t) in v.labels.items():
            old = labels.get(o)
            labels[o] = (c, t) if old is None else (comuni(old[0], c), old[1])
    return labels


def _join_props(vs: list[Value]) -> dict:
    """Le proprieta' conosciute di tutti, unite chiave per chiave."""
    props: dict = {}
    for v in vs:
        for k, x in (v.props or {}).items():
            props[k] = join([props[k], x]) if k in props else x
    return props


def _join_names(vs: list[Value]) -> tuple[str | None, str | None, str | None]:
    """Il primo nome, la prima classe e il primo costruttore non vuoti."""
    return (next((v.name for v in vs if v.name), None), next((v.cls for v in vs if v.cls), None),
            next((v.ctor for v in vs if v.ctor), None))


def _join_items(vs: list[Value]) -> tuple | None:
    """Gli elementi uniti posto per posto, se tutti i valori con un contenuto sono liste della stessa lunghezza."""
    shaped = [v for v in vs if v.labels or v.items or v.props]
    if shaped and all(v.items and len(v.items) == len(shaped[0].items or ()) for v in shaped):
        return tuple(join(x) for x in zip(*(v.items or () for v in shaped), strict=True))
    return None


def shape(v: Value, depth: int = 0):
    if depth > 4:
        return None
    return (frozenset((o, c) for o, (c, _) in v.labels.items()), v.funcs, v.name, v.cls, v.ctor,
            tuple(sorted((k, shape(x, depth + 1)) for k, x in v.props.items())) if v.props else None,
            tuple(shape(x, depth + 1) for x in v.items) if v.items else None, v.sql, v.html)


def trim(v: Value, depth: int = 0) -> Value:
    """A value kept in a shared table: bounded depth, so that cycles converge."""
    if depth >= 3:
        return Value(dict(v.labels), v.funcs, v.name, v.cls, v.ctor, None, None, v.sql, v.html)
    props = {k: trim(x, depth + 1) for k, x in list(v.props.items())[:60]} if v.props else v.props
    items = tuple(trim(x, depth + 1) for x in v.items[:30]) if v.items else None
    return Value(dict(v.labels), v.funcs, v.name, v.cls, v.ctor, props, items, v.sql, v.html)


def safe_with(chars: str) -> frozenset:
    """Operations that are safe for a text made of letters, digits and these characters."""
    extra = {c for c in chars if not c.isalnum()}
    return frozenset(k for k, allowed in EXTRA_CHARS.items() if extra <= allowed) | solo_calcoli(chars) | (
        frozenset() if extra & set("/\\:") else frozenset({"path"}))


ELEM = "[]"  # props key: every element of a list built by map()
REQUEST = "@request"
RESPONSE = "@response"
SOCKET = "@socket"
MSGEVENT = "@msgevent"
IPCEVENT = "@ipcevent"
LAMBDA = "@lambda"        # l'evento di una funzione nel cloud: {body, queryStringParameters, headers...}
QUERY_SQL = "@qb"         # cio' che costruisce una query (createQueryBuilder di TypeORM)
MARKERS = {REQUEST, SOCKET, MSGEVENT, LAMBDA, QUERY_SQL, "@nextctx", "@router"}
SPECIAL = {*MARKERS, RESPONSE, IPCEVENT, "@super"}


@lru_cache(maxsize=8192)
def _short(full: str) -> str:
    """Il nome di una funzione senza window., globalThis. e simili davanti (window.location.assign -> location.assign)."""
    short = full
    for g in GLOBAL_OBJECTS:
        short = short.removeprefix(g + ".")
    return short


def _special(name: str | None) -> bool:
    """A name made up by the analysis (request object, module, regex), not a package like @prisma/client."""
    return bool(name) and (name in SPECIAL or name.startswith(("@mod:", "@regex:", "@modello")))  # type: ignore[union-attr]


@dataclass
class Summary:
    returns: Value = field(default_factory=Value)
    sinks: dict = field(default_factory=dict)    # (param, kind, path, line) -> (steps, note dei controlli deboli)
    stores: dict = field(default_factory=dict)   # (param, class, attribute) -> operations it is safe for
    calls: dict = field(default_factory=dict)    # (param, argument) -> value given to the parameter called as function
    # param -> cio' che si sa quando la funzione risponde di si', quando risponde di no, quando arriva in fondo
    vero: dict | None = None
    falso: dict | None = None
    passa: dict | None = None

    def key(self):
        return (shape(self.returns), frozenset((k, d) for k, (_, d) in self.sinks.items()),
                tuple(sorted(self.stores.items(), key=lambda kv: kv[0])),
                tuple(sorted(((k, shape(v)) for k, v in self.calls.items()), key=lambda kv: kv[0])),
                *(tuple(sorted(p.items(), key=lambda kv: kv[0])) if p else None for p in (self.vero, self.falso, self.passa)))


@dataclass
class Module:
    path: str
    body: list
    imports: dict = field(default_factory=dict)    # local -> ("lib", name) | ("mod", path, exported)
    tipi: dict = field(default_factory=dict)       # locale -> (percorso, esportato): importati solo come tipi
    librerie: set = field(default_factory=set)     # i pacchetti che il file importa
    costanti: dict = field(default_factory=dict)   # nome -> l'espressione di un `const` del file
    direttive: list = field(default_factory=list)  # "use server", "use strict"
    star: list = field(default_factory=list)       # export * from
    reexports: dict = field(default_factory=dict)  # exported -> (path, name)


@dataclass
class Function:
    fid: str
    module: Module
    name: str | None
    arrow: bool
    parent: str | None
    cls: str | None
    kind: str
    static: bool
    params: list
    body: list
    line: int
    dichiarato: dict | None = None  # {p: [[decoratori, tipo] per ogni parametro], m: decoratori del metodo}
    azione: bool = False            # "use server": la chiama il browser
    summary: Summary = field(default_factory=Summary)
    # calcolati quando servono
    costanti: dict | None = None    # nome -> l'espressione di un `const` della funzione

    # The texts of the trace steps through this function (passed to it, returned by it, given to a callback).
    @property
    def step_to(self) -> str:
        return (M_("passa a {nome}()", nome=self.name) if self.name
                else M_("passa alla funzione della riga {riga}", riga=self.line))

    @property
    def step_back(self) -> str:
        return (M_("restituito da {nome}()", nome=self.name) if self.name
                else M_("restituito dalla funzione della riga {riga}", riga=self.line))

    @property
    def step_via(self) -> str:
        return (M_("{nome}() li passa alla funzione ricevuta", nome=self.name) if self.name
                else M_("la funzione della riga {riga} li passa alla funzione ricevuta", riga=self.line))


@dataclass
class Class:
    cid: str
    module: Module
    name: str | None
    base_node: Node
    parent: str | None
    line: int
    base: str | None = None
    methods: dict = field(default_factory=dict)
    statics: dict = field(default_factory=dict)
    getters: dict = field(default_factory=dict)
    fields: list = field(default_factory=list)
    static_fields: list = field(default_factory=list)
    blocks: list = field(default_factory=list)
    tipi: dict = field(default_factory=dict)       # campo -> nome del tipo dichiarato


Env = dict[str, Value]


def _dotted(node: Node) -> str | None:
    if not node:
        return None
    if node[0] == "id":
        return node[2]
    if node[0] == "this":
        return "this"
    if node[0] == "cast":
        return _dotted(node[2])
    if node[0] == "mem" and node[3] is not None and node[4] is None:
        base = _dotted(node[2])
        return f"{base}.{node[3]}" if base else None
    return None


def _root(node: Node) -> str | None:
    """The variable a chain of members and calls starts from: `res` in res.status(400).send(...)."""
    while node:
        if node[0] == "id":
            return node[2]
        if node[0] in ("mem", "call", "cast"):
            node = node[2]
        else:
            return None
    return None


def _text(node: Node) -> str | None:
    if node and node[0] == "str":
        return node[2]
    if node and node[0] == "tpl" and not node[3]:
        return "".join(node[2])
    return None


def _constant(node: Node) -> bool:
    if not node:
        return False
    if node[0] in ("str", "lit") or (node[0] == "tpl" and not node[3]):
        return True
    if node[0] == "un" and node[2] == "-":
        return _constant(node[3])
    name = _dotted(node)
    return bool(name and name.split(".")[-1].isupper() and name not in ("NaN",))


def _empty(node: Node) -> bool:
    return bool(node) and ((node[0] == "str" and node[2] == "") or (node[0] == "id" and node[2] == "undefined"))


def _has_function(node: Node) -> bool:
    if isinstance(node, list):
        return (bool(node) and node[0] in ("fn", "class")) or any(_has_function(x) for x in node[2:])
    return False


def _is_false(node: Node) -> bool:
    if not node:
        return False
    return (node[0] == "id" and node[2] == "undefined") or (node[0] == "lit" and len(node) > 2 and not node[2])


def _is_location(dotted: str, env: Env) -> bool:
    base = dotted.rsplit(".", 1)[0]
    head = base.split(".")[0]
    return head not in env and base in ("location", "window.location", "document.location", "top.location",
                                        "self.location", "parent.location")


def _safe_param(p: Node) -> bool:
    """Il tipo dichiarato non puo' portare testo (number, boolean, "asc" | "desc")."""
    while p and p[0] in ("def", "tsprop"):
        p = p[2]
    return bool(p) and p[0] == "id" and len(p) > 3 and p[3] == 1


def _param_name(p: Node) -> str | None:
    if not p:
        return None
    if p[0] == "id":
        return p[2]
    if p[0] in ("def", "rest", "tsprop"):
        return _param_name(p[2])
    return None


def _pattern_names(p: Node) -> list[str]:
    if not p:
        return []
    if p[0] == "id":
        return [p[2]]
    if p[0] == "opat":
        return [n for q in p[2] for n in _pattern_names(q[2] if q[0] == "rest" else q[3])]
    if p[0] == "apat":
        return [n for q in p[2] for n in _pattern_names(q)]
    if p[0] in ("def", "rest", "tsprop"):
        return _pattern_names(p[2])
    return []


def _leading_text(node: Node) -> str:
    if node and node[0] == "str":
        return node[2]
    if node and node[0] == "tpl":
        return "".join(q + (" x " if i < len(node[3]) else "") for i, q in enumerate(node[2]))
    if node and node[0] == "bin" and node[2] == "+":
        return _leading_text(node[3])
    return ""


def _left_by_replace(pattern: Node, new: Node) -> str | None:
    """Symbols that survive `x.replace(/[^a-z0-9]/g, "_")`; None if it is not a set of characters."""
    if not (pattern and pattern[0] == "re" and "g" in pattern[3] and ONE_CHAR.fullmatch(pattern[2])):
        return None
    text = _text(new)
    if text is None or "$" in text:
        return None
    try:
        rx = re.compile(pattern[2], re.IGNORECASE if "i" in pattern[3] else 0)
    except re.error:
        return None
    return text + "".join(c for c in map(chr, range(128)) if not rx.search(c))
