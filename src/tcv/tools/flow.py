"""Built-in data-flow analysis for Python, across functions, classes and files.

It follows data that comes from outside (web requests, chat messages, network
responses, user input) until it reaches an operation that can be abused: shell
commands, eval, pickle, SQL text, file paths, addresses to contact, HTML pages
(HTMLResponse, Response/HttpResponse, Markup, mark_safe, a Flask route that
returns an HTML string).

How it works. Every function is walked statement by statement keeping, for each
variable, the origins of its value. A function also gets a summary: which
parameters reach a dangerous operation, which ones reach the return value or an
attribute of the object. Summaries are recomputed until they stop changing, so
a chain of calls through several files is followed whatever its length.

It is static and approximate: no aliasing between variables, no dynamic calls
(getattr, callbacks), library functions are assumed to return data derived
from their arguments.
"""

from __future__ import annotations

import ast
import re
import string
import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath
from typing import TypeVar

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.letture import albero_python, leggi_testo
from tcv.models import Category, Finding, Severity
from tcv.tools.base import Tool
from tcv.lingua import M_, N_, Testo, tr

MAX_ROUNDS = 12
MAX_TRACE = 12
KINDS = ("shell", "code", "deserialization", "sql", "path", "url", "redirect", "html")
ALL = frozenset(KINDS)
# Le due meta' del controllo di un redirect verso una pagina del sito: comincia con "/" e non con "//" (che il browser
# legge come un altro sito). Ognuna da sola non basta; insieme valgono come controllo del redirect.
REDIRECT_PARTI = frozenset({"redirect-da-radice", "redirect-non-doppia"})


def _completa(clean: frozenset) -> frozenset:
    return clean | {"redirect"} if REDIRECT_PARTI <= clean else clean

# Who controls the data: "web" anyone (requests, chat messages), "net" the
# server that was contacted, "local" whoever starts the program.
SEVERITY = {
    "shell": {"web": Severity.CRITICAL, "net": Severity.HIGH, "local": Severity.MEDIUM},
    "code": {"web": Severity.CRITICAL, "net": Severity.HIGH, "local": Severity.MEDIUM},
    "deserialization": {"web": Severity.CRITICAL, "net": Severity.HIGH, "local": Severity.MEDIUM},
    "sql": {"web": Severity.HIGH, "net": Severity.HIGH, "local": Severity.MEDIUM},
    "path": {"web": Severity.HIGH, "net": Severity.MEDIUM},  # local: opening the file you ask for is normal
    "url": {"web": Severity.MEDIUM},
    "redirect": {"web": Severity.MEDIUM},
    "html": {"web": Severity.MEDIUM},
}
CWE = {"shell": "CWE-78", "code": "CWE-94", "deserialization": "CWE-502", "sql": "CWE-89",
       "path": "CWE-22", "url": "CWE-918", "redirect": "CWE-601", "html": "CWE-79"}
MESSAGE = {
    "shell": M_("arrivano a un comando di sistema: chi li controlla puo' eseguire comandi. Usare una lista di "
                "argomenti senza shell=True, oppure shlex.quote"),
    "code": M_("vengono eseguiti come codice Python: chi li controlla puo' fare qualunque cosa"),
    "deserialization": M_("vengono ricostruiti con un formato che esegue codice: usare JSON o yaml.safe_load"),
    "sql": M_("finiscono nel testo di una query SQL: passarli come parametri (? oppure %s)"),
    "path": M_("diventano un percorso di file: con ../ si esce dalla cartella prevista. Controllare con "
               "is_relative_to dopo resolve()"),
    "url": M_("decidono l'indirizzo da contattare: il server puo' essere usato per raggiungere la rete interna"),
    "redirect": M_("decidono dove viene mandato l'utente (redirect aperto): un link al sito porta le persone su una "
                   "pagina di phishing. Accettare solo percorsi interni (una sola / iniziale) o un elenco di "
                   "indirizzi"),
    "html": M_("finiscono in una pagina HTML senza escape (XSS): chi li controlla ci mette uno script che gira nel "
               "browser di chi apre la pagina, con i suoi cookie. Usare un template con l'escape automatico, oppure "
               "html.escape o markupsafe.escape sul valore"),
}

HTTP = r"(?:requests|httpx)(?:\.(?:Session|session|Client))?\.(?:get|post|put|patch|delete|head|options|request)"
NET_CALLS = re.compile(rf"{HTTP}|urllib\.request\.(?:urlopen|urlretrieve)|websocket\.create_connection")
LOCAL_CALLS = {"input", "os.getenv", "os.environ.get", "sys.stdin.read", "sys.stdin.readline"}
LOCAL_VALUES = {"sys.argv", "os.environ", "sys.stdin"}
REQUEST_ATTRS = {"args", "form", "json", "values", "cookies", "headers", "data", "files", "GET", "POST", "COOKIES",
                 "body", "query_params", "path_params", "get_json", "get_data", "stream", "url", "query_string"}
CHAT = re.compile(r"(?:^|\.)(?:(?:message|effective_message|msg|channel_post)\.(?:text|caption|content)"
                  r"|callback_query\.data|(?:context|ctx)\.args)$")
ROUTES = {"route", "get", "post", "put", "patch", "delete", "websocket", "api_route"}

SHELL_ALWAYS = {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput",
                "asyncio.create_subprocess_shell", "commands.getoutput"}
SHELL_MAYBE = {f"subprocess.{f}" for f in ("run", "call", "check_call", "check_output", "Popen")}
CODE = {"eval", "exec", "builtins.eval", "builtins.exec", "flask.render_template_string", "jinja2.Template"}
DESERIALIZE = {"pickle.load", "pickle.loads", "marshal.load", "marshal.loads", "dill.load", "dill.loads",
               "cloudpickle.loads", "joblib.load", "pandas.read_pickle", "yaml.unsafe_load", "yaml.full_load",
               "jsonpickle.decode"}
PATHS = {"open", "io.open", "os.open", "os.remove", "os.unlink", "os.rename", "os.replace", "os.rmdir", "os.makedirs",
         "os.mkdir", "os.listdir", "shutil.rmtree", "shutil.copy", "shutil.copyfile", "shutil.move",
         "flask.send_file"}
PATH_METHODS = {"open", "read_text", "read_bytes", "write_text", "write_bytes", "unlink", "rmdir", "mkdir", "iterdir"}
SQL_METHODS = {"execute", "executemany", "executescript"}
SQL_CALLS = {"pandas.read_sql", "pandas.read_sql_query"}
REDIRECTS = {"flask.redirect", "werkzeug.utils.redirect", "django.shortcuts.redirect", "django.http.HttpResponseRedirect",
             "django.http.HttpResponsePermanentRedirect", "django.http.response.HttpResponseRedirect",
             "fastapi.responses.RedirectResponse", "starlette.responses.RedirectResponse", "quart.redirect"}
# Risposte che il browser mostra come HTML: HTMLResponse sempre; Response e HttpResponse se non dicono un altro tipo
# (il loro tipo di serie e' text/html); Markup e mark_safe segnano il testo come gia' sicuro.
HTML_ALWAYS = {"fastapi.responses.HTMLResponse", "starlette.responses.HTMLResponse", "markupsafe.Markup", "flask.Markup",
               "jinja2.Markup", "django.utils.safestring.mark_safe", "django.utils.safestring.SafeString"}
HTML_DEFAULT = {"flask.make_response", "flask.Response", "flask.wrappers.Response", "werkzeug.wrappers.Response",
                "werkzeug.Response", "django.http.HttpResponse", "django.http.response.HttpResponse",
                "starlette.responses.Response", "fastapi.Response", "fastapi.responses.Response", "quart.make_response"}
SQL_TEXT = re.compile(r"\b(?:select\s.+\sfrom|insert\s+into|update\s.+\sset|delete\s+from|drop\s+table|create\s+table"
                      r"|alter\s+table|where\s.+=|pragma)\b", re.I | re.S)
SQL_NAMES = re.compile(r"(?:^|_)(?:cur|cursor|conn|connection|con|db|database|session|engine|sqlite)$", re.I)

# Results that no longer carry the original text.
CLEAN_CALLS = {
    "int", "float", "bool", "len", "ord", "abs", "round", "hash", "id", "isinstance", "issubclass", "type", "callable",
    "hasattr", "sum", "range", "complex", "print", "decimal.Decimal", "uuid.UUID", "math.floor", "math.ceil",
    "subprocess.run", "subprocess.call", "subprocess.check_call", "os.system", "open", "ipaddress.ip_address",
    "datetime.datetime.strptime", "datetime.datetime.fromisoformat", "datetime.datetime.fromtimestamp",
    "datetime.date.fromisoformat", "os.path.exists", "os.path.isfile", "os.path.isdir", "os.path.getsize",
}
CLEAN_METHODS = {
    "isdigit", "isalpha", "isalnum", "isidentifier", "isnumeric", "startswith", "endswith", "count", "find", "index",
    "rfind", "hexdigest", "digest", "exists", "is_file", "is_dir", "is_relative_to", "strftime", "isoformat",
    "timestamp", "bit_length", "fetchone", "fetchall", *SQL_METHODS,
}
CLEAN_ATTRS = {"status_code", "ok", "elapsed", "returncode", "size", "shape"}
PARTIAL_CALLS = {"shlex.quote": {"shell"}, "pipes.quote": {"shell"}, "shlex.join": {"shell"},
                 "os.path.basename": {"path"}, "werkzeug.utils.secure_filename": {"path"},
                 "urllib.parse.quote": {"path", "url", "shell", "html"}, "json.dumps": {"code"}, "repr": {"code"},
                 "flask.url_for": {"redirect"}, "django.urls.reverse": {"redirect"},
                 "django.shortcuts.resolve_url": {"redirect"},
                 **{f: {"html"} for f in ("html.escape", "markupsafe.escape", "flask.escape", "jinja2.escape",
                                         "django.utils.html.escape", "django.utils.html.conditional_escape",
                                         "bleach.clean", "nh3.clean", "xml.sax.saxutils.escape", "cgi.escape",
                                         "werkzeug.utils.escape", "markupsafe.Markup.escape")}}
# Functions whose name says they check an address before a redirect (is_safe_url, url_has_allowed_host_and_scheme).
VALIDATOR_NAME = re.compile(r"(?i)safe|allowed|trusted|valid_(?:url|redirect|next)|whitelist|ammess|consentit")
VALIDATORS = {"isdigit", "isalpha", "isalnum", "isidentifier", "isnumeric", "isdecimal", "fullmatch", "is_relative_to"}
# Symbols that, next to letters and digits, still leave a text harmless ("path" is in _safe_with).
EXTRA_CHARS = {"shell": set("@+=:,./-_"), "sql": set("_."), "code": set("_"), "url": set("_-"), "deserialization": set(),
               "redirect": set("_-"), "html": set("@+=:,./-_ !?#%()[]{}*$~^|")}
ONE_CHAR = re.compile(r"(?:\[\^?(?:\\.|[^\]\\])+\]|\\[WD])\+?")
MUTATORS = {"append", "add", "insert", "extend", "update", "setdefault", "put", "put_nowait", "appendleft"}
SCALARS = {"int", "float", "bool", "Decimal", "datetime", "date", "UUID"}

# Frameworks whose own API keeps the data out of the SQL text, or checks its shape.
# SQLAlchemy: select()/insert()... and the ORM build parameterized queries; text() is SQL written by hand.
SQLA_TEXT = {"sqlalchemy.text", "sqlalchemy.sql.text", "sqlalchemy.sql.expression.text", "sqlmodel.text",
             "sqlalchemy.literal_column", "sqlalchemy.sql.literal_column", "sqlalchemy.sql.expression.literal_column"}
SQLA_BUILDERS = {f"{m}.{f}" for m in ("sqlalchemy", "sqlalchemy.sql", "sqlalchemy.sql.expression", "sqlalchemy.future",
                                      "sqlmodel")
                 for f in ("select", "insert", "update", "delete", "union", "union_all", "exists")}
SQLA_FETCH = {"all", "first", "one", "one_or_none", "scalar", "scalar_one", "scalar_one_or_none", "scalars", "get",
              "count", "fetchall", "fetchone", "fetchmany", "first_or_404", "get_or_404", "one_or_404", "paginate",
              "unique", "mappings", "partitions"}
STATEMENT = "<query>"  # marker (Value.cls) of a query built by SQLAlchemy: its values are bound parameters
# Django: the ORM is parameterized; raw(), extra() and RawSQL take SQL text.
DJANGO_RAWSQL = {"django.db.models.expressions.RawSQL", "django.db.models.RawSQL"}
DJANGO_SHORTCUTS = {"django.shortcuts.get_object_or_404", "django.shortcuts.get_list_or_404"}
EXTRA_SQL = ("select", "where", "tables", "order_by")  # the arguments of extra() that are SQL text
# Pydantic: typed fields are checked when the model is built.
PYDANTIC_BASES = {"pydantic.BaseModel", "pydantic.main.BaseModel", "pydantic.RootModel", "pydantic.BaseSettings",
                  "pydantic_settings.BaseSettings", "pydantic_settings.main.BaseSettings", "sqlmodel.SQLModel",
                  "sqlmodel.main.SQLModel"}
SAFE_TYPES = {*SCALARS, "time", "timedelta", "PositiveInt", "NegativeInt", "NonNegativeInt", "NonPositiveInt",
              "PositiveFloat", "NegativeFloat", "NonNegativeFloat", "NonPositiveFloat", "FiniteFloat", "StrictInt",
              "StrictFloat", "StrictBool", "UUID1", "UUID3", "UUID4", "UUID5", "PastDate", "FutureDate",
              "PastDatetime", "FutureDatetime", "AwareDatetime", "NaiveDatetime", "ByteSize", "conint", "confloat",
              "condecimal", "condate", "Enum", "IntEnum", "StrEnum", "Flag", "IntFlag"}
CONTAINERS = {"list", "List", "set", "Set", "frozenset", "FrozenSet", "tuple", "Tuple", "Sequence", "Iterable",
              "Collection", "Optional", "Union"}
VALIDATE_METHODS = {"model_validate", "model_validate_json", "model_validate_strings", "parse_obj", "parse_raw",
                    "parse_file", "validate"}
FASTAPI_PARAMS = {"Query", "Path", "Body", "Header", "Cookie", "Form", "File"}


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


@dataclass
class Value:
    """Origins of a value: origin -> (operations it is safe for, steps so far)."""
    labels: dict[Origin, tuple[frozenset, tuple[Step, ...]]] = field(default_factory=dict)
    cls: str | None = None      # project class the value is an instance of
    sql: bool = False           # a piece of it is written like SQL
    items: tuple[Value, ...] | None = None  # elements of a tuple, one by one
    keys: Value | None = None   # keys of a dict (iterating it gives these, not the values)
    fields: dict[str, Value] | None = None  # values of a dict under text keys written in the code

    def cleaned(self, kinds: Iterable[str]) -> Value:
        kinds = frozenset(kinds)
        return self.map(lambda o, c, t: (o, _completa(c | kinds), t))

    def map(self, change) -> Value:
        """Apply `change(origin, clean, trace)` to every origin; None drops it."""
        labels = dict((r[0], (r[1], r[2])) for r in (change(o, c, t) for o, (c, t) in self.labels.items()) if r)
        return Value(labels, self.cls, self.sql, tuple(v.map(change) for v in self.items) if self.items else None,
                     self.keys.map(change) if self.keys else None,
                     {k: v.map(change) for k, v in self.fields.items()} if self.fields is not None else None)

    def plain(self) -> Value:
        """The value once it is mixed into something else."""
        extra = self.keys.labels if self.keys else {}
        return Value({**extra, **self.labels}, None, self.sql)

    def iterated(self) -> Value:
        return self.keys or (join(self.items) if self.items else replace(self, cls=None))


def join(values: Iterable[Value]) -> Value:
    values = list(values)
    out = Value()
    for v in values:
        for origin, (clean, trace) in v.labels.items():
            old = out.labels.get(origin)
            out.labels[origin] = (clean, trace) if old is None else (clean & old[0], old[1])
        out.cls = out.cls or v.cls
        out.sql = out.sql or v.sql
    known = [v for v in values if v.labels or v.items or v.keys or v.fields is not None]
    out.items, out.keys = _join_shapes(known)
    out.fields = _join_fields(known)
    return out


def _join_fields(known: list[Value]) -> dict[str, Value] | None:
    """Values under the keys of dicts written in the code; a key missing on one side: what that side may hold."""
    if all(v.fields is None for v in known):
        return None
    names = {k for v in known for k in (v.fields or {})}
    return {k: join([_field(v, k) for v in known]) for k in names}


def _join_shapes(known: list[Value]) -> tuple[tuple[Value, ...] | None, Value | None]:
    """Element-by-element tuples and dict keys survive a join only if every value has them."""
    if not known:
        return None, None
    items = None
    if all(v.items and len(v.items) == len(known[0].items or ()) for v in known):
        items = tuple(join(x) for x in zip(*(v.items or () for v in known), strict=True))
    keys = join(v.keys for v in known if v.keys) if all(v.keys for v in known) else None
    return items, keys


@dataclass
class Summary:
    returns: Value = field(default_factory=Value)
    # (parameter, kind, path, line) -> steps from the parameter to the operation
    sinks: dict[tuple[str, str, str, int], tuple[Step, ...]] = field(default_factory=dict)
    # (parameter, class, attribute) -> operations it is safe for
    stores: dict[tuple[str, str, str], frozenset] = field(default_factory=dict)

    def key(self):
        return _shape(self.returns), set(self.sinks), dict(self.stores)


@dataclass
class Function:
    qual: str
    module: Module
    node: ast.FunctionDef | ast.AsyncFunctionDef
    cls: str | None
    outer: str | None
    summary: Summary = field(default_factory=Summary)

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


@dataclass
class Class:
    qual: str
    module: Module
    bases: list[ast.expr]
    node: ast.ClassDef | None = None


class Analysis:
    def __init__(self, sources: dict[str, str]):
        self.modules: dict[str, Module] = {}
        self.functions: dict[str, Function] = {}
        self.classes: dict[str, Class] = {}
        self.attrs: dict[tuple[str, str], Value] = {}      # (class, attribute)
        self.globals: dict[str, Value] = {}                # module.name
        self.hits: dict[tuple[str, str, int], tuple[Source, tuple[Step, ...]]] = {}
        self.changed: set[tuple] = set()                   # facts changed in this round
        self.reads: dict[str, set[tuple]] = {}             # unit -> facts it used
        self.unreadable: list[str] = []
        self.too_deep: set[str] = set()
        self._suffix: dict[str, list[str]] = {}
        self._models: dict[str, dict | None] = {}
        for path, text in sources.items():
            try:
                tree = ast.parse(text)
            except (SyntaxError, ValueError, RecursionError):
                self.unreadable.append(path)
                continue
            p = PurePosixPath(path)
            parts = list(p.with_suffix("").parts)
            package = parts[-1] == "__init__"
            if package:
                parts.pop()
            mod = Module(path, ".".join(parts) or "__init__", tree, package)
            self.modules[mod.name] = mod
            for i in range(len(parts)):
                self._suffix.setdefault(".".join(parts[i:]), []).append(mod.name)
        for mod in self.modules.values():
            self._collect(mod)

    # ------------------------------------------------------------- names
    def _find_module(self, name: str, near: Module) -> str | None:
        if name in self.modules:
            return name
        found = self._suffix.get(name, [])
        if name.split(".")[0] in sys.stdlib_module_names:   # pkg/utils/subprocess.py is not `import subprocess`
            found = [m for m in found if m.rpartition(".")[0] == near.name.rpartition(".")[0]
                     and m.rpartition(".")[0] not in self.modules]
        if len(found) < 2:
            return found[0] if found else None
        folder = near.name if near.package else near.name.rpartition(".")[0]
        while folder:  # like Python run from that folder: the closest one wins
            if f"{folder}.{name}" in found:
                return f"{folder}.{name}"
            folder = folder.rpartition(".")[0]
        return None

    def _collect(self, mod: Module) -> None:
        for top in mod.tree.body:
            if isinstance(top, ast.Assign) and isinstance(top.value, ast.Constant) and isinstance(top.value.value, str):
                mod.texts.update({t.id: top.value.value for t in top.targets if isinstance(t, ast.Name)})
        self._imports(mod)
        self._definitions(mod)

    def _imports(self, mod: Module) -> None:
        for node in ast.walk(mod.tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    target = a.name if a.asname else a.name.split(".")[0]
                    mod.imports[a.asname or target] = self._find_module(target, mod) or target
            elif isinstance(node, ast.ImportFrom):
                base = self._from_base(node, mod)
                for a in node.names:
                    mod.imports[a.asname or a.name] = f"{base}.{a.name}" if base else a.name

    def _from_base(self, node: ast.ImportFrom, mod: Module) -> str:
        """The module of `from X import y`, relative imports (`from ..x`) resolved."""
        base = node.module or ""
        if not node.level:
            return self._find_module(base, mod) or base
        parts = mod.name.split(".")
        parts = parts[:len(parts) - node.level + (1 if mod.package else 0)]
        return ".".join([*parts, *([base] if base else [])])

    def _definitions(self, mod: Module) -> None:
        """Every function and class of the module, nested ones included."""
        def visit(body, prefix, cls, outer):
            for node in body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    qual = f"{prefix}.{node.name}"
                    self.functions[qual] = Function(qual, mod, node, cls, outer)
                    visit(node.body, qual, None, qual)
                elif isinstance(node, ast.ClassDef):
                    qual = f"{prefix}.{node.name}"
                    self.classes[qual] = Class(qual, mod, node.bases, node)
                    visit(node.body, qual, qual, outer)
                else:
                    for name in ("body", "orelse", "finalbody"):
                        block = getattr(node, name, None)
                        if isinstance(block, list):
                            visit(block, prefix, cls, outer)
                    for h in getattr(node, "handlers", []):
                        visit(h.body, prefix, cls, outer)

        visit(mod.tree.body, mod.name, None, None)

    def canonical(self, dotted: str) -> str:
        """Follow re-exports: `pkg.run` imported in pkg/__init__.py from pkg.core."""
        for _ in range(6):
            if dotted in self.functions or dotted in self.classes or dotted in self.modules:
                return dotted
            head, _, last = dotted.rpartition(".")
            mod = self.modules.get(head)
            if mod and last in mod.imports and mod.imports[last] != dotted:
                dotted = mod.imports[last]
                continue
            break
        return dotted

    def method(self, cls: str | None, name: str, depth: int = 0) -> Function | None:
        c = self.classes.get(cls or "")
        if not c or depth > 8:
            return None
        found = self.functions.get(f"{c.qual}.{name}")
        if found:
            return found
        for base in c.bases:
            dotted = self.class_of(base, c.module)
            found = self.method(dotted, name, depth + 1)
            if found:
                return found
        return None

    def class_of(self, node: ast.expr | None, mod: Module) -> str | None:
        """Project class named by an expression (annotation or base class)."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            try:
                node = ast.parse(node.value, mode="eval").body
            except (SyntaxError, ValueError):
                return None
        if isinstance(node, ast.BinOp):  # X | None
            return self.class_of(node.left, mod) or self.class_of(node.right, mod)
        name = _dotted(node)
        if not name:
            return None
        head, _, rest = name.partition(".")
        full = mod.imports.get(head, f"{mod.name}.{head}") + (f".{rest}" if rest else "")
        full = self.canonical(full)
        return full if full in self.classes else None

    # ----------------------------------------------------- checked types
    def type_kinds(self, node: ast.expr | None, mod: Module, depth: int = 0) -> frozenset | None:
        """Operations a value is safe for because its type annotation lets only some values through (int, UUID,
        Literal, an Enum, constr(pattern=...), Annotated[str, Field(pattern=...)]); None if the type says nothing."""
        node = _unquoted(node)
        if node is None or depth > 6:
            return None
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):  # X | None
            return _all_of([self.type_kinds(x, mod, depth + 1) for x in (node.left, node.right) if not _is_none_type(x)])
        if isinstance(node, ast.Call):
            return self._constrained(node, mod)
        if isinstance(node, ast.Subscript):
            return self._generic_kinds(node, mod, depth)
        name = _dotted(node)
        if name and name.split(".")[-1] in SAFE_TYPES:
            return ALL
        cls = self.class_of(node, mod) if name else None
        return ALL if cls and self._is_enum(cls) else None

    def _generic_kinds(self, node: ast.Subscript, mod: Module, depth: int) -> frozenset | None:
        """Literal[...], Annotated[str, Field(pattern=...)], Optional[int], list[UUID]."""
        base = (_dotted(node.value) or "").split(".")[-1]
        elts = list(node.slice.elts) if isinstance(node.slice, ast.Tuple) else [node.slice]
        if base == "Literal":
            return ALL
        if base == "Annotated" and elts:
            return self._annotated_kinds(elts, mod, depth)
        if base in CONTAINERS:
            return _all_of([self.type_kinds(x, mod, depth + 1) for x in elts
                            if not _is_none_type(x) and not (isinstance(x, ast.Constant) and x.value is ...)])
        return None

    def _annotated_kinds(self, elts: list[ast.expr], mod: Module, depth: int) -> frozenset | None:
        """Annotated[str, Field(pattern=...)]: the type and its constraints, each proving something."""
        found = [self.type_kinds(elts[0], mod, depth + 1),
                 *(self._constrained(x, mod) for x in elts[1:] if isinstance(x, ast.Call))]
        known = [k for k in found if k is not None]
        return frozenset().union(*known) if known else None

    def _constrained(self, call: ast.Call, mod: Module) -> frozenset | None:
        """constr(pattern=...), Field(pattern=...), Query(regex=...), StringConstraints(pattern=...), conint()."""
        name = (_dotted(call.func) or "").split(".")[-1]
        if name in ("conint", "confloat", "condecimal", "condate"):
            return ALL
        if name in ("conlist", "conset") and call.args:
            return self.type_kinds(call.args[0], mod)
        pattern = next((k.value for k in call.keywords if k.arg in ("pattern", "regex")), None)
        if isinstance(pattern, ast.Constant) and isinstance(pattern.value, str):
            chars = anchored_chars(pattern.value)
            return _safe_with(chars) if chars is not None else None
        return None

    def _is_enum(self, cls: str) -> bool:
        c = self.classes.get(cls)
        if not c:
            return False
        for b in c.bases:
            dotted = _dotted(b) or ""
            head, _, rest = dotted.partition(".")
            full = c.module.imports.get(head, head) + (f".{rest}" if rest else "")
            if full.split(".")[-1] in ("Enum", "IntEnum", "StrEnum", "Flag", "IntFlag") and full.startswith("enum"):
                return True
            inner = self.class_of(b, c.module)
            if inner and inner != cls and self._is_enum(inner):
                return True
        return False

    def model(self, cls: str | None) -> dict | None:
        """Fields of a Pydantic model (its project bases included): name -> (operations, nested model, validators);
        None if the class is not a model."""
        if not cls or cls not in self.classes:
            return None
        if cls in self._models:
            return self._models[cls]
        self._models[cls] = None  # a cycle of bases is not a model
        c = self.classes[cls]
        inherited = self._model_bases(c)
        fields = self._model_fields(c, c.node, inherited) if inherited is not None and c.node else inherited
        self._models[cls] = fields
        return fields

    def _model_bases(self, c: Class) -> dict | None:
        """Fields inherited from project models; {} for a direct subclass of BaseModel; None if not a model."""
        fields: dict | None = None
        for b in c.bases:
            dotted = _dotted(b.value if isinstance(b, ast.Subscript) else b) or ""
            head, _, rest = dotted.partition(".")
            full = c.module.imports.get(head, head) + (f".{rest}" if rest else "")
            inner = self.model(self.class_of(b, c.module))
            if inner is not None:
                fields = {**inner, **(fields or {})}
            elif full in PYDANTIC_BASES:
                fields = fields or {}
        if fields is None and c.node is not None and any(_pydantic_dataclass(d, c.module) for d in c.node.decorator_list):
            fields = {}
        return fields

    def _model_fields(self, c: Class, node: ast.ClassDef, inherited: dict) -> dict:
        """name -> (operations the type is safe for, nested model, validators) for the fields of the class body."""
        fields = dict(inherited)
        for st in node.body:
            if isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name):
                kinds = self.type_kinds(st.annotation, c.module)
                extra = self._constrained(st.value, c.module) if isinstance(st.value, ast.Call) else None
                if extra is not None:
                    kinds = extra if kinds is None else kinds | extra
                fields[st.target.id] = (kinds, self.class_of(st.annotation, c.module), [])
        for st in node.body:
            if not isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for name in (n for n in _validated_fields(st) if n in fields):
                kinds, nested, validators = fields[name]
                fields[name] = (kinds, nested, [*validators, f"{c.qual}.{st.name}"])
        return fields

    # --------------------------------------------------------- fixed point
    def run(self) -> None:
        units: list[tuple[str, Module, Function | None]] = [(f"<module> {m.name}", m, None) for m in self.modules.values()]
        units += [(f.qual, f.module, f) for f in self.functions.values()]
        before: set[tuple] | None = None
        for _ in range(MAX_ROUNDS):
            self.changed = set()
            for name, mod, f in units:
                # facts changed earlier in this same round count too
                if before is not None and not (self.reads.get(name, set()) & (before | self.changed)):
                    continue
                walker = Walker(self, mod, f)
                self._guard(name, walker.function if f else walker.module)
                self.reads[name] = walker.reads
            if not self.changed:
                return
            before = self.changed

    def _guard(self, name: str, step) -> None:
        if name in self.too_deep:
            return
        try:
            step()
        except RecursionError:
            self.too_deep.add(name)

    def merge_into(self, table: dict, key, value: Value) -> None:
        """Add the external origins of `value` to a shared table."""
        value = value.map(lambda o, c, t: (o, c, t) if isinstance(o, Source) else None)
        old = table.get(key)
        new = join([old, value]) if old else value
        if old is None or _shape(old) != _shape(new):
            table[key] = new
            if old is not None or new.labels or new.cls:
                self.changed.add(("attr", *key) if isinstance(key, tuple) else ("global", key))

    def report(self, origin: Source, kind: str, path: str, line: int, trace: tuple[Step, ...]) -> None:
        sev = SEVERITY[kind].get(origin.who)
        if sev is None:
            return
        key = (kind, path, line)
        old = self.hits.get(key)
        if old is None or (sev.rank, -len(trace)) > (SEVERITY[kind][old[0].who].rank, -len(old[1])):
            self.hits[key] = (origin, trace)


def _shape(v: Value):
    return ({o: c for o, (c, _) in v.labels.items()}, v.cls, v.sql,
            [_shape(x) for x in v.items] if v.items else None, _shape(v.keys) if v.keys else None,
            sorted((k, _shape(x)) for k, x in v.fields.items()) if v.fields else None)


def _key(e: ast.expr | None) -> str | None:
    return e.value if isinstance(e, ast.Constant) and isinstance(e.value, str) and "[" not in e.value else None


def _field(v: Value, key: str) -> Value:
    """`d["key"]`: the value stored under that key if known; for a parameter, a label of its own (`p[key]`), so
    that the caller can pass the value of that key only."""
    if v.fields is not None and key in v.fields:
        return v.fields[key]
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
        if v.fields is None or key not in v.fields:
            break
        v = v.fields[key]
    return v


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
    return merge_envs(envs, join)


class Walker:
    """Walks one function (or the top level of a module)."""

    def __init__(self, an: Analysis, mod: Module, fn: Function | None):
        self.an, self.mod, self.fn = an, mod, fn
        self.scope = fn.qual if fn else mod.name
        self.summary = Summary()
        self.loops: list[list[Env]] = []
        self.global_names: set[str] = set()
        self.reads: set[tuple] = set()
        self.html_return = False  # route Flask: un testo restituito e' la pagina HTML

    # ------------------------------------------------------------ entries
    def module(self) -> None:
        self.block(self.mod.tree.body, {})

    def function(self) -> None:
        fn = self.fn
        assert fn is not None
        quadri = {v.split(".")[0] for v in self.mod.imports.values()}
        self.html_return = self._route(fn.node)[0] and bool(quadri & {"flask", "quart"}) and "fastapi" not in quadri
        self.block(fn.node.body, self._parameters(fn))
        if self.summary.key() != fn.summary.key():
            fn.summary = self.summary
            self.an.changed.add(("function", fn.qual))

    def _parameters(self, fn: Function) -> Env:
        """The value of every parameter when the function starts."""
        env: Env = {}
        web, safe = self._route(fn.node)
        args = fn.node.args
        static = _decorated(fn.node, "staticmethod")
        positional = [*args.posonlyargs, *args.args]
        defaults = dict(zip([a.arg for a in reversed(positional)], reversed(args.defaults), strict=False))
        for i, a in enumerate([*positional, *args.kwonlyargs, *(x for x in (args.vararg, args.kwarg) if x)]):
            if i == 0 and fn.cls and not static and positional:
                env[a.arg] = Value(cls=fn.cls)
                continue
            default = defaults.get(a.arg)
            # FastAPI: Depends(...) is filled by the program, Query(...), Body(...) & co. by the request
            injected = (isinstance(default, ast.Call) and _call_name(default) not in FASTAPI_PARAMS) or _injected(a)
            env[a.arg] = self._parameter(a, web and a.arg not in safe and not injected,
                                         self.an._constrained(default, self.mod) if isinstance(default, ast.Call) else None)
        return env

    def _parameter(self, a: ast.arg, from_web: bool, checked: frozenset | None = None) -> Value:
        kinds = self.an.type_kinds(a.annotation, self.mod)
        kinds = checked if kinds is None else kinds | (checked or frozenset())
        if kinds == ALL:
            return Value()
        clean = kinds or frozenset()
        v = Value({Param(a.arg): (clean, ())}, self.an.class_of(a.annotation, self.mod))
        if from_web:
            src = Source("web", M_("parametro '{nome}' della richiesta web", nome=a.arg), self.mod.path, a.lineno)
            v.labels[src] = (clean, ())
        return v

    def _route(self, node) -> tuple[bool, set[str]]:
        for d in node.decorator_list:
            if (isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in ROUTES and d.args
                    and isinstance(d.args[0], ast.Constant) and str(d.args[0].value).startswith("/")):
                return True, set(re.findall(r"<(?:int|float|uuid):(\w+)>", str(d.args[0].value)))
        return False, set()

    # --------------------------------------------------------- statements
    def block(self, body: list[ast.stmt], env: Env | None) -> Env | None:
        for stmt in body:
            if env is None:
                return None
            env = self.stmt(stmt, env)
        return env

    def stmt(self, s: ast.stmt, env: Env) -> Env | None:
        """The variables after the statement; None if the code stops here (return, raise...)."""
        handler = _STATEMENTS.get(type(s))
        return handler(self, s, env) if handler else env

    def _s_skip(self, s, env: Env) -> Env | None:
        return env  # functions are walked on their own

    def _s_class(self, s: ast.ClassDef, env: Env) -> Env | None:
        self.block([x for x in s.body if not isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef))], dict(env))
        return env

    def _s_assign(self, s: ast.Assign, env: Env) -> Env | None:
        v = self.eval(s.value, env)
        for t in s.targets:
            self.assign(t, v, env, s.value)
        return env

    def _s_annassign(self, s: ast.AnnAssign, env: Env) -> Env | None:
        v = self.eval(s.value, env) if s.value else Value()
        v = replace(v, cls=v.cls or self.an.class_of(s.annotation, self.mod))
        self.assign(s.target, v, env, s.value)
        return env

    def _s_augassign(self, s: ast.AugAssign, env: Env) -> Env | None:
        self.assign(s.target, join([self.eval(s.target, env), self.eval(s.value, env)]), env)
        return env

    def _s_return(self, s: ast.Return, env: Env) -> Env | None:
        v = self.eval(s.value, env) if s.value else Value()
        self.summary.returns = join([self.summary.returns, v])
        if self.html_return and s.value is not None and _testo_html(s.value):
            for o, (clean, trace) in v.labels.items():
                if "html" not in clean:
                    self.sink(o, "html", self.mod.path, s.lineno, trace)
        return None

    def _s_raise(self, s: ast.Raise, env: Env) -> Env | None:
        for x in (s.exc, s.cause):
            self.eval(x, env)
        return None

    def _s_jump(self, s, env: Env) -> Env | None:  # break, continue
        if self.loops:
            self.loops[-1].append(dict(env))
        return None

    def _s_if(self, s: ast.If, env: Env) -> Env | None:
        self.eval(s.test, env)
        yes, no = self.guards(s.test)
        return _merge_env([self.block(s.body, _apply(env, yes)), self.block(s.orelse, _apply(env, no))])

    def _s_with(self, s, env: Env) -> Env | None:
        for item in s.items:
            v = self.eval(item.context_expr, env)
            if item.optional_vars:
                self.assign(item.optional_vars, v, env)
        return self.block(s.body, env)

    def _s_try(self, s, env: Env) -> Env | None:
        before = dict(env)
        after = self.block(s.body, env)
        start = _merge_env([before, after]) or before
        ends = [self.block(s.orelse, after) if after is not None else None]
        ends += [self.block(h.body, dict(start)) for h in s.handlers]
        end = _merge_env(ends)
        if end is None:
            self.block(s.finalbody, start)
            return None
        return self.block(s.finalbody, end)

    def _s_match(self, s: ast.Match, env: Env) -> Env | None:
        subject = self.eval(s.subject, env)
        branches: list[Env | None] = [dict(env)]
        for case in s.cases:
            inner = dict(env)
            for p in ast.walk(case.pattern):
                name = getattr(p, "name", None) or getattr(p, "rest", None)
                if isinstance(name, str):
                    inner[name] = subject
            self.eval(case.guard, inner)
            branches.append(self.block(case.body, inner))
        return _merge_env(branches)

    def _s_global(self, s: ast.Global, env: Env) -> Env | None:
        self.global_names |= set(s.names)
        return env

    def _s_assert(self, s: ast.Assert, env: Env) -> Env | None:
        self.eval(s.test, env)
        return _apply(env, self.guards(s.test)[0])

    def _s_delete(self, s: ast.Delete, env: Env) -> Env | None:
        for t in s.targets:
            if isinstance(t, ast.Name):
                env.pop(t.id, None)
        return env

    def _s_expr(self, s: ast.Expr, env: Env) -> Env | None:
        self.eval(s.value, env)
        if isinstance(s.value, ast.Call) and (_dotted(s.value) in EXITS
                                              or self.resolve(s.value.func, env) in NON_TORNANO):
            return None
        return env

    def loop(self, s, env: Env) -> Env | None:
        self.loops.append([])
        out: Env | None = dict(env)
        for _ in range(2):  # the second pass sees what the first one assigned
            inner = dict(out or env)
            if isinstance(s, ast.While):
                self.eval(s.test, inner)
            else:
                self.assign(s.target, self.eval(s.iter, inner).iterated(), inner)
            out = _merge_env([out, self.block(s.body, inner), *self.loops[-1]])
        self.loops.pop()
        return self.block(s.orelse, out) if s.orelse else out

    def assign(self, target: ast.expr, v: Value, env: Env, value: ast.expr | None = None) -> None:
        if isinstance(target, ast.Name):
            env[target.id] = v
            if self.fn is None or target.id in self.global_names:
                self.an.merge_into(self.an.globals, f"{self.mod.name}.{target.id}", v)
        elif isinstance(target, (ast.Tuple, ast.List)):
            self._assign_many(target, v, env, value)
        elif isinstance(target, ast.Starred):
            self.assign(target.value, v, env)
        elif isinstance(target, ast.Attribute):
            self.store_attr(target, v, env)
        elif isinstance(target, ast.Subscript):
            self._assign_item(target, v, env)

    def _assign_item(self, target: ast.Subscript, v: Value, env: Env) -> None:
        key = _key(target.slice)
        old = self.eval(target.value, env) if key is not None and isinstance(target.value, ast.Name) else None
        if old is not None and (old.fields is not None or any(isinstance(o, Param) for o in old.labels)):
            # d["key"] = v in a dict written in the code, or in a dict received as parameter
            new = join([Value(old.labels, sql=old.sql), Value(v.labels, sql=v.sql)])
            new.cls, new.keys, new.fields = old.cls, old.keys, {**(old.fields or {}), key or "": v}
            self.assign(target.value, new, env)
            return
        self.absorb(target.value, v, env, self.eval(target.slice, env))

    def _assign_many(self, target: ast.Tuple | ast.List, v: Value, env: Env, value: ast.expr | None) -> None:
        """`a, b = ...`: element by element when the shapes match."""
        parts = value.elts if isinstance(value, (ast.Tuple, ast.List)) else []
        exact = len(parts) == len(target.elts) and not any(isinstance(x, ast.Starred) for x in (*parts, *target.elts))
        values = [self.eval(p, env) for p in parts] if exact else [v.iterated()] * len(target.elts)
        if not exact and v.items and len(v.items) == len(target.elts):
            values = list(v.items)
        for t, x in zip(target.elts, values, strict=True):
            self.assign(t, x, env)

    def store_attr(self, target: ast.Attribute, v: Value, env: Env) -> None:
        owner = self.eval(target.value, env)
        if not owner.cls:
            self.absorb(target.value, v, env)
            return
        self.an.merge_into(self.an.attrs, (owner.cls, target.attr), v)
        for o, (clean, _) in v.labels.items():
            if isinstance(o, Param):
                key = (o.name, owner.cls, target.attr)
                self.summary.stores[key] = self.summary.stores.get(key, ALL) & clean

    def absorb(self, container: ast.expr, v: Value, env: Env, key: Value | None = None) -> None:
        """`container` now also holds `v` (item assignment, append...)."""
        keys = [v.keys or Value(), key or Value()]
        v = Value(v.labels, None, v.sql)
        if isinstance(container, ast.Name) and (v.labels or any(k.labels for k in keys)):
            old = self.eval(container, env)
            new = join([Value(old.labels, sql=old.sql), v])
            new.cls, new.keys = old.cls, join([old.keys, *keys]) if old.keys else None
            self.assign(container, new, env)
        elif isinstance(container, ast.Attribute) and v.labels:
            self.store_attr(container, v, env)
        elif isinstance(container, ast.Subscript):
            self.absorb(container.value, v, env)

    # ------------------------------------------------------------- guards
    def guards(self, test: ast.expr, mixed: bool = False) -> tuple[dict[str, frozenset], dict[str, frozenset]]:
        """Variables proven valid when the test is true / false.

        `mixed`: the test is one of several alternatives, as in `c.isalnum() or c == "/"`,
        so a single character may be one piece of a longer text.
        """
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            yes, no = self.guards(test.operand, mixed)
            return no, yes
        if isinstance(test, ast.BoolOp):
            return self._guards_bool(test, mixed)
        found = None
        if isinstance(test, ast.Compare) and len(test.ops) == 1:
            found = self._guards_compare(test, mixed)
        elif isinstance(test, ast.Call) and isinstance(test.func, ast.Attribute):
            found = self._guards_call(test, test.func)
        elif isinstance(test, ast.Call) and isinstance(test.func, ast.Name) and test.args \
                and VALIDATOR_NAME.search(test.func.id):  # is_safe_url(dest), url_has_allowed_host_and_scheme(...)
            found = {n: frozenset({"redirect", "url"}) for n in map(_checked, test.args) if n}, {}
        return found or ({}, {})

    def _guards_bool(self, test: ast.BoolOp, mixed: bool):
        conj = isinstance(test.op, ast.And)
        both: dict[str, frozenset] = {}  # every part holds: what each one proves
        for v in test.values:
            for n, kinds in self.guards(v, mixed)[0 if conj else 1].items():
                both[n] = both.get(n, frozenset()) | kinds
        some = [self.guards(v, True)[1 if conj else 0] for v in test.values]  # one holds: what all prove
        either = {n: frozenset.intersection(*(p[n] for p in some)) for n in some[0] if all(n in p for p in some)}
        return (both, either) if conj else (either, both)

    def _guards_compare(self, test: ast.Compare, mixed: bool):
        radice = self._guards_stessa_radice(test)
        if radice is not None:
            return radice
        name = _checked(test.left)
        if not name:
            return None
        op, right = test.ops[0], test.comparators[0]
        if isinstance(op, (ast.In, ast.NotIn)):
            chars = self.characters(right, mixed)
            if chars is None and isinstance(right, ast.Constant):
                return {}, {}
            found = {name: ALL if chars is None else _safe_with(chars)}
            return (found, {}) if isinstance(op, ast.In) else ({}, found)
        if isinstance(op, (ast.Eq, ast.NotEq)) and _is_constant(right) and not _is_none(right):
            one = right.value if isinstance(right, ast.Constant) else None
            found = {name: _safe_with(one) if mixed and isinstance(one, str) and len(one) == 1 else ALL}
            return (found, {}) if isinstance(op, ast.Eq) else ({}, found)
        return None

    def _guards_stessa_radice(self, test: ast.Compare):
        """`os.path.commonpath([base, p]) == base`: p sta dentro base, se prima e' stato risolto (con un ".." dentro
        il confronto passerebbe lo stesso)."""
        op, chiamata, base = test.ops[0], test.left, test.comparators[0]
        if isinstance(base, ast.Call) and not isinstance(chiamata, ast.Call):
            chiamata, base = base, chiamata
        if not (isinstance(op, (ast.Eq, ast.NotEq)) and isinstance(chiamata, ast.Call) and len(chiamata.args) == 1
                and self.resolve(chiamata.func, {}) == "os.path.commonpath"
                and isinstance(chiamata.args[0], (ast.List, ast.Tuple))):
            return None
        altri = [x for x in chiamata.args[0].elts if ast.unparse(x) != ast.unparse(base)]
        if len(altri) != 1 or len(chiamata.args[0].elts) < 2:
            return None
        nomi = [n.id for n in ast.walk(altri[0]) if isinstance(n, ast.Name) and self._risolto(altri[0], n.id)]
        found = {n: frozenset({"path"}) for n in nomi}
        return (found, {}) if isinstance(op, ast.Eq) else ({}, found)

    def _risolto(self, e: ast.expr, nome: str) -> bool:
        """Il percorso e' senza "..": risolto li' (`realpath(p)`) o in ogni assegnazione di quella variabile."""
        if isinstance(e, ast.Call):
            return _risolve(e)
        corpo = self.fn.node if self.fn else self.mod.tree
        valori = [s.value for s in ast.walk(corpo) if isinstance(s, (ast.Assign, ast.AnnAssign, ast.NamedExpr))
                  and any(isinstance(t, ast.Name) and t.id == nome for t in getattr(s, "targets", None) or [s.target])]
        return isinstance(e, ast.Name) and bool(valori) and all(isinstance(v, ast.Call) and _risolve(v) for v in valori)

    def _guards_call(self, test: ast.Call, func: ast.Attribute):
        attr = func.attr
        if attr in VALIDATORS or (attr == "match" and test.args):
            names = [_checked(func.value), *(_checked(a) for a in test.args)]
            kinds = frozenset({"path"}) if attr == "is_relative_to" else ALL
            return {n: kinds for n in names if n}, {}
        if attr == "startswith" and (start := _checked(func.value)):
            prefissi = _prefissi(test.args[0]) if test.args else None
            vero, falso = _redirect_da_prefissi(prefissi)
            return {start: frozenset({"path", "url"}) | vero}, ({start: falso} if falso else {})
        if VALIDATOR_NAME.search(attr) and test.args:
            names = [_checked(a) for a in test.args]
            return {n: frozenset({"redirect", "url"}) for n in names if n}, {}
        return None

    def characters(self, e: ast.expr, mixed: bool) -> str | None:
        """Characters accepted by `c in e`, when they are written in the code."""
        if isinstance(e, ast.Constant):
            return e.value if isinstance(e.value, str) else None
        if isinstance(e, ast.BinOp) and isinstance(e.op, ast.Add):
            left, right = self.characters(e.left, mixed), self.characters(e.right, mixed)
            return None if left is None or right is None else left + right
        if isinstance(e, ast.Call) and _dotted(e.func) in ("set", "frozenset") and len(e.args) == 1:
            return self.characters(e.args[0], mixed)
        if mixed and isinstance(e, (ast.Tuple, ast.List, ast.Set)):
            return _letters(e)
        return self._named_characters(e)

    def _named_characters(self, e: ast.expr) -> str | None:
        """`string.ascii_letters` or a constant of the module."""
        name = _dotted(e) or ""
        head, dot, rest = name.partition(".")
        full = self.mod.imports.get(head, "") + dot + rest
        if full.startswith("string."):
            known = getattr(string, full.removeprefix("string."), None)
            return known if isinstance(known, str) else None
        return self.mod.texts.get(name)

    # -------------------------------------------------------- expressions
    def eval(self, e: ast.expr | None, env: Env) -> Value:
        if e is None:
            return Value()
        handler = _EXPRESSIONS.get(type(e))
        return handler(self, e, env) if handler else self._e_children(e, env)

    def _e_children(self, e: ast.expr, env: Env) -> Value:
        return join([self.eval(x, env) for x in ast.iter_child_nodes(e) if isinstance(x, ast.expr)])

    def _e_nothing(self, e, env: Env) -> Value:  # lambda: walked only if called (it is not)
        return Value()

    def _e_constant(self, e: ast.Constant, env: Env) -> Value:
        return Value(sql=isinstance(e.value, str) and bool(SQL_TEXT.search(e.value)))

    def _e_joined(self, e: ast.JoinedStr, env: Env) -> Value:
        v = join(self.eval(x.value if isinstance(x, ast.FormattedValue) else x, env).plain() for x in e.values)
        text = "".join(str(x.value) if isinstance(x, ast.Constant) else " x " for x in e.values)
        return self.composed(v, text)

    def _e_binop(self, e: ast.BinOp, env: Env) -> Value:
        v = join([self.eval(e.left, env).plain(), self.eval(e.right, env).plain()])
        return self.composed(v, _leading_text(e.left)) if isinstance(e.op, (ast.Add, ast.Mod)) else v

    def _e_test(self, e, env: Env) -> Value:  # comparisons and `not x`: a boolean, no text
        for x in ast.iter_child_nodes(e):
            if isinstance(x, ast.expr):
                self.eval(x, env)
        return Value()

    def _e_ifexp(self, e: ast.IfExp, env: Env) -> Value:
        self.eval(e.test, env)
        yes, no = self.guards(e.test)
        return join([self.eval(e.body, _apply(env, yes)), self.eval(e.orelse, _apply(env, no))])

    def _e_named(self, e: ast.NamedExpr, env: Env) -> Value:
        v = self.eval(e.value, env)
        self.assign(e.target, v, env)
        return v

    def _e_subscript(self, e: ast.Subscript, env: Env) -> Value:
        if _dotted(e.value) == "sys.argv" and isinstance(e.slice, ast.Constant) and e.slice.value == 0:
            return Value()
        self.eval(e.slice, env)
        v = self.eval(e.value, env)
        i = e.slice.value if isinstance(e.slice, ast.Constant) else None
        if v.items and isinstance(i, int) and i < len(v.items):
            return v.items[i]
        key = _key(e.slice)
        if key is not None:
            return _field(v, key)
        return Value(v.labels, sql=v.sql)

    def _e_tuple(self, e: ast.Tuple, env: Env) -> Value:
        if not e.elts or any(isinstance(x, ast.Starred) for x in e.elts):
            return self._e_children(e, env)
        items = tuple(self.eval(x, env) for x in e.elts)
        return replace(join(Value(x.plain().labels, sql=x.sql) for x in items), items=items)

    def _e_collection(self, e, env: Env) -> Value:  # same shape for every element: ((name, value), (name, value))
        return replace(join(self.eval(x, env) for x in e.elts), cls=None)

    def _e_dict(self, e: ast.Dict, env: Env) -> Value:
        values = [self.eval(x, env) for x in e.values]
        spread = [x for k, x in zip(e.keys, values, strict=True) if k is None]
        v = join([x.plain() for k, x in zip(e.keys, values, strict=True) if k is not None])
        v = Value(join([v, *(Value(x.labels) for x in spread)]).labels, sql=v.sql)
        v.keys = join([*(self.eval(k, env).plain() for k in e.keys if k), *(x.keys or Value(x.labels) for x in spread)])
        if all(_key(k) is not None for k in e.keys):
            v.fields = {_key(k) or "": x for k, x in zip(e.keys, values, strict=True)}
        return v

    def _e_comprehension(self, e, env: Env) -> Value:
        inner = dict(env)
        for g in e.generators:
            self.assign(g.target, self.eval(g.iter, inner).iterated(), inner)
            for test in g.ifs:
                self.eval(test, inner)
                inner = _apply(inner, self.guards(test)[0])
        if isinstance(e, ast.DictComp):
            return replace(self.eval(e.value, inner).plain(), keys=self.eval(e.key, inner).plain())
        return self.eval(e.elt, inner)

    def _e_yield(self, e, env: Env) -> Value:
        v = self.eval(e.value, env)
        self.summary.returns = join([self.summary.returns, v])
        return Value()

    def _e_inner(self, e, env: Env) -> Value:  # await x, *x
        return self.eval(e.value, env)

    def composed(self, v: Value, text: str) -> Value:
        if SQL_TEXT.search(text):
            v = replace(v, sql=True)
        if re.match(r"https?://[^/\s]+/", text) and " x " not in text.split("/")[2]:
            v = v.cleaned({"url", "redirect"})  # the host is fixed
        return v

    def name(self, e: ast.Name, env: Env) -> Value:
        if e.id in env and e.id not in self.global_names:
            return env[e.id]
        full = self.mod.imports.get(e.id, f"{self.mod.name}.{e.id}")
        for name in (self.an.canonical(full), full):
            self.reads.add(("global", name))
            if name in self.an.globals:
                return self.an.globals[name]
        return Value()

    def source(self, who: str, what: str, node: ast.expr) -> Value:
        return Value({Source(who, what, self.mod.path, node.lineno): (frozenset(), ())})

    def resolve(self, node: ast.expr, env: Env) -> str | None:
        """Full name of a function, following imports; None for local variables."""
        name = _dotted(node)
        if not name:
            return None
        head, _, rest = name.partition(".")
        if head in env:
            return None
        scope = self.scope
        while scope != self.mod.name and scope:  # functions defined inside functions
            if f"{scope}.{name}" in self.an.functions:
                return f"{scope}.{name}"
            scope = scope.rpartition(".")[0]
        if head in self.mod.imports:
            return self.an.canonical(self.mod.imports[head] + (f".{rest}" if rest else ""))
        local = f"{self.mod.name}.{name}"
        return local if local in self.an.functions or local in self.an.classes else name

    def attribute(self, e: ast.Attribute, env: Env) -> Value:
        full = self.resolve(e, env)
        known = self._attribute_source(e, full)
        if known is not None:
            return known
        base = self.eval(e.value, env)
        if e.attr in CLEAN_ATTRS:
            return Value()
        if base.cls:
            return self._instance_attribute(e, base)
        self.reads.add(("global", full or ""))
        if full and full in self.an.globals:
            return self.an.globals[full]
        out = replace(base, cls=None)
        return out.cleaned({"path"}) if e.attr in ("name", "stem", "suffix") else out

    def _attribute_source(self, e: ast.Attribute, full: str | None) -> Value | None:
        """sys.argv, os.environ, request.args, message.text: data from outside."""
        if full in LOCAL_VALUES:
            what = M_("argomenti del comando") if full == "sys.argv" else M_("variabile d'ambiente")
            return self.source("local", what if full != "sys.stdin" else M_("testo in ingresso"), e)
        text = _dotted(e) or ""
        if e.attr in REQUEST_ATTRS and text.split(".")[-2:-1] == ["request"]:
            return self.source("web", M_("richiesta web ({codice})", codice=text), e)
        if CHAT.search(text):
            return self.source("web", M_("messaggio ricevuto ({codice})", codice=text), e)
        return None

    def _instance_attribute(self, e: ast.Attribute, base: Value) -> Value:
        """An attribute of an object of a project class: what was stored there, or a property."""
        cls = base.cls or ""
        seen: list[Value] = []
        for name in self._lineage(cls):
            self.reads.add(("attr", name, e.attr))
            if (name, e.attr) in self.an.attrs:
                seen.append(self.an.attrs[(name, e.attr)])
        prop = self.an.method(cls, e.attr)
        if prop and any((_dotted(d) or "").endswith("property") for d in prop.node.decorator_list):
            seen.append(self.apply(prop, e, [base], {}))
        out = join([*seen, Value(base.labels)]) if base.labels else join(seen)
        fields = self.an.model(cls)
        if fields and e.attr in fields:  # a field of a Pydantic model: checked when the model was built
            kinds, nested, validators = fields[e.attr]
            for qual in validators:
                kinds = (kinds or frozenset()) | self._validated(qual)
            out = out.cleaned(kinds or frozenset())
            if nested:
                out = replace(out, cls=nested)
        return out

    def _validated(self, qual: str) -> frozenset:
        """What a field validator (@field_validator) proves about the value it returns."""
        fn = self.an.functions.get(qual)
        if not fn or len(fn.params) < 2:
            return frozenset()
        self.reads.add(("function", qual))
        returned = fn.summary.returns
        label = returned.labels.get(Param(fn.params[1]))
        if label is not None:
            return label[0]
        return ALL if not returned.labels and fn.summary.key() != Summary().key() else frozenset()

    def _lineage(self, cls: str) -> list[str]:
        out: list[str] = []
        todo = [cls]
        while todo and len(out) < 20:
            name = todo.pop()
            if name in out or name not in self.an.classes:
                continue
            out.append(name)
            c = self.an.classes[name]
            todo += [b for b in (self.an.class_of(x, c.module) for x in c.bases) if b]
        return out

    # -------------------------------------------------------------- calls
    def call(self, e: ast.Call, env: Env) -> Value:
        full = self.resolve(e.func, env)
        owner = self.eval(e.func.value, env) if isinstance(e.func, ast.Attribute) else Value()
        args = [self.eval(a, env) for a in e.args]
        kwargs = {k.arg: self.eval(k.value, env) for k in e.keywords}
        method = e.func.attr if isinstance(e.func, ast.Attribute) else ""
        known = self._project_call(e, full, method, owner, args, kwargs)  # code of the project
        if known is not None:
            return known
        full = full or ""
        self.check_sinks(e, full, method, owner, args, kwargs, env)
        return self._source_call(e, full, method) or self._library_call(e, full, method, owner, args, kwargs, env)

    def _library_call(self, e: ast.Call, full: str, method: str, owner: Value, args: list[Value],
                      kwargs: dict[str | None, Value], env: Env) -> Value:
        """A call outside the project: what its result still carries of the arguments."""
        if full in CLEAN_CALLS or method in CLEAN_METHODS or (not method and full in SCALARS):
            return Value()
        framework = self._framework_call(e, full, method, owner, args, kwargs)
        if framework is not None:
            return framework
        if method in MUTATORS and isinstance(e.func, ast.Attribute):
            self._mutate(e.func, method, args, kwargs, env)
        shaped = self._container_call(e, full, method, owner, args, kwargs)
        if shaped is not None:
            return shaped
        out = join(a.plain() for a in (owner, *args, *kwargs.values()))
        if method == "format" and isinstance(e.func, ast.Attribute):
            out = self.composed(out, re.sub(r"\{[^}]*\}", " x ", _leading_text(e.func.value)))
        return out.cleaned(PARTIAL_CALLS[full]) if full in PARTIAL_CALLS else out

    def _framework_call(self, e: ast.Call, full: str, method: str, owner: Value, args: list[Value],
                        kwargs: dict[str | None, Value]) -> Value | None:
        """Results of ORMs and validators: rows read from the database, queries with bound parameters, models
        whose fields were checked."""
        statement = _sqlalchemy(e, full, method, owner, args)
        if statement is not None:
            return statement
        if full in DJANGO_SHORTCUTS or re.search(r"\.objects(?:\.|$)", _dotted(getattr(e.func, "value", None)) or ""):
            return Value()  # Model.objects.filter(...): rows of the database, the query is parameterized
        model = self.an.class_of(e.func.value, self.mod) if isinstance(e.func, ast.Attribute) else None
        if method in VALIDATE_METHODS and self.an.model(model) is not None:  # Model.model_validate(data)
            return replace(join(a.plain() for a in (*args, *kwargs.values())), cls=model)
        return None

    def _project_call(self, e: ast.Call, full: str | None, method: str, owner: Value, args: list[Value],
                      kwargs: dict[str | None, Value]) -> Value | None:
        """A class, function or method of the project: use what is known about it."""
        if full in self.an.classes:
            return self._construct(e, full or "", args, kwargs)
        fn = self.an.functions.get(full or "")
        if fn and fn.cls and not _decorated(fn.node, "staticmethod"):
            is_cls = _decorated(fn.node, "classmethod")
            return self.apply(fn, e, [Value(cls=fn.cls), *args] if is_cls else args, kwargs)
        if fn:
            return self.apply(fn, e, args, kwargs)
        if method and isinstance(e.func, ast.Attribute):
            return self._method_call(e, e.func, method, owner, args, kwargs)
        return None

    def _construct(self, e: ast.Call, cls: str, args: list[Value], kwargs: dict[str | None, Value]) -> Value:
        init = self.an.method(cls, "__init__")
        made = Value(cls=cls)
        if init:
            self.apply(init, e, [made, *args], kwargs)
            return made
        return replace(join(a.plain() for a in (*args, *kwargs.values())), cls=cls)  # dataclass, pydantic model

    def _method_call(self, e: ast.Call, func: ast.Attribute, method: str, owner: Value, args: list[Value],
                     kwargs: dict[str | None, Value]) -> Value | None:
        cls = owner.cls
        if isinstance(func.value, ast.Call) and _dotted(func.value) == "super" and self.fn and self.fn.cls:
            bases = self._lineage(self.fn.cls)[1:]
            cls = bases[0] if bases else None
            owner = Value(cls=self.fn.cls)
        fn = self.an.method(cls, method)
        if not fn:
            return None
        return self.apply(fn, e, args if _decorated(fn.node, "staticmethod") else [owner, *args], kwargs)

    def _source_call(self, e: ast.Call, full: str, method: str) -> Value | None:
        """Calls whose result comes from outside: the network, the user, the environment."""
        if NET_CALLS.fullmatch(full):
            return self.source("net", M_("risposta di rete ({codice})", codice=full), e)
        if method in RECEIVE:
            return self.source("net", M_("dati ricevuti dalla rete"), e)
        if full in LOCAL_CALLS:
            return self.source("local", M_("variabile d'ambiente") if "env" in full else M_("testo scritto dall'utente"), e)
        if method in ("parse_args", "parse_known_args"):
            return self.source("local", M_("argomenti del comando"), e)
        return None

    def _mutate(self, func: ast.Attribute, method: str, args: list[Value], kwargs: dict[str | None, Value],
                env: Env) -> None:
        """`x.append(v)`, `d.update(...)`: the container now holds the arguments."""
        added = [*args[1:], *kwargs.values()] if method == "setdefault" else [*args, *kwargs.values()]
        self.absorb(func.value, replace(join(a.plain() for a in added), keys=args[0].keys if args else None), env,
                    args[0] if method == "setdefault" and args else None)

    def _container_call(self, e: ast.Call, full: str, method: str, owner: Value, args: list[Value],
                        kwargs: dict[str | None, Value]) -> Value | None:
        """Methods and builtins that move values between containers without changing them."""
        if method in ("get", "pop", "setdefault") and args:  # the key chooses, it is not in the result
            key = _key(e.args[0]) if e.args else None
            stored = _field(owner, key) if key is not None else Value(owner.labels, sql=owner.sql)
            return join([stored, *(a.plain() for a in args[1:])])
        if owner.keys and method in ("items", "keys", "values"):
            view = _dict_view(method, owner, args)
            if view is not None:
                return view
        return _builtin_call(e, full, owner, args, kwargs)

    def apply(self, fn: Function, e: ast.expr, args: list[Value], kwargs: dict[str | None, Value]) -> Value:
        """Effect of calling a project function, from its summary."""
        self.reads.add(("function", fn.qual))
        bound = _bind(fn, e, args, kwargs)
        step = (self.mod.path, e.lineno, M_("passa a {nome}()", nome=fn.node.name))
        for (param, kind, path, line), tail in fn.summary.sinks.items():
            for o, (clean, trace) in (b.labels.items() if (b := _bound(bound, param)) is not None else ()):
                if kind not in clean:
                    self.sink(o, kind, path, line, _cut((*trace, step, *tail)))
        self._apply_stores(fn, bound, step)
        ritorno = (self.mod.path, e.lineno, M_("restituito da {nome}()", nome=fn.node.name))
        out = self.returned(fn.summary.returns, bound, step, ritorno)
        out.cls = out.cls or self.an.class_of(fn.node.returns, fn.module)
        return out

    def _apply_stores(self, fn: Function, bound: dict[str, Value], step: Step) -> None:
        """The function stores its parameters in attributes: the passed values go there."""
        for (param, cls, attr), safe in fn.summary.stores.items():
            for o, (clean, trace) in (b.labels.items() if (b := _bound(bound, param)) is not None else ()):
                if isinstance(o, Source):
                    self.an.merge_into(self.an.attrs, (cls, attr), Value({o: (clean | safe, _cut((*trace, step)))}))
                else:
                    key = (o.name, cls, attr)
                    self.summary.stores[key] = self.summary.stores.get(key, ALL) & (clean | safe)

    def returned(self, v: Value, bound: dict[str, Value], step: Step, back: Step) -> Value:
        """A returned value, with the parameters replaced by what was passed."""
        parts = []
        for o, (clean, trace) in v.labels.items():
            if isinstance(o, Source):
                parts.append(Value({o: (clean, _cut((*trace, back)))}))
            elif (b := _bound(bound, o.name)) is not None:
                parts.append(Value({x: (c | clean, _cut((*t, step))) for x, (c, t) in b.labels.items()}))
        return Value(join(parts).labels, v.cls, v.sql,
                     tuple(self.returned(x, bound, step, back) for x in v.items) if v.items else None,
                     self.returned(v.keys, bound, step, back) if v.keys else None,
                     {k: self.returned(x, bound, step, back) for k, x in v.fields.items()} if v.fields else None)

    def sink(self, origin: Origin, kind: str, path: str, line: int, trace: tuple[Step, ...]) -> None:
        if isinstance(origin, Source):
            self.an.report(origin, kind, path, line, trace)
        else:
            self.summary.sinks.setdefault((origin.name, kind, path, line), trace)

    def check_sinks(self, e: ast.Call, full: str, method: str, owner: Value, args: list[Value],
                    kwargs: dict[str | None, Value], env: Env) -> None:
        first = args[0] if args else next(iter(kwargs.values()), Value())
        found = _sink_of(e, full, method, owner, args, kwargs, first)
        if found is None:
            return
        kind, value = found
        for o, (clean, trace) in value.labels.items():
            if kind not in clean:
                self.sink(o, kind, self.mod.path, e.lineno, trace)


EXITS = ("sys.exit", "exit", "quit", "os._exit")
# Funzioni dei framework che non tornano: sollevano un errore HTTP (`if not ok: abort(400)`).
NON_TORNANO = {"flask.abort", "werkzeug.exceptions.abort", "quart.abort"}
RECEIVE = ("recv", "recvfrom", "recv_json", "receive_text", "receive_json")

_STATEMENTS = {
    ast.FunctionDef: Walker._s_skip, ast.AsyncFunctionDef: Walker._s_skip, ast.ClassDef: Walker._s_class,
    ast.Assign: Walker._s_assign, ast.AnnAssign: Walker._s_annassign, ast.AugAssign: Walker._s_augassign,
    ast.Return: Walker._s_return, ast.Raise: Walker._s_raise, ast.Break: Walker._s_jump, ast.Continue: Walker._s_jump,
    ast.If: Walker._s_if, ast.For: Walker.loop, ast.AsyncFor: Walker.loop, ast.While: Walker.loop,
    ast.With: Walker._s_with, ast.AsyncWith: Walker._s_with, ast.Try: Walker._s_try, ast.TryStar: Walker._s_try,
    ast.Match: Walker._s_match, ast.Global: Walker._s_global, ast.Assert: Walker._s_assert,
    ast.Delete: Walker._s_delete, ast.Expr: Walker._s_expr,
}
_EXPRESSIONS = {
    ast.Lambda: Walker._e_nothing, ast.Constant: Walker._e_constant, ast.Name: Walker.name,
    ast.Attribute: Walker.attribute, ast.Call: Walker.call, ast.JoinedStr: Walker._e_joined,
    ast.BinOp: Walker._e_binop, ast.Compare: Walker._e_test, ast.UnaryOp: Walker._e_test,
    ast.IfExp: Walker._e_ifexp, ast.NamedExpr: Walker._e_named, ast.Subscript: Walker._e_subscript,
    ast.Tuple: Walker._e_tuple, ast.List: Walker._e_collection, ast.Set: Walker._e_collection,
    ast.Dict: Walker._e_dict, ast.ListComp: Walker._e_comprehension, ast.SetComp: Walker._e_comprehension,
    ast.GeneratorExp: Walker._e_comprehension, ast.DictComp: Walker._e_comprehension,
    ast.Yield: Walker._e_yield, ast.YieldFrom: Walker._e_yield, ast.Await: Walker._e_inner,
    ast.Starred: Walker._e_inner,
}


def _decorated(node, name: str) -> bool:
    return any(_dotted(d) == name for d in node.decorator_list)


def _bind(fn: Function, e: ast.expr, args: list[Value], kwargs: dict[str | None, Value]) -> dict[str, Value]:
    """Parameter name -> value passed, for positional, *args, keyword and **kwargs arguments."""
    a = fn.node.args
    names = [x.arg for x in (*a.posonlyargs, *a.args)]
    bound: dict[str, Value] = {}

    def add(targets: list[str], v: Value) -> None:
        for t in targets:
            bound[t] = join([bound[t], v]) if t in bound else v

    nodes = e.args if isinstance(e, ast.Call) else []
    offset = len(args) - len(nodes)
    for i, v in enumerate(args):
        starred = i >= offset and isinstance(nodes[i - offset], ast.Starred)
        targets = names[i:] if starred else names[i:i + 1]
        add(targets or ([a.vararg.arg] if a.vararg else []), v)
    for k, v in kwargs.items():
        if k is None:
            add([p for p in fn.params if p not in bound], v)
        else:
            add([k] if k in fn.params else [a.kwarg.arg] if a.kwarg else [], v)
    return bound


def _dict_view(method: str, owner: Value, args: list[Value]) -> Value | None:
    """d.items(), d.keys(), d.values() of a dict whose keys are known apart from the values."""
    if method == "items":
        if args:
            return None
        keys = owner.keys or Value()  # the caller checked that the keys are known
        return Value(owner.labels, items=None, keys=replace(owner.plain(), items=(keys, Value(owner.labels))))
    if method == "keys":
        return owner.keys
    return Value(owner.labels, sql=owner.sql)


def _builtin_call(e: ast.Call, full: str, owner: Value, args: list[Value],
                  kwargs: dict[str | None, Value]) -> Value | None:
    """sorted, list, zip, enumerate, dict and re.sub keep track of what they move."""
    if full in ("sorted", "list", "set", "reversed", "iter", "frozenset") and args:
        return args[0].iterated()
    if full == "zip" and len(args) > 1:
        everything = join([owner, *args, *kwargs.values()])
        return replace(everything.plain(), keys=replace(everything.plain(), items=tuple(a.iterated() for a in args)))
    if full == "enumerate" and args:
        return replace(args[0].plain(), keys=replace(args[0].plain(), items=(Value(), args[0].iterated())))
    if full == "dict" and not args:
        return replace(join([owner, *args, *kwargs.values()]).plain(), keys=Value())
    if full == "re.sub" and len(args) == 3 and not kwargs:
        left = _left_by_sub(e.args[0], e.args[1])
        if left is not None:
            return args[2].plain().cleaned(_safe_with(left))
    return None


def _sink_of(e: ast.Call, full: str, method: str, owner: Value, args: list[Value],
             kwargs: dict[str | None, Value], first: Value) -> tuple[str, Value] | None:
    """The dangerous operation this call performs, and the value that reaches it."""
    if full in SHELL_MAYBE:  # subprocess.run & co.: a shell only with shell=True or ["bash", "-c", ...]
        return ("shell", first) if _shell_call(e) else None
    return _exec_sink(e, full, method, first) or _data_sink(e, full, method, owner, args, kwargs, first)


def _exec_sink(e: ast.Call, full: str, method: str, first: Value) -> tuple[str, Value] | None:
    """Operations that run the data: a shell, Python code, a deserialization."""
    if full in SHELL_ALWAYS or method == "exec_command":
        return "shell", first
    if full in CODE or method == "from_string":
        return "code", first
    if full in DESERIALIZE or (full == "yaml.load" and not _safe_loader(e)):
        return "deserialization", first
    return None


def _data_sink(e: ast.Call, full: str, method: str, owner: Value, args: list[Value],
               kwargs: dict[str | None, Value], first: Value) -> tuple[str, Value] | None:
    """Operations where the data chooses a file, a query or an address."""
    return _file_sql_sink(e, full, method, owner, args, kwargs, first) or _web_sink(e, full, args, kwargs, first)


def _file_sql_sink(e: ast.Call, full: str, method: str, owner: Value, args: list[Value],
                   kwargs: dict[str | None, Value], first: Value) -> tuple[str, Value] | None:
    """The data chooses a file or writes the text of a query."""
    if full in PATHS:
        return "path", first
    if method in PATH_METHODS and not args[1:] and owner.labels:
        return "path", owner
    if full in SQL_CALLS or (method in SQL_METHODS and (first.sql or _sql_object(e))):
        return "sql", first
    framework = _framework_sql(e, full, method, args, kwargs, first)
    if framework is not None:
        return "sql", framework
    return None


def _web_sink(e: ast.Call, full: str, args: list[Value], kwargs: dict[str | None, Value],
              first: Value) -> tuple[str, Value] | None:
    """The data chooses an address to contact or to send the browser to, or becomes HTML."""
    if NET_CALLS.fullmatch(full):
        return "url", args[1] if full.endswith(".request") and len(args) > 1 else kwargs.get("url", first)
    if full in REDIRECTS:
        return "redirect", kwargs.get("url", kwargs.get("to", first))
    if full in HTML_ALWAYS or (full in HTML_DEFAULT and _html_type(e, full)):
        return "html", kwargs.get("content", kwargs.get("response", first))
    return None


def _html_type(e: ast.Call, full: str) -> bool:
    """La risposta e' HTML: nessun tipo dichiarato (text/html di serie) o un tipo html. Starlette e FastAPI senza
    tipo non mettono text/html."""
    for k in e.keywords:
        if k.arg in ("content_type", "mimetype", "media_type") and isinstance(k.value, ast.Constant):
            return "html" in str(k.value.value).lower()
        if k.arg in ("content_type", "mimetype", "media_type"):
            return False  # un tipo calcolato: non si sa
    return not full.startswith(("starlette.", "fastapi."))


def _framework_sql(e: ast.Call, full: str, method: str, args: list[Value], kwargs: dict[str | None, Value],
                   first: Value) -> Value | None:
    """SQL text given to SQLAlchemy (text, literal_column) or Django (raw, extra, RawSQL)."""
    if full in SQLA_TEXT or full in DJANGO_RAWSQL or (method == "query" and first.sql):
        return first
    if method == "raw" and (first.sql or re.search(r"\.objects$", _dotted(getattr(e.func, "value", None)) or "")):
        return first  # Model.objects.raw(sql, params): params are safe, the text is not
    if method == "extra":
        return join([args[i] for i in (0, 1, 3, 4) if i < len(args)] + [v for k, v in kwargs.items() if k in EXTRA_SQL])
    return None


def _sqlalchemy(e: ast.Call, full: str, method: str, owner: Value, args: list[Value]) -> Value | None:
    """Queries built by SQLAlchemy: the values they receive are bound parameters, their rows are data."""
    if full in SQLA_TEXT or full in SQLA_BUILDERS:
        return Value(cls=STATEMENT)  # text(): its text is checked as a sink; the rest are parameters
    if owner.cls == STATEMENT:
        if method == "bindparams":
            return owner
        return Value() if method in SQLA_FETCH else Value(cls=STATEMENT)
    if method == "query" and not (args and args[0].sql) and _sql_object(e):
        return Value(cls=STATEMENT)  # session.query(Model): the ORM of SQLAlchemy
    return None


def _pydantic_dataclass(d: ast.expr, mod: Module) -> bool:
    name = _dotted(d.func if isinstance(d, ast.Call) else d) or ""
    return name.endswith("dataclass") and "pydantic" in mod.imports.get(name.split(".")[0], "")


def _letters(e: ast.Tuple | ast.List | ast.Set) -> str | None:
    """`c in ("-", "_")`: the characters, if every element is one character."""
    items = [x.value if isinstance(x, ast.Constant) else None for x in e.elts]
    letters = [x for x in items if isinstance(x, str) and len(x) == 1]
    return "".join(letters) if len(letters) == len(items) else None


def _shell_call(e: ast.Call) -> bool:
    shell = next((k.value for k in e.keywords if k.arg == "shell"), None)
    return bool(isinstance(shell, ast.Constant) and shell.value or _runs_shell(e))


def _sql_object(e: ast.Call) -> bool:
    return bool(SQL_NAMES.search((_dotted(getattr(e.func, "value", None)) or "").split(".")[-1]))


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


def _prefissi(arg: ast.expr) -> tuple[str, ...] | None:
    """I prefissi di `x.startswith(...)` scritti nel codice: un testo o una tupla di testi."""
    elementi = arg.elts if isinstance(arg, ast.Tuple) else [arg]
    testi = tuple(e.value for e in elementi if isinstance(e, ast.Constant) and isinstance(e.value, str))
    return testi if testi and len(testi) == len(elementi) else None


def _redirect_da_prefissi(prefissi: tuple[str, ...] | None) -> tuple[frozenset, frozenset]:
    """Cosa prova per un redirect `x.startswith(prefissi)` quando e' vero e quando e' falso."""
    if not prefissi:
        return frozenset(), frozenset()
    falso = frozenset({"redirect-non-doppia"}) if "//" in prefissi else frozenset()
    if all(re.match(r"/[^/\\]", p) or re.match(r"https?://[^/\s?#]+[/?#]", p) for p in prefissi):
        return frozenset({"redirect"}), falso          # "/ordini/", "https://sito.it/": la destinazione e' fissata
    if all(p.startswith("/") and not p.startswith("//") for p in prefissi):
        return frozenset({"redirect-da-radice"}), falso  # "/" da solo: anche //altro-sito comincia cosi'
    return frozenset(), falso


def _apply(env: Env, valid: dict[str, frozenset]) -> Env:
    out = dict(env)
    for name, kinds in valid.items():
        if name in out:
            out[name] = out[name].cleaned(kinds)
    return out


def _checked(e: ast.expr) -> str | None:
    """Variable a test talks about: `x`, `x.lower()`, `x.strip()`."""
    if isinstance(e, ast.Call) and isinstance(e.func, ast.Attribute) and e.func.attr in ("lower", "upper", "strip"):
        e = e.func.value
    return e.id if isinstance(e, ast.Name) else None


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


def _all_of(found: list[frozenset | None]) -> frozenset | None:
    """Operations safe for every alternative of a type (Optional[X], X | Y, list[X])."""
    if not found or any(k is None for k in found):
        return None
    return frozenset.intersection(*found)  # type: ignore[arg-type]


def _is_none_type(e: ast.expr) -> bool:
    return (isinstance(e, ast.Constant) and e.value is None) or _dotted(e) in ("None", "NoneType")


def _call_name(e: ast.Call) -> str:
    return (_dotted(e.func) or "").split(".")[-1]


def _injected(a: ast.arg) -> bool:
    """`db: Annotated[Session, Depends(get_db)]`: a value given by the program, not by the request."""
    ann = a.annotation
    if not (isinstance(ann, ast.Subscript) and (_dotted(ann.value) or "").endswith("Annotated")
            and isinstance(ann.slice, ast.Tuple)):
        return False
    return any(isinstance(x, ast.Call) and _call_name(x) in ("Depends", "Security") for x in ann.slice.elts[1:])


def _validated_fields(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    """Fields named by @field_validator("a", "b") or @validator("a")."""
    out: list[str] = []
    for d in fn.decorator_list:
        if isinstance(d, ast.Call) and _call_name(d) in ("field_validator", "validator"):
            out += [a.value for a in d.args if isinstance(a, ast.Constant) and isinstance(a.value, str)]
    return out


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


def _safe_with(chars: str) -> frozenset:
    """Operations that are safe for a text made of letters, digits and these characters."""
    extra = {c for c in chars if not c.isalnum()}
    return frozenset(k for k, allowed in EXTRA_CHARS.items() if extra <= allowed) | (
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
    return new.value + "".join(c for c in map(chr, range(128)) if not c.isalnum() and not rx.search(c))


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


def _runs_shell(e: ast.Call) -> bool:
    """["bash", "-c", text] or ["cmd", "/c", text]: a shell even without shell=True."""
    if not (e.args and isinstance(e.args[0], (ast.List, ast.Tuple))):
        return False
    words = [str(x.value).lower() for x in e.args[0].elts if isinstance(x, ast.Constant)]
    return (bool(words) and re.split(r"[\\/]", words[0])[-1].removesuffix(".exe") in ("sh", "bash", "zsh", "cmd", "powershell", "pwsh")
            and any(w in ("-c", "/c", "-command", "/k") for w in words[1:]))


def _safe_loader(e: ast.Call) -> bool:
    loaders = [k.value for k in e.keywords if k.arg == "Loader"] + e.args[1:2]
    return any("Safe" in (_dotted(x) or "") or "Base" in (_dotted(x) or "") for x in loaders)


def analyze(sources: dict[str, str], solo_qui=None) -> tuple[list[Finding], Analysis]:
    """`solo_qui(file)`: perche' le richieste web che entrano da quel file arrivano solo da questo computer (un testo
    per la nota), o None. Con un motivo il risultato scende di un livello (vedi ascolto.py)."""
    an = Analysis(sources)
    an.run()
    out = []
    for (kind, path, line), (origin, trace) in sorted(an.hits.items()):
        steps = [(origin.path, origin.line, M_("entra: {cosa}", cosa=origin.what)), *trace, (path, line, M_("usati qui"))]
        files = {p for p, _, _ in steps}
        # The message has no line numbers of its own: they are in the trace.
        f = Finding(
            tool="flow", rule_id=f"external-to-{kind}", severity=SEVERITY[kind][origin.who], category=Category.SECURITY,
            message=M_("Dati esterni ({cosa}) {perche}", cosa=origin.what, perche=MESSAGE[kind]), path=path, line=line, cwe=[CWE[kind]],
            confidence="high" if len(files) == 1 and not trace else "medium",
            trace=[list(s) for s in steps])
        if origin.who == "web" and solo_qui is not None and (motivo := solo_qui(origin.path)):
            f.downgrade(motivo)
        out.append(f)
    return out, an


def _solo_qui(ctx: ProjectContext, cfg: Config, sources: dict[str, str]):
    """Il motivo per cui le richieste web di un file arrivano solo da questo computer: [contesto] esposto = "locale",
    o tutti i server che servono quel file ascoltano su 127.0.0.1, localhost o ::1."""
    if cfg.esposto == "internet":
        return None
    if cfg.esposto == "locale":
        motivo = M_('il programma gira solo in locale ([contesto] esposto = "locale" in .tcv.toml): la richiesta web '
                    "arriva solo da questo computer")
        return lambda rel: motivo
    if not any(re.search(r"uvicorn|gunicorn|hypercorn|waitress|aiohttp|\.run\(", t) for t in sources.values()) \
            and not any(PurePosixPath(f).name.lower().startswith(("dockerfile", "procfile")) for f in ctx.files):
        return None
    from tcv.tools.ascolto import Ascolti
    ascolti: list = []  # letti alla prima richiesta web trovata: cercare gli avvii dei server costa
    visti: dict[str, Testo | None] = {}

    def motivo(rel: str):
        if rel not in visti:
            if not ascolti:
                ascolti.append(Ascolti(ctx.root, ctx.files, sources, ctx.is_test_path))
            avvii = ascolti[0].servito_solo_qui(rel)
            visti[rel] = None if not avvii else M_(
                "il server web che risponde a questa richiesta ascolta solo su questo computer ({host}; avvio in "
                "{dove}): dalla rete non si raggiunge", host=", ".join(dict.fromkeys(a.host for a in avvii)),
                dove=", ".join(a.dove for a in avvii[:3]) + (f" (+{len(avvii) - 3})" if len(avvii) > 3 else ""))
        return visti[rel]
    return motivo


# Gli import di un file letti senza analizzarlo (vicini(): costa poco anche su centinaia di file)
_IMPORT = re.compile(r"^[ \t]*import[ \t]+([\w. \t,]+)", re.MULTILINE)
_FROM = re.compile(r"^[ \t]*from[ \t]+(\.*)([\w.]*)[ \t]+import[ \t]+(\([^)]*\)|[^\n#]*)", re.MULTILINE)


def _modulo(rel: str) -> tuple[str, bool]:
    """Il nome del modulo di un file e se e' un pacchetto (__init__.py), come li calcola Analysis."""
    parts = list(PurePosixPath(rel).with_suffix("").parts)
    package = bool(parts) and parts[-1] == "__init__"
    if package:
        parts.pop()
    return ".".join(parts) or "__init__", package


def _importati(rel: str, testo: str) -> set[str]:
    """I nomi dei moduli che il file importa (con i possibili sottomoduli di `from x import a`), relativi risolti."""
    nome, package = _modulo(rel)
    out: set[str] = set()
    for m in _IMPORT.finditer(testo):
        out |= {n.split()[0] for n in m.group(1).split(",") if n.split()}
    for m in _FROM.finditer(testo):
        punti, base = len(m.group(1)), m.group(2)
        if punti:
            parti = [] if nome == "__init__" else nome.split(".")   # l'__init__.py nella radice non ha nome
            parti = parti[:max(0, len(parti) - punti + (1 if package else 0))]
            base = ".".join([*parti, *([base] if base else [])])
        elenco = re.sub(r"#[^\n]*", "", m.group(3)).strip("() \t\\")
        nomi = [n.split()[0] for n in elenco.split(",") if n.split()]
        out |= {base} | {f"{base}.{n}" if base else n for n in nomi if n != "*"}
    return {n for n in out if n}


# Chi usa un server web o la rete: da li' entrano i dati esterni che contano di piu' (vicini())
_RETE = re.compile(r"flask|fastapi|starlette|django|aiohttp|tornado|bottle|falcon|sanic|litestar|quart|websocket"
                   r"|socket|requests|httpx|urllib")


def vicini(scelti: list[str], sources: dict[str, str]) -> list[str]:
    """Scansione parziale: i file dati, quelli che importano e, fra quelli che li importano, chi usa un server web o
    la rete (da li' entrano i dati che arrivano ai file dati). Un passo in ogni verso; un nome di modulo vale per
    tutti i file con quel nome in fondo al percorso: meglio un file in piu' che uno in meno."""
    per_suffisso: dict[str, set[str]] = {}
    for rel in sources:
        parti = _modulo(rel)[0].split(".")
        for i in range(len(parti)):
            per_suffisso.setdefault(".".join(parti[i:]), set()).add(rel)
    importa = {rel: {f for n in _importati(rel, testo) for f in per_suffisso.get(n, ())} - {rel}
               for rel, testo in sources.items()}
    dati = {rel for rel in scelti if rel in sources}
    vicini_ = set(dati)
    for rel in dati:
        vicini_ |= importa[rel]
    vicini_ |= {rel for rel, quali in importa.items() if quali & dati and _RETE.search(sources[rel])}
    return sorted(vicini_)


class Flow(Tool):
    name = "flow"
    description = N_("Interno: segue i dati esterni tra funzioni, classi e file Python fino alle operazioni pericolose")
    builtin = True
    cacheable = True

    def applicable(self, ctx):
        return ctx.has_language("python"), tr("nessun file Python")

    def cache_options(self, cfg: Config) -> dict:
        return {"esposto": cfg.esposto}

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        sources = {}
        for rel in ctx.files:
            if rel.endswith((".py", ".pyw")):
                testo = leggi_testo(ctx.root / rel)
                if testo is None:
                    ctx.segna_non_testo(self.name, rel)
                    continue
                sources[rel] = testo
        analizzati = sources
        if ctx.changed is not None:
            # scansione parziale: l'analisi di tutto il progetto costa secondi; i flussi che passano dai file dati
            # entrano o escono quasi sempre da un file vicino. Gli altri li segue la scansione completa.
            analizzati = {rel: sources[rel] for rel in vicini(ctx.scan_files, sources)}
        findings, an = analyze(analizzati, _solo_qui(ctx, cfg, sources))
        for rel in an.unreadable:  # sintassi di un Python piu' nuovo: finisce fra le lacune di copertura
            ctx.segna_sintassi(self.name, rel, albero_python(sources[rel])[1])
        detail = f"{len(an.functions)} funzioni in {len(an.modules)} file"
        if ctx.changed is not None:
            detail += tr("; scansione parziale: i file dati, quelli che importano e quelli che li importano e usano la "
                         "rete ({n} su {tutti}; tutti i flussi li segue la scansione completa)",
                         n=len(analizzati), tutti=len(sources))
        if an.unreadable:
            detail += f"; non leggibili: {', '.join(an.unreadable[:5])}"
        if an.too_deep:
            detail += f"; troppo annidate: {', '.join(sorted(an.too_deep)[:5])}"
        return findings, detail
