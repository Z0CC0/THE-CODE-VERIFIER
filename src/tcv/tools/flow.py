"""Built-in data-flow analysis for Python, across functions, classes and files.

It follows data that comes from outside (web requests, chat messages, network
responses, user input) until it reaches an operation that can be abused: shell
commands, eval, pickle, SQL text, file paths, addresses to contact.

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
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.tools.base import Tool

MAX_ROUNDS = 12
MAX_TRACE = 12
KINDS = ("shell", "code", "deserialization", "sql", "path", "url")
ALL = frozenset(KINDS)

# Who controls the data: "web" anyone (requests, chat messages), "net" the
# server that was contacted, "local" whoever starts the program.
SEVERITY = {
    "shell": {"web": Severity.CRITICAL, "net": Severity.HIGH, "local": Severity.MEDIUM},
    "code": {"web": Severity.CRITICAL, "net": Severity.HIGH, "local": Severity.MEDIUM},
    "deserialization": {"web": Severity.CRITICAL, "net": Severity.HIGH, "local": Severity.MEDIUM},
    "sql": {"web": Severity.HIGH, "net": Severity.HIGH, "local": Severity.MEDIUM},
    "path": {"web": Severity.HIGH, "net": Severity.MEDIUM},  # local: opening the file you ask for is normal
    "url": {"web": Severity.MEDIUM},
}
CWE = {"shell": "CWE-78", "code": "CWE-94", "deserialization": "CWE-502", "sql": "CWE-89",
       "path": "CWE-22", "url": "CWE-918"}
MESSAGE = {
    "shell": "arrivano a un comando di sistema: chi li controlla puo' eseguire comandi. Usare una lista di "
             "argomenti senza shell=True, oppure shlex.quote",
    "code": "vengono eseguiti come codice Python: chi li controlla puo' fare qualunque cosa",
    "deserialization": "vengono ricostruiti con un formato che esegue codice: usare JSON o yaml.safe_load",
    "sql": "finiscono nel testo di una query SQL: passarli come parametri (? oppure %s)",
    "path": "diventano un percorso di file: con ../ si esce dalla cartella prevista. Controllare con "
            "is_relative_to dopo resolve()",
    "url": "decidono l'indirizzo da contattare: il server puo' essere usato per raggiungere la rete interna",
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
                 "urllib.parse.quote": {"path", "url", "shell"}, "json.dumps": {"code"}, "repr": {"code"}}
VALIDATORS = {"isdigit", "isalpha", "isalnum", "isidentifier", "isnumeric", "isdecimal", "fullmatch", "is_relative_to"}
# Symbols that, next to letters and digits, still leave a text harmless ("path" is in _safe_with).
EXTRA_CHARS = {"shell": set("@+=:,./-_"), "sql": set("_."), "code": set("_"), "url": set("_-"), "deserialization": set()}
ONE_CHAR = re.compile(r"(?:\[\^?(?:\\.|[^\]\\])+\]|\\[WD])\+?")
MUTATORS = {"append", "add", "insert", "extend", "update", "setdefault", "put", "put_nowait", "appendleft"}
SCALARS = {"int", "float", "bool", "Decimal", "datetime", "date", "UUID"}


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

    def cleaned(self, kinds: Iterable[str]) -> Value:
        kinds = frozenset(kinds)
        return self.map(lambda o, c, t: (o, c | kinds, t))

    def map(self, change) -> Value:
        """Apply `change(origin, clean, trace)` to every origin; None drops it."""
        labels = dict((r[0], (r[1], r[2])) for r in (change(o, c, t) for o, (c, t) in self.labels.items()) if r)
        return Value(labels, self.cls, self.sql, tuple(v.map(change) for v in self.items) if self.items else None,
                     self.keys.map(change) if self.keys else None)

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
    known = [v for v in values if v.labels or v.items or v.keys]
    if known and all(v.items and len(v.items) == len(known[0].items or ()) for v in known):
        out.items = tuple(join(x) for x in zip(*(v.items or () for v in known), strict=True))
    if known and all(v.keys for v in known):
        out.keys = join(v.keys for v in known if v.keys)
    return out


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
        for node in ast.walk(mod.tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    target = a.name if a.asname else a.name.split(".")[0]
                    mod.imports[a.asname or target] = self._find_module(target, mod) or target
            elif isinstance(node, ast.ImportFrom):
                base = node.module or ""
                if node.level:
                    parts = mod.name.split(".")
                    parts = parts[:len(parts) - node.level + (1 if mod.package else 0)]
                    base = ".".join([*parts, *([base] if base else [])])
                else:
                    base = self._find_module(base, mod) or base
                for a in node.names:
                    mod.imports[a.asname or a.name] = f"{base}.{a.name}" if base else a.name

        def visit(body, prefix, cls, outer):
            for node in body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    qual = f"{prefix}.{node.name}"
                    self.functions[qual] = Function(qual, mod, node, cls, outer)
                    visit(node.body, qual, None, qual)
                elif isinstance(node, ast.ClassDef):
                    qual = f"{prefix}.{node.name}"
                    self.classes[qual] = Class(qual, mod, node.bases)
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
            [_shape(x) for x in v.items] if v.items else None, _shape(v.keys) if v.keys else None)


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


def _merge_env(envs: list[Env | None]) -> Env | None:
    alive = [e for e in envs if e is not None]
    if not alive:
        return None
    if len(alive) == 1:
        return dict(alive[0])
    names = {n for e in alive for n in e}
    return {n: join([e[n] for e in alive if n in e]) for n in names}


class Walker:
    """Walks one function (or the top level of a module)."""

    def __init__(self, an: Analysis, mod: Module, fn: Function | None):
        self.an, self.mod, self.fn = an, mod, fn
        self.scope = fn.qual if fn else mod.name
        self.summary = Summary()
        self.loops: list[list[Env]] = []
        self.global_names: set[str] = set()
        self.reads: set[tuple] = set()

    # ------------------------------------------------------------ entries
    def module(self) -> None:
        self.block(self.mod.tree.body, {})

    def function(self) -> None:
        fn = self.fn
        assert fn is not None
        env: Env = {}
        web, safe = self._route(fn.node)
        args = fn.node.args
        static = any(_dotted(d) == "staticmethod" for d in fn.node.decorator_list)
        positional = [*args.posonlyargs, *args.args]
        defaults = dict(zip([a.arg for a in reversed(positional)], reversed(args.defaults), strict=False))
        for i, a in enumerate([*positional, *args.kwonlyargs, *(x for x in (args.vararg, args.kwarg) if x)]):
            cls = self.an.class_of(a.annotation, self.mod)
            if i == 0 and fn.cls and not static and positional:
                env[a.arg] = Value(cls=fn.cls)
                continue
            if _dotted(a.annotation) and (_dotted(a.annotation) or "").split(".")[-1] in SCALARS:
                env[a.arg] = Value()
                continue
            v = Value({Param(a.arg): (frozenset(), ())}, cls)
            injected = isinstance(defaults.get(a.arg), ast.Call)  # FastAPI Depends(...)
            if web and a.arg not in safe and not injected:
                src = Source("web", f"parametro '{a.arg}' della richiesta web", self.mod.path, a.lineno)
                v.labels[src] = (frozenset(), ())
            env[a.arg] = v
        self.block(fn.node.body, env)
        if self.summary.key() != fn.summary.key():
            fn.summary = self.summary
            self.an.changed.add(("function", fn.qual))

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
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return env
        if isinstance(s, ast.ClassDef):
            self.block([x for x in s.body if not isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef))], dict(env))
        elif isinstance(s, ast.Assign):
            v = self.eval(s.value, env)
            for t in s.targets:
                self.assign(t, v, env, s.value)
        elif isinstance(s, ast.AnnAssign):
            v = self.eval(s.value, env) if s.value else Value()
            v = replace(v, cls=v.cls or self.an.class_of(s.annotation, self.mod))
            self.assign(s.target, v, env, s.value)
        elif isinstance(s, ast.AugAssign):
            self.assign(s.target, join([self.eval(s.target, env), self.eval(s.value, env)]), env)
        elif isinstance(s, ast.Return):
            v = self.eval(s.value, env) if s.value else Value()
            self.summary.returns = join([self.summary.returns, v])
            return None
        elif isinstance(s, ast.Raise):
            for x in (s.exc, s.cause):
                self.eval(x, env)
            return None
        elif isinstance(s, (ast.Break, ast.Continue)):
            if self.loops:
                self.loops[-1].append(dict(env))
            return None
        elif isinstance(s, ast.If):
            self.eval(s.test, env)
            yes, no = self.guards(s.test)
            return _merge_env([self.block(s.body, _apply(env, yes)), self.block(s.orelse, _apply(env, no))])
        elif isinstance(s, (ast.For, ast.AsyncFor, ast.While)):
            return self.loop(s, env)
        elif isinstance(s, (ast.With, ast.AsyncWith)):
            for item in s.items:
                v = self.eval(item.context_expr, env)
                if item.optional_vars:
                    self.assign(item.optional_vars, v, env)
            return self.block(s.body, env)
        elif isinstance(s, (ast.Try, ast.TryStar)):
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
        elif isinstance(s, ast.Match):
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
        elif isinstance(s, ast.Global):
            self.global_names |= set(s.names)
        elif isinstance(s, ast.Assert):
            self.eval(s.test, env)
            return _apply(env, self.guards(s.test)[0])
        elif isinstance(s, ast.Delete):
            for t in s.targets:
                if isinstance(t, ast.Name):
                    env.pop(t.id, None)
        elif isinstance(s, ast.Expr):
            self.eval(s.value, env)
            if _dotted(s.value) in ("sys.exit", "exit", "quit", "os._exit") and isinstance(s.value, ast.Call):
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
            parts = value.elts if isinstance(value, (ast.Tuple, ast.List)) else []
            exact = len(parts) == len(target.elts) and not any(isinstance(x, ast.Starred) for x in (*parts, *target.elts))
            values = [self.eval(p, env) for p in parts] if exact else [v.iterated()] * len(target.elts)
            if not exact and v.items and len(v.items) == len(target.elts):
                values = list(v.items)
            for t, x in zip(target.elts, values, strict=True):
                self.assign(t, x, env)
        elif isinstance(target, ast.Starred):
            self.assign(target.value, v, env)
        elif isinstance(target, ast.Attribute):
            self.store_attr(target, v, env)
        elif isinstance(target, ast.Subscript):
            self.absorb(target.value, v, env, self.eval(target.slice, env))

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
        none: dict[str, frozenset] = {}
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            yes, no = self.guards(test.operand, mixed)
            return no, yes
        if isinstance(test, ast.BoolOp):
            conj = isinstance(test.op, ast.And)
            both: dict[str, frozenset] = {}  # every part holds: what each one proves
            for v in test.values:
                for n, kinds in self.guards(v, mixed)[0 if conj else 1].items():
                    both[n] = both.get(n, frozenset()) | kinds
            some = [self.guards(v, True)[1 if conj else 0] for v in test.values]  # one holds: what all prove
            either = {n: frozenset.intersection(*(p[n] for p in some)) for n in some[0] if all(n in p for p in some)}
            return (both, either) if conj else (either, both)
        if isinstance(test, ast.Compare) and len(test.ops) == 1:
            name = _checked(test.left)
            op, right = test.ops[0], test.comparators[0]
            constant = isinstance(right, ast.Constant) or _constant_list(right) or (_dotted(right) or "x").split(".")[-1].isupper()
            if name and isinstance(op, (ast.In, ast.NotIn)):
                chars = self.characters(right, mixed)
                if chars is None and isinstance(right, ast.Constant):
                    return none, none
                found = {name: ALL if chars is None else _safe_with(chars)}
                return (found, none) if isinstance(op, ast.In) else (none, found)
            if name and constant and isinstance(op, (ast.Eq, ast.NotEq)) and not _is_none(right):
                one = right.value if isinstance(right, ast.Constant) else None
                found = {name: _safe_with(one) if mixed and isinstance(one, str) and len(one) == 1 else ALL}
                return (found, none) if isinstance(op, ast.Eq) else (none, found)
        if isinstance(test, ast.Call) and isinstance(test.func, ast.Attribute):
            attr = test.func.attr
            if attr in VALIDATORS or (attr == "match" and test.args):
                names = [_checked(test.func.value), *(_checked(a) for a in test.args)]
                kinds = frozenset({"path"}) if attr == "is_relative_to" else ALL
                return {n: kinds for n in names if n}, none
            if attr == "startswith" and (start := _checked(test.func.value)):
                return {start: frozenset({"path", "url"})}, none
        return none, none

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
            items = [x.value if isinstance(x, ast.Constant) else None for x in e.elts]
            letters = [x for x in items if isinstance(x, str) and len(x) == 1]
            return "".join(letters) if len(letters) == len(items) else None
        name = _dotted(e) or ""
        head, dot, rest = name.partition(".")
        full = self.mod.imports.get(head, "") + dot + rest
        if full.startswith("string."):
            known = getattr(string, full.removeprefix("string."), None)
            return known if isinstance(known, str) else None
        return self.mod.texts.get(name)

    # -------------------------------------------------------- expressions
    def eval(self, e: ast.expr | None, env: Env) -> Value:
        if e is None or isinstance(e, ast.Lambda):
            return Value()
        if isinstance(e, ast.Constant):
            return Value(sql=isinstance(e.value, str) and bool(SQL_TEXT.search(e.value)))
        if isinstance(e, ast.Name):
            return self.name(e, env)
        if isinstance(e, ast.Attribute):
            return self.attribute(e, env)
        if isinstance(e, ast.Call):
            return self.call(e, env)
        if isinstance(e, ast.JoinedStr):
            v = join(self.eval(x.value if isinstance(x, ast.FormattedValue) else x, env).plain() for x in e.values)
            text = "".join(str(x.value) if isinstance(x, ast.Constant) else " x " for x in e.values)
            return self.composed(v, text)
        if isinstance(e, ast.BinOp):
            v = join([self.eval(e.left, env).plain(), self.eval(e.right, env).plain()])
            return self.composed(v, _leading_text(e.left)) if isinstance(e.op, (ast.Add, ast.Mod)) else v
        if isinstance(e, (ast.Compare, ast.UnaryOp)):
            for x in ast.iter_child_nodes(e):
                if isinstance(x, ast.expr):
                    self.eval(x, env)
            return Value()
        if isinstance(e, ast.IfExp):
            self.eval(e.test, env)
            yes, no = self.guards(e.test)
            return join([self.eval(e.body, _apply(env, yes)), self.eval(e.orelse, _apply(env, no))])
        if isinstance(e, ast.NamedExpr):
            v = self.eval(e.value, env)
            self.assign(e.target, v, env)
            return v
        if isinstance(e, ast.Subscript):
            if _dotted(e.value) == "sys.argv" and isinstance(e.slice, ast.Constant) and e.slice.value == 0:
                return Value()
            self.eval(e.slice, env)
            v = self.eval(e.value, env)
            i = e.slice.value if isinstance(e.slice, ast.Constant) else None
            if v.items and isinstance(i, int) and i < len(v.items):
                return v.items[i]
            return Value(v.labels, sql=v.sql)
        if isinstance(e, ast.Tuple) and e.elts and not any(isinstance(x, ast.Starred) for x in e.elts):
            items = tuple(self.eval(x, env) for x in e.elts)
            return replace(join(Value(x.plain().labels, sql=x.sql) for x in items), items=items)
        if isinstance(e, (ast.List, ast.Set)):  # same shape for every element: ((name, value), (name, value))
            return replace(join(self.eval(x, env) for x in e.elts), cls=None)
        if isinstance(e, ast.Dict):
            spread = [self.eval(x, env) for k, x in zip(e.keys, e.values, strict=True) if k is None]
            v = join([self.eval(x, env).plain() for k, x in zip(e.keys, e.values, strict=True) if k is not None])
            v = Value(join([v, *(Value(x.labels) for x in spread)]).labels, sql=v.sql)
            v.keys = join([*(self.eval(k, env).plain() for k in e.keys if k), *(x.keys or Value(x.labels) for x in spread)])
            return v
        if isinstance(e, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            inner = dict(env)
            for g in e.generators:
                self.assign(g.target, self.eval(g.iter, inner).iterated(), inner)
                for test in g.ifs:
                    self.eval(test, inner)
                    inner = _apply(inner, self.guards(test)[0])
            if isinstance(e, ast.DictComp):
                return replace(self.eval(e.value, inner).plain(), keys=self.eval(e.key, inner).plain())
            return self.eval(e.elt, inner)
        if isinstance(e, (ast.Yield, ast.YieldFrom)):
            v = self.eval(e.value, env)
            self.summary.returns = join([self.summary.returns, v])
            return Value()
        if isinstance(e, (ast.Await, ast.Starred)):
            return self.eval(e.value, env)
        return join([self.eval(x, env) for x in ast.iter_child_nodes(e) if isinstance(x, ast.expr)])

    def composed(self, v: Value, text: str) -> Value:
        if SQL_TEXT.search(text):
            v = replace(v, sql=True)
        if re.match(r"https?://[^/\s]+/", text) and " x " not in text.split("/")[2]:
            v = v.cleaned({"url"})  # the host is fixed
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
        if full in LOCAL_VALUES:
            what = "argomenti del comando" if full == "sys.argv" else "variabile d'ambiente"
            return self.source("local", what if full != "sys.stdin" else "testo in ingresso", e)
        text = _dotted(e) or ""
        if e.attr in REQUEST_ATTRS and text.split(".")[-2:-1] == ["request"]:
            return self.source("web", f"richiesta web ({text})", e)
        if CHAT.search(text):
            return self.source("web", f"messaggio ricevuto ({text})", e)
        base = self.eval(e.value, env)
        if e.attr in CLEAN_ATTRS:
            return Value()
        if base.cls:
            cls = base.cls
            seen: list[Value] = []
            for name in self._lineage(cls):
                self.reads.add(("attr", name, e.attr))
                if (name, e.attr) in self.an.attrs:
                    seen.append(self.an.attrs[(name, e.attr)])
            prop = self.an.method(cls, e.attr)
            if prop and any((_dotted(d) or "").endswith("property") for d in prop.node.decorator_list):
                seen.append(self.apply(prop, e, [base], {}))
            return join([*seen, Value(base.labels)]) if base.labels else join(seen)
        self.reads.add(("global", full or ""))
        if full and full in self.an.globals:
            return self.an.globals[full]
        out = replace(base, cls=None)
        return out.cleaned({"path"}) if e.attr in ("name", "stem", "suffix") else out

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

        # code of the project: use what is known about it
        fn = self.an.functions.get(full or "")
        if full in self.an.classes:
            init = self.an.method(full, "__init__")
            made = Value(cls=full)
            if init:
                self.apply(init, e, [made, *args], kwargs)
                return made
            return replace(join(a.plain() for a in (*args, *kwargs.values())), cls=full)  # dataclass, pydantic model
        if fn and fn.cls and not any(_dotted(d) == "staticmethod" for d in fn.node.decorator_list):
            is_cls = any(_dotted(d) == "classmethod" for d in fn.node.decorator_list)
            return self.apply(fn, e, [Value(cls=fn.cls), *args] if is_cls else args, kwargs)
        if fn:
            return self.apply(fn, e, args, kwargs)
        if method and isinstance(e.func, ast.Attribute):
            cls = owner.cls
            if isinstance(e.func.value, ast.Call) and _dotted(e.func.value) == "super" and self.fn and self.fn.cls:
                bases = self._lineage(self.fn.cls)[1:]
                cls = bases[0] if bases else None
                owner = Value(cls=self.fn.cls)
            fn = self.an.method(cls, method)
            if fn:
                static = any(_dotted(d) == "staticmethod" for d in fn.node.decorator_list)
                return self.apply(fn, e, args if static else [owner, *args], kwargs)

        full = full or ""
        self.check_sinks(e, full, method, owner, args, kwargs, env)
        everything = join([owner, *args, *kwargs.values()])
        if NET_CALLS.fullmatch(full):
            return self.source("net", f"risposta di rete ({full})", e)
        if method in ("recv", "recvfrom", "recv_json", "receive_text", "receive_json"):
            return self.source("net", "dati ricevuti dalla rete", e)
        if full in LOCAL_CALLS:
            return self.source("local", "variabile d'ambiente" if "env" in full else "testo scritto dall'utente", e)
        if method in ("parse_args", "parse_known_args"):
            return self.source("local", "argomenti del comando", e)
        if full in CLEAN_CALLS or method in CLEAN_METHODS or (not method and full in SCALARS):
            return Value()
        if method in MUTATORS and isinstance(e.func, ast.Attribute):
            added = [*args[1:], *kwargs.values()] if method == "setdefault" else [*args, *kwargs.values()]
            self.absorb(e.func.value, replace(join(a.plain() for a in added), keys=args[0].keys if args else None), env,
                        args[0] if method == "setdefault" and args else None)
        if method in ("get", "pop", "setdefault") and args:  # the key chooses, it is not in the result
            return join([Value(owner.labels, sql=owner.sql), *(a.plain() for a in args[1:])])
        if method == "items" and not args and owner.keys:
            return Value(owner.labels, items=None, keys=replace(owner.plain(), items=(owner.keys, Value(owner.labels))))
        if method == "keys" and owner.keys:
            return owner.keys
        if method == "values" and owner.keys:
            return Value(owner.labels, sql=owner.sql)
        if full in ("sorted", "list", "set", "reversed", "iter", "frozenset") and args:
            return args[0].iterated()
        if full == "zip" and len(args) > 1:
            return replace(everything.plain(), keys=replace(everything.plain(), items=tuple(a.iterated() for a in args)))
        if full == "enumerate" and args:
            return replace(args[0].plain(), keys=replace(args[0].plain(), items=(Value(), args[0].iterated())))
        if full == "dict" and not args:
            return replace(everything.plain(), keys=Value())
        if full == "re.sub" and len(args) == 3 and not kwargs:
            left = _left_by_sub(e.args[0], e.args[1])
            if left is not None:
                return args[2].plain().cleaned(_safe_with(left))
        out = join(a.plain() for a in (owner, *args, *kwargs.values()))
        if method == "format" and isinstance(e.func, ast.Attribute):
            out = self.composed(out, re.sub(r"\{[^}]*\}", " x ", _leading_text(e.func.value)))
        return out.cleaned(PARTIAL_CALLS[full]) if full in PARTIAL_CALLS else out

    def apply(self, fn: Function, e: ast.expr, args: list[Value], kwargs: dict[str | None, Value]) -> Value:
        """Effect of calling a project function, from its summary."""
        self.reads.add(("function", fn.qual))
        a = fn.node.args
        names = [x.arg for x in (*a.posonlyargs, *a.args)]
        bound: dict[str, Value] = {}
        nodes = e.args if isinstance(e, ast.Call) else []
        offset = len(args) - len(nodes)
        for i, v in enumerate(args):
            starred = i >= offset and isinstance(nodes[i - offset], ast.Starred)
            targets = names[i:] if starred else names[i:i + 1]
            if not targets and a.vararg:
                targets = [a.vararg.arg]
            for t in targets:
                bound[t] = join([bound[t], v]) if t in bound else v
        for k, v in kwargs.items():
            targets = [k] if k in fn.params else [a.kwarg.arg] if a.kwarg else []
            if k is None:
                targets = [p for p in fn.params if p not in bound]
            for t in targets:
                bound[t] = join([bound[t], v]) if t in bound else v
        step = (self.mod.path, e.lineno, f"passa a {fn.node.name}()")
        for (param, kind, path, line), tail in fn.summary.sinks.items():
            for o, (clean, trace) in (bound[param].labels.items() if param in bound else ()):
                if kind not in clean:
                    self.sink(o, kind, path, line, _cut((*trace, step, *tail)))
        for (param, cls, attr), safe in fn.summary.stores.items():
            for o, (clean, trace) in (bound[param].labels.items() if param in bound else ()):
                if isinstance(o, Source):
                    self.an.merge_into(self.an.attrs, (cls, attr), Value({o: (clean | safe, _cut((*trace, step)))}))
                else:
                    key = (o.name, cls, attr)
                    self.summary.stores[key] = self.summary.stores.get(key, ALL) & (clean | safe)
        out = self.returned(fn.summary.returns, bound, step, (self.mod.path, e.lineno, f"restituito da {fn.node.name}()"))
        out.cls = out.cls or self.an.class_of(fn.node.returns, fn.module)
        return out

    def returned(self, v: Value, bound: dict[str, Value], step: Step, back: Step) -> Value:
        """A returned value, with the parameters replaced by what was passed."""
        parts = []
        for o, (clean, trace) in v.labels.items():
            if isinstance(o, Source):
                parts.append(Value({o: (clean, _cut((*trace, back)))}))
            elif o.name in bound:
                parts.append(Value({x: (c | clean, _cut((*t, step))) for x, (c, t) in bound[o.name].labels.items()}))
        return Value(join(parts).labels, v.cls, v.sql,
                     tuple(self.returned(x, bound, step, back) for x in v.items) if v.items else None,
                     self.returned(v.keys, bound, step, back) if v.keys else None)

    def sink(self, origin: Origin, kind: str, path: str, line: int, trace: tuple[Step, ...]) -> None:
        if isinstance(origin, Source):
            self.an.report(origin, kind, path, line, trace)
        else:
            self.summary.sinks.setdefault((origin.name, kind, path, line), trace)

    def check_sinks(self, e: ast.Call, full: str, method: str, owner: Value, args: list[Value],
                    kwargs: dict[str | None, Value], env: Env) -> None:
        first = args[0] if args else next(iter(kwargs.values()), Value())
        found: list[tuple[str, Value]] = []
        if full in SHELL_ALWAYS or method == "exec_command":
            found.append(("shell", first))
        elif full in SHELL_MAYBE:
            shell = next((k.value for k in e.keywords if k.arg == "shell"), None)
            if isinstance(shell, ast.Constant) and shell.value or _runs_shell(e):
                found.append(("shell", first))
        elif full in CODE or method == "from_string":
            found.append(("code", first))
        elif full in DESERIALIZE or (full == "yaml.load" and not _safe_loader(e)):
            found.append(("deserialization", first))
        elif full in PATHS:
            found.append(("path", first))
        elif method in PATH_METHODS and not args[1:] and owner.labels:
            found.append(("path", owner))
        elif full in SQL_CALLS or (method in SQL_METHODS and (
                first.sql or SQL_NAMES.search((_dotted(getattr(e.func, "value", None)) or "").split(".")[-1]))):
            found.append(("sql", first))
        elif NET_CALLS.fullmatch(full):
            url = args[1] if full.endswith(".request") and len(args) > 1 else kwargs.get("url", first)
            found.append(("url", url))
        for kind, value in found:
            for o, (clean, trace) in value.labels.items():
                if kind not in clean:
                    self.sink(o, kind, self.mod.path, e.lineno, trace)


def _cut(trace: tuple[Step, ...]) -> tuple[Step, ...]:
    return trace if len(trace) <= MAX_TRACE else (*trace[:MAX_TRACE // 2], *trace[-MAX_TRACE // 2:])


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


def analyze(sources: dict[str, str]) -> tuple[list[Finding], Analysis]:
    an = Analysis(sources)
    an.run()
    out = []
    for (kind, path, line), (origin, trace) in sorted(an.hits.items()):
        steps = [(origin.path, origin.line, f"entra: {origin.what}"), *trace, (path, line, "usati qui")]
        files = {p for p, _, _ in steps}
        # The message has no line numbers of its own: they are in the trace.
        out.append(Finding(
            tool="flow", rule_id=f"external-to-{kind}", severity=SEVERITY[kind][origin.who], category=Category.SECURITY,
            message=f"Dati esterni ({origin.what}) {MESSAGE[kind]}", path=path, line=line, cwe=[CWE[kind]],
            confidence="high" if len(files) == 1 and not trace else "medium",
            trace=[list(s) for s in steps]))
    return out, an


class Flow(Tool):
    name = "flow"
    description = "Interno: segue i dati esterni tra funzioni, classi e file Python fino alle operazioni pericolose"
    builtin = True
    cacheable = True

    def applicable(self, ctx):
        return ctx.has_language("python"), "nessun file Python"

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        sources = {}
        for rel in ctx.files:
            if rel.endswith((".py", ".pyw")):
                try:
                    sources[rel] = (ctx.root / rel).read_text(encoding="utf-8-sig", errors="replace")
                except OSError:
                    continue
        findings, an = analyze(sources)
        detail = f"{len(an.functions)} funzioni in {len(an.modules)} file"
        if an.unreadable:
            detail += f"; non leggibili: {', '.join(an.unreadable[:5])}"
        if an.too_deep:
            detail += f"; troppo annidate: {', '.join(sorted(an.too_deep)[:5])}"
        return findings, detail
