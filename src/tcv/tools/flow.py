"""Built-in data-flow analysis for Python, across functions, classes and files.

It follows data that comes from outside (web requests, chat messages, network
responses, user input) until it reaches an operation that can be abused: shell
commands, eval, pickle, SQL text, file paths, addresses to contact, HTML pages
(HTMLResponse, Response/HttpResponse, Markup, mark_safe, a Flask route that
returns an HTML string), templates and regular expressions made with the data.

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
import io
import re
import string
import sys
from argparse import ArgumentParser
from concurrent.futures import Executor, Future
from configparser import ConfigParser
from dataclasses import replace
from datetime import datetime
from email.message import Message
from http.client import HTTPResponse
from importlib.machinery import FileFinder, SourceFileLoader
from logging import Handler, Logger
from pathlib import Path, PurePosixPath
from queue import Queue
from socket import socket
from sqlite3 import Connection, Cursor
from subprocess import Popen
from tarfile import TarFile
from threading import Thread
from zipfile import ZipFile

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.letture import albero_python, leggi_testo
from tcv.lingua import M_, N_, Testo, tr
from tcv.models import Category, Finding, Severity
from tcv.tools import flow_operazioni as op
from tcv.tools.base import Tool
from tcv.tools.flow_base import (
    ALL,
    ALTRI,
    SQL_TEXT,
    TAG,
    Class,
    Env,
    Function,
    Module,
    Origin,
    Param,
    Parte,
    Source,
    Step,
    Summary,
    Value,
    _bound,
    _call_name,
    _cut,
    _decorated,
    _dotted,
    _field,
    _is_none_type,
    _key,
    _left_by_sub,
    _merge_env,
    _piano,
    _riga_di_comando,
    _safe_with,
    _shape,
    _testo_html,
    _unquoted,
    anchored_chars,
    join,
    nodi,
)
from tcv.tools.flow_controlli import NIENTE, Controlli, luogo
from tcv.tools.flow_deboli import (
    CON_BARRA,
    IN_JSON,
    PROTOCOLLO,
    PUBBLICO,
    QUOTATO,
    SOLO_TESTO,
    comuni,
    debole,
    decodificato,
    messaggio,
    note,
    protezione,
    risolto,
    unite,
)
from tcv.tools.flow_testi import sostituito

MAX_ROUNDS = 12
# Nomi di metodi che hanno anche gli oggetti di Python e delle librerie: da soli non dicono di che classe si parla
NOMI_COMUNI = {n for tipo in (
    dict, list, str, set, bytes, tuple, int, io.StringIO, io.BufferedReader, Path, FileFinder, SourceFileLoader, Logger, Handler,
    Thread, Popen, ArgumentParser, ConfigParser, ZipFile, TarFile, Connection, Cursor, datetime, re.Pattern, re.Match, Queue,
    HTTPResponse, Message, Executor, Future, socket) for n in dir(tipo)} | {
    "execute", "executemany", "fetch", "fetchone", "fetchall", "commit", "rollback", "cursor", "connect", "send", "receive", "run",
    "start", "stop", "call", "post", "put", "patch", "delete", "head", "options", "request", "save", "load", "dump", "loads",
    "dumps", "search", "match", "compile", "render", "parse", "query", "filter", "all", "first", "create", "submit", "log", "info",
    "debug", "warning", "error", "exception", "emit", "publish", "notify", "handle", "process", "add_argument", "result", "wait",
    "set", "reset", "check", "validate", "build", "apply", "register", "invoke", "print", "show", "open_file", "download", "upload",
    "find_loader", "find_module", "load_module"}   # gli ultimi: nelle versioni di Python prima della 3.12
# Chi collega un indirizzo a una funzione senza un decoratore: aiohttp, Flask, Starlette, Django
REGISTRANO = {"add_get", "add_post", "add_put", "add_patch", "add_delete", "add_route", "add_url_rule", "add_api_route",
              "add_api_websocket_route", "Route", "Rule", "path", "re_path", "get", "post", "put", "patch", "delete"}


# Who controls the data: "web" anyone (requests, chat messages), "net" the
# server that was contacted, "local" whoever starts the program.
SEVERITY = {
    "shell": {"web": Severity.CRITICAL, "net": Severity.HIGH, "local": Severity.MEDIUM},
    "code": {"web": Severity.CRITICAL, "net": Severity.HIGH, "local": Severity.MEDIUM},
    "template": {"web": Severity.CRITICAL, "net": Severity.HIGH, "local": Severity.MEDIUM},
    "deserialization": {"web": Severity.CRITICAL, "net": Severity.HIGH, "local": Severity.MEDIUM},
    "sql": {"web": Severity.HIGH, "net": Severity.HIGH, "local": Severity.MEDIUM},
    "path": {"web": Severity.HIGH, "net": Severity.MEDIUM},  # local: opening the file you ask for is normal
    "url": {"web": Severity.MEDIUM},
    "redirect": {"web": Severity.MEDIUM},
    "html": {"web": Severity.MEDIUM},
    "regex": {"web": Severity.MEDIUM},
}
NON_DA_QUI = frozenset(k for k, v in SEVERITY.items() if "local" not in v)   # cio' che chi avvia il programma puo' gia' fare
CWE = {"shell": "CWE-78", "code": "CWE-94", "deserialization": "CWE-502", "sql": "CWE-89",
       "path": "CWE-22", "url": "CWE-918", "redirect": "CWE-601", "html": "CWE-79", "template": "CWE-1336",
       "regex": "CWE-1333"}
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
    "template": M_("diventano il testo di un modello (template), che il server esegue: chi li controlla puo' leggere i "
                   "segreti del programma ed eseguire comandi. Il modello si scrive nel codice o in un file, e i dati si "
                   "passano come variabili"),
    "regex": M_("diventano un'espressione regolare: con pochi caratteri, come (a+)+$, la ricerca non finisce piu' e il "
                "programma si blocca. Cercare il testo cosi' com'e' con re.escape, o usare un motore a tempo lineare "
                "come re2"),
}

HTTP = r"(?:requests|httpx)(?:\.(?:Session|session|Client))?\.(?:get|post|put|patch|delete|head|options|request)"
NET_CALLS = re.compile(rf"{HTTP}|urllib\.request\.(?:urlopen|urlretrieve)|websocket\.create_connection")
LOCAL_CALLS = {"input", "os.getenv", "os.environ.get", "sys.stdin.read", "sys.stdin.readline"}
LOCAL_VALUES = {"sys.argv", "os.environ", "sys.stdin"}
REQUEST_ATTRS = {"args", "form", "json", "values", "cookies", "headers", "data", "files", "GET", "POST", "COOKIES",
                 "body", "query_params", "path_params", "get_json", "get_data", "stream", "url", "query_string",
                 *op.ATTRIBUTI_RICHIESTA}
CHAT = re.compile(r"(?:^|\.)(?:(?:message|effective_message|msg|channel_post)\.(?:text|caption|content)"
                  r"|callback_query\.data|(?:context|ctx)\.args)$")
ROUTES = {"route", "get", "post", "put", "patch", "delete", "websocket", "api_route"}

SHELL_ALWAYS = {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput",
                "asyncio.create_subprocess_shell", "commands.getoutput"}
SHELL_MAYBE = {f"subprocess.{f}" for f in ("run", "call", "check_call", "check_output", "Popen")}
CODE = {"eval", "exec", "builtins.eval", "builtins.exec"}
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
SQL_NAMES = re.compile(r"(?:^|_)(?:cur|cursor|conn|connection|con|db|database|session|engine|sqlite)$", re.IGNORECASE)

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
    "read_text", "read_bytes",      # Path(x).read_text(): il contenuto del file, non x (come open)
}
CLEAN_ATTRS = {"status_code", "ok", "elapsed", "returncode", "size", "shape"}
PARTIAL_CALLS = {"shlex.quote": {"shell"}, "pipes.quote": {"shell"}, "shlex.join": {"shell"},
                 "os.path.basename": {"path"}, "werkzeug.utils.secure_filename": {"path"},
                 "urllib.parse.quote": {"url", "shell", "html"}, "urllib.parse.quote_plus": {"url", "shell", "html", "path"},
                 "urllib.parse.urlencode": {"url", "shell", "html", "path"},
                 "json.dumps": {"code", IN_JSON}, "repr": {"code"}, "re.escape": {"regex"},
                 **{f"{m}.sql.{f}": {"sql"} for m in ("psycopg", "psycopg2") for f in ("Identifier", "Literal", "Placeholder")},
                 "flask.url_for": {"redirect"}, "django.urls.reverse": {"redirect"},
                 "django.shortcuts.resolve_url": {"redirect"},
                 **{f: {"html", SOLO_TESTO} for f in (
                     "html.escape", "markupsafe.escape", "flask.escape", "jinja2.escape", "django.utils.html.escape",
                     "django.utils.html.conditional_escape", "bleach.clean", "nh3.clean", "xml.sax.saxutils.escape",
                     "cgi.escape", "werkzeug.utils.escape", "markupsafe.Markup.escape", "tornado.escape.xhtml_escape",
                     "bottle.html_escape")}}
SHELL_PROTETTI = {"shlex.quote", "pipes.quote"}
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


class Analysis:
    def __init__(self, sources: dict[str, str]):
        self.modules: dict[str, Module] = {}
        self.functions: dict[str, Function] = {}
        self.classes: dict[str, Class] = {}
        self.attrs: dict[tuple[str, str], Value] = {}      # (class, attribute)
        self.globals: dict[str, Value] = {}                # module.name
        # (kind, path, line) -> who, steps, weak checks met on the way
        self.hits: dict[tuple[str, str, int], tuple[Source, tuple[Step, ...], frozenset]] = {}
        self.dopo: dict[tuple[str, str, int], object] = {}   # controlli che vengono dopo l'operazione
        self.changed: set[tuple] = set()                   # facts changed in this round
        self.reads: dict[str, set[tuple]] = {}             # unit -> facts it used
        self.unreadable: list[str] = []
        self.too_deep: set[str] = set()
        self.testi: dict[str, tuple[bool, bool]] = {}      # testo scritto nel codice -> sembra SQL, sembra HTML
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
        self.rotte: dict[str, frozenset] = {}    # funzione registrata come pagina -> parametri che sono numeri
        self.richieste: set[str] = set()         # Depends(funzione): i suoi parametri li riempie la richiesta
        self._esterne: dict[str, frozenset] = {}
        self._per_nome: dict[tuple[str, str], list[Function]] | None = None
        self.metodi = {f.node.name for f in self.functions.values() if f.cls}
        for mod in self.modules.values():
            self._registrate(mod)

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
        """Gli import del file. L'albero si percorre una volta sola: qui si mettono da parte anche le chiamate."""
        for node in nodi(mod.tree):
            if isinstance(node, ast.Call):
                if node.args:
                    mod.chiamate.append(node)
            elif isinstance(node, ast.Import):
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

    def metodo_unico(self, nome: str, vicino: Module) -> Function | None:
        """Il metodo con quel nome, se ce n'e' uno solo nello stesso file o nel progetto e il nome non e' di quelli che
        hanno anche i testi, le liste o le librerie: serve quando l'oggetto arriva da un framework e non si sa di che
        classe e'."""
        if self._per_nome is None:
            self._per_nome = {}
            for f in self.functions.values():
                if f.cls and f.node.name not in NOMI_COMUNI and not f.node.name.startswith("__"):
                    for dove in ("", f.module.name):
                        self._per_nome.setdefault((dove, f.node.name), []).append(f)
        for dove in (vicino.name, ""):
            trovati = self._per_nome.get((dove, nome), ())
            if len(trovati) == 1:
                return trovati[0]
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

    # ------------------------------------------------------------- pagine registrate a mano
    def _registrate(self, mod: Module) -> None:
        """`app.router.add_get("/x", pagina)`, `path("doc/<path:nome>", vista)`, `Depends(leggi)`: chi riceve i dati
        della richiesta senza un decoratore sopra."""
        for n in mod.chiamate:
            nome = _call_name(n)
            if nome in ("Depends", "Security"):
                self.richieste |= self._funzioni_nominate(n.args[0], mod)
            elif nome in REGISTRANO and len(n.args) + len(n.keywords) > 1:
                strada = next((a.value for a in n.args if isinstance(a, ast.Constant) and isinstance(a.value, str)), None)
                if strada is None:
                    continue
                numeri = _numeri(strada)
                for a in (*n.args, *(k.value for k in n.keywords)):
                    for qual in self._funzioni_nominate(a, mod):
                        self.rotte[qual] = numeri

    def _funzioni_nominate(self, e: ast.expr, mod: Module) -> set[str]:
        """La funzione di un nome (`views.scarica`), o i metodi di una vista a classe (`Scarica.as_view()`)."""
        if isinstance(e, ast.Call) and isinstance(e.func, ast.Attribute) and e.func.attr == "as_view":
            e = e.func.value
        nome = _dotted(e) if isinstance(e, (ast.Name, ast.Attribute)) else None
        if not nome:
            return set()
        testa, _, coda = nome.partition(".")
        pieno = self.canonical(mod.imports.get(testa, f"{mod.name}.{testa}") + (f".{coda}" if coda else ""))
        if pieno in self.functions:
            return {pieno}
        return {f"{pieno}.{m}" for m in (*op.VERBI, "__init__", "__call__") if f"{pieno}.{m}" in self.functions}

    def nome_pieno(self, e: ast.expr, mod: Module) -> str:
        """`pd.read_csv` -> pandas.read_csv, visto da quel file."""
        testa, _, coda = (_dotted(e) or "").partition(".")
        return self.canonical(mod.imports.get(testa, f"{mod.name}.{testa}") + (f".{coda}" if coda else "")) if testa else ""

    def basi_esterne(self, cls: str | None) -> frozenset:
        """Le classi di libreria da cui discende una classe del progetto."""
        if not cls or cls not in self.classes:
            return frozenset()
        if cls not in self._esterne:
            self._esterne[cls] = frozenset()   # un giro di classi che si ereditano a vicenda finisce qui
            c = self.classes[cls]
            out: set[str] = set()
            for b in c.bases:
                nostra = self.class_of(b, c.module)
                testa, _, coda = (_dotted(b) or "").partition(".")
                out |= self.basi_esterne(nostra) if nostra else {c.module.imports.get(testa, testa) + (f".{coda}" if coda else "")}
            self._esterne[cls] = frozenset(out)
        return self._esterne[cls]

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
        if name and name.split(".")[-1] in ("HttpUrl", "AnyHttpUrl"):   # un indirizzo http, ma di qualunque sito
            return frozenset({PROTOCOLLO, debole("solo-protocollo", mod.path, node.lineno)})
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

    def report(self, origin: Source, kind: str, path: str, line: int, trace: tuple[Step, ...], deboli: frozenset) -> None:
        sev = SEVERITY[kind].get(origin.who)
        if sev is None:
            return
        key = (kind, path, line)
        old = self.hits.get(key)
        if old is None or (sev.rank, -len(trace)) > (SEVERITY[kind][old[0].who].rank, -len(old[1])):
            self.hits[key] = (origin, trace, deboli)


class Walker(Controlli):
    """Walks one function (or the top level of a module)."""

    def __init__(self, an: Analysis, mod: Module, fn: Function | None):
        self.an, self.mod, self.fn = an, mod, fn
        self.scope = fn.qual if fn else mod.name
        self.summary = Summary()
        self.loops: list[list[Env]] = []
        self.global_names: set[str] = set()
        self.reads: set[tuple] = set()
        self.risolti: dict[str, str] = {}     # nome scritto qui -> nome per intero
        self.html_return = ""  # la funzione risponde a una pagina: "testo" se lo e' solo cio' che ha dei tag, "tutto"
        self.prepara()

    # ------------------------------------------------------------ entries
    def module(self) -> None:
        self.block(self.mod.tree.body, {})

    def function(self) -> None:
        fn = self.fn
        assert fn is not None
        self.html_return = self._pagina(fn)
        fine = self.block(fn.node.body, self._parameters(fn))
        if fine is not None:
            self.verita(None, fine)
        if self.summary.key() != fn.summary.key():
            fn.summary = self.summary
            self.an.changed.add(("function", fn.qual))

    def _pagina(self, fn: Function) -> str:
        """Cosa diventa HTML di cio' che la funzione restituisce."""
        if not self._route(fn)[0]:
            return ""
        for d in fn.node.decorator_list:
            for k in d.keywords if isinstance(d, ast.Call) else ():
                if k.arg == "response_class":
                    return "tutto" if (_dotted(k.value) or "").endswith("HTMLResponse") else ""
        quadri = {v.split(".")[0] for v in self.mod.imports.values()}
        return "testo" if quadri & {"flask", "quart", "bottle"} and "fastapi" not in quadri else ""

    def _parameters(self, fn: Function) -> Env:
        """The value of every parameter when the function starts."""
        env: Env = {}
        web, safe = self._route(fn)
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
            if injected:
                self._dipendenza(a, default, env)
        if fn.riga_di_comando is None:
            fn.riga_di_comando = _riga_di_comando(fn.node)
        for nome in fn.riga_di_comando:
            env[nome] = env[nome].cleaned(NON_DA_QUI)
        if [a.arg for a in args.args[:2]] == ["event", "context"]:   # AWS Lambda dietro un API Gateway
            env["event"].fields = {k: self.source("web", M_("richiesta web ({codice})", codice=f"event.{k}"), fn.node)
                                   for k in op.CHIAVI_EVENTO}
        return env

    def _dipendenza(self, a: ast.arg, default: ast.expr | None, env: Env) -> None:
        """`filtro = Depends(leggi_filtro)`: il parametro e' cio' che restituisce quella funzione."""
        chiamate = [default, *(ast.walk(a.annotation) if a.annotation is not None else ())]
        for d in chiamate:
            if isinstance(d, ast.Call) and _call_name(d) in ("Depends", "Security") and d.args:
                fn = self.an.functions.get(self.resolve(d.args[0], {}) or "")
                if fn is not None and not fn.cls:
                    v = self.apply(fn, d, [], {})
                    env[a.arg] = replace(join([env[a.arg], v]), cls=env[a.arg].cls or v.cls)

    def _parameter(self, a: ast.arg, from_web: bool, checked: frozenset | None = None) -> Value:
        kinds = self.an.type_kinds(a.annotation, self.mod)
        kinds = checked if kinds is None else kinds | (checked or frozenset())
        if kinds == ALL:
            return Value()
        clean = kinds or frozenset()
        v = Value({Param(a.arg): (clean, ())}, self.an.class_of(a.annotation, self.mod) or self._classe_di_libreria(a.annotation))
        if from_web and v.cls != op.RICHIESTA:
            src = Source("web", M_("parametro '{nome}' della richiesta web", nome=a.arg), self.mod.path, a.lineno)
            v.labels[src] = (clean, ())
        return v

    def _classe_di_libreria(self, annotazione: ast.expr | None) -> str | None:
        """`request: web.Request`, `client: httpx.AsyncClient`, `file: UploadFile`: cosa sono, per chi li usa."""
        annotazione = _unquoted(annotazione)
        for n in ast.walk(annotazione) if annotazione is not None else ():
            nome = self.resolve(n, {}) if isinstance(n, (ast.Name, ast.Attribute)) else None
            if nome in op.CLIENTI:
                return op.CLIENTE_SENZA_RINVII if nome.startswith("httpx") else op.CLIENTE
            if nome in op.TIPI_RICHIESTA:
                return op.RICHIESTA
            if nome in op.TIPI_FILE:
                return op.CARICATO
        return None

    def _route(self, fn: Function) -> tuple[bool, frozenset]:
        """La funzione risponde a un indirizzo del sito? E quali dei suoi parametri sono numeri."""
        for d in fn.node.decorator_list:
            if not isinstance(d, ast.Call):
                continue
            nome = self.resolve(d.func, {}) or ""
            if not (isinstance(d.func, ast.Attribute) and d.func.attr in ROUTES or nome.startswith(("bottle.", "sanic."))):
                continue
            strada = d.args[0] if d.args else op.parola(d, "path", "rule", "uri")
            if isinstance(strada, ast.Constant) and str(strada.value).startswith("/"):
                return True, _numeri(str(strada.value))
        if fn.qual in self.an.rotte:
            return True, self.an.rotte[fn.qual]
        if fn.qual in self.an.richieste:
            return True, frozenset()
        if fn.cls and fn.node.name in op.VERBI and self.an.basi_esterne(fn.cls) & op.BASI_VISTE:
            return True, frozenset()
        return False, frozenset()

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
        self.dopo_chiamata(s.value, env)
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
        self.verita(s.value, env)
        if self.html_return and s.value is not None:
            pagina = v.items[0] if v.items else v    # return pagina, 200
            if pagina.html or _testo_html(s.value) or (self.html_return == "tutto" and not isinstance(s.value, ast.Dict)):
                self.arriva("html", pagina, s)
            for testate in v.items or ():            # return "", 302, {"Location": x}
                if testate.fields and "Location" in testate.fields:
                    self.arriva("redirect", testate.fields["Location"], s)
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
        yes, no = self.prove_di(s.test, env)
        si, altro = self.block(s.body, self.applica(env, yes)), self.block(s.orelse, self.applica(env, no))
        out = _merge_env([si, altro])
        if out is not None and si is not None and altro is not None:
            self._solo_un_ramo(s, {**no, **yes}, out)
        return out

    def _solo_un_ramo(self, s: ast.If, prove: dict[str, frozenset], env: Env) -> None:
        """Il controllo c'e', ma chi non lo passa va avanti lo stesso: il dato dopo l'if e' quello di prima."""
        for nome, p in prove.items():
            forti = p & ALL
            v = env.get(nome)
            if forti and forti != ALL and v is not None and any(not forti <= c for c, _ in v.labels.values()):
                nota = replace(debole("solo-un-ramo", self.mod.path, s.lineno), tipi=forti)
                env[nome] = v.prove(lambda c, forti=forti, nota=nota: c if forti <= c else c | {nota})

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
        return self.applica(env, self.prove_di(s.test, env)[0])

    def _s_delete(self, s: ast.Delete, env: Env) -> Env | None:
        for t in s.targets:
            if isinstance(t, ast.Name):
                env.pop(t.id, None)
        return env

    def _s_expr(self, s: ast.Expr, env: Env) -> Env | None:
        self.eval(s.value, env)
        self.dopo_chiamata(s.value, env, ignorata=True)
        if isinstance(s.value, ast.Call) and (_dotted(s.value) in EXITS
                                              or self.resolve(s.value.func, env) in NON_TORNANO):
            return None
        return env

    def loop(self, s, env: Env) -> Env | None:
        self.loops.append([])
        out: Env | None = dict(env)
        sempre = isinstance(s, ast.For) and self._elenco_pieno(s.iter)   # il corpo gira di sicuro almeno una volta
        for _ in range(2):  # the second pass sees what the first one assigned
            inner = dict(out or env)
            if isinstance(s, ast.While):
                self.eval(s.test, inner)
                inner = self.applica(inner, self.prove_di(s.test, inner)[0])
            else:
                self.assign(s.target, self.eval(s.iter, inner).iterated(), inner)
            out = _merge_env([None if sempre else out, self.block(s.body, inner), *self.loops[-1]])
            if out is None:
                break
        self.loops.pop()
        return self.block(s.orelse, out) if s.orelse else out

    def _elenco_pieno(self, e: ast.expr) -> bool:
        """`for a, b in TABELLA.items()`, `for c in "<>&"`: un elenco scritto nel codice, che ha almeno una voce."""
        if isinstance(e, ast.Call) and isinstance(e.func, ast.Attribute) and e.func.attr == "items":
            e = e.func.value
        e, _ = self.valore_di(e)
        return bool(e.keys if isinstance(e, ast.Dict) else e.elts if isinstance(e, (ast.Tuple, ast.List, ast.Set)) else self.testo_di(e))

    def assign(self, target: ast.expr, v: Value, env: Env, value: ast.expr | None = None) -> None:
        if self.con_luoghi and (dove := luogo(target)):
            self.dimentica(dove, env)
            env.pop(dove, None)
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
        if key == "Location":     # response.headers["Location"] = x
            self.arriva("redirect", v, target)
        old = self.eval(target.value, env) if key is not None and isinstance(target.value, ast.Name) else None
        if old is not None and (old.fields is not None or any(isinstance(o, Param) for o in old.labels)):
            # d["key"] = v in a dict written in the code, or in a dict received as parameter
            new = join([Value(old.labels, sql=old.sql), Value(v.labels, sql=v.sql)])
            new.cls, new.keys, new.fields = old.cls, old.keys, {**(old.fields or {}), key or "": v}
            self.assign(target.value, _piano(new), env)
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
            modulo = self.resolve(target.value, env)
            if modulo in self.an.modules:       # config.CARTELLA = x
                self.an.merge_into(self.an.globals, f"{modulo}.{target.attr}", v)
                return
            self._campo(target, v, env)
            return
        self.an.merge_into(self.an.attrs, (owner.cls, target.attr), v)
        for o, (clean, _) in v.labels.items():
            if isinstance(o, Param):
                key = (o.name, owner.cls, target.attr)
                self.summary.stores[key] = comuni(self.summary.stores[key], clean) if key in self.summary.stores else clean

    def _campo(self, target: ast.Attribute, v: Value, env: Env) -> None:
        """`stato.righe = v` su un oggetto di cui non si sa la classe: chi riceve l'oggetto intero riceve anche v, ma
        `stato.cartella` resta quello di prima (`fields[""]`: l'oggetto prima che gli si cambiasse un campo)."""
        x = target.value
        prima = env.get(x.id) if isinstance(x, ast.Name) else None
        self.absorb(x, v, env)
        if prima is None or not v.labels or not isinstance(x, ast.Name):
            return
        campi = prima.fields if prima.fields and "" in prima.fields else {"": prima}
        nome = f".{target.attr}"
        campi = {**campi, nome: join([campi.get(nome) or Value(), v])}
        env[x.id] = _piano(replace(env[x.id], fields=campi))

    def absorb(self, container: ast.expr, v: Value, env: Env, key: Value | None = None) -> None:
        """`container` now also holds `v` (item assignment, append...)."""
        keys = [v.keys or Value(), key or Value()]
        v = Value(v.labels, None, v.sql, html=v.html)
        if isinstance(container, ast.Name) and (v.labels or any(k.labels for k in keys)):
            old = self.eval(container, env)
            new = join([Value(old.labels, sql=old.sql, html=old.html), v])
            new.cls, new.keys = old.cls, join([old.keys, *keys]) if old.keys else None
            if container.id not in env and self.fn is not None:   # un elenco del modulo: lo leggono anche le altre funzioni
                nome = self.an.canonical(self.mod.imports.get(container.id, f"{self.mod.name}.{container.id}"))
                if nome.rpartition(".")[0] in self.an.modules and nome not in self.an.modules:
                    self.an.merge_into(self.an.globals, nome, new)
                return
            self.assign(container, new, env)
        elif isinstance(container, ast.Attribute) and v.labels:
            self.store_attr(container, join([self.eval(container, env).plain(), v]), env)
        elif isinstance(container, ast.Subscript):
            self.absorb(container.value, v, env)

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
        if not isinstance(e.value, str):
            return Value()
        visto = self.an.testi.get(e.value)
        if visto is None:
            visto = self.an.testi[e.value] = bool(SQL_TEXT.search(e.value)), bool(TAG.search(e.value))
        return Value(sql=visto[0], html=visto[1])

    def _e_joined(self, e: ast.JoinedStr, env: Env) -> Value:
        return self.composto(self.pezzi(e, env), e)

    def _e_binop(self, e: ast.BinOp, env: Env) -> Value:
        if isinstance(e.op, ast.Add):
            return self.composto(self.pezzi(e, env), e)
        if isinstance(e.op, ast.Mod) and (modello := self.testo_di(e.left)) is not None:
            return self.composto(self._pezzi_percento(modello, e.right, env), e)
        return join([self.eval(e.left, env).plain(), self.eval(e.right, env).plain()])

    def composto(self, pezzi: list[str | Value], e: ast.expr) -> Value:
        prima, self.riga = getattr(self, "riga", 0), e.lineno
        try:
            return self.componi(pezzi)
        finally:
            self.riga = prima

    def pezzi(self, e: ast.expr, env: Env) -> list[str | Value]:
        """Un testo composto (f"...", a + b), un pezzo per volta: i testi scritti nel codice e i dati."""
        if isinstance(e, ast.JoinedStr):
            return [p for x in e.values for p in self.pezzi(x.value if isinstance(x, ast.FormattedValue) else x, env)]
        if isinstance(e, ast.BinOp) and isinstance(e.op, ast.Add):
            return [*self.pezzi(e.left, env), *self.pezzi(e.right, env)]
        v = self.eval(e, env)
        testo = self.testo_di(e) if not v.labels else None
        return [v if testo is None else testo]

    def _pezzi_percento(self, modello: str, destra: ast.expr, env: Env) -> list[str | Value]:
        """`"<b>%s</b>" % nome`, `"... %(nome)s" % dati`."""
        intero = self.eval(destra, env)
        uno_per_uno = list(destra.elts) if isinstance(destra, ast.Tuple) else [destra]
        out: list[str | Value] = []
        fine = n = 0
        for m in re.finditer(r"%(?:\((\w+)\))?[#0\- +]*(?:\*|\d+)?(?:\.\d+)?([a-zA-Z%])", modello):
            out.append(modello[fine:m.start()])
            fine = m.end()
            if m.group(2) == "%":
                out.append("%")
                continue
            if m.group(1):
                v = _field(intero, m.group(1))
            else:
                v = self.eval(uno_per_uno[n], env) if n < len(uno_per_uno) and len(uno_per_uno) > 1 else intero.plain()
                n += 1
            out.append(Value() if m.group(2) in "dixXeEfFgGc" else v)
        return [*out, modello[fine:]]

    def _pezzi_format(self, modello: str, args: list[Value], kwargs: dict[str | None, Value]) -> list[str | Value] | None:
        """`"<b>{}</b>".format(x)`, `MODELLO.format(nome=x)`."""
        try:
            parti = list(string.Formatter().parse(modello))
        except ValueError:
            return None
        out: list[str | Value] = []
        n = 0
        for testo, campo, forma, _ in parti:
            out.append(testo)
            if campo is None:
                continue
            nome = re.split(r"[.\[]", campo)[0]
            if nome == "":
                nome, n = str(n), n + 1
            if nome.isdigit():
                v = args[int(nome)] if int(nome) < len(args) else None
            else:
                v = kwargs.get(nome)
            if v is None and None in kwargs:      # .format(**campi)
                v = _field(kwargs[None], nome)
            if v is None:
                v = join([*(a.plain() for a in args), *(a.plain() for a in kwargs.values())])
            out.append(Value() if (forma or "")[-1:] in tuple("dxXeEfFgG%") else v)
        return out

    def _e_test(self, e, env: Env) -> Value:  # comparisons and `not x`: a boolean, no text
        for x in ast.iter_child_nodes(e):
            if isinstance(x, ast.expr):
                self.eval(x, env)
        return Value()

    def _e_ifexp(self, e: ast.IfExp, env: Env) -> Value:
        self.eval(e.test, env)
        yes, no = self.prove_di(e.test, env)
        return join([self.eval(e.body, self.applica(env, yes)), self.eval(e.orelse, self.applica(env, no))])

    def _e_named(self, e: ast.NamedExpr, env: Env) -> Value:
        v = self.eval(e.value, env)
        self.assign(e.target, v, env)
        return v

    def _e_boolop(self, e: ast.BoolOp, env: Env) -> Value:
        """`controllato(x) and usa(x)`: ogni pezzo vale dopo quelli prima di lui."""
        valori = [self.eval(e.values[0], env)]
        for prima, x in zip(e.values, e.values[1:], strict=False):
            yes, no = self.prove_di(prima, env)
            prove = yes if isinstance(e.op, ast.And) else no
            env = self.applica(env, prove) if prove else env
            valori.append(self.eval(x, env))
        return join(valori)

    def _e_subscript(self, e: ast.Subscript, env: Env) -> Value:
        if _dotted(e.value) == "sys.argv" and isinstance(e.slice, ast.Constant) and e.slice.value == 0:
            return Value()
        self.eval(e.slice, env)
        if self.con_luoghi and (dove := luogo(e)) in env:
            return env[dove or ""]
        v = self.eval(e.value, env)
        i = e.slice.value if isinstance(e.slice, ast.Constant) else None
        if v.items and isinstance(i, int) and i < len(v.items):
            return v.items[i]
        key = _key(e.slice)
        if v.cls == op.CARICATI:
            return Value(v.labels, op.CARICATO)
        if key is not None:
            return _field(v, key)
        parte = v.parte
        if parte is not None and parte.che == "indirizzo":   # urlsplit(x)[1]
            parte = Parte({0: "schema", 1: "host", 2: "percorso"}.get(i, "resto"), parte.di)
        return Value(v.labels, sql=v.sql, html=v.html, parte=parte)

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
        return _piano(v)

    def _e_comprehension(self, e, env: Env) -> Value:
        inner = dict(env)
        for g in e.generators:
            self.assign(g.target, self.eval(g.iter, inner).iterated(), inner)
            for test in g.ifs:
                self.eval(test, inner)
                inner = self.applica(inner, self.prove_di(test, inner)[0])
        if isinstance(e, ast.DictComp):
            return replace(self.eval(e.value, inner).plain(), keys=self.eval(e.key, inner).plain())
        return self.eval(e.elt, inner)

    def _e_yield(self, e, env: Env) -> Value:
        v = self.eval(e.value, env)
        self.summary.returns = join([self.summary.returns, v])
        return Value()

    def _e_inner(self, e, env: Env) -> Value:  # await x, *x
        return self.eval(e.value, env)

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
        if name not in self.risolti:
            self.risolti[name] = self._nome_intero(name, head, rest)
        return self.risolti[name]

    def _nome_intero(self, name: str, head: str, rest: str) -> str:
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
        if self.con_luoghi and (dove := luogo(e)) in env:
            return env[dove or ""]
        full = self.resolve(e, env)
        base = self.eval(e.value, env)
        known = self._attribute_source(e, full, base)
        if known is not None:
            return known
        if e.attr in CLEAN_ATTRS:
            return Value()
        if base.cls == op.CARICATO:     # file.filename e' un testo, file.stream e' ancora il file
            return replace(base, cls=op.CARICATO if e.attr in ("file", "stream", "raw") else None)
        if base.cls:
            return self._instance_attribute(e, base)
        if base.parte is not None:
            return self._pezzo_di_indirizzo(e, base)
        if base.fields and "" in base.fields:
            if (campo := base.fields.get(f".{e.attr}")) is not None:
                return campo
            base = base.fields[""]
        self.reads.add(("global", full or ""))
        if full and full in self.an.globals:
            return self.an.globals[full]
        out = replace(base, cls=None)
        return out.cleaned({"path"}) if e.attr in ("name", "stem", "suffix") else out

    def _pezzo_di_indirizzo(self, e: ast.Attribute, base: Value) -> Value:
        """`urlsplit(url).hostname`: un pezzo dell'indirizzo, che ricorda di quale indirizzo."""
        parte = base.parte
        if parte is None or e.attr in ("port", *CLEAN_ATTRS):
            return Value()
        che = op.PARTI_INDIRIZZO.get(e.attr, "resto") if parte.che == "indirizzo" else parte.che
        v = Value(base.labels, parte=Parte(che, parte.di))
        if che == "host":     # un nome di sito non contiene / ne' protocollo
            return v.cleaned({"path"})
        return v.cleaned({CON_BARRA}) if che == "percorso" else v

    def _attribute_source(self, e: ast.Attribute, full: str | None, base: Value) -> Value | None:
        """sys.argv, os.environ, request.args, message.text: data from outside."""
        if full in LOCAL_VALUES:
            what = M_("argomenti del comando") if full == "sys.argv" else M_("variabile d'ambiente")
            return self.source("local", what if full != "sys.stdin" else M_("testo in ingresso"), e)
        text = _dotted(e) or ""
        if e.attr in REQUEST_ATTRS and (text.split(".")[-2:-1] == ["request"] or base.cls == op.RICHIESTA):
            v = self.source("web", M_("richiesta web ({codice})", codice=text or e.attr), e)
            return replace(v, cls=op.CARICATI) if e.attr in ("files", "FILES") else v
        if e.attr in ("path", "headers", "rfile") and base.cls and self.an.basi_esterne(base.cls) & op.BASI_HTTP:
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
        return self._source_call(e, full, method, owner) or self._library_call(e, full, method, owner, args, kwargs, env)

    def _library_call(self, e: ast.Call, full: str, method: str, owner: Value, args: list[Value],
                      kwargs: dict[str | None, Value], env: Env) -> Value:
        """A call outside the project: what its result still carries of the arguments."""
        indirizzo = self._su_indirizzi(e, full, method, owner, args)
        if indirizzo is not None:
            return indirizzo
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
        if full in op.ESPRESSIONI and len(args) > 1:   # il risultato viene dal testo, non dal modello
            args = args[1:]
        composto = self._testo_composto(e, full, method, args, kwargs, env)
        if composto is not None:
            return composto
        out = join(a.plain() for a in (owner, *args, *kwargs.values()))
        out.html = out.html and (method in op.METODI_TESTO or full in op.FUNZIONI_TESTO)
        return self._protetto(e, full, method, args, out)

    def _su_indirizzi(self, e: ast.Call, full: str, method: str, owner: Value, args: list[Value]) -> Value | None:
        """urlsplit(url), host.lower(), socket.gethostbyname(host): di quale indirizzo parla il risultato."""
        if full in op.LEGGONO_INDIRIZZI and args:
            if args[0].parte is not None:
                return args[0]
            dove = luogo(e.args[0]) if e.args else None
            if dove is not None:
                self.nodi.setdefault(dove, e.args[0])
            return Value(args[0].labels, parte=Parte("indirizzo", ((dove, frozenset(args[0].labels)),) if dove else ()))
        if full in op.CERCANO_IP and args:
            parte = args[0].parte
            if parte is None:
                dove = luogo(e.args[0]) if e.args else None
                parte = Parte("ip", ((dove, frozenset(args[0].labels)),) if dove else ())
            return Value(parte=Parte("ip", parte.di))
        if owner.parte is not None and method in ("lower", "upper", "strip", "rstrip", "lstrip", "casefold", "removeprefix",
                                                  "split", "rsplit", "partition", "encode", "decode"):
            return Value(owner.labels, parte=owner.parte)
        if full == "str" and args and args[0].parte is not None:
            return args[0]
        return None

    def _testo_composto(self, e: ast.Call, full: str, method: str, args: list[Value], kwargs: dict[str | None, Value],
                        env: Env) -> Value | None:
        """Un modello scritto nel codice riempito con i dati: `.format(x)`, `.replace("{{nome}}", x)`, `"".join([...])`."""
        if not isinstance(e.func, ast.Attribute):
            return None
        if method == "join" and len(e.args) == 1 and isinstance(e.args[0], (ast.List, ast.Tuple)) and not full.startswith("os."):
            unione = self.testo_di(e.func.value)
            if unione is not None:
                pezzi: list[str | Value] = []
                for x in e.args[0].elts:
                    pezzi += [*([unione] if pezzi else []), *self.pezzi(x, env)]
                return self.composto(pezzi, e)
        if method not in ("format", "replace"):
            return None
        modello = self._modello(e.func.value)
        if modello is None:
            return None
        if _call_name(e.func.value) == "Markup" if isinstance(e.func.value, ast.Call) else False:
            return join(a.plain() for a in (*args, *kwargs.values())).cleaned({"html"})   # Markup("<b>{}</b>").format(x)
        if method == "format":
            campi = self._pezzi_format(modello, args, kwargs)
            return None if campi is None else self.composto(campi, e)
        segno = self.testo_di(e.args[0]) if len(e.args) == 2 else None
        if not segno or segno not in modello:
            return None
        dentro = self.eval(e.func.value, env)    # le sostituzioni gia' fatte
        messo = self.composto([modello[:modello.index(segno)], args[1]], e)
        out = join([dentro.plain(), messo])
        out.html = out.html or bool(TAG.search(modello))
        return out

    def _modello(self, e: ast.expr) -> str | None:
        """Il testo scritto nel codice da cui parte una fila di sostituzioni."""
        while isinstance(e, ast.Call) and isinstance(e.func, ast.Attribute) and e.func.attr == "replace":
            e = e.func.value
        if isinstance(e, ast.Call) and _call_name(e) in ("Markup", "dedent") and e.args:
            e = e.args[0]
        return self.testo_di(e)

    def _protetto(self, e: ast.Call, full: str, method: str, args: list[Value], out: Value) -> Value:
        """Le prove che una funzione di libreria aggiunge (escape, basename, resolve) o toglie (le decodifiche)."""
        qui, riga = self.mod.path, e.lineno
        if full in PARTIAL_CALLS:
            vale = set(PARTIAL_CALLS[full])
            if full in SHELL_PROTETTI:
                vale.add(QUOTATO)
            if full == "urllib.parse.quote" and (self.testo_di(e.args[1]) if len(e.args) > 1 else self.testo_di(op.parola(e, "safe"))) == "":
                vale.add("path")
            prove = protezione(full.split(".")[-1] + "()", vale, qui, riga)
            return out.prove(lambda c: unite(c, prove))
        if full in op.DECODIFICANO:
            return out.prove(lambda c: decodificato(c, qui, riga))
        if method in ("resolve", "absolute") or full in ("os.path.realpath", "os.path.abspath", "os.path.normpath"):
            return out.prove(risolto)
        if full in op.PAGINE_PROTETTE:
            return replace(out.cleaned({"html"}), html=False)
        if (method == "replace" and len(e.args) == 2) or (method == "translate" and len(e.args) == 1):
            prove = NIENTE
            for via, nuovo in self._sostituzioni(e, method):
                prove = unite(prove, sostituito(via, nuovo, qui, riga))
            return out.prove(lambda c: unite(c, prove)) if prove else out
        if full == "re.sub" and len(e.args) >= 3 and self.testo_di(e.args[1]) == "":
            return out.prove(lambda c: c | {debole("tolto-un-pezzo", qui, riga)})
        return out

    def _sostituzioni(self, e: ast.Call, method: str) -> list[tuple[str | None, str | None]]:
        """Le coppie (testo tolto, testo messo) di `x.replace(a, b)`, `x.translate(TABELLA)` e di
        `for a, b in TABELLA.items(): x = x.replace(a, b)`."""
        if method == "translate":
            tabella, mod = self.valore_di(e.args[0])
            if isinstance(tabella, ast.Call) and _call_name(tabella) == "maketrans" and len(tabella.args) == 1:
                tabella, mod = self.valore_di(tabella.args[0], mod)
            return self._coppie(tabella, mod)
        a, b = e.args
        if isinstance(a, ast.Name) and isinstance(b, ast.Name) and self.fn is not None:
            for n in ast.walk(self.fn.node):
                if isinstance(n, ast.For) and isinstance(n.target, ast.Tuple) and [_dotted(x) for x in n.target.elts] == [a.id, b.id]:
                    giro = n.iter.func.value if isinstance(n.iter, ast.Call) and isinstance(n.iter.func, ast.Attribute) else n.iter
                    return self._coppie(*self.valore_di(giro))
        return self._coppie_del_ciclo(a, b) or [(self.testo_di(a), self.testo_di(b))]

    def _coppie_del_ciclo(self, a: ast.expr, b: ast.expr) -> list[tuple[str | None, str | None]]:
        """`for c in "<>&": x = x.replace(c, f"\\u{ord(c):04x}")`: per ogni segno scritto nel codice, cio' che lo sostituisce."""
        if not isinstance(a, ast.Name) or self.fn is None or a.id in self.fissi:
            return []
        for n in ast.walk(self.fn.node):
            if isinstance(n, ast.For) and _dotted(n.target) == a.id:
                segni = self.testi_di(n.iter) or []
                if len(segni) == 1 and self.testo_di(n.iter) is not None:
                    segni = list(segni[0])
                tabella, mod = self.valore_di(b.value) if isinstance(b, ast.Subscript) and _dotted(b.slice) == a.id else (None, self.mod)
                if isinstance(tabella, ast.Dict):   # for c in TABELLA: x = x.replace(c, TABELLA[c])
                    return self._coppie(tabella, mod)
                fuori: list[tuple[str | None, str | None]] = []
                for segno in segni[:64]:
                    self.fissi[a.id] = segno
                    fuori.append((segno, self.testo_di(b)))
                    del self.fissi[a.id]
                return fuori
        return []

    def _coppie(self, tabella: ast.expr, mod: Module) -> list[tuple[str | None, str | None]]:
        if isinstance(tabella, ast.Dict):
            voci = [(k, v) for k, v in zip(tabella.keys, tabella.values, strict=True) if k is not None]
        else:
            voci = [(x.elts[0], x.elts[1]) for x in getattr(tabella, "elts", []) if isinstance(x, ast.Tuple) and len(x.elts) == 2]
        fuori = []
        for k, v in voci:
            codice = k.value if isinstance(k, ast.Constant) and isinstance(k.value, int) else None
            via = chr(codice) if codice is not None and 0 <= codice < 0x110000 else self.testo_di(k, mod)
            fuori.append((via, "" if isinstance(v, ast.Constant) and v.value is None else self.testo_di(v, mod)))
        return fuori

    def _framework_call(self, e: ast.Call, full: str, method: str, owner: Value, args: list[Value],
                        kwargs: dict[str | None, Value]) -> Value | None:
        """Results of ORMs and validators: rows read from the database, queries with bound parameters, models
        whose fields were checked."""
        oggetto = self._oggetto_di_libreria(e, full, method, owner, args, kwargs)
        if oggetto is not None:
            return oggetto
        statement = _sqlalchemy(e, full, method, owner, args)
        if statement is not None:
            return statement
        if full in DJANGO_SHORTCUTS or re.search(r"\.objects(?:\.|$)", _dotted(getattr(e.func, "value", None)) or ""):
            return Value()  # Model.objects.filter(...): rows of the database, the query is parameterized
        model = self.an.class_of(e.func.value, self.mod) if isinstance(e.func, ast.Attribute) else None
        if method in VALIDATE_METHODS and self.an.model(model) is not None:  # Model.model_validate(data)
            return replace(join(a.plain() for a in (*args, *kwargs.values())), cls=model)
        return None

    def _oggetto_di_libreria(self, e: ast.Call, full: str, method: str, owner: Value, args: list[Value],
                             kwargs: dict[str | None, Value]) -> Value | None:
        """Client HTTP e ambienti dei modelli: oggetti che contano per cio' che si chiama su di loro."""
        if full in op.CLIENTI:
            segue = op.e_vero(op.parola(e, "follow_redirects"))
            return Value(cls=op.CLIENTE_SENZA_RINVII if full.startswith("httpx") and not segue else op.CLIENTE)
        if full in op.RECINTI:
            return Value(cls=op.MODELLI_CHIUSI)
        if full in op.AMBIENTI or full in ("jinja2.Template", "jinja2.environment.Template"):
            escape = op.parola(e, "autoescape")
            protetto = isinstance(escape, ast.Call) or op.e_vero(escape)
            return Value(cls=op.MODELLI_SICURI) if protetto else None
        if full.endswith("Jinja2Templates") or full in ("django.template.loader.get_template", "django.template.Template"):
            return Value(cls=op.MODELLI_SICURI)
        if owner.cls in (op.MODELLI_SICURI, op.MODELLI_CHIUSI):
            if method in ("get_template", "from_string", "select_template"):
                return Value(cls=owner.cls)
            fuori = replace(join(a.plain() for a in (*args, *kwargs.values())), html=False)
            return fuori.cleaned({"html"}) if owner.cls == op.MODELLI_SICURI else fuori
        if full in ("io.BytesIO", "io.StringIO"):
            return replace(args[0].plain(), cls=op.IN_MEMORIA) if args else None
        if owner.cls in (op.CARICATO, op.IN_MEMORIA):    # file.read(): il contenuto, non piu' il file
            return Value(owner.labels)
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
        if args and self.an.basi_esterne(cls) & {"pickle.Unpickler", "_pickle.Unpickler", "dill.Unpickler"}:
            giudizio = op.elenco_di_classi(self.an.classes[cls])
            if giudizio != "elenco":
                nota = {debole("nome-di-classe", self.mod.path, e.lineno)} if giudizio == "modulo" else set()
                self.arriva("deserialization", args[0].prove(lambda c: c | nota), e)
            return made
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
        nome = _dotted(func) or ""
        if not fn and not cls and nome.split(".")[0] not in self.mod.imports \
                and self.resolve(func, {}) in (None, nome, f"{self.mod.name}.{nome}"):
            fn = self.an.metodo_unico(method, self.mod)
            if fn and (len(args) > len(fn.params) - 1 or _decorated(fn.node, "property") or not any(a.labels for a in (*args, *kwargs.values()))):
                return None
        if not fn:
            return None
        return self.apply(fn, e, args if _decorated(fn.node, "staticmethod") else [owner, *args], kwargs)

    def _source_call(self, e: ast.Call, full: str, method: str, owner: Value) -> Value | None:
        """Calls whose result comes from outside: the network, the user, the environment."""
        if NET_CALLS.fullmatch(full):
            return self.source("net", M_("risposta di rete ({codice})", codice=full), e)
        if method and isinstance(e.func, ast.Attribute):
            testo = _dotted(e.func.value) or ""
            if method in op.METODI_RICHIESTA and (testo.split(".")[-1] == "request" or owner.cls == op.RICHIESTA):
                return self.source("web", M_("richiesta web ({codice})", codice=f"{testo}.{method}()"), e)
            if method in op.METODI_TORNADO and self.an.basi_esterne(owner.cls) & op.BASI_TORNADO:
                return self.source("web", M_("richiesta web ({codice})", codice=f"{testo}.{method}()"), e)
            if owner.cls in (op.CLIENTE, op.CLIENTE_SENZA_RINVII) and method in op.METODI_CLIENTE:
                return self.source("net", M_("risposta di rete ({codice})", codice=f"{testo}.{method}"), e)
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
            if (_dotted(op.parola(e, "type")) or "") in SCALARS:    # request.args.get("pagina", type=int)
                return Value()
            key = _key(e.args[0]) if e.args else None
            if owner.cls == op.CARICATI:
                return Value(owner.labels, op.CARICATO)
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
        for (param, kind, path, line), (tail, deboli) in fn.summary.sinks.items():
            for o, (clean, trace) in (b.labels.items() if (b := _bound(bound, param)) is not None else ()):
                if kind not in unite(clean, deboli):
                    self.usi.setdefault(o, []).append((kind, e.lineno))
                    self.sink(o, kind, path, line, _cut((*trace, step, *tail)), note(clean) | deboli)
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
                    self.an.merge_into(self.an.attrs, (cls, attr), Value({o: (unite(clean, safe), _cut((*trace, step)))}))
                else:
                    key, ora = (o.name, cls, attr), unite(clean, safe)
                    self.summary.stores[key] = comuni(self.summary.stores[key], ora) if key in self.summary.stores else ora

    def returned(self, v: Value, bound: dict[str, Value], step: Step, back: Step) -> Value:
        """A returned value, with the parameters replaced by what was passed."""
        parts = []
        for o, (clean, trace) in v.labels.items():
            if isinstance(o, Source):
                parts.append(Value({o: (clean, _cut((*trace, back)))}))
            elif (b := _bound(bound, o.name)) is not None:
                parts.append(Value({x: (unite(c, clean), _cut((*t, step))) for x, (c, t) in b.labels.items()}))
        return Value(join(parts).labels, v.cls, v.sql,
                     tuple(self.returned(x, bound, step, back) for x in v.items) if v.items else None,
                     self.returned(v.keys, bound, step, back) if v.keys else None,
                     {k: self.returned(x, bound, step, back) for k, x in v.fields.items()} if v.fields else None, v.html)

    def sink(self, origin: Origin, kind: str, path: str, line: int, trace: tuple[Step, ...], deboli: frozenset) -> None:
        if isinstance(origin, Source):
            self.an.report(origin, kind, path, line, trace, deboli)
        else:
            self.summary.sinks.setdefault((origin.name, kind, path, line), (trace, deboli))

    def arriva(self, kind: str, value: Value, dove: ast.expr | ast.stmt) -> None:
        """Il dato arriva a un'operazione pericolosa."""
        for o, (clean, trace) in value.labels.items():
            if kind not in clean:
                self.usi.setdefault(o, []).append((kind, dove.lineno))
                self.sink(o, kind, self.mod.path, dove.lineno, trace, note(clean))

    def check_sinks(self, e: ast.Call, full: str, method: str, owner: Value, args: list[Value],
                    kwargs: dict[str | None, Value], env: Env) -> None:
        first = args[0] if args else next(iter(kwargs.values()), Value())
        found = _sink_of(e, full, method, owner, args, kwargs, first)
        found = self._altri_pozzi(e, full, method, owner, args, kwargs) or found
        if found is None:
            return
        kind, value = found
        if kind == "url" and any(PUBBLICO in c for c, _ in value.labels.values()) and op.non_segue_i_rinvii(e, full, owner.cls):
            value = value.prove(lambda c: c | {"url"} if PUBBLICO in c else c)
        if kind == "code" and len(e.args) > 1 and "__builtins__" in ast.unparse(e.args[1]):
            value = value.prove(lambda c: c | {debole("senza-builtins", self.mod.path, e.lineno)})
        self.arriva(kind, value, e)

    def _altri_pozzi(self, e: ast.Call, full: str, method: str, owner: Value, args: list[Value],
                     kwargs: dict[str | None, Value]) -> tuple[str, Value] | None:
        """Le operazioni pericolose di altre librerie (flow_operazioni)."""
        rete = op.pozzo_di_rete(e, full, method, owner, args, kwargs)
        if rete is not None:
            return "url", rete
        if method in op.SQL_ALTRI and args and args[0].sql:
            return "sql", args[0]
        if method in ("rename", "replace") and len(args) == 1 and not kwargs and isinstance(e.func, ast.Attribute) \
                and self._sembra_percorso(e.func.value):
            return "path", join([owner.plain(), args[0].plain()])
        if owner.cls and self.an.basi_esterne(owner.cls) & op.BASI_TORNADO:
            if method == "redirect" and args:
                return "redirect", args[0]
            if method in ("write", "finish") and args and args[0].fields is None and self._scrive_html():
                return "html", args[0]
        return (self._formato_o_formula(e, full, method, args, kwargs)
                or op.pozzo_di_codice(e, full, method, owner, args, kwargs) or op.pozzo_di_file(e, full, method, owner, args, kwargs)
                or op.pozzo_web(e, full, method, args, kwargs))

    def _formato_o_formula(self, e: ast.Call, full: str, method: str, args: list[Value],
                           kwargs: dict[str | None, Value]) -> tuple[str, Value] | None:
        """yaml.load con una classe che costruisce oggetti; le formule di pandas, che sono codice."""
        if full in op.YAML_LETTI:
            sicuro = op.yaml_sicuro(e, self.an, self.mod)
            return None if sicuro else ("deserialization", args[0] if args else kwargs.get("stream", Value()))
        if full == "pandas.eval" or (method in ("query", "eval") and isinstance(e.func, ast.Attribute)
                                     and self._e_tabella(e.func.value, self.mod, set())):
            return "code", args[0] if args else kwargs.get("expr", Value())
        return None

    def _e_tabella(self, e: ast.expr, mod: Module, visti: set[str]) -> bool:
        """Una tabella di pandas: lo dicono il tipo scritto nel codice, `pd.read_csv(...)`, la funzione che la
        restituisce o il nome (`df`), in un file che usa pandas."""
        if isinstance(e, ast.Subscript) or (isinstance(e, ast.Attribute) and e.attr in ("loc", "iloc")):
            return self._e_tabella(e.value, mod, visti)
        if isinstance(e, ast.Call):
            nome = self.an.nome_pieno(e.func, mod)
            if nome.split(".")[0] in op.CON_TABELLE:
                return True
            fn = self.an.functions.get(nome)
            if fn is not None:
                return self._tipo_tabella(fn.node.returns, fn.module)
            return isinstance(e.func, ast.Attribute) and self._e_tabella(e.func.value, mod, visti)
        nome = _dotted(e) or ""
        if not nome or nome in visti:
            return False
        visti.add(nome)
        if any(v.split(".")[0] in op.CON_TABELLE for v in mod.imports.values()) and op.NOMI_TABELLA.fullmatch(nome.rpartition(".")[2]):
            return True
        if isinstance(e, ast.Name):
            a = self.fn.node.args if self.fn is not None and mod is self.mod else None
            if a is not None and any(x.arg == nome and self._tipo_tabella(x.annotation, mod) for x in (*a.posonlyargs, *a.args, *a.kwonlyargs)):
                return True
            valori, dove = self.valori_di(nome, mod)
        else:
            valori, dove = self._campi_di_self(nome), mod
        return any(v is not None and self._e_tabella(v, dove, visti) for v in valori)

    def _campi_di_self(self, nome: str) -> list[ast.expr | None]:
        """Cio' che i metodi della classe mettono in `self.x`."""
        cls = self.an.classes.get(self.fn.cls or "") if self.fn is not None else None
        nodo = cls.node if cls is not None and nome.startswith("self.") else None
        return [n.value for n in ast.walk(nodo) if isinstance(n, ast.Assign) and any(_dotted(t) == nome for t in n.targets)] if nodo else []

    def _tipo_tabella(self, annotazione: ast.expr | None, mod: Module) -> bool:
        annotazione = _unquoted(annotazione)
        return annotazione is not None and any(self.an.nome_pieno(n, mod) in op.TIPI_TABELLA for n in ast.walk(annotazione)
                                               if isinstance(n, (ast.Name, ast.Attribute)))

    def _sembra_percorso(self, e: ast.expr) -> bool:
        """`Path(x)`, `BASE / x`: rename() e replace() li hanno anche le tabelle e i testi."""
        e, _ = self.valore_di(e)
        if isinstance(e, ast.Call):
            return _call_name(e) in ("Path", "PurePath", "resolve", "joinpath", "with_suffix", "with_name", "absolute", "expanduser")
        return isinstance(e, ast.BinOp) and isinstance(e.op, ast.Div)

    def _scrive_html(self) -> bool:
        """In Tornado un testo scritto nella risposta e' HTML, se la classe non dichiara un altro tipo."""
        cls = self.an.classes.get(self.fn.cls or "") if self.fn else None
        testate = [n for n in ast.walk(cls.node) if isinstance(n, ast.Call) and _call_name(n) == "set_header"] if cls and cls.node else []
        return not any(re.search(r"json|text/plain|csv|octet|pdf|image", ast.unparse(n)) for n in testate)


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
    ast.BinOp: Walker._e_binop, ast.BoolOp: Walker._e_boolop, ast.Compare: Walker._e_test, ast.UnaryOp: Walker._e_test,
    ast.IfExp: Walker._e_ifexp, ast.NamedExpr: Walker._e_named, ast.Subscript: Walker._e_subscript,
    ast.Tuple: Walker._e_tuple, ast.List: Walker._e_collection, ast.Set: Walker._e_collection,
    ast.Dict: Walker._e_dict, ast.ListComp: Walker._e_comprehension, ast.SetComp: Walker._e_comprehension,
    ast.GeneratorExp: Walker._e_comprehension, ast.DictComp: Walker._e_comprehension,
    ast.Yield: Walker._e_yield, ast.YieldFrom: Walker._e_yield, ast.Await: Walker._e_inner,
    ast.Starred: Walker._e_inner,
}


def _numeri(strada: str) -> frozenset:
    """I parametri di "/ordini/<int:numero>" che sono numeri (in Bottle il tipo sta dopo: <numero:int>)."""
    coppie = re.findall(r"<(?:int|float|uuid):(\w+)>|<(\w+):(?:int|float|uuid)>", strada)
    return frozenset(a or b for a, b in coppie)


def _bind(fn: Function, e: ast.expr, args: list[Value], kwargs: dict[str | None, Value]) -> dict[str, Value]:
    """Parameter name -> value passed, for positional, *args, keyword and **kwargs arguments."""
    a = fn.node.args
    names = [x.arg for x in (*a.posonlyargs, *a.args)]
    bound: dict[str, Value] = {}
    resto: dict[str, Value] = {}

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
            for p in [p for p in fn.params if p not in bound and p not in kwargs]:   # lo stesso nome due volte non puo' arrivare
                add([p], _field(v, p))
            add([a.kwarg.arg] if a.kwarg else [], v)
        elif k in fn.params:
            add([k], v)
        elif a.kwarg:
            resto[k] = v
    if resto and a.kwarg:   # i nomi scritti nella chiamata: `**altro` non ne ha di piu', se non arriva anche un `**dati`
        nome, chiuso = a.kwarg.arg, {} if None in kwargs else {ALTRI: Value()}
        intero = join([bound.get(nome) or Value(), *resto.values()])
        bound[nome] = replace(intero, cls=None, items=None, fields={**resto, **chiuso})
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
    if full in CODE:
        return "code", first
    if full in DESERIALIZE:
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


def _shell_call(e: ast.Call) -> bool:
    shell = next((k.value for k in e.keywords if k.arg == "shell"), None)
    return bool(isinstance(shell, ast.Constant) and shell.value or _runs_shell(e))


def _sql_object(e: ast.Call) -> bool:
    return bool(SQL_NAMES.search((_dotted(getattr(e.func, "value", None)) or "").split(".")[-1]))


def _all_of(found: list[frozenset | None]) -> frozenset | None:
    """Operations safe for every alternative of a type (Optional[X], X | Y, list[X])."""
    if not found or any(k is None for k in found):
        return None
    return frozenset.intersection(*found)  # type: ignore[arg-type]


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


def _runs_shell(e: ast.Call) -> bool:
    """["bash", "-c", text] or ["cmd", "/c", text]: a shell even without shell=True."""
    if not (e.args and isinstance(e.args[0], (ast.List, ast.Tuple))):
        return False
    words = [str(x.value).lower() for x in e.args[0].elts if isinstance(x, ast.Constant)]
    return (bool(words) and re.split(r"[\\/]", words[0])[-1].removesuffix(".exe") in ("sh", "bash", "zsh", "cmd", "powershell", "pwsh")
            and any(w in ("-c", "/c", "-command", "/k") for w in words[1:]))


def analyze(sources: dict[str, str], solo_qui=None) -> tuple[list[Finding], Analysis]:
    """`solo_qui(file)`: perche' le richieste web che entrano da quel file arrivano solo da questo computer (un testo
    per la nota), o None. Con un motivo il risultato scende di un livello (vedi ascolto.py)."""
    an = Analysis(sources)
    an.run()
    out = []
    for (kind, path, line), (origin, trace, deboli) in sorted(an.hits.items(), key=lambda x: x[0]):
        dopo = an.dopo.get((kind, path, line))
        testo = messaggio(M_("Dati esterni ({cosa}) {perche}", cosa=origin.what, perche=MESSAGE[kind]), kind,
                          [*deboli, *([dopo] if dopo else [])], path)
        steps = [(origin.path, origin.line, M_("entra: {cosa}", cosa=origin.what)), *trace, (path, line, M_("usati qui"))]
        files = {p for p, _, _ in steps}
        # The message has no line numbers of its own: they are in the trace.
        f = Finding(
            tool="flow", rule_id=f"external-to-{kind}", severity=SEVERITY[kind][origin.who], category=Category.SECURITY,
            message=testo, path=path, line=line, cwe=[CWE[kind], *(["CWE-94"] if kind == "template" else [])],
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
    if not any(re.search(r"uvicorn|gunicorn|hypercorn|waitress|aiohttp|\.run\(|HTTPServer|TCPServer", t) for t in sources.values()) \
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
