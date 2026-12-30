"""Built-in data-flow analysis for JavaScript and TypeScript, across functions, callbacks, classes and files.

The same idea as `flow` (Python): data that comes from outside (web requests in Express, Koa, Fastify and Next.js,
Electron IPC messages and functions exposed by a preload, the page address, network responses, the command line,
Discord messages and events reaching a plugin of a modified client such as Vencord)
is followed until it reaches an operation that can be abused: shell commands, eval, SQL text, file paths,
addresses to contact or to open, redirects, HTML.

The files are read by @babel/parser, installed by `tcv setup --only flow-js` in a folder of THE CODE VERIFIER,
through a small Node script shipped with TCV (rules/flow-js.mjs) that writes a simplified tree; the project code
is never run. The analysis is here: every function gets a summary (which parameters reach a dangerous operation,
the return value, the attributes it stores, the callbacks it calls with its parameters) recomputed until nothing
changes, so chains through several modules (CommonJS and ESM, `require` and `import`) are followed whatever their
length. Callbacks given to known APIs (route handlers, ipcMain.handle, then, map, event listeners) receive the
data the API passes them; nested functions see the variables of the function around them.

It is static and approximate: no aliasing between variables, dynamic property names and calls decided at run time
are not followed, library functions are assumed to return data derived from their arguments.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path, PurePosixPath
from typing import Any

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.lingua import M_, N_, tr
from tcv.models import Category, Finding, Severity, ToolState
from tcv.runner import first_line, run, which
from tcv.tools.base import Tool, ToolFailure
from tcv.tools.flow_base import (
    SQL_TEXT,
    Param,
    Source,
    _cut,
    anchored_chars,
    merge_envs,
)

SCRIPT = Path(__file__).resolve().parent.parent / "rules" / "flow-js.mjs"
JS_EXT = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts")
SKIP_DIRS = {"out", ".next", ".nuxt", ".output", "coverage", "vendor", "bower_components", "storybook-static",
             ".svelte-kit", ".turbo", ".cache", ".parcel-cache", "__snapshots__"}
MAX_FILE_BYTES = 512 * 1024
MAX_LINE = 5000          # a longer line: minified or generated code
MAX_FILES = 4000
MAX_ROUNDS = 12
MAX_SECONDS = 240        # analysis time; past it the results found so far are kept
MAX_INLINE = 8           # nested functions walked inside the function that contains them
MAX_PARAMS = 10
MAX_UNIT_STEPS = 200_000  # statements walked for one function (nested ones included) before giving up on it

KINDS = ("shell", "code", "module", "sql", "path", "url", "redirect", "html", "external", "prototype")
ALL = frozenset(KINDS)
C, H, M = Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM
# Who controls the data: "web" anyone (requests, sockets), "page" whoever builds the address of the page or sends
# it a message, "ipc" the page shown by an Electron window (an XSS there reaches the main process), "net" the
# server that was contacted, "local" whoever starts the program.
SEVERITY = {
    "shell": {"web": C, "page": H, "ipc": H, "net": H, "local": M},
    "code": {"web": C, "page": H, "ipc": H, "net": H, "local": M},
    "module": {"web": C, "page": H, "ipc": H, "net": H},  # local: the module to load is chosen at startup
    "sql": {"web": H, "page": H, "ipc": H, "net": H, "local": M},
    "path": {"web": H, "page": M, "ipc": M, "net": M},  # local: opening the file you ask for is normal
    "url": {"web": M},
    "redirect": {"web": M, "page": M},
    "html": {"web": H, "page": H, "net": M, "discord": H},
    "external": {"web": H, "page": H, "ipc": H, "net": M, "discord": H},
    "prototype": {"web": H, "page": M, "ipc": M, "net": M, "discord": M},
}
# "discord": cio' che scrive chiunque su Discord (messaggi, nomi, stati) e arriva a un plugin di un client modificato
# (Vencord, Equicord, THE CORD) dagli eventi di Flux o dalle API dei messaggi. Conta per cio' che esegue codice, apre
# programmi, tocca file o finisce nell'HTML; una richiesta di rete fatta dal client non e' un SSRF.
for _k in ("shell", "code", "module"):
    SEVERITY[_k]["discord"] = C
SEVERITY["path"]["discord"] = H
SEVERITY["sql"]["discord"] = H
CWE = {"shell": "CWE-78", "code": "CWE-94", "module": "CWE-94", "sql": "CWE-89", "path": "CWE-22", "url": "CWE-918",
       "redirect": "CWE-601", "html": "CWE-79", "external": "CWE-78", "prototype": "CWE-1321"}
MESSAGE = {
    "shell": M_("arrivano a un comando di sistema: chi li controlla puo' eseguire comandi. Usare execFile o spawn con "
                "una lista di argomenti, senza shell"),
    "code": M_("vengono eseguiti come codice JavaScript (eval, new Function, vm, require): chi li controlla puo' fare "
               "qualunque cosa"),
    "module": M_("decidono quale modulo viene caricato con require() o import(): chi li controlla puo' eseguire il "
                 "codice di un file qualunque"),
    "sql": M_("finiscono nel testo di una query SQL: passarli come parametri (?, $1, :nome o un template taggato come "
              "Prisma.sql)"),
    "path": M_("diventano un percorso di file: con ../ si esce dalla cartella prevista. Controllare che path.resolve() "
               "resti dentro la cartella (startsWith) o usare path.basename"),
    "url": M_("decidono l'indirizzo che il server contatta: puo' essere usato per raggiungere la rete interna"),
    "redirect": M_("decidono dove viene mandato chi apre la pagina: il sito puo' portare le persone su pagine di "
                   "phishing (o eseguire un indirizzo javascript:). Accettare solo percorsi interni o indirizzi noti"),
    "html": M_("entrano nell'HTML della pagina: possono eseguire script nel browser di chi la apre. Usare textContent "
               "o ripulire l'HTML (DOMPurify.sanitize)"),
    "external": M_("vengono aperti con il programma di sistema (shell.openExternal, openPath, loadURL): con file:// o "
                   "protocolli particolari si avviano programmi. Accettare solo https:// e indirizzi noti"),
    "prototype": M_("scelgono la proprieta' di un oggetto dentro cui si scrive (obj[a][b] = ...): con a = "
                    "\"__proto__\" si cambia Object.prototype, quindi ogni oggetto del programma (prototype "
                    "pollution). Rifiutare __proto__, constructor e prototype, oppure usare una Map o "
                    "Object.create(null)"),
}
# Nomi che dicono che la funzione si difende gia' dalla prototype pollution.
PROTO_GUARD = re.compile(r'"(?:__proto__|constructor|prototype|hasOwnProperty|hasOwn|create|freeze|seal|'
                         r'preventExtensions|setPrototypeOf)"')

HTML_TEXT = re.compile(r"<\s*/?\s*[a-zA-Z!][\w:-]*")
SQL_NAMES = re.compile(r"(?:^|[_.]|(?<=[a-z]))(?:db|database|conn|connection|client|pool|knex|sequelize|prisma|sql|"
                       r"mysql|pg|tx|trx|cursor|sqlite|postgres)$", re.IGNORECASE)
HTTP_METHODS = ("get", "post", "put", "patch", "delete", "del", "head", "options", "request")
NET_LIBS = ("axios", "got", "ky", "superagent", "needle", "request", "undici", "node-fetch", "cross-fetch",
            "isomorphic-fetch", "phin", "bent", "ofetch", "redaxios")
NET_CALLS = {"fetch", "http.get", "http.request", "https.get", "https.request", "http2.connect",
             "electron.net.fetch", "electron.net.request", "undici.fetch", "ofetch.$fetch", "$fetch",
             *NET_LIBS, *(f"{lib}.{m}" for lib in NET_LIBS for m in HTTP_METHODS)}
NET_FACTORIES = {"axios.create": "axios", "got.extend": "got", "ky.create": "ky", "ky.extend": "ky"}
WS_CLIENTS = {"WebSocket", "ws", "ws.WebSocket", "EventSource", "isomorphic-ws", "reconnecting-websocket"}
SHELL_ALWAYS = {"child_process.exec", "child_process.execSync", "shelljs.exec", "execa.command",
                "execa.commandSync", "execa.execaCommand", "execa.execaCommandSync"}
SHELL_MAYBE = {"child_process.spawn", "child_process.spawnSync", "child_process.execFile",
               "child_process.execFileSync", "execa", "execa.execa", "execa.sync", "execa.execaSync",
               "cross-spawn", "cross-spawn.sync"}
SHELLS = {"sh", "bash", "zsh", "dash", "cmd", "powershell", "pwsh"}
SHELL_FLAGS = {"-c", "/c", "/k", "-command", "-encodedcommand", "/s"}
CODE_CALLS = {"eval", "Function", "vm.runInNewContext", "vm.runInThisContext", "vm.runInContext",
              "vm.compileFunction", "vm.Script", "vm.SourceTextModule"}
TIMERS = {"setTimeout", "setInterval", "setImmediate"}
FS_METHODS = {
    "readFile", "readFileSync", "writeFile", "writeFileSync", "appendFile", "appendFileSync", "createReadStream",
    "createWriteStream", "unlink", "unlinkSync", "rm", "rmSync", "rmdir", "rmdirSync", "readdir", "readdirSync",
    "open", "openSync", "opendir", "opendirSync", "copyFile", "copyFileSync", "cp", "cpSync", "rename",
    "renameSync", "symlink", "symlinkSync", "link", "linkSync", "truncate", "truncateSync", "chmod", "chmodSync",
    "chown", "chownSync", "mkdir", "mkdirSync", "readJson", "readJSON", "readJsonSync", "writeJson", "writeJSON",
    "writeJsonSync", "outputFile", "outputFileSync", "outputJson", "outputJsonSync", "remove", "removeSync", "copy",
    "copySync", "move", "moveSync", "emptyDir", "emptyDirSync", "ensureFile", "ensureFileSync",
}
FS_TWO = {"rename", "renameSync", "copyFile", "copyFileSync", "cp", "cpSync", "symlink", "symlinkSync", "link",
          "linkSync", "copy", "copySync", "move", "moveSync"}
SQL_ALWAYS = {"$queryRawUnsafe", "$executeRawUnsafe", "unsafe", "whereRaw", "orWhereRaw", "orderByRaw", "havingRaw",
              "joinRaw", "groupByRaw", "fromRaw", "selectRaw", "andWhereRaw"}
SQL_QUERY = {"query", "execute", "raw", "prepare", "literal"}
SQL_GENERIC = {"exec", "run", "all", "get", "each", "many", "one", "none", "any", "oneOrNone", "manyOrNone",
               "multi", "result", "queryOne", "queryAll"}
RESPONSE_NAMES = {"res", "response", "reply", "resp", "ctx", "h"}
ROUTE_METHODS = {"get", "post", "put", "patch", "delete", "del", "all", "options", "head", "route", "any"}
IPC_METHODS = {"handle", "handleOnce", "on", "once", "addListener", "prependListener"}
EVENT_METHODS = {"on", "once", "addListener", "prependListener", "addEventListener", "prependOnceListener"}
DATA_EVENTS = {"data", "message", "line", "text", "response", "chunk", "readable", "msg"}
REQ_ATTRS = {"query", "body", "params", "headers", "cookies", "signedCookies", "url", "originalUrl", "path", "files",
             "file", "rawBody", "nextUrl", "hostname", "host", "search", "searchParams", "header", "fields"}
REQ_METHODS = {"get", "header", "param", "json", "text", "formData", "arrayBuffer", "blob", "cookie"}
# Client Discord modificati (Vencord e derivati): le API che passano ai plugin messaggi e dati scritti da altri.
# metodo -> (posizione della funzione tra gli argomenti, parametri della funzione che portano i dati)
DISCORD_API = {"addMessageAccessory": (1, (0,)), "addMessagePopoverButton": (1, (0,)), "addMessageDecoration": (1, (0,)),
               "addMessageClickListener": (0, (0, 1)), "addMemberListDecorator": (1, (0,)),
               "addNicknameIcon": (1, (0,)), "addContextMenuPatch": (1, (1,)), "addGlobalContextMenuPatch": (0, (1,)),
               "addAccessory": (1, (0,)), "addDecoration": (1, (0,)), "addButton": (1, (0,))}
DISCORD_PLUGIN = {"renderMessageAccessory": (0,), "renderMessagePopoverButton": (0,), "renderMessageDecoration": (0,),
                  "renderMemberListDecorator": (0,), "renderNicknameIcon": (0,), "onMessageClick": (0, 1),
                  "renderChatBarButton": ()}
EXPOSE_METHODS = ("exposeInMainWorld", "exposeInIsolatedWorld")
NAVIGATION_EVENTS = ("will-navigate", "will-redirect", "will-frame-navigate", "did-start-navigation")
SERVER_CALLS = ("http.createServer", "https.createServer", "http2.createServer")
ARRAY_CALLBACKS = ("map", "forEach", "filter", "find", "findLast", "flatMap", "some", "every", "findIndex", "sort",
                   "findLastIndex", "toSorted")
KOA_ATTRS = {"query", "querystring", "params", "headers", "header", "url", "originalUrl", "path", "href", "search",
             "body"}
LOCATION_ATTRS = {"href", "search", "hash", "pathname"}
DOCUMENT_ATTRS = {"URL", "documentURI", "referrer", "baseURI"}
GLOBAL_OBJECTS = ("window", "globalThis", "self", "global", "top", "parent")
CLEAN_CALLS = {
    "parseInt", "parseFloat", "Number", "Boolean", "isNaN", "isFinite", "Number.parseInt", "Number.parseFloat",
    "Number.isInteger", "Number.isSafeInteger", "Number.isFinite", "Number.isNaN", "Array.isArray", "Object.is",
    "Date.parse", "Date.now", "Date.UTC", "crypto.randomUUID", "uuid.v4", "uuid.v1", "uuid.v7", "BigInt",
    "electron.dialog.showOpenDialog", "electron.dialog.showSaveDialog", "electron.dialog.showOpenDialogSync",
    "electron.dialog.showSaveDialogSync", "electron.dialog.showMessageBox", "electron.dialog.showMessageBoxSync",
    "Math.floor", "Math.ceil", "Math.round", "Math.abs", "Math.min", "Math.max", "Math.trunc", "Math.sign",
}
CLEAN_METHODS = {"indexOf", "lastIndexOf", "includes", "startsWith", "endsWith", "test", "localeCompare",
                 "charCodeAt", "codePointAt", "search", "getTime", "digest", "has", "some", "every", "findIndex",
                 "findLastIndex", "toFixed", "toPrecision", "getTimezoneOffset", "valueOf", "isArray",
                 "isInteger", "isSafeInteger", "querySelector", "getElementById"}
CLEAN_ATTRS = {"length", "size", "status", "statusCode", "ok", "byteLength", "statusText", "readyState", "pid",
               "exitCode", "origin", "protocol"}
PARTIAL_CALLS = {
    "encodeURIComponent": {"html", "url", "path", "redirect", "external"},
    "querystring.escape": {"html", "url", "path", "redirect", "external"},
    "encodeURI": {"html"}, "escape": {"html", "path"},
    "path.basename": {"path"}, "path.posix.basename": {"path"}, "path.win32.basename": {"path"},
    "JSON.stringify": {"code"},
    "shell-quote.quote": {"shell"}, "shell-escape": {"shell"}, "shescape.quote": {"shell"},
    "mysql.escape": {"sql"}, "mysql2.escape": {"sql"}, "sqlstring.escape": {"sql"}, "pg-format": {"sql"},
    "escape-html": {"html"}, "sanitize-html": {"html"}, "xss": {"html"}, "xss.filterXSS": {"html"},
    "he.encode": {"html"}, "he.escape": {"html"}, "lodash.escape": {"html"}, "lodash-es.escape": {"html"},
    "validator.escape": {"html"}, "_.escape": {"html"},
}
PARTIAL_METHODS = {"sanitize": {"html"}, "escapeLiteral": {"sql"}, "escapeIdentifier": {"sql"},
                   "escapeId": {"sql"}, "filterXSS": {"html"}}
HTML_HELPER = re.compile(r"^(?:escape(?:html|xml|attr|attribute|entities)?|sanitize(?:html)?|encodehtml|"
                         r"htmlescape|esc|encodeentities|escapehtmlentities|purify)$", re.IGNORECASE)
VALIDATOR_CALLS = {"isInteger", "isSafeInteger", "isFinite", "isUUID", "isInt", "isNumeric", "isAlphanumeric",
                   "isAlpha", "isHexadecimal", "isMongoId", "isISO8601", "isDate", "isBoolean", "isPort", "isIP",
                   "isFloat", "isDecimal", "isHexColor", "isMD5", "isSlug"}
EXITS = {"process.exit", "process.abort"}
ONE_CHAR = re.compile(r"(?:\[\^?(?:\\.|[^\]\\])+\]|\\[WD])[+*]?")
EXTRA_CHARS = {"shell": set("@+=:,./-_"), "sql": set("_."), "code": set("_"), "module": set("_-"), "url": set("_-"),
               "redirect": set("_-"), "external": set("_-"), "html": set("@+=:,./-_ ;!?#%()*[]{}|~$^")}
ROUTE_FILE = re.compile(r"(?:^|/)app/(?:.+/)?route\.[cm]?[jt]sx?$")
API_FILE = re.compile(r"(?:^|/)pages/api/")
PAGE_FILE = re.compile(r"(?:^|/)pages/")
HANDLERS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}

Step = tuple[str, int, str]
Node = Any


class TooLong(Exception):
    """One function asked for too much work (or the time is over): its summary stays as it was."""


# ------------------------------------------------------------------ values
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
        return self.map(lambda o, c, t: (o, c | kinds, t))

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
            labels[o] = (c, t) if old is None else (c & old[0], old[1])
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
    return frozenset(k for k, allowed in EXTRA_CHARS.items() if extra <= allowed) | (
        frozenset() if extra & set("/\\:") else frozenset({"path"}))


ELEM = "[]"  # props key: every element of a list built by map()
REQUEST = "@request"
RESPONSE = "@response"
SOCKET = "@socket"
MSGEVENT = "@msgevent"
IPCEVENT = "@ipcevent"
MARKERS = {REQUEST, SOCKET, MSGEVENT, "@nextctx", "@router"}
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
    return bool(name) and (name in SPECIAL or name.startswith(("@mod:", "@regex:")))  # type: ignore[union-attr]


# ------------------------------------------------------------- the project
@dataclass
class Summary:
    returns: Value = field(default_factory=Value)
    sinks: dict = field(default_factory=dict)    # (param, kind, path, line) -> steps
    stores: dict = field(default_factory=dict)   # (param, class, attribute) -> operations it is safe for
    calls: dict = field(default_factory=dict)    # (param, argument) -> value given to the parameter called as function
    truth: dict | None = None                    # param -> operations it is valid for when the result is true

    def key(self):
        return (shape(self.returns), frozenset(self.sinks), tuple(sorted(self.stores.items(), key=lambda kv: kv[0])),
                tuple(sorted(((k, shape(v)) for k, v in self.calls.items()), key=lambda kv: kv[0])),
                tuple(sorted(self.truth.items())) if self.truth else None)


@dataclass
class Module:
    path: str
    body: list
    imports: dict = field(default_factory=dict)    # local -> ("lib", name) | ("mod", path, exported)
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
    summary: Summary = field(default_factory=Summary)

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


class Resolver:
    """Finds the file of `import "./x"` or of an alias of tsconfig.json (`@utils/x`)."""

    def __init__(self, files: Iterable[str], configs: dict[str, dict] | None = None):
        self.files = set(files)
        self.configs = []  # (folder, baseUrl folder, [(prefix, suffix, targets)])
        for path, data in (configs or {}).items():
            opts = data.get("compilerOptions") if isinstance(data, dict) else None
            if not isinstance(opts, dict):
                continue
            folder = str(PurePosixPath(path).parent)
            folder = "" if folder == "." else folder
            base = _norm(f"{folder}/{opts.get('baseUrl') or '.'}") if folder else _norm(str(opts.get("baseUrl") or "."))
            aliases = []
            for pattern, targets in (opts.get("paths") or {}).items():
                if isinstance(targets, list):
                    prefix, star, suffix = str(pattern).partition("*")
                    aliases.append((prefix, suffix if star else None, [str(t) for t in targets]))
            aliases.sort(key=lambda a: -len(a[0]))
            self.configs.append((folder, base, aliases, "baseUrl" in opts))
        self.configs.sort(key=lambda c: -len(c[0]))

    def resolve(self, spec: str, importer: str) -> str | None:
        if spec.startswith("."):
            return self._file(_norm(f"{PurePosixPath(importer).parent}/{spec}"))
        for folder, base, aliases, has_base in self.configs:
            if folder and not importer.startswith(folder + "/"):
                continue
            for prefix, suffix, targets in aliases:
                if suffix is None and spec != prefix:
                    continue
                if suffix is not None and not (spec.startswith(prefix) and spec.endswith(suffix)
                                               and len(spec) >= len(prefix) + len(suffix)):
                    continue
                middle = spec[len(prefix):len(spec) - len(suffix)] if suffix is not None else ""
                for t in targets:
                    found = self._file(_norm(f"{base}/{t.replace('*', middle)}"))
                    if found:
                        return found
            if has_base:
                found = self._file(_norm(f"{base}/{spec}"))
                if found:
                    return found
            break
        return None

    def _file(self, base: str) -> str | None:
        base = base.removeprefix("./")
        stem = re.sub(r"\.[cm]?jsx?$", "", base)
        for cand in (base, *(base + e for e in JS_EXT), *(stem + e for e in (".ts", ".tsx", ".mts", ".cts")),
                     *(f"{base}/index{e}" for e in JS_EXT)):
            if cand in self.files:
                return cand
        return None


def _norm(path: str) -> str:
    parts: list[str] = []
    for p in path.replace("\\", "/").split("/"):
        if p in ("", "."):
            continue
        if p == "..":
            if parts and parts[-1] != "..":
                parts.pop()
            else:
                parts.append("..")
        else:
            parts.append(p)
    return "/".join(parts)


def lib_name(spec: str) -> str:
    spec = spec.removeprefix("node:")
    if spec in ("fs/promises",):
        return "fs.promises"
    if spec in ("path/posix", "path/win32"):
        return "path"
    if spec.startswith("electron/"):
        return "electron"
    if spec.startswith("@"):
        return spec
    return spec.replace("/", ".")


class Analysis:
    def __init__(self, files: dict[str, dict], resolver: Resolver | None = None):
        self.resolver = resolver or Resolver(files)
        self.modules: dict[str, Module] = {}
        self.functions: dict[str, Function] = {}
        self.classes: dict[str, Class] = {}
        self.attrs: dict[tuple, Value] = {}
        self.globals: dict[tuple, Value] = {}
        self.exports: dict[tuple, Value] = {}
        self.seeds: dict[tuple, Value] = {}
        self.hits: dict[tuple, tuple] = {}
        self.changed: set[tuple] = set()
        self.reads: dict[str, set] = {}
        self.wanted: set[str] = set()
        self.walked: set[str] = set()
        self.too_deep: set[str] = set()
        self.too_long: set[str] = set()
        self.interrupted = False
        self.proto_guard: dict[int, bool] = {}  # funzione -> si difende gia' dalla prototype pollution
        self.deadline = float("inf")
        self.steps = 0
        handlers: list[Function] = []
        for path, data in files.items():
            mod = Module(path, data.get("b") or [])
            self.modules[path] = mod
            for i, f in enumerate(data.get("f") or []):
                name, flags, parent, cls, kind, static, params, body, line = f
                fid = f"{path}#{i}"
                self.functions[fid] = Function(
                    fid, mod, name, bool(flags & 2), f"{path}#{parent}" if parent >= 0 else None,
                    f"{path}#c{cls}" if cls >= 0 else None, kind or "", bool(static), params or [], body or [], line)
                if flags & 8 and parent < 0 and name:
                    handlers.append(self.functions[fid])
            for i, c in enumerate(data.get("c") or []):
                self._class(f"{path}#c{i}", mod, c)
        for mod in self.modules.values():
            self._prepass(mod)
        exported = {path: _exported_names(mod.body) for path, mod in self.modules.items()}
        for fn in handlers:
            # export function f(event: IpcMainInvokeEvent, ...): registered by ipcMain.handle somewhere, the other
            # parameters come from the page (plugins of Vencord, tables of handlers)
            if fn.name in exported[fn.module.path]:
                src = Value({Source("ipc", M_("messaggio dalla finestra (parametri di {nome})", nome=fn.name),
                                    fn.module.path, fn.line): (frozenset(), ())})
                for k in range(1, min(len(fn.params), MAX_PARAMS)):
                    self.seeds[(fn.fid, k)] = src

    def _class(self, cid: str, mod: Module, data: list) -> None:
        name, base, members, parent, line = data
        cls = Class(cid, mod, name, base, f"{mod.path}#{parent}" if parent >= 0 else None, line)
        for m in members:
            if m[0] == "m" and m[1]:
                fid = f"{mod.path}#{m[5]}"
                table = cls.statics if m[4] else cls.getters if m[3] == "get" else cls.methods
                if m[3] != "set":
                    table[m[1]] = fid
            elif m[0] == "f" and m[1]:
                (cls.static_fields if m[3] else cls.fields).append((m[1], m[4]))
            elif m[0] == "sb":
                cls.blocks.append(m[1])
        self.classes[cid] = cls

    def _prepass(self, mod: Module) -> None:
        """Imports and re-exports (fixed before running), and the handlers that frameworks call."""
        for st in mod.body:
            kind = st[0]
            if kind == "imp":
                target = self.resolver.resolve(st[2], mod.path)
                for local, imported in st[3]:
                    if target:
                        mod.imports[local] = ("mod", target, imported)
                    else:
                        base = lib_name(st[2])
                        mod.imports[local] = ("lib", base if imported in ("default", "*") else f"{base}.{imported}")
            elif kind == "exp" and st[4]:
                target = self.resolver.resolve(st[4], mod.path)
                for local, exported in st[3]:
                    if target:
                        mod.reexports[exported] = (target, local)
            elif kind == "expall":
                target = self.resolver.resolve(st[2], mod.path)
                if target:
                    mod.star.append(target)
        self._framework_seeds(mod)

    def _framework_seeds(self, mod: Module) -> None:
        """Next.js: GET/POST of app/**/route.ts, the default export of pages/api, getServerSideProps."""
        def fid_of(node) -> str | None:
            return f"{mod.path}#{node[2]}" if node and node[0] == "fn" else None

        route, api, page = ROUTE_FILE.search(mod.path), API_FILE.search(mod.path), PAGE_FILE.search(mod.path)
        if not (route or api or page):
            return
        web_params = Value({Source("web", M_("parametri dell'indirizzo (params)"), mod.path, 1): (frozenset(), ())})
        for st in mod.body:
            found: list[tuple[str, str]] = []
            if st[0] == "exp" and st[2]:
                d = st[2]
                if d[0] == "fndecl" and d[3]:
                    found.append((d[3], f"{mod.path}#{d[2]}"))
                elif d[0] == "var":
                    found += [(p[2], f) for p, init in d[2] if p and p[0] == "id" and (f := fid_of(init))]
            elif st[0] == "expdef" and (f := fid_of(st[2])):
                found.append(("default", f))
            for name, fid in found:
                if route and name in HANDLERS:
                    self.seeds[(fid, 0)] = Value(name=REQUEST)
                    self.seeds[(fid, 1)] = Value(web_params.labels, props={"params": web_params})
                elif api and name == "default":
                    self.seeds[(fid, 0)] = Value(name=REQUEST)
                elif page and name in ("getServerSideProps", "generateMetadata"):
                    self.seeds[(fid, 0)] = Value(web_params.labels, name="@nextctx")

    # ------------------------------------------------------------ fixed point
    def run(self, max_seconds: float = MAX_SECONDS) -> None:
        start = time.monotonic()
        self.deadline = start + max_seconds
        units: list[tuple[str, Module, Function | None]] = [(f"<module> {m.path}", m, None)
                                                              for m in self.modules.values()]
        units += [(f.fid, f.module, f) for f in self.functions.values() if f.parent is None]
        listed = {u[0] for u in units}
        before: set | None = None
        for _ in range(MAX_ROUNDS):
            self.changed = set()
            for name, mod, fn in list(units):
                if before is not None and not (self.reads.get(name, set()) & (before | self.changed)):
                    continue
                if time.monotonic() > self.deadline:
                    self.interrupted = True
                    return
                walker = Walker(self, mod, fn)
                self._guard(name, walker.function if fn else walker.module)
                if self.interrupted:
                    return
                self.reads[name] = walker.reads
                if fn:
                    self.walked.add(fn.fid)
            for fid in sorted(self.wanted - listed):
                units.append((fid, self.functions[fid].module, self.functions[fid]))
                listed.add(fid)
                self.changed.add(("new", fid))
                self.reads[fid] = {("new", fid)}
            if not self.changed:
                return
            before = self.changed

    def _guard(self, name: str, step) -> None:
        if name in self.too_deep or name in self.too_long:
            return
        self.steps = 0
        try:
            step()
        except RecursionError:
            self.too_deep.add(name)
        except TooLong:
            if time.monotonic() > self.deadline:
                self.interrupted = True
            else:
                self.too_long.add(name)

    def tick(self) -> None:
        self.steps += 1
        if self.steps > MAX_UNIT_STEPS or (not self.steps % 4096 and time.monotonic() > self.deadline):
            raise TooLong

    def want(self, fid: str) -> None:
        if fid not in self.wanted and self.functions[fid].parent is not None:
            self.wanted.add(fid)

    def merge_into(self, table: dict, key, value: Value, fact: tuple) -> None:
        value = trim(value.sources())
        old = table.get(key)
        new = join([old, value]) if old is not None else value
        if old is None or shape(old) != shape(new):
            table[key] = new
            if old is not None or new.labels or new.funcs or new.name or new.cls or new.ctor or new.props:
                self.changed.add(fact)

    def report(self, origin: Source, kind: str, path: str, line: int, trace: tuple) -> None:
        sev = SEVERITY[kind].get(origin.who)
        if sev is None:
            return
        key = (kind, path, line)
        old = self.hits.get(key)
        if old is None or (sev.rank, -len(trace)) > (SEVERITY[kind][old[0].who].rank, -len(old[1])):
            self.hits[key] = (origin, trace)

    def export_value(self, path: str, name: str, reads: set, depth: int = 0) -> Value:
        if depth > 8:
            return Value()
        if name == "*":
            return Value(name=f"@mod:{path}")
        reads.add(("export", path, name))
        found = self.exports.get((path, name))
        mod = self.modules.get(path)
        if found is None and mod is not None:
            if name in mod.reexports:
                target, local = mod.reexports[name]
                found = self.export_value(target, local, reads, depth + 1)
            elif name != "default":
                for target in mod.star:
                    v = self.export_value(target, name, reads, depth + 1)
                    if v.labels or v.funcs or v.name or v.ctor or v.props:
                        found = v
                        break
        if found is None:
            reads.add(("export", path, "*"))
            whole = self.exports.get((path, "*"))
            if whole is not None:
                found = whole if name == "default" else (whole.props or {}).get(name)
        return found or Value()


# ------------------------------------------------------------------- walker
Env = dict[str, Value]


def _merge_env(envs: list[Env | None]) -> Env | None:
    return merge_envs(envs, join)


def _dotted(node: Node) -> str | None:
    if not node:
        return None
    if node[0] == "id":
        return node[2]
    if node[0] == "this":
        return "this"
    if node[0] == "mem" and node[3] is not None and node[4] is None:
        base = _dotted(node[2])
        return f"{base}.{node[3]}" if base else None
    return None


def _root(node: Node) -> str | None:
    """The variable a chain of members and calls starts from: `res` in res.status(400).send(...)."""
    while node:
        if node[0] == "id":
            return node[2]
        if node[0] == "mem" or node[0] == "call":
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


@dataclass
class _Chiamata:
    """Una chiamata a una libreria vista da library_callbacks, con cio' che le sue regole leggono."""
    full: str
    method: str | None
    owner: Value | None
    owner_node: Node
    args: list[Value]
    arg_nodes: list
    line: int
    env: Env
    fn_args: list[int]
    nome: str
    first_text: str | None = field(init=False)
    root: str | None = field(init=False)
    oname: str | None = field(init=False)
    out: dict[int, dict[int, Value]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.first_text = _text(self.arg_nodes[0]) if self.arg_nodes else None
        self.root = _root(self.owner_node) if self.owner_node else None
        self.oname = self.owner.name if self.owner else None

    def every(self, seed: dict[int, Value], start: int = 0) -> None:
        for i in self.fn_args:
            if i >= start:
                self.out[i] = seed


@dataclass(slots=True)
class _Pozzo:
    """Una chiamata fuori dal progetto vista da _sinks_of, con cio' che le sue regole leggono."""
    full: str
    method: str | None
    owner: Value | None
    owner_node: Node
    args: list[Value]
    arg_nodes: list
    is_new: bool
    first: Value = field(init=False)
    short: str = field(init=False)
    root: str | None = field(init=False)

    def __post_init__(self) -> None:
        self.first = self.args[0] if self.args else Value()
        self.short = _short(self.full)
        self.root = _root(self.owner_node) if self.owner_node else None

    def della_risposta(self) -> bool:
        """Un metodo della risposta web: res.sendFile, reply.send, un parametro che riceve la risposta."""
        return self.root in RESPONSE_NAMES or bool(self.owner and self.owner.name == RESPONSE)

    def html_di_jquery(self) -> bool:
        """$(...).html(x), jQuery.html(x)."""
        return self.method == "html" and (self.root in ("$", "jQuery") or bool(
            self.owner_node and self.owner_node[0] == "call" and _root(self.owner_node) in ("$", "jQuery")))


@dataclass(slots=True)
class _Risultato:
    """Una chiamata fuori dal progetto vista da library_result, con cio' che le sue regole leggono."""
    e: Node
    full: str
    method: str | None
    owner: Value | None
    args: list[Value]
    cb: Value | None  # cio' che restituiscono le funzioni passate come argomento
    line: int
    short: str = field(init=False)

    def __post_init__(self) -> None:
        self.short = _short(self.full)

    def uniti(self) -> Value:
        """Gli argomenti mescolati in un solo valore."""
        return join(a.plain() for a in self.args)


class Walker:
    """Walks one function (or the top level of a module). A nested function is walked inside the one that
    contains it (`parent`), seeing its variables; what it finds about their parameters goes in their summary."""

    def __init__(self, an: Analysis, mod: Module, fn: Function | None, parent: Walker | None = None,
                 depth: int = 0):
        self.an, self.mod, self.fn, self.parent, self.depth = an, mod, fn, parent, depth
        self.summary: Summary = parent.summary if parent else Summary()
        self.reads: set = parent.reads if parent else set()
        self.returns = Value()
        self.loops: list[list[Env]] = []
        self.params: set[str] = set(parent.params) if parent else set()
        self.relative: dict[str, str] = dict(parent.relative) if parent else {}
        self.urls: dict[str, tuple[str, str | None]] = dict(parent.urls) if parent else {}
        self.checks: dict[str, tuple[dict, dict]] = dict(parent.checks) if parent else {}
        self.stack: set[str] = set(parent.stack) if parent else set()
        self.top = fn is None
        if fn:
            self.stack.add(fn.fid)

    # ------------------------------------------------------------- entries
    def module(self) -> None:
        env: Env = {}
        self.block(self.mod.body, env, hoist=True)

    def function(self) -> None:
        fn = self.fn
        if fn is None:
            return
        env: Env = {}
        self._this(fn, env)
        for i, p in enumerate(fn.params[:MAX_PARAMS]):
            v = Value() if _safe_param(p) else _param_value(p, i)
            self.bind_param(p, join([v, self.seed(fn.fid, i)]), env)
        env["arguments"] = join(env.get(_param_name(p) or "", Value()) for p in fn.params)
        self.block(fn.body, env, hoist=True)
        self.summary.returns = self.returns
        if self.summary.key() != fn.summary.key():
            fn.summary = self.summary
            self.an.changed.add(("function", fn.fid))

    def _this(self, fn: Function, env: Env) -> None:
        if fn.cls:
            env["this"] = Value(ctor=fn.cls) if fn.static else Value(cls=fn.cls)
        elif not fn.arrow:
            env.pop("this", None)

    def seed(self, fid: str, index: int) -> Value:
        self.reads.add(("seed", fid))
        return self.an.seeds.get((fid, index), Value())

    def inline(self, fid: str, env: Env, seeds: dict[int, Value]) -> Value:
        """Walk a nested function where it is defined, with the variables around it."""
        fn = self.an.functions[fid]
        if self.depth >= MAX_INLINE or fid in self.stack:
            self.an.want(fid)
            return Value()
        child = Walker(self.an, fn.module, fn, self, self.depth + 1)
        inner = dict(env)
        if fn.cls:
            child._this(fn, inner)
        elif not fn.arrow:
            inner.pop("this", None)
        for i, p in enumerate(fn.params[:MAX_PARAMS]):
            v = Value() if _safe_param(p) else join([seeds.get(i), self.seed(fid, i)])
            child.bind_param(p, v, inner)
        if not fn.arrow:
            inner["arguments"] = join(inner.get(_param_name(p) or "", Value()) for p in fn.params)
        child.block(fn.body, inner, hoist=True)
        return child.returns

    def bind_param(self, p: Node, v: Value, env: Env) -> None:
        if not p:
            return
        if p[0] == "tsprop":
            self.bind_param(p[2], v, env)
            name = _param_name(p)
            this = env.get("this")
            if name and this and this.cls:
                self._store(this.cls, name, env.get(name, v))
            return
        for name in _pattern_names(p):
            self.params.add(name)
        self.bind(p, v, env)

    # ---------------------------------------------------------- statements
    def block(self, body: list, env: Env | None, hoist: bool = False) -> Env | None:
        if env is None:
            return None
        if hoist or any(st[0] in ("fndecl", "classdecl") for st in body):
            self._hoist(body, env)
        for st in body:
            if env is None:
                return None
            env = self.stmt(st, env)
        return env

    def _hoist(self, body: list, env: Env) -> None:
        nested = []
        for st in body:
            if st[0] == "fndecl" and st[3]:
                fid = f"{self.mod.path}#{st[2]}"
                self.set_name(st[3], Value(funcs=frozenset({fid})), env)
                if not self.top:
                    nested.append(fid)
            elif st[0] == "exp" and st[2] and st[2][0] == "fndecl" and st[2][3]:
                self.set_name(st[2][3], Value(funcs=frozenset({f"{self.mod.path}#{st[2][2]}"})), env)
        for fid in nested:
            self.inline(fid, env, {})

    def stmt(self, s: Node, env: Env) -> Env | None:
        self.an.tick()
        handler = _STATEMENTS.get(s[0])
        return handler(self, s, env) if handler else env

    def _s_var(self, s, env: Env) -> Env | None:
        for pat, init in s[2]:
            v = self.eval(init, env) if init else Value()
            self.bind(pat, v, env, init, declare=True)
            self._track(pat, init, env)
        return env

    def _s_expr(self, s, env: Env) -> Env | None:
        e = s[2]
        self.eval(e, env)
        if e and e[0] == "call":
            callee = self.callee_name(e[2], env)
            if callee in EXITS:
                return None
        return env

    def _s_ret(self, s, env: Env) -> Env | None:
        v = self.eval(s[2], env) if s[2] else Value()
        self.returns = join([self.returns, v])
        if self.parent is None and self.fn is not None and s[2] is not None:
            self._truth(s[2], env)
        return None

    def _truth(self, e: Node, env: Env) -> None:
        """`return <check on the parameters>`: what the caller learns when the result is true (isSafePath(p))."""
        if e[0] == "lit" and len(e) > 2 and not e[2]:
            return  # return false / null: nothing proven
        after = self._apply(env, self.guards(e, env)[0])
        found = {}
        for i, p in enumerate((self.fn.params if self.fn else [])[:MAX_PARAMS]):
            name = p[2] if p and p[0] == "id" else None
            if name is None or name not in after:
                continue
            label = after[name].labels.get(Param(str(i)))
            found[str(i)] = label[0] if label else ALL
        old = self.summary.truth
        self.summary.truth = found if old is None else {k: old[k] & found[k] for k in old if k in found}

    def _s_throw(self, s, env: Env) -> Env | None:
        self.eval(s[2], env)
        return None

    def _s_if(self, s, env: Env) -> Env | None:
        self.eval(s[2], env)
        yes, no = self.guards(s[2], env)
        return _merge_env([self.block(s[3], self._apply(env, yes)),
                           self.block(s[4], self._apply(env, no)) if s[4] is not None else self._apply(env, no)])

    def _s_block(self, s, env: Env) -> Env | None:
        return self.block(s[2], env)

    def _s_for(self, s, env: Env) -> Env | None:
        start = self.block(s[2], env)
        if start is None:
            return None
        return self.loop(s, start, test=s[3], update=s[4], body=s[5])

    def _s_forin(self, s, env: Env) -> Env | None:
        right = self.eval(s[3], env)
        item = right.iterated() if s[5] else right.plain()
        return self.loop(s, env, target=s[2], item=item, body=s[4])

    def _s_while(self, s, env: Env) -> Env | None:
        return self.loop(s, env, test=s[2], body=s[3])

    def loop(self, s, env: Env, test=None, update=None, body=(), target=None, item=None) -> Env | None:
        self.loops.append([])
        out: Env | None = dict(env)
        for _ in range(2):  # the second pass sees what the first one assigned
            inner = dict(out or env)
            if test is not None:
                self.eval(test, inner)
            if target is not None:
                self.bind(target, item or Value(), inner)
            after = self.block(list(body), inner)
            if after is not None and update is not None:
                self.eval(update, after)
            out = _merge_env([out, after, *self.loops[-1]])
        self.loops.pop()
        return out

    def _s_try(self, s, env: Env) -> Env | None:
        before = dict(env)
        after = self.block(s[2], env)
        start = _merge_env([before, after]) or before
        ends: list[Env | None] = [after]
        if s[4] is not None:
            inner = dict(start)
            if s[3]:
                self.bind(s[3], Value(), inner)
            ends.append(self.block(s[4], inner))
        end = _merge_env(ends)
        if s[5] is None:
            return end
        if end is None:
            self.block(s[5], start)
            return None
        return self.block(s[5], end)

    def _s_switch(self, s, env: Env) -> Env | None:
        self.eval(s[2], env)
        name = self.checked(s[2])
        self.loops.append([])
        ends: list[Env | None] = []
        fall: Env | None = None
        has_default = False
        for test, body in s[3]:
            inner = dict(env)
            if test is None:
                has_default = True
            else:
                self.eval(test, inner)
                if name and _constant(test) and not _empty(test):
                    inner = self._apply(inner, self._url_part(name, s[2], ALL) or {name: (ALL, s[2])})
            merged = _merge_env([inner, fall]) if fall is not None else inner
            fall = self.block(body, merged)
        ends.append(fall)
        ends += self.loops.pop()
        if not has_default:
            ends.append(env)
        return _merge_env(ends)

    def _s_jump(self, s, env: Env) -> Env | None:
        if self.loops:
            self.loops[-1].append(dict(env))
        return None

    def _s_skip(self, s, env: Env) -> Env | None:
        return env

    def _s_classdecl(self, s, env: Env) -> Env | None:
        v = self.define_class(f"{self.mod.path}#c{s[2]}", env)
        if s[3]:
            self.set_name(s[3], v, env)
        return env

    def _s_exp(self, s, env: Env) -> Env | None:
        decl, pairs, source = s[2], s[3], s[4]
        if decl is not None:
            env = self.stmt(decl, env) or env
        if source:
            return env  # re-export: resolved by the prepass
        for local, exported in pairs:
            v = env[local] if local in env else self.name_value(local, env)
            self.an.merge_into(self.an.exports, (self.mod.path, exported), v, ("export", self.mod.path, exported))
        return env

    def _s_expdef(self, s, env: Env) -> Env | None:
        v = self.eval(s[2], env)
        if s[3]:
            self.set_name(s[3], v, env)
        self.an.merge_into(self.an.exports, (self.mod.path, "default"), v, ("export", self.mod.path, "default"))
        return env

    # ----------------------------------------------------------- assignment
    def set_name(self, name: str, v: Value, env: Env) -> None:
        if self.top:
            env[name] = v
            self.an.merge_into(self.an.globals, (self.mod.path, name), v, ("global", (self.mod.path, name)))
            return
        if name not in env and name not in self.params:
            key = (self.mod.path, name)
            if key in self.an.globals:  # assignment to a variable of the module
                self.an.merge_into(self.an.globals, key, v, ("global", key))
        env[name] = v
        for k in [k for k in env if k.startswith(name + ".")]:
            env.pop(k, None)

    def bind(self, pat: Node, v: Value, env: Env, value_node: Node = None, declare: bool = False) -> None:
        if not pat:
            return
        kind = pat[0]
        if kind == "id":
            if (pat[2] == "location" and not declare and "location" not in env
                    and (self.mod.path, "location") not in self.an.globals):
                self.sink_value("redirect", v, pat[1])
            self.set_name(pat[2], v, env)
        elif kind == "opat":
            for prop in pat[2]:
                if prop[0] == "rest":
                    self.bind(prop[2], v.plain(), env, declare=declare)
                else:
                    key = prop[1]
                    if prop[2] is not None:
                        self.eval(prop[2], env)
                    part = v.props[key] if key is not None and v.props and key in v.props else self.member_value(
                        v, key, None, value_node, prop[3][1] if prop[3] else 0, env)
                    self.bind(prop[3], part, env, declare=declare)
        elif kind == "apat":
            for i, el in enumerate(pat[2]):
                if el is None:
                    continue
                if el[0] == "rest":
                    self.bind(el[2], v.plain(), env, declare=declare)
                else:
                    self.bind(el, v.items[i] if v.items and i < len(v.items) else v.iterated(), env, declare=declare)
        elif kind == "def":
            self.bind(pat[2], join([v, self.eval(pat[3], env)]), env, value_node, declare)
        elif kind in ("rest", "tsprop"):
            self.bind(pat[2], v, env, value_node, declare)
        elif kind == "mem":
            self.assign_member(pat, v, env)

    def _track(self, pat: Node, init: Node, env: Env) -> None:
        """Remember `rel = path.relative(a, b)`, the parts of `new URL(x)` and `ok = <check>` for the checks
        that follow."""
        if not pat or not init:
            return
        if pat[0] == "id":
            self._track_check(pat[2], init, env)
            if init[0] == "call":
                self._track_call(pat[2], init, env)
            elif init[0] == "mem":
                self._track_url_member(pat[2], init, env)
        elif pat[0] == "opat" and init[0] == "call":
            self._track_url_fields(pat, init, env)

    def _track_check(self, name: str, init: Node, env: Env) -> None:
        """ok = <controllo>: poi `if (ok)` vale quanto il controllo."""
        self.checks.pop(name, None)
        if init[0] in ("bin", "log", "un", "call"):
            found = self.guards(init, env)
            if found[0] or found[1]:
                self.checks[name] = found

    def _track_call(self, name: str, init: Node, env: Env) -> None:
        """rel = path.relative(base, x); u = new URL(x)."""
        callee = self.callee_name(init[2], env) or ""
        if callee.endswith("path.relative") and len(init[3]) > 1:
            target = self.checked(init[3][1])
            if target:
                self.relative[name] = target
        if callee == "URL" and init[4] and init[3]:
            src = self.checked(init[3][0])
            if src:
                self.urls[name] = (src, None)

    def _track_url_fields(self, pat: Node, init: Node, env: Env) -> None:
        """const { hostname, protocol } = new URL(x)."""
        if not (self.callee_name(init[2], env) == "URL" and init[4] and init[3]):
            return
        src = self.checked(init[3][0])
        for prop in pat[2]:
            if src and prop[0] == "pp" and prop[1] and prop[3] and prop[3][0] == "id":
                self.urls[prop[3][2]] = (src, prop[1])

    def _track_url_member(self, name: str, init: Node, env: Env) -> None:
        """host = new URL(x).hostname."""
        inner = init[2]
        if not (init[3] and inner and inner[0] == "call"):
            return
        if self.callee_name(inner[2], env) == "URL" and inner[4] and inner[3]:
            src = self.checked(inner[3][0])
            if src:
                self.urls[name] = (src, init[3])

    def assign_member(self, target: Node, v: Value, env: Env) -> None:
        _, line, obj, key, comp = target
        if comp is not None:
            self.eval(comp, env)
        dotted = _dotted(target)
        root = _root(obj)
        if self._assegna_export(obj, key, dotted, v, env):
            return
        if comp is not None and obj[0] == "mem" and obj[4] is not None and not self._proto_guard():
            # obj[a][b] = v: con a = "__proto__" la scrittura finisce in Object.prototype
            self.sink_value("prototype", self.eval(obj[4], env), line)
        self._assegna_pozzi(obj, key, dotted, root, v, env, line)
        if key == "onmessage" and v.funcs:
            owner = self.eval(obj, env)
            seeds = {0: Value(name=MSGEVENT)} if root in GLOBAL_OBJECTS else {0: owner.plain()}
            for fid in v.funcs:
                self.call_function(fid, line, seeds, env, quiet=True)
        owner = self.eval(obj, env)
        if owner.cls and key:
            self._store(owner.cls, key, v)
            return
        if owner.ctor and key:
            self.an.merge_into(self.an.attrs, (owner.ctor, f"static:{key}"), v, ("attr", owner.ctor, f"static:{key}"))
            return
        self.absorb(obj, v, env, key)

    def _assegna_export(self, obj: Node, key: str | None, dotted: str | None, v: Value, env: Env) -> bool:
        """module.exports = ..., module.exports.x = ..., exports.x = ...: True se l'assegnazione era un export."""
        if obj[0] == "id" and obj[2] == "module" and key == "exports" and "module" not in env:
            self.export_whole(v)
            return True
        if dotted and (dotted.startswith("module.exports.") or (dotted.startswith("exports.") and "exports" not in env)):
            name = dotted.split(".")[-1]
            if dotted.count(".") == (2 if dotted.startswith("module.") else 1):
                self.an.merge_into(self.an.exports, (self.mod.path, name), v, ("export", self.mod.path, name))
                return True
        return False

    def _assegna_pozzi(self, obj: Node, key: str | None, dotted: str | None, root: str | None, v: Value, env: Env,
                       line: int) -> None:
        """Le proprieta' che, assegnate, scrivono HTML o spostano la pagina."""
        if key in ("innerHTML", "outerHTML", "srcdoc"):
            self.sink_value("html", v, line)
        if key == "href" and dotted and _is_location(dotted, env):
            self.sink_value("redirect", v, line)
        if key == "location" and obj[0] == "id" and obj[2] in ("window", "document", "top", "self") and obj[2] not in env:
            self.sink_value("redirect", v, line)
        if key == "body" and root in ("ctx", "context") and v.html:
            self.sink_value("html", v, line)

    def _proto_guard(self) -> bool:
        """La funzione (o il modulo) nomina __proto__, constructor, hasOwnProperty, Object.create...: di solito per
        rifiutare le chiavi pericolose o creare oggetti senza prototipo."""
        corpo = self.fn.body if self.fn is not None else self.mod.body
        chiave = id(corpo)
        if chiave not in self.an.proto_guard:
            self.an.proto_guard[chiave] = bool(PROTO_GUARD.search(json.dumps(corpo)))
        return self.an.proto_guard[chiave]

    def _store(self, cls: str, key: str, v: Value) -> None:
        self.an.merge_into(self.an.attrs, (cls, key), v, ("attr", cls, key))
        for o, (clean, _) in v.labels.items():
            if isinstance(o, Param):
                k = (o.name, cls, key)
                self.summary.stores[k] = self.summary.stores.get(k, ALL) & clean

    def absorb(self, container: Node, v: Value, env: Env, key: str | None = None) -> None:
        """`container` now also holds `v` (obj.x = v, obj[k] = v, list.push(v))."""
        if container[0] == "id":
            name = container[2]
            old = env[name] if name in env else self.name_value(name, env)
            if not (v.labels or v.funcs or v.props or old.props is not None or key):
                return
            props = dict(old.props or {})
            if key:
                props[key] = join([props[key], v]) if key in props else v
            new = Value({**old.labels, **v.plain().labels} if v.labels else dict(old.labels), old.funcs | v.funcs, old.name,
                        old.cls, old.ctor, props if key or old.props else None, None, old.sql or v.sql,
                        old.html or v.html)
            if name in env or self.top or (self.mod.path, name) in self.an.globals:
                self.set_name(name, new, env)
        elif container[0] == "mem" and (v.labels or v.funcs):
            self.absorb(container[2], Value(props={container[3]: v} if container[3] else None,
                                            labels=v.plain().labels), env, None)

    def export_whole(self, v: Value) -> None:
        self.an.merge_into(self.an.exports, (self.mod.path, "*"), v, ("export", self.mod.path, "*"))
        for k, x in (v.props or {}).items():
            self.an.merge_into(self.an.exports, (self.mod.path, k), x, ("export", self.mod.path, k))

    def define_class(self, cid: str, env: Env) -> Value:
        cls = self.an.classes.get(cid)
        if cls is None:
            return Value()
        if cls.base_node is not None:
            base = self.eval(cls.base_node, env)
            if base.ctor and base.ctor != cid and cls.base != base.ctor:
                cls.base = base.ctor
                self.an.changed.add(("class", cid))
        inner = dict(env)
        inner["this"] = Value(cls=cid)
        for name, expr in cls.fields:
            if expr is not None:
                self._store(cid, name, self.eval(expr, inner))
        inner["this"] = Value(ctor=cid)
        for name, expr in cls.static_fields:
            if expr is not None:
                v = self.eval(expr, inner)
                self.an.merge_into(self.an.attrs, (cid, f"static:{name}"), v, ("attr", cid, f"static:{name}"))
        for body in cls.blocks:
            self.block(body, dict(inner))
        return Value(ctor=cid)

    # ---------------------------------------------------------------- guards
    def guards(self, test: Node, env: Env) -> tuple[dict, dict]:
        """Variables proven valid when the test is true / false: name -> (operations, node)."""
        if not test:
            return {}, {}
        k = test[0]
        if k == "id" and test[2] in self.checks:
            return self.checks[test[2]]
        if k == "un" and test[2] == "!":
            yes, no = self.guards(test[3], env)
            return no, yes
        if k == "log" and test[2] in ("&&", "||"):
            conj = test[2] == "&&"
            first, second = self.guards(test[3], env), self.guards(test[4], env)
            i = 0 if conj else 1  # the side where both parts hold
            both = dict(first[i])
            for n, (kinds, node) in second[i].items():
                both[n] = (both[n][0] | kinds, node) if n in both else (kinds, node)
            j = 1 - i
            either = {n: (first[j][n][0] & second[j][n][0], first[j][n][1]) for n in first[j] if n in second[j]}
            return (both, either) if conj else (either, both)
        found = None
        if k == "bin":
            found = self._guards_compare(test, env)
        elif k == "call":
            found = self._guards_call(test, env)
        return found or ({}, {})

    def _guards_compare(self, test: Node, env: Env):
        op, left, right = test[2], test[3], test[4]
        if op == "in":
            name = self.checked(left)
            return ({name: (ALL, left)}, {}) if name else None
        if op not in ("===", "==", "!==", "!="):
            return None
        if left and left[0] == "un" and left[2] == "typeof":
            name = self.checked(left[3])
            if name and _text(right) in ("number", "boolean", "bigint", "undefined"):
                found = {name: (ALL, left[3])}
                return (found, {}) if op in ("===", "==") else ({}, found)
            return None
        if _constant(left) and not _constant(right):
            left, right = right, left
        name = self.checked(left)
        if not name or _empty(right):
            return None
        if not _constant(right):  # equal to a value computed by the program from its own data
            if not right or right[0] not in ("id", "mem", "call") or _has_function(right):
                return None
            other = self.eval(right, env)
            if other.name or any(isinstance(o, Source) for o in other.labels):
                return None
        found = self._url_part(name, left, ALL) or {name: (ALL, left)}
        return (found, {}) if op in ("===", "==") else ({}, found)

    def _guards_call(self, test: Node, env: Env):
        callee, args = test[2], test[3]
        if callee[0] == "mem" and (callee[2][0] == "this" or self.eval(callee[2], env).cls):
            proven = self._truth_of(callee, args, env)
            if proven:
                return proven, {}
        if callee[0] == "mem":
            return self._guards_method(callee[3], callee[2], args[0] if args else None, env)
        return self._guards_function(callee, args, env)

    def _guards_method(self, method: str | None, owner_node: Node, first: Node, env: Env):
        """x.includes(...), re.test(x), x.match(re), x.startsWith(...), validator.isInt(x), validator.isEmail(x).
        Senza argomenti non si prova niente."""
        if first is None:
            return None
        if method in ("includes", "has"):
            return self._guards_includes(owner_node, first, env)
        if method in ("test", "exec"):
            return self._guards_regex_test(owner_node, first, env)
        if method == "match":
            name = self.checked(owner_node)
            kinds = self._regex_kinds(first, env)
            return ({name: (kinds, owner_node)}, {}) if name and kinds else None
        if method == "startsWith":
            return self._guards_starts_with(owner_node, first)
        if method in VALIDATOR_CALLS or (method == "validate" and _root(owner_node) in ("uuid", "uuidValidate")):
            name = self.checked(first)
            return ({name: (ALL, first)}, {}) if name else None
        if method == "isEmail":
            name = self.checked(first)
            return ({name: (frozenset({"path"}), first)}, {}) if name else None
        return None

    def _guards_includes(self, owner_node: Node, first: Node, env: Env):
        name = self.checked(first)
        owner = self.eval(owner_node, env)
        if name and not owner.labels:  # a list written in the program: an allowlist
            return self._url_part(name, first, ALL) or {name: (ALL, first)}, {}
        own = self.checked(owner_node)
        if own and ".." in (_text(first) or ""):
            return {}, {own: (frozenset({"path"}), owner_node)}
        return None

    def _guards_regex_test(self, owner_node: Node, first: Node, env: Env):
        name = self.checked(first)
        kinds = self._regex_kinds(owner_node, env)
        if name and not kinds and self._host_regex(owner_node, env):
            host = self._url_part(name, first, frozenset({"url", "redirect", "external"}))
            return (host, {}) if host else None
        return ({name: (kinds, first)}, {}) if name and kinds else None

    def _guards_starts_with(self, owner_node: Node, first: Node):
        name = self.checked(owner_node)
        if not name:
            return None
        if name in self.relative and (_text(first) or "").startswith(".."):
            target = self.relative[name]
            return {}, {name: (frozenset({"path"}), owner_node), target: (frozenset({"path"}), None)}
        return self._url_part(name, owner_node, _prefix_kinds(_text(first))) or {
            name: (_prefix_kinds(_text(first)), owner_node)}, {}

    def _guards_function(self, callee: Node, args: list, env: Env):
        """isFinite(x), Number.isInteger(x), isNaN(x), o una funzione del progetto che controlla i parametri."""
        proven = self._truth_of(callee, args, env)
        if proven:
            return proven, {}
        fname = _dotted(callee)
        first = args[0] if args else None
        name = self.checked(first) if first is not None else None
        if not name:
            return None
        if fname in ("isFinite", "Number.isFinite", "Number.isInteger", "Number.isSafeInteger", "isUUID", "isUuid",
                     "uuidValidate", "validateUUID"):
            return {name: (ALL, first)}, {}
        if fname in ("isNaN", "Number.isNaN"):
            return {}, {name: (ALL, first)}
        return None

    def _truth_of(self, callee: Node, args: list, env: Env) -> dict:
        """A call to a project function that checks its parameters (see _truth)."""
        if not (_dotted(callee) or (callee and callee[0] == "mem" and callee[2] and callee[2][0] == "this")):
            return {}
        funcs = self.eval(callee, env).funcs
        found: dict | None = None
        for fid in sorted(funcs):
            self.reads.add(("function", fid))
            truth = self.an.functions[fid].summary.truth or {}
            mine = {}
            for k, kinds in truth.items():
                i = int(k)
                name = self.checked(args[i]) if i < len(args) and args[i] is not None else None
                if name and kinds:
                    mine[name] = (kinds, args[i])
            found = mine if found is None else {n: (found[n][0] & v[0], v[1]) for n, v in mine.items() if n in found}
        return found or {}

    def _url_part(self, name: str, node: Node, kinds: frozenset) -> dict | None:
        """A check on the protocol or the host of `new URL(x)` is a check on `x`."""
        src = part = None
        if name in self.urls and self.urls[name][1]:
            src, part = self.urls[name]
        elif "." in name:
            base, _, attr = name.rpartition(".")
            if base in self.urls and self.urls[base][1] is None:
                src, part = self.urls[base][0], attr
        if not src or not part:
            return None
        allowed = {"protocol": {"external"}, "hostname": {"url", "redirect", "external"},
                   "host": {"url", "redirect", "external"}, "origin": {"url", "redirect", "external"}}.get(part)
        if not allowed:
            return None
        found = {name: (kinds, node), src: (frozenset(allowed) & kinds, None)}
        base = name.rpartition(".")[0]
        if base in self.urls and self.urls[base][1] is None:
            found[base] = (frozenset(allowed) & kinds, None)  # the URL object itself (u.toString(), u.href)
        return found

    def _host_regex(self, node: Node, env: Env) -> bool:
        """`/(^|\\.)example\\.com$/.test(u.hostname)`: the host name ends with a fixed domain."""
        pattern = node[2] if node and node[0] == "re" else None
        if pattern is None:
            v = self.eval(node, env) if node else Value()
            pattern = v.name[7:].rpartition("/")[0] if v.name and v.name.startswith("@regex:") else None
        return bool(pattern) and bool(re.search(r"\\\.[a-z]{2,}\)?\$$", pattern or ""))

    def _regex_kinds(self, node: Node, env: Env) -> frozenset:
        pattern = flags = None
        if node and node[0] == "re":
            pattern, flags = node[2], node[3]
        else:
            v = self.eval(node, env) if node else Value()
            if v.name and v.name.startswith("@regex:"):
                pattern, _, flags = v.name[7:].rpartition("/")
        if pattern is None or "m" in (flags or ""):
            return frozenset()
        if re.match(r"\^\(?https\??(?:\|http)?\)?:\\/\\/", pattern):
            return frozenset({"external"})  # /^https?:\/\//: a web address, not file:// or another protocol
        return _anchored_kinds(pattern)

    def checked(self, node: Node) -> str | None:
        """The variable (or chain of members) a test talks about: x, x.trim(), req.query.mode."""
        if not node:
            return None
        if node[0] == "call" and node[2] and node[2][0] == "mem" and node[2][3] in (
                "toLowerCase", "toUpperCase", "trim", "normalize", "toString", "trimStart", "trimEnd"):
            return self.checked(node[2][2])
        if node[0] == "call" and node[2] and node[2][0] == "id" and node[2][2] == "String" and node[3]:
            return self.checked(node[3][0])
        return _dotted(node)

    def _apply(self, env: Env, valid: dict) -> Env:
        if not valid:
            return env
        out = dict(env)
        for name, (kinds, node) in valid.items():
            if name in out:
                out[name] = out[name].cleaned(kinds)
            elif node is not None and node[0] == "mem":
                out[name] = self.eval(node, env).cleaned(kinds)
        return out

    # ------------------------------------------------------------ expressions
    def eval(self, e: Node, env: Env) -> Value:
        if not e:
            return Value()
        handler = _EXPRESSIONS.get(e[0])
        return handler(self, e, env) if handler else Value()

    def _e_nothing(self, e, env: Env) -> Value:
        return Value()

    def _e_id(self, e, env: Env) -> Value:
        return env[e[2]] if e[2] in env else self.name_value(e[2], env)

    def name_value(self, name: str, env: Env) -> Value:
        imp = self.mod.imports.get(name)
        if imp:
            if imp[0] == "lib":
                return Value(name=imp[1])
            return self.an.export_value(imp[1], imp[2], self.reads)
        key = (self.mod.path, name)
        self.reads.add(("global", key))
        found = self.an.globals.get(key)
        if found is not None:
            return found
        return Value(name="window.open" if name == "open" else name)

    def _e_this(self, e, env: Env) -> Value:
        return env.get("this", Value())

    def _e_super(self, e, env: Env) -> Value:
        return Value(name="@super")

    def _e_str(self, e, env: Env) -> Value:
        text = e[2]
        return Value(sql=bool(SQL_TEXT.search(text)), html=bool(HTML_TEXT.search(text)))

    def _e_regex(self, e, env: Env) -> Value:
        return Value(name=f"@regex:{e[2]}/{e[3]}")

    def _e_tpl(self, e, env: Env) -> Value:
        quasis, exprs = e[2], e[3]
        values = [self.eval(x, env).plain() for x in exprs]
        text = "".join(q + (" x " if i < len(exprs) else "") for i, q in enumerate(quasis))
        return self.composed(join(values) if values else Value(), text)

    def composed(self, v: Value, text: str) -> Value:
        sql, html = v.sql or bool(SQL_TEXT.search(text)), v.html or bool(HTML_TEXT.search(text))
        v = Value(dict(v.labels), sql=sql, html=html)
        lead = text.lstrip()
        host = re.match(r"(?:https?|wss?)://([^/\s?#]*)[/?#]", lead)
        if host and " x " not in host.group(1) and host.group(1):
            return v.cleaned({"url", "redirect", "external"})
        if re.match(r"(?:https?|wss?|mailto|tel):", lead):
            return v.cleaned({"external"})
        if re.match(r"/[^/\\\s]", lead):
            return v.cleaned({"redirect"})
        return v

    def _e_tag(self, e, env: Env) -> Value:
        tag, tpl = e[2], e[3]
        exprs = [self.eval(x, env).plain() for x in (tpl[3] if tpl else [])]
        name = _dotted(tag) or ""
        last = name.split(".")[-1]
        if last in ("$queryRaw", "$executeRaw", "$queryRawTyped"):
            return Value()  # Prisma: the values become parameters of the query
        if last in ("sql", "SQL", "fragment", "raw_sql") or name.endswith("Prisma.sql"):
            return join(exprs).cleaned({"sql"}) if exprs else Value()
        if last in ("html", "svg", "css"):
            return join(exprs).cleaned({"html"}) if exprs else Value()
        if name == "String.raw" and tpl:
            return self._e_tpl(tpl, env)
        self.eval(tag, env)
        return join(exprs)

    def _e_bin(self, e, env: Env) -> Value:
        op = e[2]
        left, right = self.eval(e[3], env), self.eval(e[4], env)
        if op != "+":
            return Value()  # comparisons and arithmetic: a boolean or a number
        return self.composed(join([left.plain(), right.plain()]), _leading_text(e[3]) + " x ")

    def _e_log(self, e, env: Env) -> Value:
        left = self.eval(e[3], env)
        yes, no = self.guards(e[3], env)
        if e[2] == "&&":
            return self.eval(e[4], self._apply(env, yes))
        return join([left, self.eval(e[4], self._apply(env, no))])

    def _e_un(self, e, env: Env) -> Value:
        self.eval(e[3], env)
        return Value()

    def _e_cond(self, e, env: Env) -> Value:
        self.eval(e[2], env)
        yes, no = self.guards(e[2], env)
        return join([self.eval(e[3], self._apply(env, yes)), self.eval(e[4], self._apply(env, no))])

    def _e_assign(self, e, env: Env) -> Value:
        op, target, value = e[2], e[3], e[4]
        v = self.eval(value, env)
        if op in ("+=", "||=", "??=", "&&="):
            old = self.eval(target, env) if target and target[0] in ("id", "mem") else Value()
            v = join([old, v]) if op != "+=" else self.composed(join([old.plain(), v.plain()]), " x ")
        elif op != "=":
            v = Value()
        self.bind(target, v, env)
        if op == "=" and target and target[0] == "id":
            self._track(target, value, env)
        return v

    def _e_seq(self, e, env: Env) -> Value:
        out = Value()
        for x in e[2]:
            out = self.eval(x, env)
        return out

    def _e_arr(self, e, env: Env) -> Value:
        items = []
        spread = False
        for x in e[2]:
            if x is None:
                items.append(Value())
            elif x[0] == "spread":
                spread = True
                items.append(self.eval(x[2], env).iterated())
            else:
                items.append(self.eval(x, env))
        v = join(i.plain() for i in items)
        return Value(v.labels, frozenset().union(*(i.funcs for i in items)) if items else frozenset(),
                     items=None if spread or not items else tuple(items), sql=v.sql, html=v.html)

    def _e_obj(self, e, env: Env) -> Value:
        props: dict = {}
        labels: list[Value] = []
        for p in e[2]:
            if p[0] == "spread":
                v = self.eval(p[2], env)
                props.update(v.props or {})
                labels.append(v.plain())
                continue
            key, comp, value = p[1], p[2], p[3]
            if comp is not None:
                labels.append(self.eval(comp, env).plain())  # a key chosen from outside is part of the data
            v = self.eval(value, env)
            if key is not None:
                props[key] = v
            labels.append(v.plain())
        if "dangerouslySetInnerHTML" in props:
            inner = props["dangerouslySetInnerHTML"]
            self.sink_value("html", (inner.props or {}).get("__html", inner), e[1])
        joined = join(labels)
        return Value(joined.labels, props=props, sql=joined.sql, html=joined.html)

    def _e_inner(self, e, env: Env) -> Value:  # await x, ...x
        return self.eval(e[2], env)

    def _e_yield(self, e, env: Env) -> Value:
        self.returns = join([self.returns, self.eval(e[2], env)])
        return Value()

    def _e_fn(self, e, env: Env) -> Value:
        fid = f"{self.mod.path}#{e[2]}"
        if not self.top and self.an.functions[fid].parent is not None:
            self.inline(fid, env, {})
        return Value(funcs=frozenset({fid}))

    def _e_class(self, e, env: Env) -> Value:
        return self.define_class(f"{self.mod.path}#c{e[2]}", env)

    def _e_jsx(self, e, env: Env) -> Value:
        for attr in e[3]:
            if attr[0] == "spread":
                self.eval(attr[2], env)
                continue
            v = self.eval(attr[2], env)
            if attr[1] == "dangerouslySetInnerHTML":
                self.sink_value("html", (v.props or {}).get("__html", v), e[1])
        for child in e[4]:
            self.eval(child, env)
        return Value()

    def _e_import(self, e, env: Env) -> Value:
        spec = _text(e[2])
        if spec is not None:
            target = self.an.resolver.resolve(spec, self.mod.path)
            return Value(name=f"@mod:{target}") if target else Value(name=lib_name(spec))
        v = self.eval(e[2], env)
        self.sink_value("module", v, e[1])
        return Value()

    def _e_mem(self, e, env: Env) -> Value:
        dotted = _dotted(e)
        if dotted and dotted in env:
            return env[dotted]
        owner = self.eval(e[2], env)
        key = e[3]
        if e[4] is not None:
            self.eval(e[4], env)
            if key is None:  # obj[chiave]: uno dei valori dell'oggetto (la chiave sceglie, non entra)
                if owner.props:
                    return join([Value(dict(owner.labels)), *owner.props.values()])
                if owner.items is None:
                    return Value(dict(owner.labels), sql=owner.sql, html=owner.html)
                return owner.iterated()
        return self.member_value(owner, key, e, e[2], e[1], env)

    def member_value(self, owner: Value, key: str | None, node: Node, obj_node: Node, line: int, env: Env) -> Value:
        src = self._member_source(owner, key, node, obj_node, line)
        if src is not None:
            return src
        if key is None:
            return owner.iterated()
        if key in CLEAN_ATTRS:
            return Value()
        if owner.items is not None and key.isdigit():
            i = int(key)
            return owner.items[i] if i < len(owner.items) else Value()
        if owner.props is not None and key in owner.props:
            return owner.props[key]
        if owner.cls:
            return self._instance_attr(owner, key, line)
        if owner.ctor:
            return self._static_attr(owner.ctor, key)
        name = owner.name
        if name:
            if name.startswith("@mod:"):
                return self.an.export_value(name[5:], key, self.reads)
            if name == "@super":
                return self._super_member(key)
            if _special(name):
                return Value(dict(owner.labels), sql=owner.sql)
            full = key if name in GLOBAL_OBJECTS and key != "open" else f"{name}.{key}"
            return Value(dict(owner.labels), name=full, sql=owner.sql, html=owner.html)
        return Value(dict(owner.labels), funcs=frozenset(), sql=owner.sql, html=owner.html)

    def _member_source(self, owner: Value, key: str | None, node: Node, obj_node: Node, line: int) -> Value | None:
        """process.argv, location.search, req.query, ctx.request.body, event.data: data from outside."""
        name = owner.name or ""
        text = _dotted(node) if node else None
        root = obj_node[2] if obj_node and obj_node[0] == "id" else None
        found = self._global_source(name, key, text, line)
        if found is None:
            found = self._request_source(owner, name, key, text, root, line)
        if found is None:
            found = self._framework_source(name, key, text, line)
        return found

    def _global_source(self, name: str, key: str | None, text: str | None, line: int) -> Value | None:
        """process.argv, env e stdin; l'indirizzo della pagina (location, document.URL...); window.name."""
        if name == "process" and key in ("argv", "env", "stdin"):
            what = {"argv": M_("argomenti del comando"), "env": M_("variabile d'ambiente"),
                    "stdin": M_("testo in ingresso")}[key]
            return Value(self._src("local", what, line).labels, name=f"process.{key}")
        if name == "process.argv" and key in ("0", "1"):
            return Value()
        if key in LOCATION_ATTRS and name in ("location", "window.location", "document.location"):
            return self._src("page", M_("indirizzo della pagina ({codice})", codice=text or "location." + key), line)
        if name == "document" and key in DOCUMENT_ATTRS:
            return self._src("page", M_("indirizzo della pagina ({codice})", codice=f"document.{key}"), line)
        if name == "document" and key == "location":
            return Value(name="location")
        if name in GLOBAL_OBJECTS and key == "name":
            return self._src("page", M_("nome della finestra (window.name)"), line)
        return None

    def _request_source(self, owner: Value, name: str, key: str | None, text: str | None, root: str | None,
                        line: int) -> Value | None:
        """La richiesta web di Express (req, request) e di Koa (ctx, context), anche come parametro qualunque."""
        request_like = name == REQUEST or (root in ("req", "request") and root in self.params and not owner.cls)
        if request_like and key:
            if key in REQ_ATTRS:
                return self._src("web", M_("richiesta web ({codice})", codice=text or "req." + key), line)
            if key == "request":
                return Value(name=REQUEST)
        if root in ("ctx", "context") and root in self.params and key and not owner.cls:
            if key == "request" or key == "req":
                return Value(name=REQUEST)
            if key in KOA_ATTRS and name != "@nextctx":
                return self._src("web", M_("richiesta web ({codice})", codice=text or "ctx." + key), line)
        return None

    def _framework_source(self, name: str, key: str | None, text: str | None, line: int) -> Value | None:
        """Il contesto di getServerSideProps, i messaggi fra finestre (event.data), il router di Next.js."""
        if name == "@nextctx" and key in ("query", "params", "searchParams", "resolvedUrl"):
            return self._src("web", M_("richiesta web ({codice})", codice=text or "context." + key), line)
        if name == "@nextctx" and key == "req":
            return Value(name=REQUEST)
        if name == MSGEVENT and key == "data":
            return self._src("page", M_("messaggio da un'altra finestra (postMessage)"), line)
        if name == "@router" and key in ("query", "asPath"):
            return self._src("page", M_("indirizzo della pagina ({codice})", codice=f"router.{key}"), line)
        return None

    def _src(self, who: str, what: str, line: int) -> Value:
        return Value({Source(who, what, self.mod.path, line): (frozenset(), ())})

    def _instance_attr(self, owner: Value, key: str, line: int) -> Value:
        cls = owner.cls or ""
        seen: list[Value] = []
        for name in self._lineage(cls):
            self.reads.add(("attr", name, key))
            if (name, key) in self.an.attrs:
                seen.append(self.an.attrs[(name, key)])
            c = self.an.classes[name]
            if key in c.getters:
                v, _ = self.apply(c.getters[key], line, [], {}, this=owner)
                seen.append(v)
                break
            if key in c.methods:
                seen.append(Value(funcs=frozenset({c.methods[key]})))
                break
        return join([*seen, Value(dict(owner.labels))]) if owner.labels else join(seen)

    def _static_attr(self, cid: str, key: str) -> Value:
        seen: list[Value] = []
        for name in self._lineage(cid):
            self.reads.add(("attr", name, f"static:{key}"))
            if (name, f"static:{key}") in self.an.attrs:
                seen.append(self.an.attrs[(name, f"static:{key}")])
            c = self.an.classes[name]
            if key in c.statics:
                seen.append(Value(funcs=frozenset({c.statics[key]})))
                break
        return join(seen)

    def _super_member(self, key: str) -> Value:
        if not (self.fn and self.fn.cls):
            return Value()
        lineage = self._lineage(self.fn.cls)[1:]
        if not lineage:
            return Value()
        c = self.an.classes[lineage[0]]
        if self.fn.static:
            return self._static_attr(c.cid, key)
        for name in self._lineage(c.cid):
            m = self.an.classes[name].methods.get(key)
            if m:
                return Value(funcs=frozenset({m}))
        return Value()

    def _lineage(self, cls: str) -> list[str]:
        out: list[str] = []
        name: str | None = cls
        while name and name not in out and name in self.an.classes and len(out) < 20:
            out.append(name)
            self.reads.add(("class", name))
            name = self.an.classes[name].base
        return out

    def _method(self, cls: str, key: str) -> str | None:
        for name in self._lineage(cls):
            m = self.an.classes[name].methods.get(key)
            if m:
                return m
        return None

    # ----------------------------------------------------------------- calls
    def callee_name(self, callee: Node, env: Env) -> str | None:
        if not callee:
            return None
        if callee[0] == "id":
            if callee[2] in env:
                return env[callee[2]].name
            imp = self.mod.imports.get(callee[2])
            if imp and imp[0] == "lib":
                return imp[1]
            return callee[2] if not imp else None
        if callee[0] == "mem" and callee[3]:
            base = self.callee_name(callee[2], env)
            if base and not _special(base):
                return callee[3] if base in GLOBAL_OBJECTS and callee[3] != "open" else f"{base}.{callee[3]}"
        return None

    def _e_call(self, e, env: Env) -> Value:
        _, line, callee, arg_nodes, is_new = e
        if callee and callee[0] == "super":
            return self._super_call(line, [self.eval(a, env) for a in arg_nodes], env)
        fval, owner, owner_node, method = self._callee_value(callee, line, env)
        args, deferred, spread_at = self._call_args(arg_nodes, env)
        full = fval.name or ""
        if full == "require" and not is_new and "require" not in env:
            return self._require(arg_nodes, args, line)
        if method in ("call", "apply", "bind") and owner is not None and owner.funcs:
            return self._call_apply_bind(method, owner, args, line, env)
        progetto = self._call_project(e, fval, owner, method, args, deferred, spread_at, env)
        if progetto is None:
            seeds = self._call_outside(e, fval, owner, owner_node, method, args, spread_at, env)
        else:
            seeds = progetto[1]
        returns = self._callback_returns(arg_nodes, args, deferred, seeds, progetto is not None, line, env)
        if progetto is not None:
            return join(progetto[0])
        return self.library_result(e, full, method, owner, args, returns, line, env)

    def _callee_value(self, callee: Node, line: int, env: Env) -> tuple[Value, Value | None, Node, str | None]:
        """Cosa si chiama: il valore della funzione e, per obj.metodo(...), l'oggetto, il suo nodo e il metodo."""
        if not (callee and callee[0] == "mem"):
            return self.eval(callee, env), None, None, None
        owner_node, method = callee[2], callee[3]
        owner = self.eval(owner_node, env)
        if callee[4] is not None:
            self.eval(callee[4], env)
        fval = self.member_value(owner, method, callee, owner_node, line, env) if method else Value()
        return fval, owner, owner_node, method

    def _call_args(self, arg_nodes: list, env: Env) -> tuple[list[Value], dict[int, Node], int | None]:
        """Gli argomenti; una funzione scritta li' si percorre dopo, con cio' che riceve (deferred); dove comincia
        il primo ...x (spread_at)."""
        args: list[Value] = []
        deferred: dict[int, Node] = {}
        spread_at: int | None = None
        for i, a in enumerate(arg_nodes):
            if a is None:
                args.append(Value())
            elif a[0] == "fn":
                deferred[i] = a
                args.append(Value(funcs=frozenset({f"{self.mod.path}#{a[2]}"})))
            elif a[0] == "spread":
                spread_at = i if spread_at is None else spread_at
                args.append(self.eval(a[2], env).iterated())
            else:
                args.append(self.eval(a, env))
        return args, deferred, spread_at

    def _call_project(self, e: Node, fval: Value, owner: Value | None, method: str | None, args: list[Value],
                      deferred: dict, spread_at: int | None, env: Env) -> tuple[list[Value], dict] | None:
        """Una funzione o una classe del progetto: i risultati dai riassunti e cio' che le funzioni chiamate danno a
        quelle passate come argomento. None se non e' del progetto."""
        _, line, callee, _, is_new = e
        if not fval.funcs and not (fval.ctor and is_new):
            return None
        result: list[Value] = []
        seeds: dict[int, dict[int, Value]] = {}
        if fval.funcs:
            for fid in sorted(fval.funcs):
                v, cb = self.apply(fid, line, args, deferred, this=owner, spread_at=spread_at)
                result.append(v)
                self._callbacks_from_summary(cb, args, deferred, seeds, line, env)
            if HTML_HELPER.match((method or _dotted(callee) or "").split(".")[-1]):
                result = [join(result).cleaned({"html"})]
        if fval.ctor and is_new:
            result.append(self._construct(fval.ctor, line, args, deferred))
        return result, seeds

    def _call_outside(self, e: Node, fval: Value, owner: Value | None, owner_node: Node, method: str | None,
                      args: list[Value], spread_at: int | None, env: Env) -> dict[int, dict[int, Value]]:
        """Una chiamata fuori dal progetto: un parametro chiamato come funzione, push e set su una variabile, i pozzi
        e cio' che la libreria da' alle funzioni passate come argomento."""
        _, line, _, arg_nodes, is_new = e
        full = fval.name or ""
        if fval.labels and not fval.name:
            self._record_param_call(fval, args, spread_at)
        if owner_node is not None and owner_node[0] in ("id", "mem") and owner is not None \
                and not owner.cls and not _special(owner.name):
            if method in ("push", "unshift", "add", "append") and args:
                self.absorb(owner_node, join(args), env)
            elif method == "set" and len(args) == 2:
                self.absorb(owner_node, args[1], env)
        self.check_sinks(line, full, method, owner, owner_node, args, arg_nodes, bool(is_new), env)
        return self.library_callbacks(full, method, owner, owner_node, args, arg_nodes, line, env)

    def _callback_returns(self, arg_nodes: list, args: list[Value], deferred: dict, seeds: dict, handled: bool,
                          line: int, env: Env) -> dict[int, Value]:
        """Le funzioni passate come argomento, chiamate con cio' che ricevono: cosa restituiscono."""
        returns: dict[int, Value] = {}
        for i, a in enumerate(arg_nodes):
            if not args[i].funcs or a is None:
                continue
            s = seeds.get(i, {})
            if i in deferred:
                returns[i] = self.call_literal(a, line, s, env, quiet=True)
            elif s and not handled:
                returns[i] = join(self.call_function(fid, line, s, env, quiet=True) for fid in sorted(args[i].funcs))
        return returns

    def call_literal(self, node: Node, line: int, seeds: dict[int, Value], env: Env, quiet: bool = False) -> Value:
        """A function written as an argument: walked here, with what the callee gives it."""
        fid = f"{self.mod.path}#{node[2]}"
        fn = self.an.functions[fid]
        if fn.parent is not None and not self.top:
            return self.inline(fid, env, seeds)
        return self.call_function(fid, line, seeds, env, quiet)

    def call_function(self, fid: str, line: int, seeds: dict[int, Value], env: Env, quiet: bool = False) -> Value:
        """Call a project function with these arguments. `quiet`: the arguments are data handed over by a known
        API (the request to a route handler), the trace needs no step for it."""
        if not seeds:
            return Value()
        args = [seeds.get(i, Value()) for i in range(min(max(seeds) + 1, MAX_PARAMS))]
        v, _ = self.apply(fid, line, args, {}, this=None, quiet=quiet)
        return v

    def _callbacks_from_summary(self, cb: dict, args: list[Value], deferred: dict, seeds: dict, line: int,
                                env: Env) -> None:
        """The callee calls one of its parameters with data: the function passed there receives it."""
        for target, given in cb.items():
            idx = next((i for i, a in enumerate(args) if target in a.funcs and i in deferred), None)
            if idx is not None:
                d = seeds.setdefault(idx, {})
                for k, v in given.items():
                    d[k] = join([d.get(k), v])
            elif len(self.stack) < 40:
                self.call_function(target, line, given, env)

    def _record_param_call(self, fval: Value, args: list[Value], spread_at: int | None) -> None:
        for o in fval.labels:
            if not isinstance(o, Param):
                continue
            for i, a in enumerate(args[:MAX_PARAMS]):
                if not a.labels and a.name not in MARKERS:
                    continue
                for j in (range(i, MAX_PARAMS) if spread_at is not None and i >= spread_at else (i,)):
                    key = (o.name, j)
                    self.summary.calls[key] = trim(join([self.summary.calls.get(key), a]))

    def _require(self, arg_nodes: list, args: list[Value], line: int) -> Value:
        spec = _text(arg_nodes[0]) if arg_nodes else None
        if spec is None:
            if args:
                self.sink_value("module", args[0], line)
            return Value()
        target = self.an.resolver.resolve(spec, self.mod.path)
        return Value(name=f"@mod:{target}") if target else Value(name=lib_name(spec))

    def _call_apply_bind(self, method: str, owner: Value, args: list[Value], line: int, env: Env) -> Value:
        if method == "bind":
            return Value(funcs=owner.funcs)
        rest = args[1:] if method == "call" else [args[1].iterated()] * 4 if len(args) > 1 else []
        out = []
        for fid in sorted(owner.funcs):
            v, _ = self.apply(fid, line, rest, {}, this=args[0] if args else None)
            out.append(v)
        return join(out)

    def _super_call(self, line: int, args: list[Value], env: Env) -> Value:
        if not (self.fn and self.fn.cls):
            return Value()
        lineage = self._lineage(self.fn.cls)[1:]
        ctor = self._method(lineage[0], "constructor") if lineage else None
        if ctor:
            self.apply(ctor, line, args, {}, this=env.get("this"))
        return Value()

    def _construct(self, cid: str, line: int, args: list[Value], deferred: dict) -> Value:
        made = Value(cls=cid)
        ctor = self._method(cid, "constructor")
        if ctor:
            self.apply(ctor, line, args, deferred, this=made)
        return made

    def apply(self, fid: str, line: int, args: list[Value], deferred: dict, this: Value | None = None,
              spread_at: int | None = None, quiet: bool = False) -> tuple[Value, dict]:
        """Effect of calling a project function, from its summary. Also returns the data it gives to the
        functions passed as arguments (function id -> {parameter: value})."""
        fn = self.an.functions[fid]
        self.reads.add(("function", fid))
        self.an.want(fid)
        bound = _bind(fn, args, spread_at)
        step = () if quiet else ((self.mod.path, line, fn.step_to),)
        for i, v in enumerate(args[:MAX_PARAMS]):
            if i in deferred:
                continue
            seed = v.sources().map(lambda o, c, t: (o, c, _cut((*t, *step)))) if fn.parent is not None else Value()
            if v.name in MARKERS:
                seed = Value(seed.labels, name=v.name)
            if seed.labels or seed.name:
                self.an.merge_into(self.an.seeds, (fid, i), seed, ("seed", fid))
        back = (self.mod.path, line, fn.step_back)
        via = (self.mod.path, line, fn.step_via)
        summary = fn.summary
        for (param, kind, path, ln), tail in summary.sinks.items():
            for o, (clean, trace) in (bound[param].labels.items() if param in bound else ()):
                if kind not in clean:
                    self.sink(o, kind, path, ln, _cut((*trace, *step, *tail)))
        for (param, cls, attr), safe in summary.stores.items():
            for o, (clean, trace) in (bound[param].labels.items() if param in bound else ()):
                if isinstance(o, Source):
                    self.an.merge_into(self.an.attrs, (cls, attr), Value({o: (clean | safe, _cut((*trace, *step)))}),
                                       ("attr", cls, attr))
                else:
                    k = (o.name, cls, attr)
                    self.summary.stores[k] = self.summary.stores.get(k, ALL) & (clean | safe)
        given: dict[str, dict[int, Value]] = {}
        for (param, idx), rec in summary.calls.items():
            target = bound.get(param)
            if target is None:
                continue
            value = self.returned(rec, bound, step, via)
            for t in target.funcs:
                d = given.setdefault(t, {})
                d[idx] = join([d.get(idx), value])
            if target.labels:
                self._record_param_call(target, [Value()] * idx + [value], None)
        out = self.returned(summary.returns, bound, step, back)
        return out, given

    def returned(self, v: Value, bound: dict[str, Value], step: tuple, back: Step) -> Value:
        """A value of the callee, with its parameters replaced by what was passed."""
        parts = []
        for o, (clean, trace) in v.labels.items():
            if isinstance(o, Source):
                parts.append(Value({o: (clean, _cut((*trace, back)))}))
            elif o.name in bound:
                b = bound[o.name]
                parts.append(Value({x: (c | clean, _cut((*t, *step))) for x, (c, t) in b.labels.items()},
                                   name=b.name if b.name in MARKERS else None))
        joined = join(parts)
        return Value(joined.labels, v.funcs, v.name or joined.name, v.cls, v.ctor,
                     {k: self.returned(x, bound, step, back) for k, x in v.props.items()} if v.props else None,
                     tuple(self.returned(x, bound, step, back) for x in v.items) if v.items else None,
                     v.sql or joined.sql, v.html or joined.html)

    def sink(self, origin, kind: str, path: str, line: int, trace: tuple) -> None:
        if isinstance(origin, Source):
            self.an.report(origin, kind, path, line, trace)
        else:
            self.summary.sinks.setdefault((origin.name, kind, path, line), trace)

    def sink_value(self, kind: str, value: Value, line: int) -> None:
        for o, (clean, trace) in value.labels.items():
            if kind not in clean:
                self.sink(o, kind, self.mod.path, line, trace)

    # ------------------------------------------------------------------ sinks
    def check_sinks(self, line: int, full: str, method: str | None, owner: Value | None, owner_node: Node,
                    args: list[Value], arg_nodes: list, is_new: bool, env: Env) -> None:
        for kind, value in self._sinks_of(full, method, owner, owner_node, args, arg_nodes, is_new, env):
            self.sink_value(kind, value, line)

    def _sinks_of(self, full: str, method: str | None, owner: Value | None, owner_node: Node, args: list[Value],
                  arg_nodes: list, is_new: bool, env: Env) -> list[tuple[str, Value]]:
        p = _Pozzo(full, method, owner, owner_node, args, arg_nodes, is_new)
        out: list[tuple[str, Value]] = []
        for regola in self.REGOLE_POZZI:
            out += regola(self, p)
        return out

    # Le regole di _sinks_of, una per famiglia di operazioni pericolose, nell'ordine dei risultati.
    def _pozzi_comandi(self, p: _Pozzo) -> list[tuple[str, Value]]:
        """Comandi di sistema e codice eseguito."""
        out: list[tuple[str, Value]] = []
        if p.full in SHELL_ALWAYS:
            out.append(("shell", p.first))
        elif p.full in SHELL_MAYBE:
            out += self._spawn(p.args, p.arg_nodes)
        if p.short in CODE_CALLS or (p.method == "executeJavaScript" and p.args):
            out.append(("code", join(p.args) if p.short == "Function" else p.first))
        elif p.short in TIMERS and p.first.labels:
            out.append(("code", p.first))
        return out

    def _pozzi_sql(self, p: _Pozzo) -> list[tuple[str, Value]]:
        sql = self._sql_value(p.full, p.method, p.owner_node, p.args, p.arg_nodes)
        return [("sql", sql)] if sql is not None else []

    def _pozzi_file(self, p: _Pozzo) -> list[tuple[str, Value]]:
        m = re.fullmatch(r"(fs|fs\.promises|fs-extra|fs-extra\.promises|graceful-fs|original-fs)\.(\w+)", p.full)
        if m and m.group(2) in FS_METHODS:
            return [("path", join(p.args[:2]) if m.group(2) in FS_TWO else p.first)]
        if p.method in ("sendFile", "download", "render") and p.della_risposta():
            return [("path", p.first)]
        return []

    def _pozzi_rete(self, p: _Pozzo) -> list[tuple[str, Value]]:
        """Indirizzi che il programma contatta."""
        if p.full in NET_CALLS or (p.is_new and p.short in WS_CLIENTS):
            return [("url", self._url_arg(p.first, p.arg_nodes))]
        return []

    def _pozzi_redirect(self, p: _Pozzo) -> list[tuple[str, Value]]:
        method, args = p.method, p.args
        if method == "redirect" and (p.root in RESPONSE_NAMES or p.root in ("NextResponse", "Response")
                                     or (p.owner and p.owner.name in (RESPONSE, None))):
            return [("redirect", join(args))]
        if p.full in ("next.navigation.redirect", "next.navigation.permanentRedirect", "next/navigation.redirect"):
            return [("redirect", p.first)]
        if method in ("setHeader", "set", "header", "append") and len(args) > 1 and \
                (_text(p.arg_nodes[0]) or "").lower() == "location":
            return [("redirect", args[1])]
        if method == "writeHead" and len(args) > 1 and args[1].props:
            loc = args[1].props.get("Location") or args[1].props.get("location")
            return [("redirect", loc)] if loc is not None else []
        if p.short in ("location.assign", "location.replace") or p.full in ("window.open", "open") and \
                not self._imported("open"):
            return [("redirect", p.first)]
        return []

    def _pozzi_html(self, p: _Pozzo) -> list[tuple[str, Value]]:
        if p.short in ("document.write", "document.writeln"):
            return [("html", join(p.args))]
        if p.method == "insertAdjacentHTML" and len(p.args) > 1:
            return [("html", p.args[1])]
        if p.method == "createContextualFragment" or p.html_di_jquery() or (
                p.method in ("send", "write", "end") and p.first.html and p.della_risposta()):
            return [("html", p.first)]
        return []

    def _pozzi_esterni(self, p: _Pozzo) -> list[tuple[str, Value]]:
        """Aperti con il programma del sistema (un percorso controllato vale anche qui)."""
        if p.short == "electron.shell.openPath" or (p.method == "openPath" and p.root == "shell"):
            return [("external", p.first.map(lambda o, c, t: (o, c | {"external"} if "path" in c else c, t)))]
        if p.short == "electron.shell.openExternal" or (p.full in ("open", "opn") and self._imported(p.full)) or \
                (p.method == "openExternal" and p.root == "shell") or p.method == "loadURL":
            return [("external", p.first)]
        return []

    REGOLE_POZZI = (_pozzi_comandi, _pozzi_sql, _pozzi_file, _pozzi_rete, _pozzi_redirect, _pozzi_html,
                    _pozzi_esterni)
    def _imported(self, lib: str) -> bool:
        """The module imports the package `lib` (import or require)."""
        if any(v == ("lib", lib) for v in self.mod.imports.values()):
            return True
        return any(v.name == lib for k, v in self.an.globals.items() if k[0] == self.mod.path)

    def _spawn(self, args: list[Value], arg_nodes: list) -> list[tuple[str, Value]]:
        """spawn & co.: a shell only with {shell: true} or with ["/c", text] given to cmd, sh, powershell."""
        options = arg_nodes[-1] if arg_nodes else None
        if options and options[0] == "obj":
            shell = next((p[3] for p in options[2] if p[0] == "p" and p[1] == "shell"), None)
            if shell is not None and not _is_false(shell):
                return [("shell", join(args[:-1]))]
        program = (_text(arg_nodes[0]) or "") if arg_nodes else ""
        exe = re.split(r"[\\/]", program.lower())[-1].removesuffix(".exe")
        if exe in SHELLS and len(arg_nodes) > 1 and arg_nodes[1] and arg_nodes[1][0] == "arr":
            words = [(_text(x) or "").lower() for x in arg_nodes[1][2] if x]
            if any(w in SHELL_FLAGS for w in words):
                return [("shell", args[1])]
        return []

    def _sql_value(self, full: str, method: str | None, owner_node: Node, args: list[Value],
                   arg_nodes: list) -> Value | None:
        if not args or not method:
            return None
        first = args[0]
        if arg_nodes and arg_nodes[0] and arg_nodes[0][0] == "obj":
            props = first.props or {}
            first = props.get("sql") or props.get("text") or Value()
        if method in SQL_ALWAYS or full.endswith(("Prisma.raw", "Prisma.sql.raw")):
            return first
        owner_name = (_dotted(owner_node) or _root(owner_node) or "") if owner_node else ""
        last = owner_name.split(".")[-1]
        if method in SQL_QUERY and (first.sql or (last and SQL_NAMES.search(last))):
            if method == "literal" and not re.search(r"(?i)sequelize", owner_name):
                return None
            return first
        if method in SQL_GENERIC and first.sql:
            return first
        return None

    def _url_arg(self, first: Value, arg_nodes: list) -> Value:
        if arg_nodes and arg_nodes[0] and arg_nodes[0][0] == "obj":
            props = first.props or {}
            return join([props.get("url"), props.get("baseURL"), props.get("hostname"), props.get("host")])
        return first

    # ---------------------------------------------------------- callbacks
    def library_callbacks(self, full: str, method: str | None, owner: Value | None, owner_node: Node,
                          args: list[Value], arg_nodes: list, line: int, env: Env) -> dict[int, dict[int, Value]]:
        """What a known API gives to the functions passed to it."""
        fn_args = [i for i, a in enumerate(args) if a.funcs]
        nome = method or (full or "").split(".")[-1]
        # definePlugin arriva da "@utils/types" (import predefinito) o con il suo nome
        if nome == "definePlugin" or full in ("@utils/types", "@utils/types.default"):
            self._plugin_discord(args, line, env)
            return {}
        if not fn_args and method not in EXPOSE_METHODS:
            return {}
        c = _Chiamata(full, method, owner, owner_node, args, arg_nodes, line, env, fn_args, nome)
        for regola in self.REGOLE_CALLBACK:
            if regola(self, c):
                return c.out
        if owner is None and full == "addEventListener" and c.first_text == "message":
            c.every({0: Value(name=MSGEVENT)}, 1)
        return c.out

    # Le regole di library_callbacks, provate in ordine: ognuna dice se la chiamata e' sua (e allora riempie c.out).
    # client Discord modificati: eventi di Flux e API dei messaggi
    def _cb_flux(self, c: _Chiamata) -> bool:
        padrone = (c.oname or c.root or "").lower()
        if not (c.method == "subscribe" and c.first_text and re.fullmatch(r"[A-Z][A-Z0-9_]+", c.first_text) and (
                "dispatcher" in padrone or "flux" in padrone)):
            return False
        c.every({0: self._src("discord", M_("evento di Discord {evento}", evento=c.first_text), c.line)}, 1)
        return True

    def _cb_discord_api(self, c: _Chiamata) -> bool:
        pos, params = DISCORD_API.get(c.nome, (None, ()))
        if pos is None or len(c.args) <= pos or not c.args[pos].funcs:
            return False
        src = self._src("discord", M_("messaggio di Discord ({nome})", nome=c.nome), c.line)
        c.out[pos] = {k: src for k in params}
        return True

    # Electron: messages from the window
    def _cb_ipc(self, c: _Chiamata) -> bool:
        if c.method not in IPC_METHODS or not (
                c.oname in ("electron.ipcMain", "ipcMain") or c.root == "ipcMain" or (c.oname or "").endswith(".ipc")
                or _dotted(c.owner_node or []) in ("webContents.ipc",)):
            return False
        src = self._src("ipc", M_("messaggio dalla finestra sul canale {canale}", canale=c.first_text) if c.first_text
                        else M_("messaggio dalla finestra ({metodo} di ipcMain)", metodo=c.method), c.line)
        c.every({0: Value(name=IPCEVENT), **{k: src for k in range(1, MAX_PARAMS)}}, 1)
        return True

    def _cb_navigazione(self, c: _Chiamata) -> bool:
        if c.method not in EVENT_METHODS or c.first_text not in NAVIGATION_EVENTS:
            return False
        c.every({1: self._src("page", M_("indirizzo verso cui naviga la pagina ('{evento}')", evento=c.first_text), c.line)}, 1)
        return True

    def _cb_apertura(self, c: _Chiamata) -> bool:
        if c.method != "setWindowOpenHandler":
            return False
        src = self._src("page", M_("indirizzo che la pagina vuole aprire (setWindowOpenHandler)"), c.line)
        c.every({0: Value(src.labels, props={"url": src})})
        return True

    def _cb_ipc_message(self, c: _Chiamata) -> bool:
        if c.method not in EVENT_METHODS or c.first_text not in ("ipc-message", "ipc-message-sync"):
            return False
        src = self._src("ipc", M_("messaggio dalla finestra (ipc-message)"), c.line)
        c.every({0: Value(name=IPCEVENT), 1: Value(), **{k: src for k in range(2, MAX_PARAMS)}}, 1)
        return True

    def _cb_esposto(self, c: _Chiamata) -> bool:
        if c.method not in EXPOSE_METHODS or not c.args:
            return False
        key = _text(c.arg_nodes[-2]) if len(c.arg_nodes) > 1 else None
        self._expose(c.args[-1], key or "api", c.line, c.env)
        return True

    # web servers
    def _cb_rotta(self, c: _Chiamata) -> bool:
        if c.method not in ROUTE_METHODS or not (c.arg_nodes and c.arg_nodes[0] and (
                (c.first_text or "").startswith("/") or c.arg_nodes[0][0] in ("re", "arr"))):
            return False
        c.every({0: Value(name=REQUEST), 1: Value(name=RESPONSE)}, 1)
        return True

    def _cb_server(self, c: _Chiamata) -> bool:
        middleware = c.method == "use" and c.fn_args and self._params_of(c.args[c.fn_args[-1]]) >= 2
        if not (middleware or c.method == "createServer" or c.full in SERVER_CALLS):
            return False
        c.every({0: Value(name=REQUEST), 1: Value(name=RESPONSE)})
        return True

    def _cb_route_hapi(self, c: _Chiamata) -> bool:
        if not (c.method == "route" and c.arg_nodes and c.arg_nodes[0] and c.arg_nodes[0][0] == "obj"):
            return False
        handler = (c.args[0].props or {}).get("handler")
        for fid in sorted(handler.funcs if handler else ()):
            self.call_function(fid, c.line, {0: Value(name=REQUEST), 1: Value(name=RESPONSE)}, c.env, quiet=True)
        return True

    # promises, arrays
    def _cb_then(self, c: _Chiamata) -> bool:
        if c.method != "then":
            return False
        c.out[0] = {0: c.owner.plain() if c.owner else Value()}
        return True

    def _cb_array(self, c: _Chiamata) -> bool:
        if c.method not in ARRAY_CALLBACKS:
            return False
        item = c.owner.iterated() if c.owner else Value()
        c.every({0: item, 2: c.owner or Value()})
        return True

    def _cb_reduce(self, c: _Chiamata) -> bool:
        if c.method not in ("reduce", "reduceRight") or c.owner is None:
            return False
        c.out[0] = {0: join([c.owner.iterated(), c.args[1] if len(c.args) > 1 else None]), 1: c.owner.iterated()}
        return True

    def _cb_array_from(self, c: _Chiamata) -> bool:
        if c.full != "Array.from" or len(c.args) <= 1:
            return False
        c.out[1] = {0: c.args[0].iterated()}
        return True

    def _cb_rete(self, c: _Chiamata) -> bool:
        if c.full not in ("http.get", "https.get", "http.request", "https.request"):
            return False
        c.every({0: self._src("net", M_("risposta di rete ({codice})", codice=c.full), c.line)})
        return True

    def _cb_domanda(self, c: _Chiamata) -> bool:
        if c.method != "question":
            return False
        c.every({0: self._src("local", M_("testo scritto dall'utente"), c.line)})
        return True

    # events
    def _cb_eventi(self, c: _Chiamata) -> bool:
        if c.method not in EVENT_METHODS or c.first_text is None:
            return False
        seed = self._seme_evento(c)
        if seed is not None:
            c.every(seed, 1)
        return True

    def _seme_evento(self, c: _Chiamata) -> dict[int, Value] | None:
        """Cosa riceve chi ascolta l'evento c.first_text, o None se non porta dati esterni."""
        if c.first_text == "message" and (c.root in GLOBAL_OBJECTS or c.oname in GLOBAL_OBJECTS or (
                c.owner is None and c.full == "addEventListener")):
            return {0: Value(name=MSGEVENT)}
        if c.first_text == "connection":
            return {0: Value(name=SOCKET), 1: Value(name=REQUEST)}
        if c.first_text == "request":
            return {0: Value(name=REQUEST), 1: Value(name=RESPONSE)}
        if c.oname == SOCKET:
            src = self._src("web", M_("messaggio ricevuto dal socket ('{evento}')", evento=c.first_text), c.line)
            return {k: src for k in range(MAX_PARAMS - 1)}
        if c.first_text in DATA_EVENTS and c.owner is not None and c.owner.labels:
            return {k: c.owner.plain() for k in range(3)}
        return None

    REGOLE_CALLBACK = (_cb_flux, _cb_discord_api, _cb_ipc, _cb_navigazione, _cb_apertura, _cb_ipc_message,
                       _cb_esposto, _cb_rotta, _cb_server, _cb_route_hapi, _cb_then, _cb_array, _cb_reduce,
                       _cb_array_from, _cb_rete, _cb_domanda, _cb_eventi)

    def _plugin_discord(self, args: list[Value], line: int, env: Env) -> None:
        """definePlugin({...}) di Vencord: i gestori in flux ricevono gli eventi di Discord, i render dei messaggi e
        i menu dei messaggi ricevono il messaggio, scritto da chiunque."""
        props = (args[0].props or {}) if args else {}
        chiamate = [*self._discord_flux(props, line), *self._discord_render(props, line),
                    *self._discord_menu(props, line)]
        for fid, seeds in chiamate:
            self.call_function(fid, line, seeds, env, quiet=True)

    def _discord_flux(self, props: dict, line: int) -> list[tuple[str, dict[int, Value]]]:
        chiamate: list[tuple[str, dict[int, Value]]] = []
        flux = props.get("flux")
        for evento, v in ((flux.props or {}) if flux else {}).items():
            src = self._src("discord", M_("evento di Discord {evento}", evento=evento), line)
            chiamate += [(fid, {0: src}) for fid in sorted(v.funcs)]
        return chiamate

    def _discord_render(self, props: dict, line: int) -> list[tuple[str, dict[int, Value]]]:
        chiamate: list[tuple[str, dict[int, Value]]] = []
        for nome, params in DISCORD_PLUGIN.items():
            v = props.get(nome)
            if v is not None and params:
                src = self._src("discord", M_("messaggio di Discord ({nome})", nome=nome), line)
                chiamate += [(fid, {k: src for k in params}) for fid in sorted(v.funcs)]
        return chiamate

    def _discord_menu(self, props: dict, line: int) -> list[tuple[str, dict[int, Value]]]:
        chiamate: list[tuple[str, dict[int, Value]]] = []
        menu = props.get("contextMenus")
        for nome, v in ((menu.props or {}) if menu else {}).items():
            if "message" in nome.lower() or "user" in nome.lower():
                src = self._src("discord", M_("menu del messaggio di Discord ('{nome}')", nome=nome), line)
                chiamate += [(fid, {1: src}) for fid in sorted(v.funcs)]
        return chiamate

    def _params_of(self, v: Value) -> int:
        return max((len(self.an.functions[f].params) for f in v.funcs), default=0)

    def _expose(self, api: Value, key: str, line: int, env: Env, depth: int = 0) -> None:
        """contextBridge.exposeInMainWorld: every function of the object is called by the page."""
        for name, v in (api.props or {}).items():
            for fid in sorted(v.funcs):
                fn = self.an.functions[fid]
                src = self._src("ipc", M_("funzione {nome} esposta alla pagina dal preload", nome=f"{key}.{name}"), line)
                self.call_function(fid, line, {i: src for i in range(min(len(fn.params), MAX_PARAMS))}, env,
                                   quiet=True)
            if v.props and depth < 2:
                self._expose(v, f"{key}.{name}", line, env, depth + 1)
        for fid in sorted(api.funcs):
            fn = self.an.functions[fid]
            src = self._src("ipc", M_("funzione {nome} esposta alla pagina dal preload", nome=key), line)
            self.call_function(fid, line, {i: src for i in range(min(len(fn.params), MAX_PARAMS))}, env, quiet=True)

    def library_result(self, e: Node, full: str, method: str | None, owner: Value | None, args: list[Value],
                       returns: dict[int, Value], line: int, env: Env) -> Value:
        """A call outside the project: what its result still carries of the arguments."""
        r = _Risultato(e, full, method, owner, args, join(returns.values()) if returns else None, line)
        for regola in self.REGOLE_RISULTATO:
            v = regola(self, r)
            if v is not None:
                return v
        parts = [owner.plain() if owner is not None and not owner.name else
                 (Value(dict(owner.labels)) if owner is not None else None), *(a.plain() for a in args)]
        out = join(parts)
        return Value(out.labels, sql=out.sql, html=out.html)

    # Le regole di library_result, provate in ordine: la prima che riconosce la chiamata da' il risultato (None:
    # non e' sua). Dati che arrivano da fuori:
    def _ris_rete(self, r: _Risultato) -> Value | None:
        if r.full in NET_CALLS or (r.e[4] and r.short in WS_CLIENTS):
            return self._src("net", M_("risposta di rete ({codice})", codice=r.full), r.line)
        if r.full in NET_FACTORIES:
            return Value(name=NET_FACTORIES[r.full])
        return None

    def _ris_next(self, r: _Risultato) -> Value | None:
        """Gli hook di Next.js e di React Router che leggono l'indirizzo, cookies() e headers() di Next.js."""
        nome = r.short.split(".")[-1]
        if nome in ("useSearchParams", "useParams") and (
                r.full.startswith(("next", "react-router")) or r.short in ("useSearchParams", "useParams")):
            return self._src("page", M_("indirizzo della pagina ({codice})", codice=nome), r.line)
        if nome == "useRouter":
            return Value(name="@router")
        if r.full in ("next.headers.cookies", "next.headers.headers"):
            codice = f"{r.full.split('.')[-1]}()"
            return Value(self._src("web", M_("richiesta web ({codice})", codice=codice), r.line).labels)
        return None

    def _ris_richiesta(self, r: _Risultato) -> Value | None:
        """req.json(), req.get("X-..."), ctx.get(...): i dati della richiesta web."""
        obj = r.e[2][2] if r.e[2] and r.e[2][0] == "mem" else None
        if r.owner is not None and r.method in REQ_METHODS and (r.owner.name == REQUEST or (
                obj and obj[0] == "id" and obj[2] in ("req", "request", "ctx") and obj[2] in self.params)):
            return self._src("web", M_("richiesta web ({codice})", codice=f"{_dotted(r.e[2]) or r.method}()"), r.line)
        return None

    def _ris_regexp(self, r: _Risultato) -> Value | None:
        if r.short != "RegExp":
            return None
        nodi = r.e[3]
        pattern = _text(nodi[0]) if nodi else None
        flags = (_text(nodi[1]) or "") if len(nodi) > 1 else ""
        return Value(name=f"@regex:{pattern}/{flags}") if pattern is not None else Value()

    # risultati senza il testo degli argomenti, o ripuliti per alcune operazioni
    def _ris_puliti(self, r: _Risultato) -> Value | None:
        if r.short in CLEAN_CALLS or r.short.startswith("Math.") or r.method in CLEAN_METHODS:
            return Value()
        if r.short in PARTIAL_CALLS:
            return r.uniti().cleaned(PARTIAL_CALLS[r.short])
        if r.method in PARTIAL_METHODS:
            return r.uniti().cleaned(PARTIAL_METHODS[r.method])
        if HTML_HELPER.match((r.method or r.short).split(".")[-1]):
            return r.uniti().cleaned({"html"})
        return None

    # valori passati senza cambiarli
    def _ris_promesse(self, r: _Risultato) -> Value | None:
        if r.method == "then":
            return r.cb if r.cb is not None else (r.owner or Value())
        if r.method in ("catch", "finally"):
            return join([r.owner, r.cb])
        return None

    def _ris_liste(self, r: _Risultato) -> Value | None:
        method, cb, owner = r.method, r.cb, r.owner
        if method == "map" and cb is not None:
            return Value(dict(cb.labels), props={ELEM: cb}, sql=cb.sql, html=cb.html)
        if method == "flatMap" and cb is not None:
            return cb
        if method in ("filter", "find", "findLast", "slice", "sort", "reverse", "at", "toSorted", "toReversed",
                      "concat", "flat", "pop", "shift") and owner is not None:
            return join([owner, *(a.plain() for a in r.args if method == "concat")])
        if method == "forEach":
            return Value()
        if method in ("reduce", "reduceRight"):
            return join([cb, r.args[1] if len(r.args) > 1 else None])
        return None

    def _ris_copie(self, r: _Risultato) -> Value | None:
        if r.full in ("Promise.all", "Promise.allSettled", "Promise.race", "Promise.any", "Promise.resolve"):
            return r.args[0] if r.args else Value()
        if r.full in ("Object.keys", "Object.values", "Object.entries", "Object.assign", "Object.freeze",
                      "structuredClone", "JSON.parse", "Object.fromEntries", "Array.from", "Array.of"):
            return r.uniti()
        return None

    def _ris_testo(self, r: _Risultato) -> Value | None:
        """replace() che toglie dei caratteri o raddoppia le virgolette; util.format("... %s", x)."""
        nodi = r.e[3]
        if r.method in ("replace", "replaceAll") and r.owner is not None and len(nodi) == 2:
            if _quote_doubled(nodi[0], nodi[1]):  # ' -> '' : testo protetto dentro '...' (SQL, PowerShell)
                return r.owner.plain().cleaned({"sql", "shell"})
            left = _left_by_replace(nodi[0], nodi[1])
            if left is not None:
                return r.owner.plain().cleaned(safe_with(left))
        if r.full == "util.format" and nodi:
            return self.composed(r.uniti(), re.sub(r"%[sdifjoO]", " x ", _text(nodi[0]) or ""))
        return None

    REGOLE_RISULTATO = (_ris_rete, _ris_next, _ris_richiesta, _ris_regexp, _ris_puliti, _ris_promesse, _ris_liste,
                        _ris_copie, _ris_testo)
_STATEMENTS = {
    "var": Walker._s_var, "expr": Walker._s_expr, "ret": Walker._s_ret, "throw": Walker._s_throw,
    "if": Walker._s_if, "block": Walker._s_block, "for": Walker._s_for, "forin": Walker._s_forin,
    "while": Walker._s_while, "try": Walker._s_try, "switch": Walker._s_switch, "break": Walker._s_jump,
    "cont": Walker._s_jump, "fndecl": Walker._s_skip, "classdecl": Walker._s_classdecl, "imp": Walker._s_skip,
    "exp": Walker._s_exp, "expall": Walker._s_skip, "expdef": Walker._s_expdef,
}
_EXPRESSIONS = {
    "id": Walker._e_id, "this": Walker._e_this, "super": Walker._e_super, "str": Walker._e_str,
    "lit": Walker._e_nothing, "re": Walker._e_regex, "tpl": Walker._e_tpl, "tag": Walker._e_tag,
    "mem": Walker._e_mem, "call": Walker._e_call, "import": Walker._e_import, "spread": Walker._e_inner,
    "fn": Walker._e_fn, "class": Walker._e_class, "bin": Walker._e_bin, "log": Walker._e_log,
    "un": Walker._e_un, "upd": Walker._e_nothing, "cond": Walker._e_cond, "assign": Walker._e_assign,
    "seq": Walker._e_seq, "arr": Walker._e_arr, "obj": Walker._e_obj, "await": Walker._e_inner,
    "yield": Walker._e_yield, "jsx": Walker._e_jsx, "meta": Walker._e_nothing, "other": Walker._e_nothing,
}


def _exported_names(body: list) -> set[str]:
    """Local names a module exports with ESM syntax."""
    out: set[str] = set()
    for st in body:
        if st[0] == "exp" and not st[4]:
            d = st[2]
            if d is not None and d[0] in ("fndecl", "classdecl") and d[3]:
                out.add(d[3])
            elif d is not None and d[0] == "var":
                out.update(n for pat, _ in d[2] for n in _pattern_names(pat))
            out.update(local for local, _ in st[3])
        elif st[0] == "expdef" and st[3]:
            out.add(st[3])
    return out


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


def _bind(fn: Function, args: list[Value], spread_at: int | None) -> dict[str, Value]:
    """Parameter index -> value passed (a rest parameter gets all the remaining ones)."""
    bound: dict[str, Value] = {}
    for i, p in enumerate(fn.params[:MAX_PARAMS]):
        if p and p[0] == "rest":
            bound[str(i)] = join(args[i:])
            break
        if i < len(args):
            bound[str(i)] = args[i]
        elif spread_at is not None and args:
            bound[str(i)] = args[-1]
        given = bound.get(str(i))
        for k in _opat_keys(p) if given is not None else ():  # function f({ a, b }): ogni campo per conto suo
            bound[f"{i}.{k}"] = given.props[k] if given.props and k in given.props else given
    return bound


def _opat_keys(p: Node) -> list[str]:
    """I nomi dei campi di un parametro scritto come oggetto destrutturato (`{ a, b = 1 }`), senza il resto."""
    while p and p[0] in ("def", "tsprop"):
        p = p[2]
    if not p or p[0] != "opat":
        return []
    return [prop[1] for prop in p[2] if prop and prop[0] != "rest" and isinstance(prop[1], str)]


def _param_value(p: Node, i: int) -> Value:
    """Il valore di un parametro nel riassunto: Param(i), e per un oggetto destrutturato un Param per ogni campo,
    cosi' un campo che arriva a un'operazione pericolosa non trascina gli altri campi dell'oggetto passato."""
    keys = _opat_keys(p)
    props = {k: Value({Param(f"{i}.{k}"): (frozenset(), ())}) for k in keys} if keys else None
    return Value({Param(str(i)): (frozenset(), ())}, props=props)


def _leading_text(node: Node) -> str:
    if node and node[0] == "str":
        return node[2]
    if node and node[0] == "tpl":
        return "".join(q + (" x " if i < len(node[3]) else "") for i, q in enumerate(node[2]))
    if node and node[0] == "bin" and node[2] == "+":
        return _leading_text(node[3])
    return ""


def _prefix_kinds(prefix: str | None) -> frozenset:
    """What `x.startsWith(prefix)` proves about x."""
    if prefix is None:
        return frozenset({"path", "url"})
    if re.match(r"(?:https?|wss?)://[^/\s?#]+[/?#]", prefix):
        return frozenset({"path", "url", "redirect", "external"})
    if re.match(r"(?:https?|wss?):", prefix):
        return frozenset({"external"})
    if re.match(r"/[^/\\]", prefix):
        return frozenset({"path", "redirect"})
    return frozenset({"path"})


def _anchored_kinds(pattern: str) -> frozenset:
    """`/^[a-z0-9_-]+$/.test(x)`: the characters the pattern lets through, if it covers the whole text."""
    chars = anchored_chars(pattern)
    return safe_with(chars) if chars else frozenset()


def _quote_doubled(pattern: Node, new: Node) -> bool:
    """`x.replace(/'/g, "''")` o `x.replaceAll('"', '""')`: ogni virgoletta raddoppiata, il modo di SQL e di
    PowerShell di mettere un testo qualsiasi fra virgolette dello stesso tipo."""
    if pattern and pattern[0] == "re":
        if "g" not in pattern[3] or pattern[2] not in ("'", '"', "\\'", '\\"'):
            return False
        char = pattern[2][-1]
    else:
        char = _text(pattern)
        if char not in ("'", '"'):
            return False
    return _text(new) == char * 2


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
    return text + "".join(c for c in map(chr, range(128)) if not c.isalnum() and not rx.search(c))


# ----------------------------------------------------------------- driver
def analyze(files: dict[str, dict], resolver: Resolver | None = None,
            max_seconds: float = MAX_SECONDS) -> tuple[list[Finding], Analysis]:
    an = Analysis(files, resolver)
    an.run(max_seconds)
    out = []
    for (kind, path, line), (origin, trace) in sorted(an.hits.items()):
        steps = [(origin.path, origin.line, M_("entra: {cosa}", cosa=origin.what)), *trace,
                 (path, line, M_("usati qui"))]
        paths = {p for p, _, _ in steps}
        out.append(Finding(
            tool="flow-js", rule_id=f"external-to-{kind}", severity=SEVERITY[kind][origin.who],
            category=Category.SECURITY, message=M_("Dati esterni ({cosa}) {perche}", cosa=origin.what, perche=MESSAGE[kind]), path=path,
            line=line, cwe=[CWE[kind]], confidence="high" if len(paths) == 1 and not trace else "medium",
            trace=[list(s) for s in steps]))
    return out, an


def _jsonc(text: str) -> Any:
    """tsconfig.json with comments and trailing commas."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1])
            i = j + 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
        else:
            out.append(c)
            i += 1
    try:
        return json.loads(re.sub(r",(\s*[}\]])", r"\1", "".join(out)))
    except ValueError:
        return None


def parser_dir() -> Path:
    from tcv.setup import node_dir
    return node_dir("flow-js")


def parser_version() -> str | None:
    try:
        data = json.loads((parser_dir() / "node_modules" / "@babel" / "parser" / "package.json").read_text(
            encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return str(data.get("version") or "") or None


def select_files(ctx: ProjectContext) -> tuple[list[str], list[str]]:
    """JavaScript/TypeScript files worth reading, and the ones left out (minified, too big)."""
    chosen, skipped = [], []
    for rel in ctx.files:
        low = rel.lower()
        if not low.endswith(JS_EXT) or low.endswith((".d.ts", ".d.mts", ".d.cts")) or ".min." in low:
            continue
        if SKIP_DIRS & set(PurePosixPath(rel).parts[:-1]):
            continue
        try:
            data = (ctx.root / rel).read_bytes()
        except OSError:
            continue
        if len(data) > MAX_FILE_BYTES or max((len(x) for x in data.split(b"\n")), default=0) > MAX_LINE:
            skipped.append(rel)
            continue
        chosen.append(rel)
    return chosen, skipped


def tsconfigs(ctx: ProjectContext) -> dict[str, dict]:
    out = {}
    for rel in ctx.files:
        if PurePosixPath(rel).name in ("tsconfig.json", "jsconfig.json"):
            try:
                data = _jsonc((ctx.root / rel).read_text(encoding="utf-8-sig", errors="replace"))
            except OSError:
                continue
            if isinstance(data, dict):
                out[rel] = data
    return out


class FlowJS(Tool):
    name = "flow-js"
    description = (N_("Segue i dati esterni tra funzioni, callback e file JavaScript/TypeScript fino alle operazioni "
                   "pericolose (legge i file con @babel/parser)"))
    executables = ("node",)
    cacheable = True
    license = "MIT"
    versione_di = "@babel/parser"
    install = {"any": N_("tcv setup --only flow-js (npm in una cartella di TCV, senza script; serve Node.js)")}

    def availability(self) -> tuple[ToolState, str]:
        if not which("node"):
            return ToolState.MISSING, tr("serve Node.js (https://nodejs.org), poi tcv setup --only flow-js")
        if parser_version() is None:
            return ToolState.MISSING, (tr("manca il lettore di JavaScript (@babel/parser): tcv setup --only flow-js "
                                       "(npm in una cartella di TCV, senza script)"))
        return ToolState.OK, ""

    def version(self, exe):
        v = parser_version()
        return f"@babel/parser {v}" if v else None

    def applicable(self, ctx):
        return ctx.has_language("javascript") or ctx.has_language("typescript"), tr("nessun file JavaScript/TypeScript")

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        files, skipped = select_files(ctx)
        more = len(files) > MAX_FILES
        files = files[:MAX_FILES]
        workdir.mkdir(parents=True, exist_ok=True)
        listing = workdir / "flow-js-file.json"
        output = workdir / "flow-js-alberi.jsonl"
        listing.write_text(json.dumps([[r, str(ctx.root / r)] for r in files]), encoding="utf-8")
        start = time.monotonic()
        res = run([exe, str(SCRIPT), str(parser_dir()), str(listing), str(output)], timeout=cfg.timeout)
        if res.timed_out:
            raise ToolFailure(tr("la lettura dei file con @babel/parser non e' finita entro {secondi} s", secondi=cfg.timeout))
        if res.returncode != 0 or not output.is_file():
            raise ToolFailure(first_line(res.stderr) or first_line(res.stdout) or f"exit code {res.returncode}")
        parsed, unreadable = {}, []
        with output.open(encoding="utf-8") as fh:
            for line in fh:
                try:
                    data = json.loads(line)
                except (ValueError, RecursionError):
                    continue
                if data.get("e"):
                    unreadable.append(data.get("p", "?"))
                else:
                    parsed[data["p"]] = data
        read_s = time.monotonic() - start
        findings, an = analyze(parsed, Resolver(parsed, tsconfigs(ctx)))
        detail = (f"{len(an.functions)} funzioni in {len(an.modules)} file (lettura {read_s:.0f} s, analisi "
                  f"{time.monotonic() - start - read_s:.0f} s)")
        if more:
            detail += f"; letti solo i primi {MAX_FILES} file"
        if skipped:
            detail += f"; saltati perche' minimizzati o troppo grandi: {', '.join(skipped[:5])}"
        if unreadable:
            detail += f"; non leggibili: {', '.join(unreadable[:5])}"
        if an.too_deep or an.too_long:
            detail += f"; non seguite perche' troppo annidate o lunghe: {len(an.too_deep | an.too_long)} funzioni"
        if an.interrupted:
            detail += f"; analisi fermata dopo {MAX_SECONDS} s (risultati parziali)"
        return findings, detail
