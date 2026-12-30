"""Le operazioni pericolose che `flow-js` conosce, e i nomi con cui si riconoscono: comandi, codice, query, file, rete, pagine."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from tcv.lingua import M_
from tcv.models import Severity
from tcv.tools.flow_deboli import IN_JSON, QUOTATO, SOLO_TESTO, Debole, debole
from tcv.tools.flow_js_base import (
    QUERY_SQL,
    REQUEST,
    RESPONSE,
    Env,
    Function,
    Module,
    Node,
    Value,
    _dotted,
    _is_false,
    _root,
    _short,
    _text,
    join,
)

C, H, M = Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM
# Who controls the data: "web" anyone (requests, sockets), "page" whoever builds the address of the page or sends
# it a message, "ipc" the page shown by an Electron window (an XSS there reaches the main process), "net" the
# server that was contacted, "local" whoever starts the program.
SEVERITY = {
    "shell": {"web": C, "page": H, "ipc": H, "net": H, "local": M},
    "code": {"web": C, "page": H, "ipc": H, "net": H, "local": M},
    "module": {"web": C, "page": H, "ipc": H, "net": H},  # local: the module to load is chosen at startup
    "template": {"web": C, "page": H, "ipc": H, "net": H, "local": M},
    "deserialization": {"web": C, "page": H, "ipc": H, "net": H, "local": M},
    "sql": {"web": H, "page": H, "ipc": H, "net": H, "local": M},
    "nosql": {"web": H},
    "path": {"web": H, "page": M, "ipc": M, "net": M},  # local: opening the file you ask for is normal
    "url": {"web": M},
    "redirect": {"web": M, "page": M},
    "html": {"web": H, "page": H, "net": M, "discord": H},
    "external": {"web": H, "page": H, "ipc": H, "net": M, "discord": H},
    "prototype": {"web": H, "page": M, "ipc": M, "net": M, "discord": M},
    "regex": {"web": M},
}
NON_DA_QUI = frozenset(k for k, v in SEVERITY.items() if "local" not in v)   # cio' che chi avvia il programma puo' gia' fare
# "discord": cio' che scrive chiunque su Discord (messaggi, nomi, stati) e arriva a un plugin di un client modificato
# (Vencord, Equicord, THE CORD) dagli eventi di Flux o dalle API dei messaggi. Conta per cio' che esegue codice, apre
# programmi, tocca file o finisce nell'HTML; una richiesta di rete fatta dal client non e' un SSRF.
for _k in ("shell", "code", "module", "template", "deserialization"):
    SEVERITY[_k]["discord"] = C
SEVERITY["path"]["discord"] = H
SEVERITY["sql"]["discord"] = H
CWE = {"shell": "CWE-78", "code": "CWE-94", "module": "CWE-94", "template": "CWE-1336",
       "deserialization": "CWE-502", "nosql": "CWE-943", "regex": "CWE-1333", "sql": "CWE-89", "path": "CWE-22", "url": "CWE-918",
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
    "template": M_("diventano il testo di un modello (template), che il server esegue: chi li controlla puo' leggere i "
                   "segreti del programma ed eseguire comandi. Il modello si scrive nel codice o in un file, e i dati si "
                   "passano come variabili"),
    "deserialization": M_("vengono ricostruiti con un formato che esegue codice (node-serialize, cryo, js-yaml con i "
                          "tipi di JavaScript): usare JSON.parse, o yaml.load con lo schema predefinito della versione 4"),
    "nosql": M_("entrano cosi' come sono nella ricerca di MongoDB: al posto di un testo puo' arrivare un oggetto come "
                "{\"$ne\": null}, che va bene per qualunque documento, anche per una password. Convertire con String() o "
                "rifiutare cio' che non e' un testo"),
    "regex": M_("diventano un'espressione regolare: con pochi caratteri, come (a+)+$, la ricerca non finisce piu' e il "
                "programma si blocca. Cercare il testo cosi' com'e' con includes, o proteggere i segni speciali (lodash "
                "escapeRegExp, escape-string-regexp)"),
}
# Nomi che dicono che la funzione si difende gia' dalla prototype pollution.
PROTO_GUARD = re.compile(r'"(?:__proto__|constructor|prototype|hasOwnProperty|hasOwn|create|freeze|seal|'
                         r'preventExtensions|setPrototypeOf)"')

SQL_NAMES = re.compile(r"(?:^|[_.]|(?<=[a-z]))(?:db|database|conn|connection|client|pool|knex|sequelize|prisma|sql|"
                       r"mysql|pg|tx|trx|cursor|sqlite|postgres)$", re.IGNORECASE)
HTTP_METHODS = ("get", "post", "put", "patch", "delete", "del", "head", "options", "request")
# I modelli: chi prende il testo del modello, e il primo argomento che lo e'.
MODELLI = {"ejs.render", "ejs.compile", "ejs.renderAsync", "pug.render", "pug.compile", "pug.compileClient", "jade.render",
           "jade.compile", "handlebars.compile", "handlebars.precompile", "nunjucks.renderString", "nunjucks.compile",
           "nunjucks.Template", "lodash.template", "lodash.template.default", "underscore.template", "underscore._.template",
           "dot.template", "dot.compile", "doT.template", "eta.renderString", "eta.renderStringAsync", "eta.compile",
           "eta.compileToString", "squirrelly.render", "squirrelly.compile", "art-template.render", "art-template.compile",
           "swig.render", "swig.compile", "swig-templates.render", "swig-templates.compile", "velocityjs.render",
           "template7.compile", "whiskers.render", "marko.compile", "ejs-async.render", "hogan.js.compile"}
# Chi costruisce il motore dei modelli: l'oggetto che torna si usa come la libreria.
MOTORI = {"nunjucks.configure": "nunjucks", "nunjucks.Environment": "nunjucks", "handlebars.create": "handlebars",
          "eta.Eta": "eta", "handlebars.default": "handlebars", "handlebars.Handlebars": "handlebars", "nunjucks.default": "nunjucks"}
# I formati che, letti, eseguono codice.
RICOSTRUISCONO = {"node-serialize.unserialize", "serialize-to-js.deserialize", "funcster.deepDeserialize",
                  "funcster.deserialize", "cryo.parse", "node-serialize.default.unserialize"}
YAML_VECCHIO = {"js-yaml.load", "js-yaml.loadAll"}
MONGO = {"mongodb", "mongoose", "monk", "mongoist", "mongojs", "@nestjs/mongoose", "@typegoose/typegoose", "papr", "mongodb-legacy"}
MONGO_PULITO = {"express-mongo-sanitize", "mongo-sanitize", "@exortek/express-mongo-sanitize"}
MONGO_CERCANO = {"find", "findOne", "findOneAndUpdate", "findOneAndDelete", "findOneAndReplace", "findOneAndRemove", "updateOne",
                 "updateMany", "deleteOne", "deleteMany", "replaceOne", "countDocuments", "count", "exists", "remove", "where"}
ALTRI_ORM = {"where", "include", "select", "relations", "attributes", "data"}   # findOne({ where: ... }): non e' MongoDB
# createQueryBuilder() di TypeORM: cio' che si scrive qui diventa testo della query.
COSTRUTTORE_SQL = {"where", "andWhere", "orWhere", "having", "andHaving", "orHaving", "orderBy", "addOrderBy", "groupBy",
                   "addGroupBy", "select", "addSelect"}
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
FS_LEGGONO = re.compile(r"(?:fs|fs\.promises|fs-extra|fs-extra\.promises|graceful-fs|original-fs)\."
                        r"(?:readFile(?:Sync)?|readJ(?:son|SON)(?:Sync)?|createReadStream|open(?:Sync)?|readdir(?:Sync)?)")
# Un file caricato con multer o express-fileupload: il nome sul disco lo sceglie il server, a caso.
CARICATI = re.compile(r"\breq(?:uest)?\.files?\b")
SCELTI_DAL_SERVER = {"path", "filename", "destination", "tempFilePath"}
FS_TWO = {"rename", "renameSync", "copyFile", "copyFileSync", "cp", "cpSync", "symlink", "symlinkSync", "link",
          "linkSync", "copy", "copySync", "move", "moveSync"}
SQL_ALWAYS = {"$queryRawUnsafe", "$executeRawUnsafe", "unsafe", "whereRaw", "orWhereRaw", "orderByRaw", "havingRaw",
              "joinRaw", "groupByRaw", "fromRaw", "selectRaw", "andWhereRaw"}
SQL_QUERY = {"query", "execute", "raw", "prepare", "literal"}
SQL_GENERIC = {"exec", "run", "all", "get", "each", "many", "one", "none", "any", "oneOrNone", "manyOrNone",
               "multi", "result", "queryOne", "queryAll"}
RESPONSE_NAMES = {"res", "response", "reply", "resp", "ctx", "h"}
GREZZI = {"hono.html.raw", "hono.utils.html.raw", "handlebars.SafeString"}   # html che non passa dall'escape
ROUTE_METHODS = {"get", "post", "put", "patch", "delete", "del", "all", "options", "head", "route", "any"}
IPC_METHODS = {"handle", "handleOnce", "on", "once", "addListener", "prependListener"}
EVENT_METHODS = {"on", "once", "addListener", "prependListener", "addEventListener", "prependOnceListener"}
DATA_EVENTS = {"data", "message", "line", "text", "response", "chunk", "readable", "msg"}
REQ_ATTRS = {"query", "body", "params", "headers", "cookies", "signedCookies", "url", "originalUrl", "path", "files",
             "file", "rawBody", "nextUrl", "hostname", "host", "search", "searchParams", "header", "fields"}
REQ_METHODS = {"get", "header", "param", "json", "text", "formData", "arrayBuffer", "blob", "cookie", "query", "queries", "valid",
               "parseBody"}
# Cio' che di una richiesta e' sempre un testo: non puo' arrivare un oggetto come {"$ne": null}.
SOLO_TESTI = {"params", "param", "headers", "header", "cookies", "cookie", "signedCookies", "url", "originalUrl", "path", "hostname",
              "host", "search", "searchParams", "nextUrl", "text", "queries", "get"}
# Decoratori dei parametri (NestJS, routing-controllers, tsoa, type-graphql...): da dove arriva il dato.
DECORATORI = {"Query", "Body", "Param", "Headers", "Header", "Cookies", "Cookie", "HostParam", "RawBody", "MessageBody", "Payload",
              "Args", "Arg", "QueryParam", "QueryParams", "BodyParam", "BodyProp", "Params", "HeaderParam", "HeaderParams",
              "CookieParam", "CookieParams", "UploadedFile", "UploadedFiles", "Path", "requestParam", "queryParam", "requestBody",
              "requestHeaders", "cookies"}
DECORATORI_TESTO = {"Param", "Headers", "Header", "Cookies", "HostParam", "Params", "HeaderParam", "CookieParam", "Path", "requestParam"}
DECORATORI_LIB = ("@nestjs/", "routing-controllers", "tsoa", "@tsoa/", "type-graphql", "inversify-express-utils", "fastify-decorators",
                  "@loopback/", "@tsed/", "@midwayjs/", "@overnightjs/", "nest-")
ROTTE_DECORATE = {"Get", "Post", "Put", "Patch", "Delete", "All"}
CONVERTONO = {"ParseIntPipe", "ParseFloatPipe", "ParseBoolPipe", "ParseUUIDPipe", "ParseEnumPipe", "ParseDatePipe", "ParseObjectIdPipe"}
EVENTO_LAMBDA = {"body", "queryStringParameters", "multiValueQueryStringParameters", "pathParameters", "headers", "multiValueHeaders",
                 "rawPath", "rawQueryString", "path", "cookies"}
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
GUARDANO_IP = {"isIP", "isIPv4", "isIPv6"}
LIBRERIE_IP = {"ipaddr.js", "ip-address", "ip-cidr", "is-ip", "private-ip", "netmask"}
SERVER_CALLS = ("http.createServer", "https.createServer", "http2.createServer")
ARRAY_CALLBACKS = ("map", "forEach", "filter", "find", "findLast", "flatMap", "some", "every", "findIndex", "sort",
                   "findLastIndex", "toSorted")
KOA_ATTRS = {"query", "querystring", "params", "headers", "header", "url", "originalUrl", "path", "href", "search",
             "body"}
LOCATION_ATTRS = {"href", "search", "hash", "pathname"}
DOCUMENT_ATTRS = {"URL", "documentURI", "referrer", "baseURI"}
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
                 "findLastIndex", "toISOString", "toUTCString", "toJSON", "getFullYear", "toFixed", "toPrecision", "getTimezoneOffset", "valueOf", "isArray",
                 "isInteger", "isSafeInteger", "querySelector", "getElementById"}
CLEAN_ATTRS = {"length", "size", "status", "statusCode", "ok", "byteLength", "statusText", "readyState", "pid",
               "exitCode", "origin", "protocol"}
_HTML = {"html", SOLO_TESTO}
PARTIAL_CALLS = {
    "encodeURIComponent": {"html", "url", "path", "redirect", "external", "nosql"},
    "querystring.escape": {"html", "url", "path", "redirect", "external", "nosql"},
    "encodeURI": {"html"}, "escape": {"html", "path"},
    "path.basename": {"path"}, "path.posix.basename": {"path"}, "path.win32.basename": {"path"},
    "JSON.stringify": {"code", "nosql", IN_JSON},
    "shell-quote.quote": {"shell", QUOTATO}, "shell-escape": {"shell", QUOTATO}, "shescape.quote": {"shell", QUOTATO},
    "lodash.escapeRegExp": {"regex"}, "escape-string-regexp": {"regex"}, "RegExp.escape": {"regex"},
    "escape-string-regexp.default": {"regex"}, "lodash.escaperegexp": {"regex"}, "regexp.escape": {"regex"},
    "mysql.escape": {"sql"}, "mysql2.escape": {"sql"}, "sqlstring.escape": {"sql"}, "pg-format": {"sql"},
    **{f: _HTML for f in ("escape-html", "sanitize-html", "xss", "xss.filterXSS", "he.encode", "he.escape", "lodash.escape",
                          "lodash-es.escape", "validator.escape", "_.escape", "underscore.escape", "entities.encodeHTML",
                          "entities.escapeUTF8", "html-escaper.escape", "handlebars.escapeExpression", "handlebars.Utils.escapeExpression")},
}
PARTIAL_METHODS = {"sanitize": _HTML, "escapeLiteral": {"sql"}, "escapeIdentifier": {"sql"}, "escapeId": {"sql"},
                   "filterXSS": _HTML, "escapeRegExp": {"regex"}}
DECODIFICANO = {"decodeURIComponent", "decodeURI", "unescape", "atob", "querystring.unescape"}
EXITS = {"process.exit", "process.abort", "ctx.throw", "context.throw", "c.throw", "next.navigation.notFound",
         "next.navigation.redirect", "next.navigation.permanentRedirect", "@sveltejs/kit.error", "@sveltejs/kit.redirect"}
ROUTE_FILE = re.compile(r"(?:^|/)app/(?:.+/)?route\.[cm]?[jt]sx?$")
API_FILE = re.compile(r"(?:^|/)pages/api/")
PAGE_FILE = re.compile(r"(?:^|/)pages/")
SVELTE_FILE = re.compile(r"(?:^|/)\+(?:server|page\.server)\.[cm]?[jt]s$")
# Metodi che hanno anche i testi, le liste, le mappe o le librerie: il nome non dice di quale classe sono.
NOMI_COMUNI = {
    "get", "set", "has", "add", "delete", "clear", "push", "pop", "shift", "map", "filter", "find", "forEach", "reduce", "some", "every",
    "join", "split", "slice", "concat", "includes", "indexOf", "sort", "reverse", "keys", "values", "entries", "at", "fill", "flat",
    "replace", "trim", "match", "search", "test", "exec", "then", "catch", "finally", "call", "apply", "bind", "toString", "toJSON",
    "constructor", "on", "off", "once", "emit", "end", "write", "send", "json", "status", "query", "execute", "run", "all", "open", "close",
    "read", "load", "save", "start", "stop", "init", "create", "update", "remove", "insert", "render", "parse", "stringify", "validate",
    "handle", "log", "info", "warn", "error", "debug", "connect", "disconnect", "request", "post", "put", "patch", "fetch", "next",
    "register", "build", "reset", "check", "process", "dispatch", "subscribe", "publish", "format", "resolve", "reject", "show", "hide",
    "destroy", "toggle", "click", "focus", "blur", "submit", "append", "prepend", "type", "count", "findOne", "findAll", "first", "last"}
HANDLERS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}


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
        return self.root in RESPONSE_NAMES or bool(self.owner and self.owner.name in (RESPONSE, REQUEST))

    def html_di_jquery(self) -> bool:
        """$(...).html(x), jQuery.html(x)."""
        return self.method == "html" and (self.root in ("$", "jQuery") or bool(
            self.owner_node and self.owner_node[0] == "call" and _root(self.owner_node) in ("$", "jQuery")))


def _nomina(nodo: object, nomi: set[str]) -> bool:
    """Uno di quei nomi compare in un pezzo di codice."""
    da_vedere = [nodo]
    while da_vedere:
        n = da_vedere.pop()
        if isinstance(n, str) and n in nomi:
            return True
        if isinstance(n, (list, tuple)):
            da_vedere.extend(n)
        elif isinstance(n, dict):
            da_vedere.extend(n.values())
    return False


class OperazioniJS:
    """La parte del Walker con le operazioni pericolose. Il resto (`an`, `mod`, `nota`...) lo mettono il Walker e i controlli."""

    an: Any
    mod: Module
    nota: Callable[..., Debole]
    sink_value: Callable[..., None]

    # ------------------------------------------------------------------ sinks
    def check_sinks(self, line: int, full: str, method: str | None, owner: Value | None, owner_node: Node,
                    args: list[Value], arg_nodes: list, is_new: bool, env: Env) -> None:
        self.riga = line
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
            recinto = {self.nota("vm-non-chiude")} if p.short.startswith("vm.") else set()
            out.append(("code", (join(p.args) if p.short == "Function" else p.first).cleaned(frozenset(recinto))))
        elif p.short in TIMERS and p.first.labels:
            out.append(("code", p.first))
        if p.full in MODELLI and p.first.labels:
            out.append(("template", p.first))
        if p.full in RICOSTRUISCONO or (p.full in YAML_VECCHIO and self._yaml_che_esegue(p)):
            out.append(("deserialization", p.first))
        if p.short == "RegExp":
            out.append(("regex", p.first))
        return out

    def _yaml_che_esegue(self, p: _Pozzo) -> bool:
        """js-yaml fino alla versione 3 legge anche le funzioni di JavaScript; dopo, solo con lo schema pieno."""
        schema = json.dumps(p.arg_nodes[1:])
        if re.search(r"(?i)safe|core_schema|json_schema|failsafe", schema):
            return False
        return "DEFAULT_FULL_SCHEMA" in schema or "js-yaml-js-types" in self.mod.librerie or self.an.versioni.get("js-yaml", 4) < 4

    def _pozzi_sql(self, p: _Pozzo) -> list[tuple[str, Value]]:
        if p.owner is not None and p.owner.name == QUERY_SQL:
            return [("sql", p.first)] if p.method in COSTRUTTORE_SQL else []
        sql = self._sql_value(p.full, p.method, p.owner_node, p.args, p.arg_nodes)
        return [("sql", sql)] if sql is not None else []

    def _pozzi_mongo(self, p: _Pozzo) -> list[tuple[str, Value]]:
        """utenti.findOne({ nome: req.body.nome }), Utente.find(req.query)."""
        if p.method not in MONGO_CERCANO or not self.an.mongo or not p.first.labels or p.owner is None or p.owner.labels:
            return []
        nodo = p.arg_nodes[0]
        if not (nodo and nodo[0] == "obj"):
            return [("nosql", p.first)] if p.method != "where" and nodo and nodo[0] in ("id", "mem") else []
        if any(q[0] == "p" and q[1] in ALTRI_ORM for q in nodo[2]):
            return []
        if any(q[0] == "spread" for q in nodo[2]):
            return [("nosql", p.first)]
        return [("nosql", join(v for k, v in (p.first.props or {}).items() if not k.startswith("$") and not v.props))]

    def _pozzi_file(self, p: _Pozzo) -> list[tuple[str, Value]]:
        m = re.fullmatch(r"(fs|fs\.promises|fs-extra|fs-extra\.promises|graceful-fs|original-fs)\.(\w+)", p.full)
        if m and m.group(2) in FS_METHODS:
            return [("path", join(p.args[:2]) if m.group(2) in FS_TWO else p.first)]
        if p.method in ("sendFile", "download", "render") and p.della_risposta():
            if any(a.props and "root" in a.props for a in p.args[1:]):   # { root }: il percorso non puo' uscire dalla cartella
                return []
            return [("path", p.first)]
        return []

    def _pozzi_rete(self, p: _Pozzo) -> list[tuple[str, Value]]:
        """Indirizzi che il programma contatta."""
        if p.full in NET_CALLS or (p.is_new and p.short in WS_CLIENTS):
            dove = self._url_arg(p.first, p.arg_nodes)
            cercano = {f for a in p.args if a.props for f in (a.props.get("lookup") or Value()).funcs}
            if cercano:   # controlla l'indirizzo mentre si collega
                if self._guarda_gli_ip(cercano):
                    return []
                nota = frozenset({debole("lookup-solo-nomi", self.mod.path, self.riga)})
                dove = dove.prove(lambda c: c | nota)
            return [("url", dove)]
        return []

    def _guarda_gli_ip(self, cercano: set) -> bool:
        """Il file, o uno di quelli che importa, controlla anche i siti scritti come numero (net.isIP), fuori dalla
        funzione data a `lookup`: con un numero Node non la chiama."""
        moduli = [self.mod, *(self.an.modules[v[1]] for v in self.mod.imports.values() if v[0] == "mod" and v[1] in self.an.modules)]
        if any(m.librerie & LIBRERIE_IP for m in moduli):
            return True
        if any(_nomina(m.body, GUARDANO_IP) for m in moduli):
            return True
        return any(any(f.module is m for m in moduli) and not self._scritta_in(f, cercano) and _nomina(f.body, GUARDANO_IP)
                   for f in self.an.functions.values())

    def _scritta_in(self, f: Function, quali: set) -> bool:
        """La funzione e' una di quelle, o e' scritta dentro una di quelle."""
        x: Function | None = f
        while x is not None:
            if x.fid in quali:
                return True
            x = self.an.functions.get(x.parent or "")
        return False

    def _pozzi_redirect(self, p: _Pozzo) -> list[tuple[str, Value]]:
        method, args = p.method, p.args
        if method == "redirect" and (p.root in RESPONSE_NAMES or p.root in ("NextResponse", "Response")
                                     or (p.owner and p.owner.name in (RESPONSE, REQUEST, None))):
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
        if p.method == "createContextualFragment" or p.html_di_jquery() or p.full in GREZZI or p.short.endswith("unsafeHTML") or (
                p.method in ("send", "write", "end") and p.first.html and p.della_risposta()):
            return [("html", p.first)]
        if p.method == "html" and p.owner is not None and p.owner.name == REQUEST:   # c.html(testo) di Hono
            return [("html", p.first)] if not (p.arg_nodes[0] and p.arg_nodes[0][0] == "tag") else []
        if p.is_new and p.short in ("Response", "NextResponse") and p.first.html and "text/html" in json.dumps(p.arg_nodes[1:]).lower():
            return [("html", p.first)]
        return []

    def _pozzi_esterni(self, p: _Pozzo) -> list[tuple[str, Value]]:
        """Aperti con il programma del sistema (un percorso controllato vale anche qui)."""
        if p.short == "electron.shell.openPath" or (p.method == "openPath" and p.root == "shell"):
            return [("external", p.first.prove(lambda c: c | {"external"} if "path" in c else c))]
        if p.short == "electron.shell.openExternal" or (p.full in ("open", "opn") and self._imported(p.full)) or \
                (p.method == "openExternal" and p.root == "shell") or p.method == "loadURL":
            return [("external", p.first)]
        return []

    REGOLE_POZZI = (_pozzi_comandi, _pozzi_sql, _pozzi_mongo, _pozzi_file, _pozzi_rete, _pozzi_redirect, _pozzi_html,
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
