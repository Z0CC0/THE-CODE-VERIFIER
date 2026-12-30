"""Le operazioni pericolose e le porte d'ingresso delle librerie Python che `flow` riconosce oltre a quelle di base:
client HTTP, risposte HTML e redirect di altri framework, modelli e espressioni regolari costruiti coi dati, formati
che eseguono codice. Qui ci sono solo elenchi e riconoscimenti: chi segue i dati e' `flow`.
"""

from __future__ import annotations

import ast
import re

from tcv.tools.flow_base import Class, Module, Value, _dotted, join

# Segni in Value.cls: oggetti di libreria che contano per cio' che si chiama su di loro.
CLIENTE = "<client http>"       # requests.Session(), httpx.AsyncClient(), aiohttp.ClientSession()
CLIENTE_SENZA_RINVII = "<client http senza rinvii>"
RICHIESTA = "<richiesta>"       # l'oggetto Request passato alla funzione
CARICATI = "<file caricati>"    # request.files
CARICATO = "<file caricato>"    # un file ricevuto: e' un file aperto, non un percorso
IN_MEMORIA = "<file in memoria>"   # io.BytesIO(dati): anche questo e' un file aperto
FILE_APERTI = {CARICATI, CARICATO, IN_MEMORIA}
MODELLI_SICURI = "<modelli con escape>"
MODELLI_CHIUSI = "<modelli nel recinto>"

CLIENTI = {"requests.Session", "requests.session", "httpx.Client", "httpx.AsyncClient", "aiohttp.ClientSession",
           "aiohttp.client.ClientSession", "urllib3.PoolManager", "requests.sessions.Session"}
METODI_CLIENTE = {"get", "post", "put", "patch", "delete", "head", "options", "request", "stream", "build_request",
                  "ws_connect", "urlopen"}
SECONDO_INDIRIZZO = {"request", "stream", "build_request", "urlopen"}   # prima il metodo, poi l'indirizzo
ALTRE_RETI = re.compile(r"httpx\.stream|aiohttp\.request|urllib3\.request|websockets\.connect|websockets\.client\.connect"
                        r"|(?:http\.client\.)HTTPS?Connection|urllib\.request\.Request")
TIPI_RICHIESTA = {"flask.Request", "flask.wrappers.Request", "fastapi.Request", "fastapi.requests.Request",
                  "starlette.requests.Request", "aiohttp.web.Request", "aiohttp.web_request.Request", "sanic.Request",
                  "sanic.request.Request", "django.http.HttpRequest", "django.http.request.HttpRequest",
                  "rest_framework.request.Request", "quart.Request", "werkzeug.wrappers.Request", "litestar.Request"}
TIPI_FILE = {"fastapi.UploadFile", "fastapi.datastructures.UploadFile", "starlette.datastructures.UploadFile",
             "werkzeug.datastructures.FileStorage"}
# request.X: dati della richiesta con altri framework (aiohttp, Tornado, Bottle, Django REST, Pyramid)
ATTRIBUTI_RICHIESTA = {"query", "match_info", "rel_url", "path_qs", "raw_path", "forms", "params", "matchdict", "json_body",
                       "arguments", "query_arguments", "body_arguments", "uri", "raw_url", "full_path", "FILES"}
# request.X(): come metodi
METODI_RICHIESTA = {"get_json", "get_data", "json", "post", "text", "read", "form", "body", "multipart", "getlist"}
METODI_TORNADO = {"get_argument", "get_arguments", "get_query_argument", "get_query_arguments", "get_body_argument",
                  "get_body_arguments", "get_cookie"}
VERBI = {"get", "post", "put", "patch", "delete", "head", "options"}
BASI_TORNADO = {"tornado.web.RequestHandler", "tornado.websocket.WebSocketHandler"}
BASI_VISTE = {"flask.views.MethodView", "flask_restful.Resource", "flask_restx.Resource", "quart.views.MethodView", *BASI_TORNADO}
BASI_HTTP = {"http.server.BaseHTTPRequestHandler", "http.server.SimpleHTTPRequestHandler"}
CHIAVI_EVENTO = ("queryStringParameters", "multiValueQueryStringParameters", "pathParameters", "body", "headers",
                 "multiValueHeaders", "rawQueryString", "rawPath", "cookies")

MODELLI = {"flask.render_template_string", "quart.render_template_string", "jinja2.Template",
           "jinja2.environment.Template", "mako.template.Template", "django.template.Template",
           "django.template.base.Template", "tornado.template.Template", "bottle.template", "bottle.jinja2_template",
           "bottle.mako_template", "bottle.SimpleTemplate", "chameleon.PageTemplate"}
AMBIENTI = {"jinja2.Environment", "jinja2.environment.Environment"}
RECINTI = {"jinja2.sandbox.SandboxedEnvironment", "jinja2.sandbox.ImmutableSandboxedEnvironment"}
# Pagine fatte da un modello con l'escape automatico: i dati passati non portano HTML.
PAGINE_PROTETTE = {"flask.render_template", "flask.render_template_string", "quart.render_template",
                   "quart.render_template_string", "django.shortcuts.render", "django.template.loader.render_to_string",
                   "bottle.template", "tornado.template.Template.generate"}

ESPRESSIONI = {f"re.{f}" for f in ("compile", "match", "fullmatch", "search", "sub", "subn", "split", "findall", "finditer")}

ALTRI_FORMATI = {"yaml.unsafe_load_all", "yaml.full_load_all", "pickle.Unpickler", "dill.load", "_pickle.loads",
                 "_pickle.load", "cPickle.loads", "cPickle.load", "cloudpickle.load", "dill.Unpickler", "jsonpickle.loads",
                 "jsonpickle.unpickler.decode", "shelve.open", "pandas.io.pickle.read_pickle"}

ALTRI_PERCORSI = {"fastapi.responses.FileResponse", "starlette.responses.FileResponse", "aiohttp.web.FileResponse",
                  "quart.send_file", "zipfile.ZipFile", "tarfile.open", "gzip.open", "bz2.open", "lzma.open", "codecs.open",
                  "aiofiles.open", "anyio.open_file", "shutil.copy2", "shutil.copytree", "os.scandir", "os.walk", "os.symlink",
                  "os.link", "os.chmod", "os.truncate"}
DUE_PERCORSI = {"shutil.copy", "shutil.copyfile", "shutil.copy2", "shutil.move", "shutil.copytree", "os.rename", "os.replace",
                "os.link", "os.symlink"}
METODI_PERCORSO = {"touch", "symlink_to", "hardlink_to"}
SQL_ALTRI = {"fetch", "fetchrow", "fetchval", "fetch_all", "fetch_one", "fetch_val", "iterate", "execute_query",
             "execute_query_dict", "execute_sql", "execute_insert"}
ALTRI_REDIRECT = {f"aiohttp.web.{f}" for f in ("HTTPFound", "HTTPSeeOther", "HTTPMovedPermanently", "HTTPTemporaryRedirect",
                                               "HTTPPermanentRedirect")} | {
    "sanic.response.redirect", "bottle.redirect", "pyramid.httpexceptions.HTTPFound", "pyramid.httpexceptions.HTTPSeeOther",
    "litestar.response.Redirect", "werkzeug.routing.RequestRedirect"}
PAGINE = {"sanic.response.html", "aiohttp.web.Response"}

# Metodi e funzioni che cambiano un testo senza farlo diventare un'altra cosa: se era HTML, resta HTML.
METODI_TESTO = {"format", "format_map", "join", "replace", "strip", "lstrip", "rstrip", "encode", "decode", "lower", "upper",
                "removeprefix", "removesuffix", "substitute", "safe_substitute", "expandtabs", "getvalue"}
FUNZIONI_TESTO = {"str", "textwrap.dedent", "textwrap.indent", "string.Template", "bytes"}
DECODIFICANO = {"urllib.parse.unquote", "urllib.parse.unquote_plus", "urllib.parse.unquote_to_bytes", "base64.b64decode",
                "base64.urlsafe_b64decode", "base64.standard_b64decode", "base64.b32decode", "html.unescape", "bytes.fromhex",
                "binascii.unhexlify", "binascii.a2b_base64", "codecs.decode"}
LEGGONO_INDIRIZZI = {"urllib.parse.urlsplit", "urllib.parse.urlparse", "yarl.URL", "httpx.URL", "furl.furl", "tldextract.extract"}
PARTI_INDIRIZZO = {"hostname": "host", "netloc": "host", "host": "host", "registered_domain": "host", "raw_host": "host",
                   "authority": "host", "scheme": "schema", "path": "percorso"}
CERCANO_IP = {"socket.gethostbyname", "socket.getaddrinfo", "socket.gethostbyname_ex", "ipaddress.ip_address"}


def parola(e: ast.Call, *nomi: str) -> ast.expr | None:
    return next((k.value for k in e.keywords if k.arg in nomi), None)


def e_vero(e: ast.expr | None) -> bool:
    return isinstance(e, ast.Constant) and bool(e.value)


def non_segue_i_rinvii(e: ast.Call, full: str, cls: str | None) -> bool:
    """La richiesta non va dietro ai rinvii verso altri siti (httpx non lo fa se non glielo si chiede)."""
    detto = parola(e, "allow_redirects", "follow_redirects", "redirect")
    if detto is not None:
        return isinstance(detto, ast.Constant) and not detto.value
    return full.startswith("httpx.") or cls == CLIENTE_SENZA_RINVII


def pozzo_di_rete(e: ast.Call, full: str, method: str, owner: Value, args: list[Value],
                  kwargs: dict[str | None, Value]) -> Value | None:
    """L'indirizzo contattato da un client (`session.get(url)`) o da una funzione di rete meno comune."""
    if owner.cls in (CLIENTE, CLIENTE_SENZA_RINVII) and method in METODI_CLIENTE:
        secondo = method in SECONDO_INDIRIZZO
    elif ALTRE_RETI.fullmatch(full):
        secondo = full in ("httpx.stream", "aiohttp.request", "urllib3.request")
    else:
        return None
    if "url" in kwargs:
        return kwargs["url"]
    i = 1 if secondo else 0
    return args[i] if len(args) > i else Value()


YAML_LETTI = {"yaml.load", "yaml.load_all"}
_YAML_SICURI = {"SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"}


def yaml_sicuro(e: ast.Call, an, mod: Module) -> bool:
    """`Loader=` legge solo dati semplici: numeri, testi, elenchi."""
    scelto = next((k.value for k in e.keywords if k.arg == "Loader"), e.args[1] if len(e.args) > 1 else None)
    return scelto is not None and _legge_dati(scelto, an, mod, 0)


def _legge_dati(x: ast.expr, an, mod: Module, passi: int) -> bool:
    """Di una classe del progetto conta da chi discende, non come si chiama; `Loader = getattr(yaml, "CSafeLoader",
    yaml.SafeLoader)` e' uno dei due."""
    if isinstance(x, ast.Call) and _dotted(x.func) == "getattr" and len(x.args) == 3 and isinstance(x.args[1], ast.Constant):
        return x.args[1].value in _YAML_SICURI and _legge_dati(x.args[2], an, mod, passi + 1)
    cls = an.class_of(x, mod)
    if cls is not None:
        basi = an.basi_esterne(cls)
        return bool(basi) and all(b.startswith("yaml.") and b.rpartition(".")[2] in _YAML_SICURI for b in basi)
    if isinstance(x, ast.Name) and passi < 4:
        scritte = [s.value for s in mod.tree.body if isinstance(s, ast.Assign) and any(_dotted(t) == x.id for t in s.targets)]
        if scritte:
            return all(_legge_dati(s, an, mod, passi + 1) for s in scritte)
    testa, _, coda = an.nome_pieno(x, mod).rpartition(".")
    return testa.split(".")[0] == "yaml" and coda in _YAML_SICURI


# Le tabelle di pandas: query() ed eval() eseguono il testo che ricevono (`@nome` arriva alle variabili del programma).
CON_TABELLE = ("pandas", "geopandas")
TIPI_TABELLA = {"pandas.DataFrame", "pandas.core.frame.DataFrame", "geopandas.GeoDataFrame"}
NOMI_TABELLA = re.compile(r"(?i)(?:.*_)?(?:df|dataframe)(?:_.*|\d*)")


def pozzo_di_codice(e: ast.Call, full: str, method: str, owner: Value, args: list[Value],
                    kwargs: dict[str | None, Value]) -> tuple[str, Value] | None:
    """Modelli, espressioni regolari e formati che eseguono codice."""
    first = args[0] if args else kwargs.get("source", kwargs.get("text", next(iter(kwargs.values()), Value())))
    if full in MODELLI or (method in ("from_string", "from_code") and owner.cls != MODELLI_CHIUSI):
        return "template", first
    if full in ESPRESSIONI:
        return "regex", kwargs.get("pattern", args[0] if args else Value())
    if full in ALTRI_FORMATI:
        return "deserialization", first
    if full == "torch.load" and not e_vero(parola(e, "weights_only")) or full == "numpy.load" and e_vero(parola(e, "allow_pickle")):
        return "deserialization", first
    return None


def pozzo_di_file(e: ast.Call, full: str, method: str, owner: Value, args: list[Value],
                  kwargs: dict[str | None, Value]) -> tuple[str, Value] | None:
    """File: il secondo percorso di copy e rename, archivi, FileResponse, `file.save(percorso)`."""
    if full in DUE_PERCORSI:
        return "path", join([*args[:2], *(v for k, v in kwargs.items() if k in ("src", "dst"))])
    first = args[0] if args else next((v for k, v in kwargs.items() if k in ("path", "name", "file", "filename", "src", "top")), Value())
    if full in ALTRI_PERCORSI:
        return None if first.cls in FILE_APERTI else ("path", first)
    if method == "save" and owner.cls == CARICATO:
        return "path", first
    if method in METODI_PERCORSO and owner.labels and owner.cls is None:
        return "path", owner
    if full == "flask.send_from_directory" and args:   # il nome lo controlla lui, la cartella no
        return "path", args[0]
    return None


def pozzo_web(e: ast.Call, full: str, method: str, args: list[Value], kwargs: dict[str | None, Value]) -> tuple[str, Value] | None:
    """Redirect e pagine HTML di altri framework, e l'intestazione Location scritta a mano."""
    first = args[0] if args else Value()
    if full in ALTRI_REDIRECT:
        return "redirect", kwargs.get("location", kwargs.get("url", kwargs.get("path", first)))
    testate = kwargs.get("headers")
    if testate is not None and testate.fields:
        verso = next((v for k, v in testate.fields.items() if k.lower() == "location"), None)
        if verso is not None and verso.labels:
            return "redirect", verso
    if full in PAGINE:
        tipo = parola(e, "content_type")
        if full.endswith("html") or (isinstance(tipo, ast.Constant) and "html" in str(tipo.value)):
            return "html", join([v for k, v in (*((None, a) for a in args), *kwargs.items()) if k in (None, "text", "body")])
    return None


# ------------------------------------------------------------------ pickle con un elenco di classi
def elenco_di_classi(c: Class) -> str:
    """Una sottoclasse di pickle.Unpickler che ridefinisce find_class: "elenco" se confronta la coppia (modulo, nome)
    o il nome con cio' che ammette, "modulo" se guarda solo il modulo, "niente" se non controlla."""
    corpo = next((n for n in (c.node.body if c.node else []) if isinstance(n, ast.FunctionDef) and n.name == "find_class"), None)
    if corpo is None or len(corpo.args.args) < 3:
        return "niente"
    modulo, nome = corpo.args.args[1].arg, corpo.args.args[2].arg
    visti: set[str] = set()
    for n in ast.walk(corpo):
        if isinstance(n, ast.Compare) and isinstance(n.ops[0], (ast.In, ast.NotIn, ast.Eq, ast.NotEq)):
            visti |= {x.id for x in ast.walk(n) if isinstance(x, ast.Name)}
    if not any(isinstance(n, ast.Return) for n in ast.walk(corpo)) or nome in visti:   # solleva sempre, o guarda il nome
        return "elenco"
    if any(isinstance(n, ast.Subscript) and nome in {x.id for x in ast.walk(n.slice) if isinstance(x, ast.Name)}
           for n in ast.walk(corpo)):   # return AMMESSE[(modulo, nome)]
        return "elenco"
    return "modulo" if modulo in visti else "niente"


def nome_base(e: ast.expr | None) -> str:
    return (_dotted(e) or "").split(".")[-1]
