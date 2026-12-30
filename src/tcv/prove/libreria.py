"""Cosa provano le funzioni di Python e delle librerie: int() lascia solo numeri, basename solo un nome di file,
html.escape un testo innocuo in una pagina... Solo quelle scritte qui: di ogni altra chiamata non si sa niente."""

from __future__ import annotations

import ast
import re
import shlex
import string
from collections.abc import Callable
from dataclasses import replace
from typing import TYPE_CHECKING

from tcv.lingua import M_, Testo
from tcv.prove import espressioni, firme, formule, moduli
from tcv.prove.dominio import (
    GIUNTO,
    IGNOTO,
    RICHIESTA,
    SITO,
    Dato,
    Elenco,
    Oggetto,
    Prova,
    Stato,
    Valore,
    con_la_barra,
    concatena,
    conserva,
    dato,
    elementi_di,
    inerte,
    pezzo_di_indirizzo,
    provato,
    prove_da_vietati,
    raccogli,
    scritto,
    testi,
    testo_scritto,
    unione,
)
from tcv.tools.flow import EXITS, NON_TORNANO
from tcv.tools.flow_base import _dotted, _left_by_sub

if TYPE_CHECKING:
    from tcv.prove.cammino import Cammino

CAMPI_NASCOSTI = ("setattr(", "__dict__")   # con questi una classe si scrive i campi senza nominarli
COMPONGONO = ("format", "join", "replace")
# Metodi che cambiano la lista, l'insieme o il dizionario su cui si chiamano.
MUTANO = {"append", "add", "update", "extend", "insert", "setdefault", "appendleft", "remove", "discard", "pop", "clear", "__setitem__"}
MAIUSCOLE_E_SPAZI = ("lower", "upper", "strip", "casefold")  # cambiano la forma, non cio' che il testo puo' fare
TESTO, VERO_O_FALSO = "str", "bool"
FERMANO = {*EXITS, *NON_TORNANO, "pytest.skip", "pytest.fail"}
_BASE_RICHIESTA = {"flask.request", "quart.request", "bottle.request", "django.request"}
_PARTI = {"args", "form", "values", "json", "cookies", "headers", "view_args", "GET", "POST", "COOKIES", "query",
          "query_params", "path_params", "match_info", "query_string", "data", "files", "body", "url", "path"}
_TUTTA = {"get_json": "json", "get_data": "data", "json": "json"}

NUMERI = {"int", "float", "len", "ord", "abs", "round", "hash", "id", "sum", "bool", "complex", "decimal.Decimal",
          "fractions.Fraction", "math.floor", "math.ceil", "operator.index", "uuid.UUID", "ipaddress.IPv4Address",
          "ipaddress.IPv4Network", "datetime.datetime.strptime", "datetime.datetime.fromisoformat",
          "datetime.date.fromisoformat", "datetime.time.fromisoformat", "datetime.datetime.fromtimestamp",
          "time.strptime", "calendar.timegm"}
DEL_PROGRAMMA = {"os.getcwd", "pathlib.Path.home", "pathlib.Path.cwd", "tempfile.mkdtemp", "tempfile.gettempdir",
                 "tempfile.mkstemp", "tempfile.NamedTemporaryFile", "tempfile.TemporaryDirectory", "os.getenv",
                 "os.environ.get", "platformdirs.user_data_dir", "platformdirs.user_cache_dir",
                 "platformdirs.user_config_dir"}
CASUALI = {"uuid.uuid4", "uuid.uuid1", "time.time", "time.time_ns", "datetime.datetime.now", "datetime.date.today",
           "datetime.datetime.utcnow", "secrets.token_hex", "secrets.token_urlsafe", "os.getpid", "random.randint",
           "random.random"}
PERCORSI = {"pathlib.Path", "pathlib.PurePath", "pathlib.PurePosixPath", "pathlib.PosixPath", "pathlib.WindowsPath"}
RISOLVONO = {"os.path.realpath", "os.path.abspath", "os.path.normpath"}
STESSA_RADICE = {"os.path.commonpath", "posixpath.commonpath", "ntpath.commonpath"}
SCOMPONGONO = {"urllib.parse.urlparse", "urllib.parse.urlsplit", "yarl.URL", "httpx.URL"}
ESCAPE = {"markupsafe.escape": "html", "flask.escape": "html", "jinja2.escape": "html", "django.utils.html.escape": "html",
          "django.utils.html.conditional_escape": "html", "werkzeug.utils.escape": "html", "html.escape": "html",
          "markupsafe.Markup.escape": "html", "xml.sax.saxutils.escape": "html-testo", "cgi.escape": "html-testo",
          "bleach.clean": "html-pulito", "nh3.clean": "html-pulito", "shlex.quote": "shell", "pipes.quote": "shell",
          "shlex.join": "shell", "werkzeug.utils.secure_filename": "nome-pulito",
          "django.utils.text.get_valid_filename": "nome-pulito", "os.path.basename": "nome", "ntpath.basename": "nome",
          "posixpath.basename": "nome", "flask.url_for": "interno", "django.urls.reverse": "interno",
          "quart.url_for": "interno", "django.shortcuts.resolve_url": "", "psycopg2.extensions.quote_ident": "sql",
          "django.utils.text.slugify": "slug", "slugify.slugify": "slug", "re.escape": "regex"}
STESSE = {"lower", "upper", "casefold", "strip", "lstrip", "rstrip", "title", "capitalize", "swapcase", "encode",
          "decode", "expandtabs", "removesuffix", "removeprefix", "as_posix", "__str__", "copy", "get_secret_value"}
COME_SCRITTO = {"utf-8", "utf8", "ascii", "latin-1", "latin1", "iso-8859-1", "cp1252"}
PRONTI = {"markupsafe.Markup", "flask.Markup", "jinja2.Markup", "django.utils.safestring.mark_safe", "django.utils.safestring.SafeString"}
_TIENE = ("caratteri", "nome", "html", "percento", "interno")
RISOLTO = ("dentro", "programma")
SPOSTANO = {"sorted", "list", "set", "tuple", "frozenset", "reversed", "iter", "dict", "collections.OrderedDict",
            "dict.fromkeys", "types.MappingProxyType"}


def numerico(a) -> bool:
    """Una variante che e' un numero."""
    if (t := testo_scritto(a)) is not None:
        return bool(re.fullmatch(r"-?\d+(?:\.\d+)?|True|False", t))
    return isinstance(a, tuple) and len(a) == 1 and any(p.come == "numero" for p in a[0].prove)


def _sul_solo(c: Cammino, e: ast.AST, come: str, testo: Testo) -> Valore:
    """Un dato nuovo con una prova che nasce qui."""
    v = c.nuovo()
    d = next(iter(v))[0]
    return frozenset({(replace(d, prove=(Prova(come, (c.perche(e, testo),)),)),)})


def oggetto(c: Cammino, pieno: str, e: ast.AST) -> Valore | None:
    """Gli oggetti conosciuti per nome: la richiesta web, le costanti di os e string, la cartella del programma."""
    if pieno in _BASE_RICHIESTA:
        return frozenset({Oggetto(RICHIESTA, "")})
    if pieno in ("flask.g", "quart.g"):
        return frozenset({Oggetto("g", pieno)})
    if pieno in ("os.sep", "os.path.sep", "os.altsep"):
        return scritto("/")
    if pieno in ("os.curdir", "os.linesep", "os.pathsep"):
        return scritto({"os.curdir": ".", "os.linesep": "\n", "os.pathsep": ":"}[pieno])
    if pieno == "os.environ" or pieno.endswith((".__file__", "sys.prefix", "sys.executable")) or pieno == "__file__":
        return provato("programma")
    if re.match(r"(?:flask|quart)\.current_app\.(?:config|root_path|instance_path)$|django\.conf\.settings\.\w+$", pieno):
        return provato("programma")
    if pieno.startswith("string.") and isinstance(noto := getattr(string, pieno[7:], None), str):
        return scritto(noto)
    return formule.tipo_di_nodo(pieno)


def _app_del_progetto(c: Cammino, e: ast.expr, stato: Stato) -> bool:
    """`app.config`, con app = Flask(...) nel modulo."""
    nome = _dotted(e) or ""
    return nome.split(".")[-1] in ("app", "application", "current_app", "settings", "config")


# ------------------------------------------------------------------ attributi ed elementi
def attributo(c: Cammino, e: ast.Attribute, base: Valore, stato: Stato) -> Valore:
    if len(base) == 1 and isinstance(o := next(iter(base)), Oggetto):
        trovato = _attributo_di_oggetto(c, e, o)
        if trovato is not None:
            return trovato
    if e.attr in _PARTI and (_dotted(e.value) or "").split(".")[-1] == "request":
        return frozenset({Oggetto(RICHIESTA, e.attr)})
    if e.attr in ("config", "root_path", "static_folder", "instance_path") and _app_del_progetto(c, e.value, stato):
        return provato("programma")
    if e.attr in ("name", "stem", "suffix") and all(isinstance(a, tuple) and a and _percorso_composto(a) for a in base):
        return _sul_solo(c, e, "nome", M_(".{attributo} tiene solo il nome del file, senza cartelle", attributo=e.attr))
    if e.attr in ("parent", "resolve") and c.affidabile(base):
        return provato("programma")
    if all(numerico(a) or _inerte(a) for a in base):
        return base
    return c.campo(base, e.attr)


def _inerte(a) -> bool:
    return isinstance(a, tuple) and all(isinstance(p, str) or inerte(p) is not None for p in a)


def _percorso_composto(a: tuple) -> bool:
    return any(isinstance(p, str) and GIUNTO in p for p in a) or any(isinstance(p, Dato) and p.risolto for p in a)


def _attributo_di_oggetto(c: Cammino, e: ast.Attribute, o: Oggetto) -> Valore | None:
    if o.tipo == RICHIESTA:
        if o.dati:
            return None
        if e.attr == "body":
            return della_richiesta("body", "")   # Django: tutti i byte della richiesta
        return frozenset({Oggetto(RICHIESTA, e.attr)}) if e.attr in _PARTI else None
    if o.tipo == "indirizzo":
        if e.attr in ("hostname", "netloc", "host"):
            return frozenset({Oggetto(e.attr, o.dati)})
        return con_la_barra(pezzo_di_indirizzo("percorso-di", "", o.dati) or c.nuovo(), o.dati) if e.attr == "path" else None
    if o.tipo == "valore-di-elenco" and e.attr in ("value", "name"):
        return o.dati if isinstance(o.dati, frozenset) else None
    if o.tipo == "campi" and isinstance(o.dati, tuple):
        return dict(o.dati).get(e.attr)
    return _attributo_del_programma(c, e, o)


def _attributo_del_programma(c: Cammino, e: ast.Attribute, o: Oggetto) -> Valore | None:
    """L'attributo di un oggetto del progetto, di `g` o di un modulo da riempire."""
    if o.tipo == "istanza":
        return c.tutto.attributo_di(str(o.dati), e.attr)
    if o.tipo == "g":
        v = c.tutto.campo_comune(c, str(o.dati), e.attr)
        scritto_qui = e.attr in c.tutto.campi_scritti(c.funzione.node if c.funzione else c.modulo.tree)
        return dato(("campo", o.dati, e.attr)) if v == IGNOTO and not scritto_qui else v
    if o.tipo == "modulo":
        return moduli.attributo(c, o, e.attr)
    if o.tipo == "campo-di-modulo" and e.attr == "data":
        return o.dati if isinstance(o.dati, frozenset) else None
    return None


def parte_di_indirizzo(v: Valore) -> bool:
    return all(isinstance(a, Oggetto) and a.tipo in SITO for a in v)


def della_richiesta(parte: str, chiave: str) -> Valore:
    """Il valore che la richiesta porta sotto quel nome: lo stesso ogni volta che si legge."""
    return dato((RICHIESTA, _TUTTA.get(parte, parte), chiave))


def elemento(c: Cammino, e: ast.Subscript, base: Valore, chiave: Valore, stato: Stato) -> Valore:
    """`base[chiave]`."""
    nota = testi(chiave)
    out = []
    for a in base:
        if isinstance(a, Oggetto):
            out.append(_elemento_di_oggetto(c, e, a, chiave, nota))
        elif isinstance(a, Elenco):
            out.append(_da_elenco(c, e, a, nota))
        elif c.affidabile(frozenset({a})) and testo_scritto(a) is None and any(x.come == "programma" for p in a if isinstance(p, Dato) for x in p.prove):
            out.append(provato("programma"))
        elif isinstance(a, tuple) and len(a) == 1 and isinstance(a[0], Dato):
            out.append(conserva(elementi_di(frozenset({a})), _TIENE) if a[0].prove else c.nuovo())
        else:
            out.append(c.nuovo())
    return unione(out)


def _elemento_di_oggetto(c: Cammino, e: ast.Subscript, a: Oggetto, chiave: Valore, nota: list[str] | None) -> Valore:
    if a.tipo == RICHIESTA and a.dati:
        return della_richiesta(str(a.dati), nota[0]) if nota and len(nota) == 1 else c.nuovo()
    if a.tipo == "campi" and nota and isinstance(a.dati, tuple):
        return unione([dict(a.dati).get(n, IGNOTO) for n in nota])
    if a.tipo == "tupla" and nota and isinstance(a.dati, tuple):
        return unione([a.dati[int(n)] if re.fullmatch(r"-?\d+", n) and -len(a.dati) <= int(n) < len(a.dati) else IGNOTO for n in nota])
    if a.tipo == "corrispondenza":
        return espressioni.gruppo_scelto(c, e, a, chiave)
    return _da_enum(c, e, a) if a.tipo == "classe-elenco" else c.nuovo()


def _da_elenco(c: Cammino, e: ast.expr, a: Elenco, chiavi: list[str] | None) -> Valore:
    """Un valore preso da una lista o da un dizionario: se sono tutti scritti nel codice, e' uno di quelli."""
    campi = dict(a.campi)
    if chiavi and campi and all(k in campi for k in chiavi):
        return unione([campi[k] for k in chiavi])
    if chiavi and campi:
        return a.elementi if not any(k in campi for k in chiavi) else unione([a.elementi, IGNOTO])
    if testi(a.elementi) is not None:
        base = e.value if isinstance(e, ast.Subscript) else e.func.value if isinstance(e, ast.Call) and isinstance(e.func, ast.Attribute) else e
        nome = _dotted(base) or ""
        return _sul_solo(c, e, "elenco", M_("preso dall'elenco fisso {nome}", nome=nome) if nome else
                         M_("preso da un elenco fisso di valori"))
    return a.elementi or IGNOTO


def _da_enum(c: Cammino, e: ast.AST, a: Oggetto) -> Valore:
    return frozenset({Oggetto("valore-di-elenco", _sul_solo(
        c, e, "elenco", M_("deve essere uno dei valori di {nome}", nome=str(a.dati).rsplit(".", 1)[-1])))})


# ------------------------------------------------------------------ testo che ne compone altro
def con_formato(c: Cammino, v: Valore, formato: str, e: ast.AST) -> Valore:
    """`f"{x:d}"`, `"{:05d}".format(x)`: con un formato da numeri passano solo numeri."""
    if formato and formato[-1] in "bcdoxXeEfFgGn%":
        return v if all(numerico(a) for a in v) else provato(
            "numero", c.perche(e, M_("il formato «{formato}» accetta solo numeri", formato=formato)))
    if not all(isinstance(a, tuple) for a in v):
        return unione([_testo_di_oggetto(c, a) for a in v])
    return v


def _testo_di_oggetto(c: Cammino, a) -> Valore:
    if isinstance(a, tuple):
        return frozenset({a})
    if isinstance(a, Oggetto) and a.tipo == "valore-di-elenco" and isinstance(a.dati, frozenset):
        return a.dati
    if isinstance(a, Elenco) and testi(a.elementi) is not None and (a.chiavi is None or testi(a.chiavi) is not None):
        return provato("scritto")
    if isinstance(a, Oggetto) and a.tipo in SITO:
        return pezzo_di_indirizzo("sito-di", a.tipo, a.dati) or c.nuovo()
    return c.nuovo()


_CAMPO_PERCENTO = re.compile(r"%(?:\((\w+)\))?[-#0 +]*(?:\d+|\*)?(?:\.\d+)?([a-zA-Z%])")


def percento(c: Cammino, e: ast.BinOp, stato: Stato) -> Valore:
    """`"... %s ... %d" % (a, b)`."""
    modelli = testi(c.val(e.left, stato)) or []
    if isinstance(e.right, ast.Tuple):
        valori = [c.val(x, stato) for x in e.right.elts]
        c.val(e.right, stato)
    else:
        destra = c.val(e.right, stato)
        if all(isinstance(a, Oggetto) and a.tipo == "tupla" for a in destra) and len(destra) == 1:
            valori = list(next(iter(destra)).dati)
        else:
            valori = [destra]
    out = []
    for m in modelli:
        pezzi, i, fine = [], 0, 0
        for campo in _CAMPO_PERCENTO.finditer(m):
            pezzi.append(scritto(m[fine:campo.start()]))
            fine = campo.end()
            if campo.group(2) == "%":
                pezzi.append(scritto("%"))
                continue
            if campo.group(1):
                v = unione([elemento(c, ast.Subscript(e.right, ast.Constant(campo.group(1))), valori[0],
                                     scritto(campo.group(1)), stato)])
            else:
                v = valori[i] if i < len(valori) else IGNOTO
                i += 1
            pezzi.append(con_formato(c, v, campo.group(2) if campo.group(2) in "dioxXeEfFgGc" else "", e))
        out.append(concatena(*pezzi, scritto(m[fine:])))
    return unione(out)


_CAMPO_FORMATO = re.compile(r"\{\{|\}\}|\{([^{}!:]*)(![rsa])?(?::([^{}]*))?\}")


def _format(c: Cammino, e: ast.Call, base: Valore, args: list[Valore], kw: dict[str | None, Valore]) -> Valore:
    """`"... {} ... {nome:d}".format(a, nome=b)`."""
    modelli = testi(base)
    if modelli is None or None in kw or any(isinstance(x, ast.Starred) for x in e.args):
        return c.nuovo()
    out = []
    for m in modelli:
        pezzi, i, fine = [], 0, 0
        for campo in _CAMPO_FORMATO.finditer(m):
            pezzi.append(scritto(m[fine:campo.start()]))
            fine = campo.end()
            if campo.group(0) in ("{{", "}}"):
                pezzi.append(scritto(campo.group(0)[0]))
                continue
            nome = campo.group(1).strip()
            if nome == "":
                nome, i = str(i), i + 1
            v = args[int(nome)] if nome.isdigit() and int(nome) < len(args) else kw.get(nome, IGNOTO)
            pezzi.append(con_formato(c, v, campo.group(3) or "", e))
        resto = m[fine:]
        out.append(concatena(*pezzi, scritto(resto)) if "{" not in _CAMPO_FORMATO.sub("", m) else c.nuovo())
    return unione(out)


def _join(c: Cammino, base: Valore, v: Valore) -> Valore:
    """`sep.join(elementi)`: due elementi di fila bastano a vedere se il testo regge ripetuto."""
    if len(v) == 1 and isinstance(o := next(iter(v)), Oggetto) and o.tipo == "tupla" and isinstance(o.dati, tuple):
        pezzi: list[Valore] = []
        for x in o.dati:
            pezzi += [base, x] if pezzi else [x]
        return concatena(*pezzi)
    elementi = elementi_di(v)
    if testi(base) is None:
        return c.nuovo()
    if not elementi or elementi == IGNOTO:
        return scritto("") if not elementi else c.nuovo()
    if len(elementi) > 3:
        elementi = raccogli(elementi)
    return unione([elementi, concatena(elementi, base, elementi)])


def _senza_piu(c: Cammino, e: ast.AST, via: str, con: list[str], v: Valore) -> Valore:
    """Il dato dopo aver tolto (o sostituito) un simbolo: quel simbolo non c'e' piu', se non torna con il testo nuovo.
    Un testo piu' lungo (`"../"`) puo' riformarsi da cio' che resta: non prova niente."""
    d = next(iter(v))[0]
    restano = [p for p in d.prove if p.come != "senza" or (len(p.simboli) == 1 and not any(p.simboli in x for x in con))]
    if len(via) == 1 and not via.isalnum() and not any(via in x for x in con):
        restano.append(Prova("senza", (c.perche(e, M_("«{testo}» tolto o sostituito con replace", testo=via)),), via))
    return frozenset({(replace(next(iter(c.nuovo()))[0], prove=tuple(restano)),)})


def _replace(c: Cammino, e: ast.AST, base: Valore, vecchio: Valore, nuovo: Valore) -> Valore:
    """`testo.replace(a, b)` con a scritto nel codice."""
    da = testi(vecchio)
    if da is None or len(da) != 1 or not da[0] or not all(isinstance(a, tuple) for a in base):
        return c.nuovo()
    out = []
    for a in base:
        pezzi: list[Valore] = []
        for p in a:
            if isinstance(p, str):
                parti = p.split(da[0])
                for i, x in enumerate(parti):
                    pezzi += [nuovo, scritto(x)] if i else [scritto(x)]
            elif inerte(p) is not None and testi(nuovo) is not None:
                pezzi.append(frozenset({(p,)}))
            elif (con := testi(nuovo)) is not None and all(not x or x.isalnum() or x in "_-" for x in con):
                pezzi.append(_senza_piu(c, e, da[0], con, conserva(frozenset({(p,)}), ("caratteri", "nome", "senza"))))
            elif con is not None:
                pezzi.append(_senza_piu(c, e, da[0], con, conserva(frozenset({(p,)}), ("senza",))))
            else:
                pezzi.append(c.nuovo())
        out.append(concatena(*pezzi) if pezzi else scritto(""))
    return unione(out)


# ------------------------------------------------------------------ chiamate
def chiama(c: Cammino, e: ast.Call, nome: str, stato: Stato) -> Valore:
    """Il risultato di una chiamata a una libreria, a un tipo del linguaggio o a un metodo."""
    base = c.val(e.func.value, stato) if isinstance(e.func, ast.Attribute) else None
    args = [c.val(a, stato) for a in e.args]
    kw = {k.arg: c.val(k.value, stato) for k in e.keywords}
    for fa in (_costruttori, _escape, _pagine, firme.chiama, _percorsi, _funzioni, _schemi):
        trovato = fa(c, e, nome, args, kw, stato)
        if trovato is not None:
            return trovato
    if base is None or not isinstance(e.func, ast.Attribute):
        return c.nuovo()
    return _metodi(c, e, e.func.attr, base, args, kw, stato)


def _costruttori(c: Cammino, e: ast.Call, nome: str, args: list[Valore], kw: dict, stato: Stato) -> Valore | None:
    """int(), float(), UUID()...: il risultato e' un numero (o una data, un codice), altrimenti un errore."""
    if nome in NUMERI:
        if args and all(numerico(a) for a in args[0]):
            return args[0]
        return _sul_solo(c, e, "numero", M_("{funzione}() lascia passare solo numeri, date o codici ben formati",
                                             funzione=nome.rsplit(".", 1)[-1]) if "." in nome else
                         M_("{funzione}() lascia passare solo numeri", funzione=nome))
    if nome in CASUALI or (nome == "time.strftime" and args and testi(args[0]) is not None):
        return provato("scritto")
    if nome in DEL_PROGRAMMA:
        return provato("programma")
    if nome == "str" and len(args) == 1:
        return unione([_testo_di_oggetto(c, a) for a in args[0]])
    if nome in ("min", "max") and args:
        return unione(args) if len(args) > 1 else elementi_di(args[0])
    cls = nome if nome in c.an.classes else ""
    if cls:
        return c.tutto.costruisci(c, cls, e, args, kw, stato)
    return None


def _escape(c: Cammino, e: ast.Call, nome: str, args: list[Valore], kw: dict, stato: Stato) -> Valore | None:
    """Le funzioni che rendono innocuo un testo per un tipo di uso."""
    if nome in ("urllib.parse.quote", "urllib.parse.quote_plus"):
        if "safe" in kw or len(args) > 1:
            return c.nuovo()
        return _sul_solo(c, e, "percento", M_("{funzione} codifica i caratteri speciali degli indirizzi", funzione=nome))
    if nome == "shlex.join" and e.args and isinstance(e.args[0], (ast.List, ast.Tuple)) \
            and not any(isinstance(x, ast.Starred) for x in e.args[0].elts):   # ogni pezzo fra virgolette, per conto suo
        return _con_spazi(c, e, [c.val(x, stato) for x in e.args[0].elts])
    come = ESCAPE.get(nome)
    if not come or not args:
        return None
    if all(_inerte(a) for a in args[0]) and come != "interno":
        return args[0]
    return _protetto(c, e, nome, come, args, kw)


def _protetto(c: Cammino, e: ast.Call, nome: str, come: str, args: list[Valore], kw: dict) -> Valore:
    if nome == "html.escape" and (len(args) > 1 or "quote" in kw) and testi(kw.get("quote", args[1] if len(args) > 1 else IGNOTO)) != ["True"]:
        come = "html-testo"
    if nome in ("bleach.clean", "nh3.clean") and (len(args) > 1 or kw):
        return c.nuovo()  # etichette e attributi ammessi scelti a mano: non si giudica
    if come.startswith("html") and any(isinstance(a, Oggetto) and a.tipo == "pronto" for a in args[0]):
        return c.nuovo()   # escape(Markup(x)): un testo gia' pronto resta com'e'
    if come == "slug":
        return _coi_simboli(_sul_solo(c, e, "caratteri", M_("{funzione} lascia solo lettere, cifre e trattini", funzione=nome)), "-_")
    return _sul_solo(c, e, come, {
        "nome": M_("{funzione} tiene solo il nome del file, senza cartelle", funzione=nome),
        "nome-pulito": M_("{funzione} tiene solo un nome di file innocuo", funzione=nome),
        "shell": M_("{funzione} mette il dato fra virgolette: resta un solo argomento", funzione=nome),
        "interno": M_("{funzione} costruisce un indirizzo del sito stesso", funzione=nome),
        "sql": M_("{funzione} protegge il nome per la query", funzione=nome),
        "html-pulito": M_("{funzione} toglie dalla pagina cio' che si puo' eseguire", funzione=nome),
        "regex": M_("{funzione} protegge i segni speciali delle espressioni regolari", funzione=nome),
    }.get(come) or M_("{funzione} protegge i caratteri speciali dell'HTML", funzione=nome))


def _coi_simboli(v: Valore, simboli: str) -> Valore:
    """Lo stesso dato, che oltre a lettere e cifre puo' avere solo quei simboli."""
    d = next(iter(v))[0]
    return frozenset({(replace(d, prove=(replace(d.prove[0], simboli=simboli),)),)})


def _con_spazi(c: Cammino, e: ast.Call, pezzi: list[Valore]) -> Valore:
    out: list[Valore] = []
    for v in pezzi:
        scritti = testi(v)
        protetto = scritto(shlex.quote(scritti[0])) if scritti and len(scritti) == 1 else _sul_solo(
            c, e, "shell", M_("{funzione} mette il dato fra virgolette: resta un solo argomento", funzione="shlex.join"))
        out += [scritto(" "), protetto] if out else [protetto]
    return concatena(*out) if out else scritto("")


def _pagine(c: Cammino, e: ast.Call, nome: str, args: list[Valore], kw: dict, stato: Stato) -> Valore | None:
    """Testo segnato come gia' pronto per la pagina: chi lo protegge dopo non lo tocca piu'."""
    if nome in PRONTI and len(args) == 1:
        from tcv.prove.dominio import motivi_sicuri
        return args[0] if motivi_sicuri("html", args[0]) is not None else frozenset({Oggetto("pronto", None)})
    if nome == "django.utils.html.format_html" and args:
        return _formato_protetto(c, e, nome, args[0], args[1:], kw)
    if isinstance(e.func, ast.Attribute) and e.func.attr == "format" and isinstance(e.func.value, ast.Call) \
            and c.nome_pieno(e.func.value.func, stato) in PRONTI:   # Markup("<p>{}</p>").format(x)
        return _formato_protetto(c, e, "Markup.format", c.val(e.func.value, stato), args, kw)
    return None


def _formato_protetto(c: Cammino, e: ast.Call, nome: str, modello: Valore, args: list[Valore], kw: dict) -> Valore:
    if testi(modello) is None:
        return c.nuovo()
    motivo = M_("{funzione} protegge i caratteri speciali dell'HTML", funzione=nome)

    def proteggi(v: Valore) -> Valore:
        if any(isinstance(a, Oggetto) and a.tipo == "pronto" for a in v):
            return c.nuovo()
        return v if all(_inerte(a) for a in v) else _sul_solo(c, e, "html", motivo)
    return _format(c, e, modello, [proteggi(v) for v in args], {k: proteggi(v) for k, v in kw.items()})


def _unisci_percorsi(pezzi: list[Valore]) -> Valore:
    out: list[Valore] = []
    for i, p in enumerate(pezzi):
        out += [scritto(GIUNTO), p] if i else [p]
    return concatena(*out)


def _risolvi(c: Cammino, v: Valore) -> Valore:
    """Il percorso assoluto e senza "..": cio' che era gia' provato resta, il resto si potra' controllare."""
    from tcv.prove.dominio import chiave_di, motivi_sicuri
    out = []
    for a in v:
        solo = frozenset({a})
        if motivi_sicuri("path", solo) is not None and isinstance(a, tuple):
            motivi = motivi_sicuri("path", solo) or ()
            come_cartella = motivi_sicuri("cartella", solo) is not None   # BASE / basename("..") esce di un piano
            del_programma = come_cartella and any(p.come == "programma" for x in a if isinstance(x, Dato) for p in x.prove)
            out.append(solo if testo_scritto(a) is not None else
                       dato(("risolto", chiave_di(a)) if chiave_di(a) else None,
                            Prova("programma", motivi) if del_programma else Prova("dentro", motivi, "" if come_cartella else "file"),
                            risolto=True))
        else:
            k = chiave_di(a) if isinstance(a, tuple) else None
            nuovo = next(iter(c.nuovo()))[0]
            out.append(frozenset({(replace(nuovo, risolto=True, da=k),)}))
    return unione(out)


def _percorsi(c: Cammino, e: ast.Call, nome: str, args: list[Valore], kw: dict, stato: Stato) -> Valore | None:
    if nome in PERCORSI or nome in ("os.path.join", "posixpath.join"):
        return _unisci_percorsi(args) if args else scritto(".")
    if nome in RISOLVONO and args:
        return _risolvi(c, args[0])
    if nome == "os.path.dirname" and args and c.affidabile(args[0]):
        return provato("programma")
    if nome in ("os.path.expanduser", "os.fspath", "os.path.expandvars") and args:
        return args[0]
    if nome in ("werkzeug.utils.safe_join", "flask.safe_join", "werkzeug.security.safe_join") and len(args) > 1:
        if c.affidabile(args[0]):
            return _sul_solo(c, e, "dentro", M_("{funzione} non esce dalla cartella di partenza", funzione=nome))
        return c.nuovo()
    return None


def _ricomposto(c: Cammino, pezzi: list[ast.expr], stato: Stato) -> Valore:
    """`urlunsplit(("https", p.hostname, p.path, p.query, ""))`: dopo il sito viene sempre una barra."""
    if len(pezzi) < 3 or any(isinstance(x, ast.Starred) for x in pezzi):
        return c.nuovo()
    schema, sito = c.val(pezzi[0], stato), unione([_testo_di_oggetto(c, a) for a in c.val(pezzi[1], stato)])
    if not all(testi(schema) or [""]) or any(testo_scritto(a) in ("", "None") for a in sito):
        return c.nuovo()
    return concatena(schema, scritto("://"), sito, scritto("/"), c.nuovo())


def _funzioni(c: Cammino, e: ast.Call, nome: str, args: list[Valore], kw: dict, stato: Stato) -> Valore | None:
    if nome in SCOMPONGONO and args:
        return frozenset({Oggetto("indirizzo", args[0])})
    if nome in ("urllib.parse.urlunsplit", "urllib.parse.urlunparse") and e.args and isinstance(e.args[0], (ast.Tuple, ast.List)):
        return _ricomposto(c, e.args[0].elts, stato)
    if (corrisponde := _corrispondenze(c, e, nome, stato)) is not None:
        return corrisponde
    if nome == "os.listdir" and args:
        return frozenset({Elenco(_sul_solo(c, e, "nome", M_("e' uno dei nomi dei file che ci sono nella cartella")))})
    if nome == "urllib.request.Request" and args:
        return args[0]
    if nome == "re.sub" and len(e.args) == 3 and not kw:
        return _ripulito(c, e)
    if nome in ("ast.parse", "compile") and args:
        return formule.albero(c, args[0]) if nome == "ast.parse" else formule.compilato(c, args[0])
    return _su_elenchi(c, e, nome, args, kw)


def _su_elenchi(c: Cammino, e: ast.Call, nome: str, args: list[Valore], kw: dict) -> Valore | None:
    if nome in SPOSTANO:
        return _sposta(args, kw)
    if nome in ("filter", "itertools.islice", "random.sample") and args:
        return args[-1] if nome == "filter" else args[0]
    if nome in ("random.choice", "secrets.choice", "next") and args:
        return unione([elementi_di(args[0]), *args[1:]])   # next(scelte, riserva)
    if nome == "enumerate" and args:
        return frozenset({Elenco(frozenset({Oggetto("tupla", (provato("scritto"), elementi_di(args[0])))}))})
    if nome == "zip" and args:
        return frozenset({Elenco(frozenset({Oggetto("tupla", tuple(elementi_di(a) for a in args))}))})
    if nome == "map" and len(args) == 2 and isinstance(e.args[0], ast.Name) and e.args[0].id in NUMERI:
        return frozenset({Elenco(provato("numero", c.perche(e, M_("{funzione}() lascia passare solo numeri", funzione=e.args[0].id))))})
    return None


def _ripulito(c: Cammino, e: ast.Call) -> Valore | None:
    """`re.sub(r"[^a-z0-9_]", "", x)`."""
    restano = _left_by_sub(e.args[0], e.args[1])
    if restano is None:
        return None
    speciali = "".join(sorted({x for x in restano if not x.isalnum()}))
    return _coi_simboli(_sul_solo(c, e, "caratteri", M_("re.sub toglie tutto tranne lettere, cifre e «{simboli}»", simboli=speciali)
                                  if speciali else M_("re.sub toglie tutto tranne lettere e cifre")), speciali)


def _sposta(args: list[Valore], kw: dict) -> Valore:
    if not args:
        return frozenset({Elenco(unione(kw.values()) if kw else frozenset())})
    out = set()
    for a in args[0]:
        out.add(a if isinstance(a, Elenco) else Elenco(elementi_di(frozenset({a}))))
    return frozenset(out)


# --- metodi
def _metodi(c: Cammino, e: ast.Call, m: str, base: Valore, args: list[Valore], kw: dict, stato: Stato) -> Valore:
    if len(base) == 1 and isinstance(o := next(iter(base)), Oggetto):
        trovato = _metodo_di_oggetto(c, e, m, o, args, kw)
        if trovato is not None:
            return trovato
        if o.tipo == "corrispondenza":
            return espressioni.metodo(c, e, m, o, args) or c.nuovo()
    for fa in (_metodi_di_testo, _metodi_di_percorso, _metodi_di_elenco):
        trovato = fa(c, e, m, base, args, kw, stato)
        if trovato is not None:
            return trovato
    return c.nuovo()


def _metodo_di_oggetto(c: Cammino, e: ast.Call, m: str, o: Oggetto, args: list[Valore], kw: dict) -> Valore | None:
    if o.tipo == RICHIESTA:
        if m == "get_data" and not o.dati:
            return della_richiesta("data", "")
        if m in _TUTTA and not o.dati:
            return frozenset({Oggetto(RICHIESTA, _TUTTA[m])})
        if m == "get" and args and o.dati:
            return _get_richiesta(c, o, args, kw)
        if m in ("update", "setdefault", "pop") and isinstance(e.func, ast.Attribute):
            return IGNOTO
        return None
    if o.tipo == "campi" and m == "get" and args and isinstance(o.dati, tuple):
        nomi = testi(args[0])
        trovati = [dict(o.dati).get(n, IGNOTO) for n in nomi or ()]
        return unione([*trovati, *args[1:]]) if trovati else IGNOTO
    if o.tipo in ("valore-di-elenco",):
        return o.dati if isinstance(o.dati, frozenset) else None
    return None


def _get_richiesta(c: Cammino, o: Oggetto, args: list[Valore], kw: dict) -> Valore:
    """`request.args.get("n", "nome", type=int)`."""
    chiave = testi(args[0])
    v = della_richiesta(str(o.dati), chiave[0]) if chiave and len(chiave) == 1 else c.nuovo()
    altri = [x for x in (args[1] if len(args) > 1 else kw.get("default"),) if x is not None]
    return unione([v, *altri])


def _metodi_di_testo(c: Cammino, e: ast.Call, m: str, base: Valore, args: list[Valore], kw: dict, stato: Stato) -> Valore | None:
    if m == "format":
        return _format(c, e, base, args, kw)
    if m == "join" and len(args) == 1:
        filtrato = _tenuti(c, e.args[0], stato)
        return _join(c, base, args[0]) if filtrato is None else filtrato
    if m == "replace" and len(args) >= 2:
        return _replace(c, e, base, args[0], args[1])
    if m in ("hexdigest", "digest", "count", "find", "index", "isoformat", "timestamp", "bit_length", "total_seconds"):
        return provato("scritto")
    if m == "strftime" and all(_inerte(a) for a in base) and all(testi(x) is not None for x in args):
        return provato("scritto")
    if m in ("split", "rsplit", "splitlines", "partition", "rpartition"):
        return frozenset({Elenco(_a_pezzi(base))})
    if m in ("zfill", "ljust", "rjust", "center") and all(testi(x) is not None for x in args):
        return base
    if m in STESSE and not (m == "copy" and any(isinstance(a, Elenco) for a in base)):
        return _stesso_testo(c, e, base, m, args)
    return None


def _a_pezzi(base: Valore) -> Valore:
    """Ogni pezzo di un testo diviso."""
    if testi(base) is not None:
        return provato("scritto")
    provati = all(isinstance(a, tuple) and len(a) == 1 and isinstance(a[0], Dato) and a[0].prove for a in base)
    return conserva(base, ("caratteri", "nome")) if provati else IGNOTO


def _stesso_testo(c: Cammino, e: ast.Call, base: Valore, m: str, args: list[Valore]) -> Valore:
    """lower(), strip(), encode(): le prove restano; di un dato libero nasce un dato nuovo."""
    if m in ("encode", "decode") and (len(args) > 1 or e.keywords):
        return c.nuovo()   # errors="ignore" toglie byte: ".\xff." diventa ".."
    if m not in ("encode", "decode") and len(base) == 1 and isinstance(a := next(iter(base)), tuple) and len(a) == 1 \
            and isinstance(a[0], Dato) and not a[0].prove:
        return c.nuovo()
    if not all(isinstance(a, tuple) for a in base):
        return unione([_testo_di_oggetto(c, a) for a in base])
    if m in ("encode", "decode") and args and not {str(t).lower().replace("_", "-") for t in testi(args[0]) or ["?"]} <= COME_SCRITTO:
        return c.nuovo()   # decode("unicode_escape") fa nascere caratteri che prima non c'erano
    if m in ("encode", "decode", "as_posix", "__str__"):
        return base
    return conserva(base, _TIENE if not args else [x for x in _TIENE if x != "interno"])   # "/a/b".lstrip("/a")


def _tenuti(c: Cammino, g: ast.expr, stato: Stato) -> Valore | None:
    """`"".join(x for x in testo if x.isalnum() or x in "-_")`: restano solo quei caratteri."""
    if not isinstance(g, (ast.GeneratorExp, ast.ListComp)) or len(g.generators) != 1 or not g.generators[0].ifs \
            or not isinstance(g.generators[0].target, ast.Name) or not isinstance(g.elt, ast.Name) \
            or g.elt.id != g.generators[0].target.id:
        return None
    if any(isinstance(a, Elenco) for a in c.val(g.generators[0].iter, stato)):
        return None
    ammessi = [caratteri_ammessi(c, t, g.elt.id, stato, True) for t in g.generators[0].ifs]
    noti = [a for a in ammessi if a is not None]
    if not noti:
        return None
    speciali = "".join(sorted({x for x in min(noti, key=len) if not x.isalnum()}))
    return _coi_simboli(_sul_solo(c, g, "caratteri", M_("restano solo lettere, cifre e «{simboli}»", simboli=speciali) if speciali else
                                  M_("restano solo lettere e cifre")), speciali)


def caratteri_ammessi(c: Cammino, test: ast.expr, lettera: str, stato: Stato, vero: bool) -> str | None:
    """I simboli (oltre a lettere e cifre) che superano il controllo su una lettera; None se non si sa."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return caratteri_ammessi(c, test.operand, lettera, stato, not vero)
    if isinstance(test, ast.BoolOp):
        parti = [caratteri_ammessi(c, x, lettera, stato, vero) for x in test.values]
        noti = [p for p in parti if p is not None]
        if isinstance(test.op, ast.Or) is vero:  # basta una parte: contano tutte
            return "".join(noti) if len(noti) == len(parti) else None
        return min(noti, key=len) if noti else None
    if isinstance(test, ast.Call) and vero and isinstance(test.func, ast.Attribute) and _dotted(test.func.value) == lettera:
        return "" if test.func.attr in ("isalnum", "isalpha", "isdigit", "isdecimal", "isnumeric") else None
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and _dotted(test.left) == lettera \
            and isinstance(test.ops[0], (ast.In, ast.Eq) if vero else (ast.NotIn, ast.NotEq)):
        return _tutte_le_lettere(c.val(test.comparators[0], stato))
    return None


def _tutte_le_lettere(v: Valore) -> str | None:
    """`"-_"`, `("-", "_")`: i caratteri dell'elenco; None se qualcuno non si legge."""
    tutti = [t for a in v for t in (testi(a.elementi) if isinstance(a, Elenco) else testi(frozenset({a}))) or [None]]
    return None if any(t is None for t in tutti) else "".join(t for t in tutti if t)


def _metodi_di_percorso(c: Cammino, e: ast.Call, m: str, base: Valore, args: list[Valore], kw: dict, stato: Stato) -> Valore | None:
    if m == "resolve":
        return _risolvi(c, base)
    if m == "joinpath":
        return _unisci_percorsi([base, *args])
    if m in ("absolute", "expanduser"):
        return base
    if m == "with_suffix" and all(testi(x) is not None for x in args):
        return base
    if m == "relative_to" and e.args and isinstance(e.func, ast.Attribute) and "walk_up" not in kw and c.affidabile(args[0]):
        c.dentro(e.func.value, e.args[0], e, stato)  # fuori dalla cartella solleva ValueError
        return c.nuovo()
    if m in ("iterdir", "glob", "rglob") and c.affidabile(base):
        return frozenset({Elenco(provato("programma"))})
    return None


def _metti(c: Cammino, dove: ast.expr, m: str, args: list[Valore], kw: dict, stato: Stato) -> Valore:
    ultimo = args[-1] if args else unione(kw.values()) if kw else IGNOTO
    c.aggiungi(dove, elementi_di(args[0]) if m in ("extend", "update") and args else ultimo, stato)
    return c.nuovo() if m == "setdefault" else scritto("None")   # setdefault restituisce anche cio' che ha messo


def _metodi_di_elenco(c: Cammino, e: ast.Call, m: str, base: Valore, args: list[Valore], kw: dict, stato: Stato) -> Valore | None:
    if m == "get" and c.affidabile(base) and all(testo_scritto(a) is None for a in base):
        return provato("programma")
    elenchi = [a for a in base if isinstance(a, Elenco)]
    if len(elenchi) != len(base):
        return None
    if m in ("append", "add", "insert", "extend", "update", "setdefault", "appendleft", "put") and isinstance(e.func, ast.Attribute):
        return _metti(c, e.func.value, m, args, kw, stato)
    if m in ("get", "pop") and args:
        presi = [_da_elenco(c, e, a, testi(args[0])) for a in elenchi]
        return unione([*presi, *(args[1:] or ([scritto("None")] if m == "get" else []))])
    if m in ("pop", "intersection", "copy", "difference"):
        elementi = unione([a.elementi for a in elenchi])
        return elementi if m == "pop" else frozenset({Elenco(elementi)})
    return frozenset({_vista(m, a) for a in elenchi}) if m in ("keys", "values", "items") else None


def _vista(m: str, a: Elenco) -> Elenco:
    if m == "items":
        return Elenco(frozenset({Oggetto("tupla", (a.chiavi or IGNOTO, a.elementi or IGNOTO))}))
    return Elenco(a.elementi if m == "values" else a.chiavi if a.chiavi is not None else IGNOTO)


# ------------------------------------------------------------------ schemi di validazione
def _schemi(c: Cammino, e: ast.Call, nome: str, args: list[Valore], kw: dict, stato: Stato) -> Valore | None:
    """`Schema().load(dati)` di marshmallow, `Modello.model_validate(dati)` di Pydantic."""
    if isinstance(e.func, ast.Attribute) and e.func.attr in ("load", "loads", "model_validate", "model_validate_json",
                                                             "parse_obj", "parse_raw", "validate_python"):
        return c.tutto.convalidato(c, e.func, stato)
    return None


# ------------------------------------------------------------------ controlli superati
_CONFRONTA = ("fullmatch", "match", "search")


def da_confronto(nome: str | None, e: ast.Call) -> bool:
    """Una funzione che da' None quando il controllo non passa (re.fullmatch, un modello compilato, `next(..., None)`)."""
    if nome == "next":
        return len(e.args) == 2 and isinstance(e.args[1], ast.Constant) and e.args[1].value is None
    return nome in ("re.fullmatch", "re.match", "re.search") or (isinstance(e.func, ast.Attribute) and e.func.attr in _CONFRONTA)


_NOMI_CONTROLLI: dict[str, tuple[str, Testo]] = {
    "isdigit": ("numero", M_("controllato con isdigit(): solo cifre")),
    "isdecimal": ("numero", M_("controllato con isdecimal(): solo cifre")),
    "isnumeric": ("numero", M_("controllato con isnumeric(): solo cifre")),
    "isalnum": ("caratteri", M_("controllato con isalnum(): solo lettere e cifre")),
    "isalpha": ("caratteri", M_("controllato con isalpha(): solo lettere")),
    "isidentifier": ("caratteri", M_("controllato con isidentifier(): solo lettere, cifre e _")),
}


def dopo(c: Cammino, e: ast.Call, nome: str, stato: Stato) -> Stato | None:
    """Lo stato dopo una chiamata fatta per conto suo; None se da li' non si torna (abort, sys.exit)."""
    if nome in FERMANO:
        return None
    moduli.json_schema(c, e, nome, stato)
    return stato


def smentita(c: Cammino, e: ast.Call, nome: str, stato: Stato) -> None:
    """Il controllo ha detto di no: cosa si sa adesso."""
    if nome == "any" and len(e.args) == 1:
        c.ogni_elemento(e.args[0], stato, False)
    elif nome == "re.search" and len(e.args) == 2 and not e.keywords:
        scritti = testi(c.val(e.args[0], stato)) or []
        if len(scritti) == 1:
            m = c.perche(e, M_("rifiutato se l'espressione regolare {modello} trova qualcosa", modello=scritti[0][:60]))
            for p in prove_da_vietati(scritti[0], m):
                c.prova_su(e.args[1], p, stato)


def controlla(c: Cammino, e: ast.Call, nome: str, stato: Stato) -> None:
    """Il controllo ha detto di si': cosa si sa adesso."""
    if nome == "all" and len(e.args) == 1:
        c.ogni_elemento(e.args[0], stato, True)
    elif nome == "next" and da_confronto(nome, e):
        c.trovato(e, stato)
    elif da_confronto(nome, e):
        _espressione_regolare(c, e, nome, stato)
    elif nome == "isinstance" and len(e.args) == 2:
        tipi = e.args[1].elts if isinstance(e.args[1], ast.Tuple) else [e.args[1]]
        if tipi and all(_dotted(t) in ("int", "float", "bool", "uuid.UUID", "datetime.date", "datetime.datetime") for t in tipi):
            c.prova_su(e.args[0], Prova("numero", (c.perche(e, M_("controllato con isinstance: e' un numero")),)), stato)
        else:
            formule.nodo_ammesso(c, e.args[0], c.val(e.args[1], stato), e, stato)
    elif nome in ("django.utils.http.url_has_allowed_host_and_scheme", "django.utils.http.is_safe_url"):
        campi = {k.arg: k.value for k in e.keywords}
        dove, siti = campi.get("url", e.args[0] if e.args else None), campi.get("allowed_hosts", e.args[1] if len(e.args) > 1 else None)
        if dove is not None and siti is not None and _siti_del_programma(c, siti, stato):
            c.prova_su(dove, Prova("interno", (c.perche(e, M_("controllato con {funzione}: resta sui siti ammessi", funzione=nome.rsplit(".", 1)[-1])),)), stato)
    elif nome in firme.CONFRONTI:
        firme.controllata(c, e, nome, stato)
    elif isinstance(e.func, ast.Attribute) and not moduli.convalida(c, e, stato):
        _metodo_che_controlla(c, e, e.func, stato)


def _confronto(c: Cammino, e: ast.Call, nome: str, stato: Stato) -> tuple[str, ast.expr, bool, str] | None:
    """(modello, testo confrontato, opzioni che non cambiano il senso, come) di re.match(...) o COMPILATO.match(...)."""
    if nome.startswith("re.") and len(e.args) >= 2:
        modello, soggetto, opzioni = e.args[0], e.args[1], [*e.args[2:], *(k.value for k in e.keywords)]
    elif isinstance(e.func, ast.Attribute) and len(e.args) == 1:
        compilato = c.tutto.espressione_di(c, e.func.value)
        if not (isinstance(compilato, ast.Call) and c.nome_pieno(compilato.func, Stato()) == "re.compile" and compilato.args):
            return None
        modello, soggetto = compilato.args[0], e.args[0]
        opzioni = [*compilato.args[1:], *(k.value for k in compilato.keywords)]
    else:
        return None
    ammesse = all((_dotted(o) or "") in ("re.I", "re.IGNORECASE", "re.A", "re.ASCII", "re.U", "re.UNICODE") for o in opzioni)
    scritti = testi(c.val(modello, stato))
    if scritti is None or len(scritti) != 1:
        return None
    return scritti[0], soggetto, ammesse, (_dotted(e.func) or "").rsplit(".", 1)[-1]


def _siti_del_programma(c: Cammino, e: ast.expr, stato: Stato) -> bool:
    """`{request.get_host()}`, `settings.ALLOWED_HOSTS`, un elenco scritto nel codice: non li sceglie chi sta fuori."""
    if isinstance(e, (ast.Set, ast.List, ast.Tuple)):
        return all(_siti_del_programma(c, x, stato) for x in e.elts)
    if isinstance(e, ast.Call) and isinstance(e.func, ast.Attribute) and e.func.attr == "get_host" and not e.args:
        return True   # Django lo ha gia' confrontato con ALLOWED_HOSTS
    return all(c.affidabile(a.elementi if isinstance(a, Elenco) else frozenset({a})) for a in c.val(e, stato))


def _corrispondenze(c: Cammino, e: ast.Call, nome: str, stato: Stato) -> Valore | None:
    """m = re.fullmatch(...): serve per m.group(1)."""
    if not da_confronto(nome, e) and nome != "re.finditer" and not (isinstance(e.func, ast.Attribute) and e.func.attr == "finditer"):
        return None
    trovato = _confronto(c, e, nome, stato)
    if trovato is None:
        return None
    v = espressioni.corrispondenza(trovato[0], trovato[2])
    return espressioni.tutte(v) if trovato[3] == "finditer" else v


def _espressione_regolare(c: Cammino, e: ast.Call, nome: str, stato: Stato) -> None:
    trovato = _confronto(c, e, nome, stato)
    if trovato is None:
        return
    modello, soggetto, ammesse, come = trovato
    m = c.perche(e, M_("controllato con l'espressione regolare {modello}", modello=modello[:60]))
    for p in espressioni.prove_da_modello(modello, ammesse, come == "fullmatch", m, dall_inizio=come == "match"):
        c.prova_su(soggetto, p, stato)


def _metodo_che_controlla(c: Cammino, e: ast.Call, f: ast.Attribute, stato: Stato) -> None:
    if f.attr in _NOMI_CONTROLLI and not e.args:
        come, testo = _NOMI_CONTROLLI[f.attr]
        c.prova_su(f.value, Prova(come, (c.perche(e, testo),), "_" if f.attr == "isidentifier" else ""), stato)
    elif f.attr == "is_relative_to" and e.args and c.affidabile(c.val(e.args[0], stato)):
        c.dentro(f.value, e.args[0], e, stato)
    elif f.attr == "startswith" and e.args:
        _comincia_con(c, e, f, stato)
    elif f.attr == "endswith" and e.args and parte_di_indirizzo(v := c.val(f.value, stato)):
        finali = testi(c.val(e.args[0], stato))
        if finali and all(re.match(r"\.[\w-]+(?:\.[\w-]+)+$", x) for x in finali):
            m = c.perche(e, M_("controllato che finisca con {finale}", finale=", ".join(finali)))
            c._sito_controllato(f.value, v, Prova("elenco", (m,)), stato)
    elif f.attr in ("issuperset", "issubset") and e.args:
        tutti_in(c, *((e.args[0], f.value) if f.attr == "issuperset" else (f.value, e.args[0])), e, stato)


def tutti_in(c: Cammino, piccolo: ast.expr, grande: ast.expr, dove: ast.AST, stato: Stato) -> None:
    """Ogni elemento di `piccolo` sta in `grande`, un elenco scritto nel codice."""
    v = c.val(grande, stato)
    if v and all(isinstance(a, Elenco) and testi(a.elementi) is not None for a in v):
        m = c.perche(dove, M_("controllati uno per uno sull'elenco fisso {nome}", nome=_dotted(grande) or "{...}"))
        dentro = piccolo.args[0] if isinstance(piccolo, ast.Call) and _dotted(piccolo.func) in ("set", "frozenset") and piccolo.args else piccolo
        c.prova_su(dentro, Prova("elementi", (m,), interne=(Prova("elenco", (m,)),)), stato)


def _comincia_con(c: Cammino, e: ast.Call, f: ast.Attribute, stato: Stato) -> None:
    """`p.startswith(base + os.sep)` con p risolto; `u.startswith("https://sito.it/")`."""
    inizio = c.val(e.args[0], stato)
    scritti = testi(inizio) if not any(isinstance(a, Elenco) for a in inizio) else \
        [t for a in inizio if isinstance(a, Elenco) for t in testi(a.elementi) or [""]]
    if scritti and all(re.match(r"(?i)https?://[^/\s?#@\\]+/", x) for x in scritti):
        m = c.perche(e, M_("controllato che cominci con {inizio}", inizio=", ".join(scritti)[:80]))
        c.prova_su(f.value, Prova("host", (m,)), stato)
        return
    chiuso = all(isinstance(a, tuple) and a and isinstance(a[-1], str) and a[-1][-1:] in ("/", "\\", GIUNTO) for a in inizio)
    if chiuso and c.affidabile(inizio):
        c.dentro(f.value, e.args[0], e, stato)


Fa = Callable[..., Valore | None]


def cambia_argomento(e: ast.Call) -> ast.expr | None:
    """L'argomento che la chiamata modifica, se e' una di quelle che lo fanno."""
    return e.args[0] if isinstance(e.func, ast.Name) and e.func.id in ("setattr", "delattr") and e.args else None
