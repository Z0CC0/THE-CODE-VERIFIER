"""Dal punto segnalato all'operazione: quali espressioni devono essere provate perche' il risultato sia a posto.

Un risultato indica una zona del file. Li' dentro (o attorno) si cerca l'operazione di quel tipo: la chiamata che
esegue, legge o contatta, il testo che viene composto, la pagina restituita. Se non si trova, o se una delle
operazioni della zona non e' provata, non si dice niente."""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable
from typing import TYPE_CHECKING

from tcv.lingua import M_
from tcv.prove.dominio import (
    DAL_MODELLO,
    Elenco,
    Motivo,
    Oggetto,
    Stato,
    motivi_sicuri,
    testi,
)
from tcv.prove.firme import AMBIENTI
from tcv.tools.flow import (
    CODE,
    DESERIALIZE,
    DJANGO_RAWSQL,
    HTML_ALWAYS,
    HTML_DEFAULT,
    NET_CALLS,
    PATH_METHODS,
    REDIRECTS,
    SHELL_ALWAYS,
    SHELL_MAYBE,
    SQL_CALLS,
    SQLA_TEXT,
    _html_type,
    _runs_shell,
)
from tcv.tools.flow_base import SQL_TEXT, Module, _dotted
from tcv.tools.flow_operazioni import MODELLI, YAML_LETTI, yaml_sicuro

if TYPE_CHECKING:
    from tcv.prove.python import ProvePython, Regione

METODI_SQL = {"execute", "executemany", "executescript", "execute_async", "fetchval", "fetchrow", "mogrify", "raw", "read_sql"}
FILE_APERTI = {"open", "io.open", "os.open", "os.remove", "os.unlink", "flask.send_file", "codecs.open", "gzip.open",
               "zipfile.ZipFile", "tarfile.open", "aiofiles.open", "fastapi.responses.FileResponse",
               "starlette.responses.FileResponse", "django.http.FileResponse", "shutil.copy", "shutil.copyfile",
               "shutil.move", "os.rename", "os.replace", "os.stat", "os.path.getsize"}
CARTELLE = {"shutil.rmtree", "os.rmdir", "os.makedirs", "os.mkdir", "os.listdir", "os.scandir", "os.walk", "os.removedirs"}
DUE_FILE = {"shutil.copy", "shutil.copyfile", "shutil.move", "os.rename", "os.replace"}
REGEX = {f"re.{x}" for x in ("compile", "search", "match", "fullmatch", "findall", "finditer", "split", "sub", "subn")}
SCRIVONO = {f"{x}.{y}" for x in ("pickle", "cPickle", "marshal", "dill", "cloudpickle") for y in ("dump", "dumps")}
METODI_CARTELLA = {"rmdir", "mkdir", "iterdir"}
CLIENTI = re.compile(r"(?:^|\.)(?:session|client|http|https|sess|s|aclient|cliente|sessione|http_client)$", re.IGNORECASE)
INTERPRETI = re.compile(r"(?i)^(?:.*[\\/])?(?:python[\d.]*|perl|ruby|node|php|ssh|env|sudo|xargs|find|awk|sed|eval|wsl)(?:\.exe)?$")


class Operazione:
    """Una chiamata pericolosa: le espressioni da provare, il tipo di prova, un motivo che basta da solo (e gli
    argomenti di cui parla)."""

    def __init__(self, nodo: ast.AST, da_provare: list[ast.expr], tipo: str, motivo: Motivo | None = None,
                 coperti: Iterable[ast.expr] = (), opzione: tuple[ast.expr, str, Motivo] | None = None):
        self.nodo, self.da_provare, self.tipo, self.motivo, self.coperti = nodo, da_provare, tipo, motivo, tuple(coperti)
        self.opzione = opzione   # (la variabile con le opzioni, quella che mette al sicuro l'operazione, perche')


def motivi(p: ProvePython, mod: Module, radice: ast.AST, tipo: str, regione: Regione) -> tuple[Motivo, ...] | None:
    """I motivi per cui ogni operazione di quel tipo nella zona e' sicura; None se una non lo e' o se non ce ne sono."""
    genitori = {id(f): n for n in ast.walk(radice) for f in ast.iter_child_nodes(n)}
    tutte = _operazioni(p, mod, radice, tipo)
    zona = _Zona(p.sorgenti[mod.path], regione)
    scelte = _nella_zona(tutte, zona)
    if scelte is None:
        return None
    gia = {id(o.nodo) for o in scelte}
    composte = [] if scelte and zona.precisa else [o for o in _composte(p, radice, zona, tipo, genitori)
                                                   if id(o.nodo) not in gia and not _solo_un_segno(o.nodo, genitori)]
    if not scelte and not composte:
        return None
    trovati: dict[Motivo, None] = {}
    if not scelte:  # solo il testo che nasce li': contano anche gli usi nella stessa funzione
        dove = _funzione_di(composte[0].nodo, genitori)
        scelte = [o for o in tutte if _funzione_di(o.nodo, genitori) is dove]
        nata = _dopo_la_nascita(p, composte, tipo, dove or radice, genitori)
        if nata is not None:   # il controllo arriva dopo: contano i punti in cui la variabile viene usata
            trovati.update(dict.fromkeys(nata))
            composte = []
    for o in (*scelte, *composte):
        motivi_qui = _motivi_di(p, o)
        if motivi_qui is None:
            return None
        trovati.update(dict.fromkeys(motivi_qui))
    return tuple(trovati)


def _motivi_di(p: ProvePython, o: Operazione) -> tuple[Motivo, ...] | None:
    if o.tipo in ("modello", "ambiente") and any(isinstance(a, Oggetto) and a.tipo == "pronto" for e in o.coperti
                                   for v in p.registro.get(id(e), ()) for a in v):
        return None   # un Markup(...) passa nel modello senza protezione
    if o.opzione is not None and (con := _con_l_opzione(p, o.tipo, *o.opzione)) is not None:
        return con
    out: list[Motivo] = [o.motivo] if o.motivo else []
    for e in o.da_provare:
        valori = p.registro.get(id(e))
        if not valori:
            return None  # mai raggiunta dal cammino
        for v in valori:
            if o.tipo == "ambiente":   # firme.py li riconosce solo con la protezione accesa
                qui = () if all(isinstance(a, Oggetto) and _modello_del_programma(a) for a in v) else None
            else:
                qui = motivi_sicuri(o.tipo, v)
            if qui is None:
                return None
            out += qui
    return tuple(dict.fromkeys(out))


def _con_l_opzione(p: ProvePython, tipo: str, variabile: ast.expr, nome: str, motivo: Motivo) -> tuple[Motivo, ...] | None:
    """`opzioni = { root: CARTELLA }` e poi `res.sendFile(nome, opzioni)`: l'opzione c'e' sempre, con un valore del codice."""
    valori = p.registro.get(id(variabile))
    out = [motivo]
    for v in valori or ():
        for a in v:
            scelto = dict(a.campi).get(nome) if isinstance(a, Elenco) else None
            qui = motivi_sicuri(tipo, scelto) if scelto else None
            if qui is None:
                return None
            out += qui
    return tuple(dict.fromkeys(out)) if valori else None


def _modello_del_programma(a: Oggetto) -> bool:
    return a.tipo == "ambiente" or (a.tipo == "modello" and (a.dati is None or (isinstance(a.dati, frozenset) and testi(a.dati) is not None)))


def _dopo_la_nascita(p: ProvePython, composte: list[Operazione], tipo: str, dove: ast.AST,
                     genitori: dict[int, ast.AST]) -> tuple[Motivo, ...] | None:
    """`p = path.resolve(BASE, nome)` e il controllo su p subito dopo: i motivi per cui ogni uso di p e' a posto. None se
    il testo non finisce in una variabile, se un uso non e' provato o se non ce ne sono."""
    if tipo != "path" or len(composte) != 1 or _motivi_di(p, composte[0]) is not None:
        return None
    n, s = composte[0].nodo, genitori.get(id(composte[0].nodo))
    while isinstance(s, (ast.Call, ast.Attribute, ast.Await)):   # Path(BASE / nome).resolve(), await realpath(join(...))
        n, s = s, genitori.get(id(s))
    if not (isinstance(s, ast.Assign) and s.value is n and len(s.targets) == 1 and isinstance(s.targets[0], ast.Name)):
        return None
    nome = s.targets[0].id
    if p.legami_di(dove).get(nome) != 1:
        return None
    trovati: list[Motivo] = []
    for x in ast.walk(dove):
        if isinstance(x, ast.Name) and x.id == nome and isinstance(x.ctx, ast.Load) and not _solo_guardata(x, genitori):
            qui = _motivi_di(p, Operazione(x, [x], tipo))
            if not qui:
                return None
            trovati += qui
    return tuple(trovati) or None


_GUARDANO = {"startsWith", "startswith", "endsWith", "endswith", "includes", "indexOf", "relative", "isAbsolute", "is_relative_to",
             "relative_to", "commonpath", "commonprefix", "isabs", "basename", "extname", "log", "warn", "info", "debug", "error"}


def _solo_guardata(x: ast.AST, genitori: dict[int, ast.AST]) -> bool:
    """La variabile qui viene solo confrontata, controllata o scritta nel registro."""
    su = genitori.get(id(x))
    if isinstance(su, (ast.List, ast.Tuple)):
        su = genitori.get(id(su))
    if isinstance(su, ast.Attribute):
        return su.attr in _GUARDANO and isinstance(genitori.get(id(su)), ast.Call)
    if isinstance(su, ast.Call):
        return isinstance(su.func, ast.Attribute) and su.func.attr in _GUARDANO
    return isinstance(su, (ast.Compare, ast.BoolOp, ast.UnaryOp)) or (isinstance(su, ast.If) and su.test is x)


class _Zona:
    def __init__(self, testo: str, regione: Regione):
        self.righe = testo.split("\n")
        r1, c1, r2, c2 = regione
        ascii_ = all(r.isascii() for r in self.righe[max(r1 - 1, 0):r2])
        self.precisa = c1 is not None and c2 is not None and ascii_
        self.da = (r1, c1 or 0) if self.precisa else (r1, 0)
        self.a = (r2, c2 or 0) if self.precisa else (r2, 1 << 30)

    def contiene(self, n: ast.AST) -> bool:
        da, a = _posto(n)
        return self.da <= da and a <= self.a

    def dentro(self, n: ast.AST) -> bool:
        da, a = _posto(n)
        return da <= self.da and self.a <= a

    def comincia_qui(self, n: ast.AST) -> bool:
        return self.da[0] <= getattr(n, "lineno", 0) <= self.a[0]


def _posto(n: ast.AST) -> tuple[tuple[int, int], tuple[int, int]]:
    return ((getattr(n, "lineno", 0), getattr(n, "col_offset", 0) + 1),
            (getattr(n, "end_lineno", 0) or 0, (getattr(n, "end_col_offset", 0) or 0) + 1))


def _nella_zona(tutte: list[Operazione], zona: _Zona) -> list[Operazione] | None:
    """Le operazioni indicate dal risultato: quelle dentro la zona, o la piu' stretta attorno se la zona e' cio' che
    le arriva. None: la zona sta in un'operazione, ma in un punto che non si prova."""
    if not zona.precisa:
        qui = [o for o in tutte if zona.comincia_qui(o.nodo)]
        if qui:
            return qui
        attorno = [o for o in tutte if getattr(o.nodo, "lineno", 0) <= zona.da[0] <= (getattr(o.nodo, "end_lineno", 0) or 0)]
        return sorted(attorno, key=_ampiezza)[:1]
    dentro = [o for o in tutte if zona.contiene(o.nodo)]
    if dentro:
        return dentro
    attorno = sorted((o for o in tutte if zona.dentro(o.nodo)), key=_ampiezza)[:1]
    for o in attorno:
        parti = [*o.da_provare, *o.coperti, *(k.value for k in getattr(o.nodo, "keywords", []) if k.arg == "shell"), getattr(o.nodo, "func", None)]
        if not any(x is not None and zona.dentro(x) for x in parti):
            return []
    return attorno


def _ampiezza(o: Operazione) -> tuple[int, int]:
    n = o.nodo
    righe = (getattr(n, "end_lineno", 0) or 0) - getattr(n, "lineno", 0)
    return righe, (getattr(n, "end_col_offset", 0) or 0) - getattr(n, "col_offset", 0)


def _funzione_di(n: ast.AST, genitori: dict[int, ast.AST]) -> ast.AST | None:
    x: ast.AST | None = n
    while x is not None and not isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        x = genitori.get(id(x))
    return x


# ------------------------------------------------------------------ testi composti nella zona
def _compone(p: ProvePython, n: ast.AST) -> bool:
    if isinstance(n, ast.Call) and isinstance(n.func, ast.Name):
        return n.func.id == p.lib.TESTO == "String"
    return isinstance(n, ast.JoinedStr) or (isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Add, ast.Mod, ast.Div))) or (
        isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in p.lib.COMPONGONO)


def _composte(p: ProvePython, radice: ast.AST, zona: _Zona, tipo: str, genitori: dict[int, ast.AST]) -> list[Operazione]:
    """I testi composti nella zona, ognuno preso tutto intero; per una zona precisa anche l'espressione indicata."""
    trovati: dict[int, ast.expr] = {}
    for n in ast.walk(radice):
        if not isinstance(n, ast.expr):
            if isinstance(n, ast.Return) and n.value is not None and (
                    _posto(n) == (zona.da, zona.a) if zona.precisa else tipo == "html" and zona.comincia_qui(n)):
                trovati[id(n.value)] = n.value
            continue
        esatta = zona.precisa and _posto(n) == (zona.da, zona.a)
        sulla_riga = not zona.precisa and _compone(p, n) and getattr(n, "lineno", 0) <= zona.da[0] <= (getattr(n, "end_lineno", 0) or 0)
        if esatta or sulla_riga:
            intero = _tutto_intero(p, n, genitori)
            if sulla_riga and not _parla_di(intero, tipo):
                continue
            trovati[id(intero)] = intero
    if zona.precisa and not trovati:   # un pezzo di `"<p>" f"{x}" "</p>"`: si guarda il testo intero
        attorno = [n for n in ast.walk(radice) if isinstance(n, ast.expr) and _compone(p, n) and zona.dentro(n)]
        if attorno:
            intero = _tutto_intero(p, min(attorno, key=lambda n: _ampiezza(Operazione(n, [], tipo))), genitori)
            trovati[id(intero)] = intero
    return [Operazione(n, [n], tipo) for n in trovati.values()]


def _solo_un_segno(n: ast.AST, genitori: dict[int, ast.AST]) -> bool:
    """La zona e' il `True` di `shell=True`: dice come si chiama la funzione, non quale dato le arriva."""
    su = genitori.get(id(n))
    if isinstance(su, ast.Dict):
        return any(v is n and isinstance(k, ast.Constant) and k.value == "shell" for k, v in zip(su.keys, su.values, strict=True))
    return isinstance(n, ast.Constant) or (isinstance(su, ast.keyword) and su.arg == "shell")


def _tutto_intero(p: ProvePython, n: ast.expr, genitori: dict[int, ast.AST]) -> ast.expr:
    """Il testo piu' grande di cui l'espressione e' un pezzo."""
    while True:
        su = genitori.get(id(n))
        if isinstance(su, ast.FormattedValue) or (isinstance(su, ast.Attribute) and su.attr in p.lib.COMPONGONO):
            su = genitori.get(id(su))
        if not isinstance(su, ast.expr) or not _compone(p, su):
            return n
        n = su


def _parla_di(n: ast.expr, tipo: str) -> bool:
    """Senza le colonne si guardano solo i testi che sembrano di quel tipo (una query, una pagina)."""
    testo = " x ".join(str(c.value) for c in ast.walk(n) if isinstance(c, ast.Constant) and isinstance(c.value, str))
    if tipo == "sql":
        return bool(SQL_TEXT.search(testo))
    if tipo == "html":
        return bool(re.search(r"<[a-zA-Z/!]", testo))
    return False


# ------------------------------------------------------------------ le operazioni di una funzione
def _operazioni(p: ProvePython, mod: Module, radice: ast.AST, tipo: str) -> list[Operazione]:
    out = []
    c = p.PERCORSO(p, mod, None, registra=False)
    for n in ast.walk(radice):
        if isinstance(n, (ast.Call, ast.Assign)):
            nome = (c.nome_pieno(n.func, Stato()) or "") if isinstance(n, ast.Call) else ""
            metodo = n.func.attr if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) else ""
            o = p.TIPI[tipo](n, nome, metodo) if tipo in p.TIPI and (isinstance(n, ast.Call) or p.lib.TESTO == "String") else None
            if o is not None and isinstance(n, ast.Call) and nome in YAML_LETTI and yaml_sicuro(n, p.an, mod):
                o = Operazione(n, [], o.tipo, Motivo(M_("la classe scelta legge solo dati semplici: numeri, testi, elenchi"), "", 0), [*n.args, *(k.value for k in n.keywords)])
            if o is not None and isinstance(n, ast.Call) and (gia := p.gia_al_sicuro(n, nome, mod, c)) is not None:
                o = Operazione(n, [], o.tipo, gia, n.args)
            if o is not None:
                if o.motivo:
                    o.motivo = Motivo(o.motivo.testo, mod.path, n.lineno)
                if o.opzione:
                    o.opzione = (*o.opzione[:2], Motivo(o.opzione[2].testo, mod.path, n.lineno))
                out.append(o)
    return out


def _primo(e: ast.Call, *nomi: str, posto: int = 0) -> list[ast.expr]:
    """L'argomento che conta; se non si trova, la chiamata stessa (che nessuno prova)."""
    dato = next((k.value for k in e.keywords if k.arg in nomi), None)
    if dato is None and len(e.args) > posto and not any(isinstance(a, ast.Starred) for a in e.args[:posto + 1]):
        dato = e.args[posto]
    return [dato] if dato is not None else [e]


def _shell(e: ast.Call, nome: str, metodo: str) -> Operazione | None:
    if nome in SHELL_ALWAYS or metodo == "exec_command":
        return Operazione(e, _primo(e, "command", "cmd"), "shell")
    if nome not in SHELL_MAYBE and nome != "asyncio.create_subprocess_exec":
        return None
    primo = _primo(e, "args")[0]
    shell = next((k.value for k in e.keywords if k.arg == "shell"), None)
    senza = shell is None or (isinstance(shell, ast.Constant) and not shell.value)
    if senza and isinstance(primo, (ast.List, ast.Tuple)) and primo.elts and not _runs_shell(e):
        programma = primo.elts[0]
        if isinstance(programma, ast.Constant) and not INTERPRETI.match(str(programma.value)):
            return Operazione(e, [], "shell", Motivo(M_("gli argomenti passano in una lista, senza shell"), "", 0), [primo])
    return Operazione(e, [primo], "shell")


def _sql(e: ast.Call, nome: str, metodo: str) -> Operazione | None:
    if nome in SQL_CALLS or nome in SQLA_TEXT or nome in DJANGO_RAWSQL or metodo in METODI_SQL:
        return Operazione(e, _primo(e, "sql", "query", "statement", "operation", "text"), "sql") if e.args or e.keywords else None
    return None


def _path(e: ast.Call, nome: str, metodo: str) -> Operazione | None:
    if nome in CARTELLE:
        return Operazione(e, _primo(e, "path", "name", "top"), "cartella")
    if nome in DUE_FILE:
        return Operazione(e, [*_primo(e, "src"), *_primo(e, "dst", posto=1)], "path")
    if nome in FILE_APERTI:
        return Operazione(e, _primo(e, "file", "path", "filename", "path_or_file", "name"), "path")
    if nome.endswith(".send_from_directory") and len(e.args) >= 1:
        return Operazione(e, [e.args[0]], "path", Motivo(M_("send_from_directory non esce dalla cartella indicata"), "", 0),
                          [*e.args[1:2], *(k.value for k in e.keywords if k.arg in ("path", "filename"))])
    if metodo == "save" and e.args:   # request.files["f"].save(percorso)
        return Operazione(e, [e.args[0]], "path")
    if metodo in PATH_METHODS and isinstance(e.func, ast.Attribute) and not nome.startswith(("webbrowser.", "tarfile.", "zipfile.")):
        return Operazione(e, [e.func.value], "cartella" if metodo in METODI_CARTELLA else "path")
    return None


def _url(e: ast.Call, nome: str, metodo: str) -> Operazione | None:
    if NET_CALLS.fullmatch(nome) or nome == "urllib.request.Request":
        return Operazione(e, _primo(e, "url", posto=1 if nome.endswith(".request") and len(e.args) > 1 else 0), "url")
    if metodo in ("get", "post", "put", "patch", "delete", "head", "options", "request") and isinstance(e.func, ast.Attribute) \
            and CLIENTI.search(_dotted(e.func.value) or ""):
        return Operazione(e, _primo(e, "url", posto=1 if metodo == "request" and len(e.args) > 1 else 0), "url")
    return None


def _redirect(e: ast.Call, nome: str, metodo: str) -> Operazione | None:
    return Operazione(e, _primo(e, "url", "to", "location"), "redirect") if nome in REDIRECTS else None


def _modello(e: ast.Call, nome: str, metodo: str) -> Operazione | None:
    """Un modello Jinja scritto nel codice: i dati passano come variabili, e Flask li protegge."""
    if nome in MODELLI and nome != "flask.render_template_string" or metodo == "from_string":
        return Operazione(e, _primo(e, "source", "text", "template_string"), "modello")
    if nome != "flask.render_template_string":
        return None
    return Operazione(e, _primo(e, "source"), "modello", Motivo(DAL_MODELLO, "", 0),
        [*e.args[1:], *(k.value for k in e.keywords)])


_RISPOSTE_DJANGO = re.compile(r"django\.http\.(?:response\.)?HttpResponse(?:BadRequest|NotFound|Forbidden|ServerError|Gone)?")
_NON_PAGINE = {"text/plain", "application/json", "text/csv", "application/octet-stream", "application/pdf"}


def _html(e: ast.Call, nome: str, metodo: str) -> Operazione | None:
    if nome == "flask.render_template_string":
        return _modello(e, nome, metodo)
    di_serie = nome in HTML_DEFAULT or bool(_RISPOSTE_DJANGO.fullmatch(nome))
    if nome in HTML_ALWAYS or (di_serie and _html_type(e, nome)):
        return Operazione(e, _primo(e, "content", "response", "source"), "html")
    tipo = next((k.value for k in e.keywords if k.arg in ("content_type", "mimetype", "media_type")), None)
    if di_serie and isinstance(tipo, ast.Constant) and str(tipo.value).split(";")[0].strip().lower() in _NON_PAGINE:
        return Operazione(e, [], "html", Motivo(M_("la risposta e' testo semplice, non una pagina"), "", 0), [*e.args[:1], *(k.value for k in e.keywords)])
    return None


def _code(e: ast.Call, nome: str, metodo: str) -> Operazione | None:
    if nome in CODE or nome in MODELLI or metodo == "from_string":
        return Operazione(e, _primo(e), "code")
    if nome in DESERIALIZE or nome in YAML_LETTI:
        return Operazione(e, _primo(e), "deserialization")
    if nome in SCRIVONO:
        return Operazione(e, [], "deserialization", Motivo(M_("qui l'oggetto viene scritto, non riletto: eseguire codice puo' farlo solo chi lo rilegge"), "", 0))
    return None


def _regex(e: ast.Call, nome: str, metodo: str) -> Operazione | None:
    return Operazione(e, _primo(e, "pattern"), "regex") if nome in REGEX else None


def _ambiente(e: ast.Call, nome: str, metodo: str) -> Operazione | None:
    """`Environment(autoescape=True)` e le pagine che ne escono: la regola dice «jinja2 usato senza un framework»."""
    chi = [e] if nome in AMBIENTI or nome == "jinja2.Template" else [e.func.value] if metodo == "render" and isinstance(e.func, ast.Attribute) else []
    motivo = Motivo(M_("i modelli hanno autoescape acceso: i caratteri speciali vengono protetti"), "", 0)
    return Operazione(e, chi, "ambiente", motivo, [*e.args, *(k.value for k in e.keywords)]) if chi else None


def _archivio(e: ast.Call, nome: str, metodo: str) -> Operazione | None:
    """`archivio.extractall(cartella, filter="data")`: e' la protezione che TCV stesso consiglia. Gli altri filtri, uno
    scelto a run time o nessuno non bastano: il dato da provare e' la chiamata, che nessuna prova conosce."""
    if metodo != "extractall":
        return None
    filtro = next((k.value for k in e.keywords if k.arg == "filter"), None)
    if (isinstance(filtro, ast.Constant) and filtro.value == "data") or (filtro is not None and _dotted(filtro) == "tarfile.data_filter"):
        return Operazione(e, [], "archivio", Motivo(M_('filter="data" rifiuta i percorsi e i collegamenti che escono dalla '
                                                      "cartella (con Python aggiornato)"), "", 0), [*e.args])
    return Operazione(e, [e], "archivio")


TIPI = {"shell": _shell, "sql": _sql, "path": _path, "url": _url, "redirect": _redirect, "html": _html, "code": _code,
        "modello": _modello, "ambiente": _ambiente, "regex": _regex, "archivio": _archivio}
