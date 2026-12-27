"""Strumento interno `web`: le impostazioni di sicurezza dei server web (Express, Flask, FastAPI, Django).

- CORS aperto: `*` (low) e soprattutto l'origine di chi chiama accettata insieme alle credenziali
  (cookie): qualsiasi sito legge i dati dell'utente collegato (Express `cors`, Flask-CORS,
  CORSMiddleware di FastAPI/Starlette, django-cors-headers, intestazioni scritte a mano);
- cookie di sessione o di accesso senza `HttpOnly` (uno script della pagina li legge) o senza
  `Secure` (viaggiano anche su http), `SameSite=None`; impostazioni di sessione insicure
  (`SESSION_COOKIE_*` a False, serializzatore pickle di Django, Django in produzione senza
  `SESSION_COOKIE_SECURE`, segreto di express-session scritto nel codice);
- redirect aperti in JavaScript (`res.redirect(req.query.next)`, `location.href = params.get(...)`);
  per Python li segue lo strumento `flow`;
- JWT: algoritmo `none`, firma non verificata (`verify_signature: False`, `verify=False`,
  `jsonwebtoken.decode` al posto di `verify`), `jwt.decode` senza elenco di algoritmi, chiavi
  scritte nel codice;
- route che modificano dati (POST, PUT, PATCH, DELETE) senza il controllo dell'utente che le altre
  route della stessa app usano. Se l'app non controlla mai l'utente, una sola nota informativa;
- chi puo' fare che cosa (permessi che in caso di errore dicono si', elenchi di ammessi vuoti, ambiente mostrato,
  route di debug, GraphQL aperto, accessi senza limite di tentativi o che rivelano gli utenti, sessioni non
  rinnovate, quante righe leggere senza un massimo): sono in `accessi.py`;
- `numero-nan`: float() su dati della richiesta, parametri decimali delle route FastAPI e campi float dei
  modelli Pydantic ricevuti dalle route, senza rifiutare nan e inf (allow_inf_nan=False, math.isfinite).
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.tools import accessi
from tcv.tools.base import Tool
from tcv.tools.sorgente import (argomenti, file_codice, costanti_js, js_senza_commenti, py_alias,
                                py_completo, py_kw, py_nome, riga, sorgenti, stringa_js, testo_che_interessa,
                                tutti_i_nodi)
from tcv.lingua import M_, N_, tr, unisci

_COOKIE_SENSIBILE = re.compile(r"(?i)sess|token|auth|jwt|sid\b|login|remember|refresh|access|csrf|xsrf|user|account")
_AUTH = re.compile(r"(?i)auth|login|logged|current_?user|get_?user|require|verify|token|jwt|bearer|permission|role"
                   r"|admin|api_?key|apikey|credential|protect|guard|secur|signed_?in|is_?staff|superuser|owner"
                   r"|ensure_?user|check_?user|passport|session_?user|clerk|firebase"
                   # gli stessi controlli scritti in italiano
                   r"|utente_?(?:corrente|attuale|loggato|autenticato)|accesso|verific|permess|ruol[oi]|amministr"
                   r"|credenzial|protegg|protett|sessione_?utente|controlla_?(?:utente|accesso)"
                   r"|richied[ei]_?(?:utente|accesso|login)")
_PUBBLICA = re.compile(r"(?i)login|logout|sign_?-?in|sign_?-?up|register|token|refresh|oauth|callback|webhook|passw"
                       r"|reset|forgot|verif|confirm|activat|contact|subscribe|newsletter|health|ping|status|public"
                       r"|auth|csp|report|stripe|paypal|captcha|feedback")
_VERIFICA = (r"\b(?:authenticate|authori[sz]e)\w*\(|\b(?:check|verify|require|ensure|validate|is)_?\w*?"
             r"(?:auth|token|user|login|logged|key|permission|admin|role|owner|access|session|jwt)\w*\(")
_CONTROLLO_PY = re.compile(r"current_user|request\.user\b|is_authenticated|get_jwt_identity|verify_jwt_in_request"
                           r"|\bg\.user\b|\b40[13]\b|HTTP_40[13]|Unauthorized|Forbidden|PermissionDenied|" + _VERIFICA,
                           re.I)
_CONTROLLO_JS = re.compile(r"\breq\.(?:user|auth|session\.user\w*|isAuthenticated)\b|\b40[13]\b|jwt\.verify\("
                           r"|getServerSession|" + _VERIFICA, re.I)
_METODI_SCRIVONO = {"post", "put", "patch", "delete"}
_TUTTE = re.compile(r"^(?:\*|\.\*|\.\+|https?://\.\*|\^?\.\*\$?|.*\*\*.*)$")


def _f(rel, regola, msg, sev, riga_, cwe, conf=None) -> Finding:
    return Finding(tool="web", rule_id=f"web-{regola}", message=msg, severity=sev, category=Category.SECURITY,
                   path=rel, line=riga_, cwe=cwe, confidence=conf)


def _cors(rel, riga_, qualsiasi: bool, credenziali: bool, dove: str) -> Finding | None:
    if credenziali and qualsiasi:
        return _f(rel, "cors-credenziali", M_("{dove}: CORS accetta l'origine di qualsiasi sito insieme alle "
                  "credenziali (cookie, intestazione Authorization): una pagina qualunque, aperta dall'utente "
                  "collegato, legge e modifica i suoi dati. Elencare i siti ammessi", dove=dove), Severity.HIGH, riga_, ["CWE-942", "CWE-346"])
    if qualsiasi:
        return _f(rel, "cors-aperto", M_("{dove}: CORS aperto a tutti i siti (*): va bene per un'API pubblica senza "
                  "login, altrimenti elencare i siti ammessi", dove=dove), Severity.LOW, riga_, ["CWE-942"])
    return None


def _cookie_finding(rel, riga_, nome: str, httponly: bool | None, secure: bool | None, samesite_none: bool) -> Finding | None:
    manca = []
    if not httponly:
        manca.append("HttpOnly")
    if not secure:
        manca.append("Secure")
    if samesite_none and secure:
        manca.append(M_("SameSite diverso da None"))
    if not manca:
        return None
    sev = Severity.MEDIUM if not httponly else Severity.LOW
    perche = []
    if not httponly:
        perche.append(M_("uno script della pagina (un XSS) lo legge e ruba la sessione"))
    if not secure:
        perche.append(M_("viaggia anche su http, leggibile da chi sta sulla stessa rete"))
    if samesite_none:
        perche.append(M_("con SameSite=None parte anche dalle richieste di altri siti (CSRF)"))
    return _f(rel, "cookie", M_("il cookie {nome} non ha {manca}: {perche}", nome=nome, manca=unisci(", ", manca),
                                perche=unisci("; ", perche)), sev, riga_,
              ["CWE-1004", "CWE-614"] if not httponly else ["CWE-614"])


# ===================================================================== Python
def _vero(n: ast.AST | None) -> bool | None:
    if isinstance(n, ast.Constant) and isinstance(n.value, bool):
        return n.value
    return None


def _testi(n: ast.AST | None) -> list[str]:
    if n is None:
        return []
    return [c.value for c in ast.walk(n) if isinstance(c, ast.Constant) and isinstance(c.value, str)]


def _chiave_debole(valore: str) -> str:
    return M_(" (e per di piu' corta o facile da indovinare)") if len(valore) < 32 or re.search(
        r"(?i)secret|changeme|password|example|your|test|dev|key|1234", valore) else ""


def _py_jwt_senza_firma(nodo: ast.Call) -> bool:
    """decode con verify_signature/verify a False nelle opzioni, o con verify=False."""
    opzioni = py_kw(nodo, "options")
    no_firma = isinstance(opzioni, ast.Dict) and any(
        isinstance(k, ast.Constant) and k.value in ("verify_signature", "verify") and _vero(v) is False
        for k, v in zip(opzioni.keys, opzioni.values, strict=True))
    return no_firma or _vero(py_kw(nodo, "verify")) is False


def _py_jwt_decode(rel, nodo: ast.Call, out: list[Finding]) -> bool:
    """I controlli di jwt.decode; False se la firma non si verifica affatto (il resto allora non conta)."""
    if _py_jwt_senza_firma(nodo):
        out.append(_f(rel, "jwt-non-verificato", M_("jwt.decode senza verificare la firma: chiunque scrive un token "
                      "con i dati che vuole (un altro utente, admin) e viene accettato. Togliere verify_signature: "
                      "False e passare la chiave e gli algoritmi"), Severity.HIGH, nodo.lineno, ["CWE-347"]))
        return False
    algoritmi = py_kw(nodo, "algorithms")
    if any(t.lower() == "none" for t in _testi(algoritmi)):
        out.append(_f(rel, "jwt-none", M_("jwt.decode accetta l'algoritmo none: un token senza firma passa per "
                      "buono"), Severity.HIGH, nodo.lineno, ["CWE-347", "CWE-327"]))
    elif algoritmi is None and (len(nodo.args) > 1 or py_kw(nodo, "key") is not None):
        out.append(_f(rel, "jwt-algoritmi", M_("jwt.decode senza algorithms: si fida dell'algoritmo scritto nel "
                      "token (con le librerie che lo permettono un token firmato con la chiave pubblica o con none "
                      "passa); indicare algorithms=[\"HS256\"] o quello usato"), Severity.MEDIUM, nodo.lineno, ["CWE-347"]))
    return True


def _py_jwt(rel, nodo: ast.Call, nome: str, out: list[Finding]) -> None:
    if nome.split(".")[-1] == "decode":
        if not _py_jwt_decode(rel, nodo, out):
            return
    else:
        alg = py_kw(nodo, "algorithm") or (nodo.args[2] if len(nodo.args) > 2 else None)
        if any(t.lower() == "none" for t in _testi(alg)):
            out.append(_f(rel, "jwt-none", M_("jwt.encode con l'algoritmo none: il token non ha firma e chiunque "
                          "puo' scriverne uno uguale"), Severity.HIGH, nodo.lineno, ["CWE-347", "CWE-327"]))
    chiave = nodo.args[1] if len(nodo.args) > 1 else py_kw(nodo, "key")
    if isinstance(chiave, ast.Constant) and isinstance(chiave.value, str) and chiave.value:
        out.append(_f(rel, "jwt-chiave", M_("chiave dei JWT scritta nel codice{debole}: chi la legge firma token "
                      "validi per qualsiasi utente. Leggerla da una variabile d'ambiente e cambiarla",
                      debole=_chiave_debole(chiave.value)), Severity.MEDIUM, nodo.lineno, ["CWE-798", "CWE-321"]))


_IMPOSTAZIONI_PY = {
    "SESSION_COOKIE_HTTPONLY": (False, Severity.MEDIUM, M_("il cookie di sessione e' leggibile dagli script della "
                                "pagina (un XSS ruba la sessione)"), ["CWE-1004"]),
    "REMEMBER_COOKIE_HTTPONLY": (False, Severity.MEDIUM, M_("il cookie «ricordami» e' leggibile dagli script della "
                                 "pagina"), ["CWE-1004"]),
    "SESSION_COOKIE_SECURE": (False, Severity.LOW, M_("il cookie di sessione viaggia anche su http"), ["CWE-614"]),
    "CSRF_COOKIE_SECURE": (False, Severity.LOW, M_("il cookie CSRF viaggia anche su http"), ["CWE-614"]),
    "REMEMBER_COOKIE_SECURE": (False, Severity.LOW, M_("il cookie «ricordami» viaggia anche su http"), ["CWE-614"]),
    "SESSION_COOKIE_SAMESITE": (None, Severity.LOW, M_("il cookie di sessione parte anche dalle richieste di altri "
                                "siti (CSRF)"), ["CWE-1275"]),
}


def _impostazione(rel, nome: str, valore: ast.AST, riga_: int, out: list[Finding]) -> None:
    if nome == "SESSION_SERIALIZER" and any("PickleSerializer" in t for t in _testi(valore)):
        out.append(_f(rel, "sessione-pickle", M_("le sessioni sono serializzate con pickle: se il SECRET_KEY esce "
                      "(o con le sessioni nei cookie firmati) chi lo conosce esegue codice sul server. Usare il "
                      "JSONSerializer predefinito"), Severity.HIGH, riga_, ["CWE-502"]))
        return
    regola = _IMPOSTAZIONI_PY.get(nome)
    if not regola:
        return
    atteso, sev, perche, cwe = regola
    if atteso is False and _vero(valore) is False:
        out.append(_f(rel, "sessione", M_("{nome} = False: {perche}", nome=nome, perche=perche), sev, riga_, cwe))
    elif atteso is None and ((isinstance(valore, ast.Constant) and valore.value is None)
                             or any(t.lower() == "none" for t in _testi(valore))):
        out.append(_f(rel, "sessione", M_("{nome} = None: {perche}", nome=nome, perche=perche), sev, riga_, cwe))


@dataclass
class Rotta:
    quadro: str          # fastapi, flask, express
    rel: str
    riga: int
    metodi: set[str]
    percorso: str
    funzione: str
    protetta: bool
    oggetto: str = ""


@dataclass
class _Progetto:
    rotte: list[Rotta] = field(default_factory=list)
    protetti: set[tuple[str, str, str]] = field(default_factory=set)  # (quadro, file o modulo, oggetto) protetto
    app: set[tuple[str, str, str]] = field(default_factory=set)       # FastAPI(), Flask(), express(): (quadro, file, nome)
    montati: list[tuple[tuple[str, str, str], tuple[str, str, str]]] = field(default_factory=list)  # (chi monta, router)
    secure_altrove: bool = False                                     # SESSION_COOKIE_SECURE impostato da qualche parte
    django_produzione: list[tuple[str, int]] = field(default_factory=list)
    # numero-nan: modelli Pydantic con campi float senza allow_inf_nan=False, e i modelli che le route ricevono
    modelli_float: dict[str, tuple[str, int, list[str]]] = field(default_factory=dict)
    modelli_figli: dict[str, set[str]] = field(default_factory=dict)  # modello -> modelli usati nei suoi campi
    modelli_ricevuti: set[str] = field(default_factory=set)
    # risposta-segreto: modelli con campi password, hash o chiavi private, e i modelli che le route restituiscono
    modelli_segreti: dict[str, tuple[str, int, list[str]]] = field(default_factory=dict)
    modelli_risposta: list[tuple[str, str, int, str]] = field(default_factory=list)  # (modello, file, riga, route)
    accessi: accessi.Accessi = field(default_factory=accessi.Accessi)  # le regole di accessi.py


def _dipendenze_auth(n: ast.AST | None, alias, funzioni_auth: set[str]) -> bool:
    """Depends(f)/Security(f) con f che controlla l'utente (dal nome o perche' a sua volta dipende da un controllo)."""
    if n is None:
        return False
    for c in ast.walk(n):
        if isinstance(c, ast.Call):
            nome = (py_completo(c.func, alias) or "").split(".")[-1]
            if nome == "Security":
                return True
            if nome == "Depends" and c.args:
                dip = py_nome(c.args[0]) or ""
                if _AUTH.search(dip) or dip.split(".")[-1] in funzioni_auth:
                    return True
    return False


def _chiave_oggetto(quadro: str, rel: str, nome_puntato: str, alias: dict[str, str]) -> tuple[str, str, str]:
    """(quadro, modulo, nome) di un oggetto app/router: il modulo e' il file stesso, quello da cui e' importato
    (in forma puntata, anche relativa: `.routes.users`) oppure "*" se non si sa."""
    parti = nome_puntato.split(".")
    if len(parti) == 1:
        origine = alias.get(parti[0])
        if origine and "." in origine:  # from app.routes.users import router
            return quadro, origine.rsplit(".", 1)[0], parti[0] if origine.endswith("." + parti[0]) else \
                origine.rsplit(".", 1)[1]
        return quadro, rel, parti[0]
    modulo = alias.get(parti[0], parti[0])  # users.router con `from app.routes import users`
    return quadro, ".".join([modulo, *parti[1:-1]]), parti[-1]


def _cancello(corpo: str) -> bool:
    """Un middleware che guarda la richiesta (intestazioni, chi chiama, cookie) e risponde con un errore prima di
    lasciarla passare: un controllo per tutte le route."""
    return bool(re.search(r"request\.(?:headers|client|cookies|session|user|auth)\b|authoriz|token|api_?key", corpo, re.I)
                and re.search(r"return\s+(?:\w+\.)?\w*Response\([\s\S]*call_next|\b40[13]\b[\s\S]*call_next"
                              r"|abort\(\s*40[13]|redirect\(", corpo))


# costruttore -> (quadro, e' l'app e non un router)
_COSTRUTTORI_PY = {"fastapi.FastAPI": ("fastapi", True), "fastapi.APIRouter": ("fastapi", False),
                   "fastapi.routing.APIRouter": ("fastapi", False), "flask.Flask": ("flask", True),
                   "flask.Blueprint": ("flask", False)}


@dataclass
class _RottePy:
    """Cio' che serve per leggere le route di un file Python."""
    rel: str
    alias: dict[str, str]
    prog: _Progetto
    usa_fastapi: bool
    usa_flask: bool
    oggetti: dict[str, str] = field(default_factory=dict)   # nome dell'app o del router -> quadro
    funzioni_auth: set[str] = field(default_factory=set)    # funzioni che dipendono da un controllo

    def quadro_di(self, ogg: str) -> str | None:
        """Il quadro di un oggetto; se non e' tra quelli creati nel file, quello dell'unico quadro importato."""
        solo = "fastapi" if self.usa_fastapi and not self.usa_flask else \
            "flask" if self.usa_flask and not self.usa_fastapi else None
        return self.oggetti.get(ogg.split(".")[-1]) or solo


def _py_oggetto(r: _RottePy, nome: str, chiamata: ast.Call) -> None:
    """`app = FastAPI(...)`, `router = APIRouter(...)`, `app = Flask(...)`, `bp = Blueprint(...)`."""
    tipo = _COSTRUTTORI_PY.get(py_completo(chiamata.func, r.alias) or "")
    if tipo is None:
        return
    quadro, app = tipo
    r.oggetti[nome] = quadro
    if app:
        r.prog.app.add((quadro, r.rel, nome))
    if quadro == "fastapi" and _dipendenze_auth(py_kw(chiamata, "dependencies"), r.alias, set()):
        r.prog.protetti.add(("fastapi", r.rel, nome))


def _py_monta(r: _RottePy, nodo: ast.Call, attr: str, ogg: str) -> None:
    """include_router / register_blueprint: il router montato, protetto se lo sono le dipendenze del montaggio."""
    q_inc = "fastapi" if attr == "include_router" else "flask"
    figlio = _chiave_oggetto(q_inc, r.rel, py_nome(nodo.args[0]) or "", r.alias)
    r.prog.montati.append(((q_inc, r.rel, ogg.split(".")[-1]), figlio))
    if q_inc == "fastapi" and _dipendenze_auth(py_kw(nodo, "dependencies"), r.alias, r.funzioni_auth):
        r.prog.protetti.add(figlio)


def _py_aggiungi_rotta(r: _RottePy, nodo: ast.Call, attr: str, ogg: str) -> None:
    """add_api_route (FastAPI) e add_url_rule (Flask)."""
    metodi = {t.lower() for t in _testi(py_kw(nodo, "methods"))} or {"get"}
    vista = nodo.args[1] if len(nodo.args) > 1 else (py_kw(nodo, "endpoint") or py_kw(nodo, "view_func"))
    if attr == "add_url_rule":
        vista = py_kw(nodo, "view_func") or (nodo.args[2] if len(nodo.args) > 2 else vista)
    protetta = _dipendenze_auth(py_kw(nodo, "dependencies"), r.alias, r.funzioni_auth)
    r.prog.rotte.append(Rotta(r.quadro_di(ogg) or "", r.rel, nodo.lineno, metodi,
                              next(iter(_testi(nodo.args[0])), ""), py_nome(vista) or "", protetta,
                              ogg.split(".")[-1]))


def _py_chiamata_rotte(r: _RottePy, nodo: ast.Call, func: ast.Attribute) -> None:
    attr, ogg = func.attr, py_nome(func.value) or ""
    if attr in ("include_router", "register_blueprint") and nodo.args:
        _py_monta(r, nodo, attr, ogg)
    elif attr == "add_middleware" and nodo.args and re.search(r"(?i)auth|session_?user|jwt", py_nome(nodo.args[0]) or ""):
        r.prog.protetti.add(("fastapi", r.rel, ogg))
    elif attr in ("add_api_route", "add_url_rule") and nodo.args and r.quadro_di(ogg):
        _py_aggiungi_rotta(r, nodo, attr, ogg)


def _metodi_decoratore(metodo: str, chiamata: ast.Call | None) -> set[str] | None:
    """I metodi HTTP di un decoratore di route (@app.route, @app.post...); None se non e' una route."""
    if metodo in ("route", "api_route"):
        metodi = {t.lower() for t in _testi(py_kw(chiamata, "methods"))} if chiamata else set()
        return metodi or {"get"}
    if metodo in ("get", "post", "put", "patch", "delete"):
        return {metodo}
    return None


def _py_rotta_protetta(r: _RottePy, nodo: ast.FunctionDef | ast.AsyncFunctionDef, dec: ast.expr,
                       chiamata: ast.Call | None, corpo: str) -> bool:
    """Un altro decoratore che controlla l'utente, una dipendenza di controllo o un controllo nel corpo."""
    altri = [d for d in nodo.decorator_list if d is not dec]
    return bool(
        any(_AUTH.search(py_nome(d.func if isinstance(d, ast.Call) else d) or "") for d in altri)
        or (chiamata and _dipendenze_auth(py_kw(chiamata, "dependencies"), r.alias, r.funzioni_auth))
        or _dipendenze_auth(nodo.args, r.alias, r.funzioni_auth)
        or _CONTROLLO_PY.search(corpo))


def _py_decoratore(r: _RottePy, nodo: ast.FunctionDef | ast.AsyncFunctionDef, corpo: str, dec: ast.expr) -> None:
    chiamata = dec if isinstance(dec, ast.Call) else None
    func = chiamata.func if chiamata else dec
    if not isinstance(func, ast.Attribute):
        return
    ogg = py_nome(func.value) or ""
    quadro = r.quadro_di(ogg)
    if quadro is None:
        return
    metodo = func.attr.lower()
    if metodo in ("middleware", "before_request", "before_app_request"):
        if _cancello(corpo):  # vale per l'oggetto e per cio' che vi e' montato (risalendo in conclusioni)
            r.prog.protetti.add((quadro, r.rel, ogg.split(".")[-1]))
        return
    metodi = _metodi_decoratore(metodo, chiamata)
    if metodi is None:
        return
    percorso = next(iter(_testi(chiamata.args[0])), "") if chiamata and chiamata.args else ""
    r.prog.rotte.append(Rotta(quadro, r.rel, nodo.lineno, metodi, percorso, nodo.name,
                              _py_rotta_protetta(r, nodo, dec, chiamata, corpo), ogg.split(".")[-1]))


def _quadri_importati(alias: dict[str, str]) -> tuple[bool, bool]:
    """Se il file importa FastAPI (o Starlette) e Flask."""
    return (any(v.startswith(("fastapi", "starlette")) for v in alias.values()),
            any(v.startswith("flask") for v in alias.values()))


def _funzioni_auth(albero: ast.Module, alias: dict[str, str]) -> set[str]:
    """Le funzioni che a loro volta dipendono da un controllo (def owner(user = Depends(get_current_user)))."""
    return {n.name for n in tutti_i_nodi(albero) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
            and _dipendenze_auth(n.args, alias, set())}


def _py_rotte(rel: str, albero: ast.Module, alias: dict[str, str], prog: _Progetto) -> None:
    usa_fastapi, usa_flask = _quadri_importati(alias)
    if not (usa_fastapi or usa_flask):
        return
    r = _RottePy(rel, alias, prog, usa_fastapi, usa_flask)
    for nodo in tutti_i_nodi(albero):
        if isinstance(nodo, ast.Assign) and isinstance(nodo.value, ast.Call) and len(nodo.targets) == 1 \
                and isinstance(nodo.targets[0], ast.Name):
            _py_oggetto(r, nodo.targets[0].id, nodo.value)
    r.funzioni_auth = _funzioni_auth(albero, alias)
    for nodo in tutti_i_nodi(albero):
        if isinstance(nodo, ast.Call) and isinstance(nodo.func, ast.Attribute):
            _py_chiamata_rotte(r, nodo, nodo.func)
    for nodo in tutti_i_nodi(albero):
        if isinstance(nodo, (ast.FunctionDef, ast.AsyncFunctionDef)):
            corpo = ast.unparse(ast.Module(body=nodo.body, type_ignores=[]))
            for dec in nodo.decorator_list:
                _py_decoratore(r, nodo, corpo, dec)


def _aggiungi(out: list[Finding], f: Finding | None) -> None:
    if f:
        out.append(f)


def _impostazione_e_secure(rel, nome: str, valore: ast.AST, riga_: int, prog: _Progetto, out: list[Finding]) -> None:
    """Un'impostazione di sessione; se e' SESSION_COOKIE_SECURE, il progetto la imposta (per Django in produzione)."""
    _impostazione(rel, nome, valore, riga_, out)
    if nome == "SESSION_COOKIE_SECURE":
        prog.secure_altrove = True


def _py_chiave_sub(rel, nodo: ast.Assign, chiave: str, credenziali: bool, prog: _Progetto, out: list[Finding]) -> None:
    """`app.config["CHIAVE"] = ...` e `risposta.headers["Access-Control-Allow-Origin"] = ...`."""
    if chiave.isupper():
        _impostazione_e_secure(rel, chiave, nodo.value, nodo.lineno, prog, out)
    if chiave.lower() == "access-control-allow-origin":
        riflette = bool(re.search(r"(?i)origin", ast.unparse(nodo.value))) and \
            not isinstance(nodo.value, ast.Constant)
        stella = isinstance(nodo.value, ast.Constant) and nodo.value.value == "*"
        _aggiungi(out, _cors(rel, nodo.lineno, stella or riflette, riflette and credenziali,
                             M_("intestazione Access-Control-Allow-Origin")))


def _py_assegnazione(rel, nodo: ast.Assign, modulo: dict[str, ast.AST], credenziali: bool, prog: _Progetto,
                     out: list[Finding]) -> None:
    for t in nodo.targets:
        if isinstance(t, ast.Name) and t.id.isupper():
            modulo[t.id] = nodo.value
            _impostazione_e_secure(rel, t.id, nodo.value, nodo.lineno, prog, out)
        elif isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant) and isinstance(t.slice.value, str):
            _py_chiave_sub(rel, nodo, t.slice.value, credenziali, prog, out)


def _flask_cors(rel, nodo: ast.Call, out: list[Finding]) -> None:
    origini = py_kw(nodo, "origins")
    risorse = py_kw(nodo, "resources")
    if origini is not None:
        stella = any(_TUTTE.match(t) for t in _testi(origini))
    elif risorse is not None:
        r_testo = ast.unparse(risorse)
        stella = "origins" not in r_testo or bool(re.search(r"origins['\"]\s*:\s*\[?\s*['\"]\*", r_testo))
    else:
        stella = True  # senza origins Flask-CORS accetta qualsiasi sito
    _aggiungi(out, _cors(rel, nodo.lineno, stella, _vero(py_kw(nodo, "supports_credentials")) is True, "Flask-CORS"))


def _cors_middleware(rel, nodo: ast.Call, out: list[Finding]) -> None:
    stella = any(t == "*" for t in _testi(py_kw(nodo, "allow_origins"))) or any(
        _TUTTE.match(t) for t in _testi(py_kw(nodo, "allow_origin_regex")))
    _aggiungi(out, _cors(rel, nodo.lineno, stella, _vero(py_kw(nodo, "allow_credentials")) is True, "CORSMiddleware"))


def _kw_vero(nodo: ast.Call, nome: str) -> bool | None:
    """Un argomento booleano: il suo valore se e' scritto, True se e' deciso altrove (secure=not DEBUG,
    secure=settings.X), None se manca."""
    valore = py_kw(nodo, nome)
    vero = _vero(valore)
    return True if valore is not None and vero is None else vero


def _py_set_cookie(rel, nodo: ast.Call, out: list[Finding]) -> None:
    arg_nome = nodo.args[0] if nodo.args else py_kw(nodo, "key")
    nome_c = arg_nome.value if isinstance(arg_nome, ast.Constant) and isinstance(arg_nome.value, str) else None
    httponly, secure = _kw_vero(nodo, "httponly"), _kw_vero(nodo, "secure")
    samesite = py_kw(nodo, "samesite")
    none = bool(samesite is not None and any(t.lower() == "none" for t in _testi(samesite)))
    if (nome_c and _COOKIE_SENSIBILE.search(nome_c)) or httponly is False:
        _aggiungi(out, _cookie_finding(rel, nodo.lineno, nome_c or M_("(nome variabile)"), httponly, secure, none))


_JWT_PY = ("jwt.decode", "jwt.encode", "jose.jwt.decode", "jose.jwt.encode", "jwt.api_jwt.decode", "jwt.api_jwt.encode")


def _py_chiamata(rel, nodo: ast.Call, alias: dict[str, str], prog: _Progetto, out: list[Finding]) -> None:
    nome = py_completo(nodo.func, alias) or ""
    corto = nome.split(".")[-1]
    if corto in ("update", "from_mapping") or nome == "dict":  # app.config.update(SESSION_COOKIE_SECURE=False)
        for k in nodo.keywords:
            if k.arg and k.arg.isupper():
                _impostazione_e_secure(rel, k.arg, k.value, nodo.lineno, prog, out)
    if nome in ("flask_cors.CORS", "flask_cors.cross_origin"):
        _flask_cors(rel, nodo, out)
    elif corto in ("add_middleware", "Middleware") and nodo.args and \
            (py_nome(nodo.args[0]) or "").split(".")[-1] == "CORSMiddleware":
        _cors_middleware(rel, nodo, out)
    elif corto == "set_cookie" and isinstance(nodo.func, ast.Attribute):
        _py_set_cookie(rel, nodo, out)
    elif nome in _JWT_PY:
        _py_jwt(rel, nodo, nome, out)


def _django_cors(rel, albero: ast.Module, modulo: dict[str, ast.AST], out: list[Finding]) -> None:
    tutte = _vero(modulo.get("CORS_ALLOW_ALL_ORIGINS")) or _vero(modulo.get("CORS_ORIGIN_ALLOW_ALL")) or any(
        _TUTTE.match(t) for t in _testi(modulo.get("CORS_ALLOWED_ORIGIN_REGEXES")))
    if not tutte:
        return
    n = next((x.lineno for x in tutti_i_nodi(albero) if isinstance(x, ast.Assign) and any(
        isinstance(t, ast.Name) and t.id in ("CORS_ALLOW_ALL_ORIGINS", "CORS_ORIGIN_ALLOW_ALL",
                                             "CORS_ALLOWED_ORIGIN_REGEXES") for t in x.targets)), None)
    _aggiungi(out, _cors(rel, n, True, _vero(modulo.get("CORS_ALLOW_CREDENTIALS")) is True, "django-cors-headers"))


def _django_produzione(rel, albero: ast.Module, modulo: dict[str, ast.AST], prog: _Progetto) -> None:
    """Impostazioni di Django per la produzione senza SESSION_COOKIE_SECURE: si decide alla fine (conclusioni),
    perche' puo' stare in un altro file delle impostazioni."""
    if "INSTALLED_APPS" in modulo and _vero(modulo.get("DEBUG")) is False and "SESSION_COOKIE_SECURE" not in modulo:
        n = next((x.lineno for x in albero.body if isinstance(x, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "DEBUG" for t in x.targets)), None)
        prog.django_produzione.append((rel, n or 1))


def analizza_py(rel: str, testo: str, albero: ast.Module, prog: _Progetto | None = None) -> list[Finding]:
    prog = prog if prog is not None else _Progetto()
    alias = py_alias(albero)
    out: list[Finding] = []
    modulo: dict[str, ast.AST] = {}
    intestazioni_cred = bool(re.search(r"(?i)Access-Control-Allow-Credentials['\"]\s*\]?\s*[=:,]\s*['\"]?true", testo))
    for nodo in tutti_i_nodi(albero):
        if isinstance(nodo, ast.Assign):
            _py_assegnazione(rel, nodo, modulo, intestazioni_cred, prog, out)
        if isinstance(nodo, ast.Call):
            _py_chiamata(rel, nodo, alias, prog, out)
    _django_cors(rel, albero, modulo, out)
    _django_produzione(rel, albero, modulo, prog)
    _py_rotte(rel, albero, alias, prog)
    out += _numeri_py(rel, albero, alias, prog)
    if any(v.startswith("rest_framework") for v in alias.values()):
        out += _serializzatori_drf(rel, albero)
    return out + accessi.analizza_py(rel, testo, albero, alias, _rotte_numeri(albero), prog.accessi)


# ======================================================== numero-nan (Python)
# float("nan") e float("inf") sono validi, e anche il JSON letto da Python accetta NaN e Infinity. Un NaN rende falsi
# tutti i confronti: un controllo "se x > massimo rifiuta" lo lascia passare, e poi si propaga in ogni calcolo
# (totali, medie, rischio). Pydantic e FastAPI accettano nan e inf nei campi float se non si mette
# allow_inf_nan=False.
_RICHIESTA_PY = re.compile(r"\brequest\.(?:args|form|values|json|get_json|query_params|path_params|GET|POST|data|body"
                           r"|files|headers|cookies)\b")
_CONTROLLO_NAN = re.compile(r"isfinite|isnan|isinf|allow_inf_nan")
_TIPI_CORPO = {"dict", "Dict", "Any", "Mapping", "list", "List", "object"}
_DIPENDENZE_PARAM = {"Body", "Form", "Query", "Path", "Header", "Cookie"}
_MSG_NAN = M_("NaN rende falsi tutti i confronti (un limite \"se x > massimo rifiuta\" non scatta) e si propaga "
              "nei calcoli")


def _annotazione_float(n: ast.AST | None, modelli_noti: set[str] | None = None) -> bool:
    """float, float | None, Optional[float], list[float], Annotated[float, ...], confloat(...) senza allow_inf_nan."""
    if n is None:
        return False
    if isinstance(n, ast.Name):
        return n.id == "float"
    if isinstance(n, ast.Attribute):
        return n.attr == "float"
    if isinstance(n, ast.BinOp):
        return _annotazione_float(n.left) or _annotazione_float(n.right)
    if isinstance(n, ast.Call):  # confloat(gt=0)
        return py_nome(n.func) in ("confloat", "pydantic.confloat") and not _ha_no_nan(n)
    if isinstance(n, ast.Subscript):
        return _sottoscritto_float(n)
    return False


def _sottoscritto_float(n: ast.Subscript) -> bool:
    """Annotated[float, ...] senza allow_inf_nan=False, Optional/Union/list/tuple/set/Sequence con un float dentro."""
    base = py_nome(n.value) or ""
    if base.split(".")[-1] == "Annotated" and isinstance(n.slice, ast.Tuple):
        if any(isinstance(x, ast.Call) and _ha_no_nan(x) for x in n.slice.elts[1:]):
            return False
        return _annotazione_float(n.slice.elts[0])
    figli = n.slice.elts if isinstance(n.slice, ast.Tuple) else [n.slice]
    return base.split(".")[-1] in ("Optional", "Union", "list", "List", "tuple", "Tuple", "set", "Sequence") \
        and any(_annotazione_float(x) for x in figli)


def _ha_no_nan(chiamata: ast.Call) -> bool:
    v = py_kw(chiamata, "allow_inf_nan")
    return isinstance(v, ast.Constant) and v.value is False


def _nomi_in(n: ast.AST | None) -> set[str]:
    return {x.id for x in ast.walk(n) if isinstance(x, ast.Name)} if n is not None else set()


def _config_senza_nan(st: ast.stmt) -> bool:
    """model_config = ConfigDict(allow_inf_nan=False) o class Config: allow_inf_nan = False."""
    if isinstance(st, ast.Assign) and any(py_nome(t) == "model_config" for t in st.targets) \
            and isinstance(st.value, ast.Call) and _ha_no_nan(st.value):
        return True
    return isinstance(st, ast.ClassDef) and st.name == "Config" and any(
        isinstance(x, ast.Assign) and any(py_nome(t) == "allow_inf_nan" for t in x.targets)
        and isinstance(x.value, ast.Constant) and x.value.value is False for x in st.body)


def _campo_modello(st: ast.AnnAssign, nome: str, campi: list[str], segreti: list[str], figli: set[str]) -> None:
    """Un campo annotato (nome): i modelli che usa, se e' un float che accetta nan, se e' un segreto mostrato."""
    figli |= _nomi_in(st.annotation) - {"float", "int", "str", "bool", "list", "dict", "Optional"}
    valore = st.value
    if _annotazione_float(st.annotation) and not (isinstance(valore, ast.Call) and _ha_no_nan(valore)):
        campi.append(nome)
    if _campo_segreto(nome) and not _nomi_in(st.annotation) & {"SecretStr", "SecretBytes"} \
            and not (isinstance(valore, ast.Call) and _escluso(valore)):
        segreti.append(nome)


def _un_modello(rel: str, nodo: ast.ClassDef, basi: set[str], prog: _Progetto) -> None:
    protetto = False
    campi: list[str] = []
    segreti: list[str] = []
    figli: set[str] = set()
    for st in nodo.body:
        if _config_senza_nan(st):
            protetto = True
        if isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name):
            _campo_modello(st, st.target.id, campi, segreti, figli)
    prog.modelli_figli[nodo.name] = figli | (basi - {"BaseModel", "SQLModel"})
    if segreti:
        prog.modelli_segreti[nodo.name] = (rel, nodo.lineno, segreti)
    if campi and not protetto:
        prog.modelli_float[nodo.name] = (rel, nodo.lineno, campi)


def _modelli_pydantic(rel: str, albero: ast.Module, alias: dict[str, str], prog: _Progetto) -> None:
    """Le classi BaseModel con campi float che accettano nan e inf, e i modelli usati nei loro campi."""
    basi_modello = {"BaseModel", "SQLModel"}
    for nodo in tutti_i_nodi(albero):
        if not isinstance(nodo, ast.ClassDef):
            continue
        basi = {(py_nome(b) or "").split(".")[-1] for b in nodo.bases}
        if not basi & basi_modello and not basi & set(prog.modelli_float) and not basi & set(prog.modelli_figli):
            continue
        basi_modello.add(nodo.name)
        _un_modello(rel, nodo, basi, prog)


# ======================================================== risposta-segreto (Python)
# Un modello restituito da una route con un campo password o hash finisce intero nel JSON della risposta.
_CAMPO_SEGRETO = re.compile(r"(?:^|_)(?:password|passwd|pwd|passphrase|salt|otp_secret|totp_secret|mfa_secret|"
                            r"secret_key|private_key|client_secret|api_secret|signing_key)(?:$|_)")
_CAMPO_INNOCUO = re.compile(r"(?:^|_)(?:changed|set|updated|expires?|expiry|expired|reset|required|policy|length|min|"
                            r"max|has|is|last|at|date|ok|valid|strength|hint|confirm|confirmation|enabled|needs|"
                            r"must|login|auth|type|method|algorithm|rounds|version)(?:$|_)")


def _campo_segreto(nome: str) -> bool:
    n = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", nome).lower()
    return bool(_CAMPO_SEGRETO.search(n)) and not _CAMPO_INNOCUO.search(n)


def _escluso(valore: ast.Call) -> bool:
    """Field(exclude=True) o Field(..., repr=False, exclude=True): il campo non va nella risposta."""
    return any(k.arg == "exclude" and isinstance(k.value, ast.Constant) and k.value.value is True
               for k in valore.keywords)


def _risposte_py(albero: ast.Module, rel: str, prog: _Progetto) -> None:
    """I modelli che le route FastAPI restituiscono: response_model=..., o il tipo di ritorno se manca."""
    for fn in _rotte_numeri(albero):
        modello: ast.AST | None = fn.returns
        for dec in fn.decorator_list:
            if isinstance(dec, ast.Call):
                for k in dec.keywords:
                    if k.arg == "response_model":
                        modello = k.value
        if modello is None or (isinstance(modello, ast.Constant) and modello.value is None):
            continue
        for nome in sorted(_nomi_in(modello) - {"list", "List", "Optional", "dict", "Dict", "Union", "Sequence"}):
            prog.modelli_risposta.append((nome, rel, fn.lineno, fn.name))


def _meta_serializzatore(nodo: ast.AST) -> dict | None:
    """Le impostazioni della classe Meta di un ModelSerializer (nome -> valore), None se non e' uno con Meta."""
    if not (isinstance(nodo, ast.ClassDef) and any((py_nome(b) or "").endswith("ModelSerializer") for b in nodo.bases)):
        return None
    meta = next((x for x in nodo.body if isinstance(x, ast.ClassDef) and x.name == "Meta"), None)
    if meta is None:
        return None
    return {py_nome(t): st.value for st in meta.body if isinstance(st, ast.Assign) for t in st.targets}


def _utente_con_password(valori: dict) -> str | None:
    """Il modello degli utenti serializzato con fields = "__all__" senza togliere la password; None altrimenti."""
    modello = ast.unparse(valori["model"]) if "model" in valori else ""
    tutti = isinstance(valori.get("fields"), ast.Constant) and getattr(valori["fields"], "value", None) == "__all__"
    if not (tutti and re.search(r"(?:^|\.)\w*User$|get_user_model\(\)", modello)):
        return None
    if "exclude" in valori or "password" in ast.unparse(valori.get("extra_kwargs", ast.Constant(""))):
        return None
    return modello


def _serializzatori_drf(rel: str, albero: ast.Module) -> list[Finding]:
    """ModelSerializer di Django REST Framework con fields = "__all__" sul modello degli utenti: c'e' anche la
    password (l'hash), che finisce in ogni risposta."""
    out = []
    for nodo in tutti_i_nodi(albero):
        valori = _meta_serializzatore(nodo)
        modello = _utente_con_password(valori) if valori is not None else None
        if modello is None:
            continue
        out.append(Finding(tool="web", rule_id="risposta-segreto", severity=Severity.MEDIUM, category=Category.SECURITY,
                           path=rel, line=nodo.lineno, cwe=["CWE-200", "CWE-359"], fiducia="alta",
                           message=M_("{classe} serializza tutti i campi di {modello} (fields = \"__all__\"), "
                                      "compresa la password (l'hash): finisce nelle risposte dell'API e si puo' "
                                      "provare a indovinarla fuori linea. Elencare i campi da mostrare, o mettere "
                                      "exclude = [\"password\"]", classe=nodo.name, modello=modello)))
    return out


def _risposte_conclusioni(prog: _Progetto) -> list[Finding]:
    """Le route che restituiscono un modello con un campo password o hash (anche ereditato o annidato)."""
    out, visti = [], set()
    for nome, rel, riga_, route in prog.modelli_risposta:
        dentro, da_fare, trovati = set(), [nome], []
        while da_fare:
            m = da_fare.pop()
            if m not in dentro:
                dentro.add(m)
                if m in prog.modelli_segreti:
                    trovati += prog.modelli_segreti[m][2]
                da_fare += prog.modelli_figli.get(m, ())
        if trovati and (rel, riga_) not in visti:
            visti.add((rel, riga_))
            campi = ", ".join(sorted(set(trovati))[:4])
            out.append(Finding(tool="web", rule_id="risposta-segreto", severity=Severity.MEDIUM,
                               category=Category.SECURITY, path=rel, line=riga_, cwe=["CWE-200", "CWE-359"],
                               fiducia="alta",
                               message=M_("la route {route} restituisce il modello {nome}, che ha il campo "
                                          "{campi}: finisce nel JSON della risposta. Usare un modello di risposta "
                                          "senza quel campo, o Field(exclude=True)", route=route, nome=nome,
                                          campi=campi)))
    return out


def _rotte_numeri(albero: ast.Module) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
    out = []
    for nodo in tutti_i_nodi(albero):
        if isinstance(nodo, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in nodo.decorator_list:
                f = dec.func if isinstance(dec, ast.Call) else dec
                if isinstance(f, ast.Attribute) and _metodi_decoratore(f.attr, dec if isinstance(dec, ast.Call)
                                                                       else None) is not None:
                    out.append(nodo)
                    break
    return out


def _esterni(fn: ast.FunctionDef | ast.AsyncFunctionDef, iniziali: set[str]) -> set[str]:
    """I nomi che nella funzione tengono dati della richiesta: i parametri dati, e cio' che si assegna da loro o da
    request.json/args/form (anche dentro un await o un .get)."""
    esterni = set(iniziali)
    for _ in range(3):
        for n in ast.walk(fn):
            if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
                if _nomi_in(n.value) & esterni or _RICHIESTA_PY.search(ast.unparse(n.value)):
                    for t in n.targets if isinstance(n, ast.Assign) else [n.target]:
                        esterni |= _nomi_in(t)
            elif isinstance(n, (ast.For, ast.comprehension)) and _nomi_in(n.iter) & esterni:
                esterni |= _nomi_in(n.target)
    return esterni


def _float_esterni(fn, esterni: set[str]) -> list[ast.Call]:
    if _CONTROLLO_NAN.search(ast.unparse(fn)):
        return []
    return [n for n in ast.walk(fn) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "float"
            and n.args and (_nomi_in(n.args[0]) & esterni or _RICHIESTA_PY.search(ast.unparse(n.args[0])))]


def _nan_finding(rel: str, riga_: int, msg: str, fiducia: str) -> Finding:
    return Finding(tool="web", rule_id="numero-nan", severity=Severity.LOW, category=Category.BUG, path=rel,
                   line=riga_, cwe=["CWE-1077", "CWE-20"], message=msg, fiducia=fiducia)


def _predefiniti(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> dict[str, ast.expr]:
    """parametro -> valore predefinito (Query(...), Body(...), un numero)."""
    predefiniti = dict(zip([a.arg for a in (fn.args.posonlyargs + fn.args.args)][::-1], fn.args.defaults[::-1],
                           strict=False))
    predefiniti.update({a.arg: d for a, d in zip(fn.args.kwonlyargs, fn.args.kw_defaults, strict=True)
                        if d is not None})
    return predefiniti


def _parametri_route(fn: ast.FunctionDef | ast.AsyncFunctionDef, usa_fastapi: bool,
                     prog: _Progetto) -> tuple[set[str], list[str]]:
    """(parametri con il corpo della richiesta, parametri decimali che accettano nan); segna i modelli ricevuti."""
    predefiniti = _predefiniti(fn)
    corpo, numeri = set(), []
    for a in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs:
        dipendenza = predefiniti.get(a.arg)
        nome_dip = py_nome(dipendenza.func) if isinstance(dipendenza, ast.Call) else None
        if a.annotation is not None:
            prog.modelli_ricevuti |= _nomi_in(a.annotation)
        if _nomi_in(a.annotation) & _TIPI_CORPO or (nome_dip or "").split(".")[-1] == "Body":
            corpo.add(a.arg)
        if usa_fastapi and _annotazione_float(a.annotation) and not (
                isinstance(dipendenza, ast.Call) and _ha_no_nan(dipendenza)):
            numeri.append(a.arg)
    return corpo, numeri


def _funzioni_seguite(fn: ast.FunctionDef | ast.AsyncFunctionDef, esterni: set[str],
                      funzioni: dict[str, ast.FunctionDef | ast.AsyncFunctionDef]) -> list:
    """Le funzioni dello stesso file a cui la route passa i dati, con i loro parametri che li ricevono."""
    out = []
    for c in ast.walk(fn):
        if isinstance(c, ast.Call) and isinstance(c.func, ast.Name) and c.func.id in funzioni:
            g = funzioni[c.func.id]
            nomi = [a.arg for a in g.args.posonlyargs + g.args.args]
            passati = {nomi[i] for i, x in enumerate(c.args) if i < len(nomi) and _nomi_in(x) & esterni}
            passati |= {k.arg for k in c.keywords if k.arg and _nomi_in(k.value) & esterni}
            if passati and g is not fn:
                out.append((g, _esterni(g, passati)))
    return out


def _float_sui_dati(rel: str, da_vedere: list) -> list[Finding]:
    """float() sui dati della richiesta senza controllo di nan e inf, un avviso per funzione."""
    out: list[Finding] = []
    visti: set[int] = set()
    for fn, esterni in da_vedere:
        chiamate = _float_esterni(fn, esterni)
        if chiamate and id(fn) not in visti:
            visti.add(id(fn))
            out.append(_nan_finding(rel, chiamate[0].lineno, M_("float() su dati della richiesta senza rifiutare nan "
                                    "e inf ({n} in {funzione}): float(\"nan\") e float(\"inf\") sono validi, e il "
                                    "JSON letto da Python accetta NaN e Infinity. {nan}. Controllare il valore con "
                                    "math.isfinite", n=len(chiamate), funzione=fn.name, nan=_MSG_NAN), "media"))
    return out


def _numeri_py(rel: str, albero: ast.Module, alias: dict[str, str], prog: _Progetto) -> list[Finding]:
    if any(v.split(".")[0] in ("pydantic", "sqlmodel") for v in alias.values()):
        _modelli_pydantic(rel, albero, alias, prog)
    usa_fastapi, usa_flask = _quadri_importati(alias)
    if not (usa_fastapi or usa_flask or any(v.split(".")[0] in ("starlette", "django") for v in alias.values())):
        return []
    if usa_fastapi:
        _risposte_py(albero, rel, prog)
    out: list[Finding] = []
    funzioni = {n.name: n for n in albero.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    da_vedere: list[tuple[ast.FunctionDef | ast.AsyncFunctionDef, set[str]]] = []
    for fn in _rotte_numeri(albero):
        corpo, numeri = _parametri_route(fn, usa_fastapi, prog)
        if numeri:
            elenco = ", ".join(numeri[:5]) + (" ..." if len(numeri) > 5 else "")
            out.append(_nan_finding(rel, fn.lineno, M_("la route {funzione} accetta nan e inf nei parametri decimali "
                                    "({elenco}): FastAPI non li rifiuta se non c'e' allow_inf_nan=False (in Query, "
                                    "Path o Body). {nan}", funzione=fn.name, elenco=elenco, nan=_MSG_NAN), "bassa"))
        esterni = _esterni(fn, corpo)
        da_vedere.append((fn, esterni))
        # le funzioni dello stesso file a cui la route passa i dati: si seguono una volta
        da_vedere += _funzioni_seguite(fn, esterni, funzioni)
    return out + _float_sui_dati(rel, da_vedere)


def _numeri_conclusioni(prog: _Progetto) -> list[Finding]:
    """I modelli Pydantic con campi float che una route riceve, anche dentro un altro modello."""
    ricevuti, da_fare = set(), list(prog.modelli_ricevuti)
    while da_fare:
        m = da_fare.pop()
        if m not in ricevuti:
            ricevuti.add(m)
            da_fare += prog.modelli_figli.get(m, ())
    out = []
    for nome, (rel, riga_, campi) in sorted(prog.modelli_float.items()):
        if nome in ricevuti:
            elenco = ", ".join(campi[:5]) + (" ..." if len(campi) > 5 else "")
            out.append(_nan_finding(rel, riga_, M_("il modello {nome} arriva da una richiesta e accetta nan e inf nei "
                                    "campi decimali ({elenco}): Pydantic li lascia passare se non c'e' "
                                    "allow_inf_nan=False (nel Field o in model_config). {nan}", nome=nome,
                                    elenco=elenco, nan=_MSG_NAN), "media"))
    return out


# ================================================================= JavaScript
def _oggetto(testo: str) -> dict[str, str]:
    """Le chiavi di primo livello di un oggetto JavaScript scritto nel codice, con il testo del valore."""
    t = testo.strip()
    if not t.startswith("{"):
        return {}
    args, _ = argomenti("(" + t[1:-1] + ")", 0) if t.endswith("}") else ([], 0)
    out = {}
    for a in args:
        m = re.match(r"['\"]?([\w$-]+)['\"]?\s*:\s*(.*)$", a, re.S)
        if m:
            out[m.group(1)] = m.group(2).strip()
        elif re.fullmatch(r"[\w$]+", a):
            out[a] = a
    return out


def _risolvi(espr: str, codice: str) -> str:
    """Un nome dichiarato nel file con un oggetto (`const opzioni = {...}`): il testo dell'oggetto."""
    e = espr.strip()
    if re.fullmatch(r"[A-Za-z_$][\w$]*", e):
        m = re.search(rf"\b(?:const|let|var)\s+{re.escape(e)}\s*(?::[^=]+)?=\s*\{{", codice)
        if m:
            args, fine = argomenti(codice, m.end() - 1)
            return codice[m.end() - 1:fine]
    return e


def _importa(codice: str, pacchetto: str) -> list[str]:
    """I nomi con cui il file importa un pacchetto (require o import)."""
    p = re.escape(pacchetto)
    nomi = re.findall(rf"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\(\s*['\"]{p}['\"]\s*\)", codice)
    nomi += re.findall(rf"\bimport\s+(?:\*\s+as\s+)?([A-Za-z_$][\w$]*)\s*(?:,\s*\{{[^}}]*\}}\s*)?from\s*['\"]{p}['\"]", codice)
    for m in re.finditer(rf"(?:import|const|let|var)\s*\{{([^}}]*)\}}\s*(?:from\s*|=\s*require\(\s*)['\"]{p}['\"]", codice):
        nomi += [x.split(" as ")[-1].split(":")[-1].strip() for x in m.group(1).split(",") if x.strip()]
    return nomi


def _vero_js(v: str | None) -> bool | None:
    if v is None:
        return None
    v = v.strip()
    return True if v == "true" else False if v == "false" else None


def _js_cors_chiamata(rel, codice: str, m: re.Match) -> Finding | None:
    """Una chiamata a cors(...) di Express."""
    args, _ = argomenti(codice, m.end() - 1)
    opz = _oggetto(_risolvi(args[0], codice)) if args else {}
    if args and not opz and not args[0].strip().startswith("{"):
        return None  # opzioni decise altrove
    origine = opz.get("origin")
    cred = _vero_js(opz.get("credentials")) is True
    riflette = origine is not None and (origine == "true" or bool(
        re.search(r"(?:cb|callback|next|done)\s*\(\s*null\s*,\s*true\s*\)", origine)))
    stella = origine is None or stringa_js(origine) == "*" or "'*'" in origine or '"*"' in origine
    if riflette and cred:
        return _cors(rel, riga(codice, m.start()), True, True, "cors()")
    if stella and cred:
        return _f(rel, "cors-credenziali", M_("cors(): origin \"*\" insieme a credentials: true. Il browser "
                  "rifiuta questa combinazione, e il modo veloce di \"aggiustarla\" (origin: true) apre i dati degli "
                  "utenti collegati a tutti i siti: elencare i siti ammessi"), Severity.MEDIUM, riga(codice, m.start()),
                  ["CWE-942"])
    return _cors(rel, riga(codice, m.start()), stella or riflette, False, "cors()")


def _js_cors_intestazioni(rel, codice: str, out: list[Finding]) -> None:
    """Access-Control-Allow-Origin scritta a mano (res.setHeader, oggetti di intestazioni, next.config)."""
    cred = bool(re.search(r"(?i)['\"]Access-Control-Allow-Credentials['\"]\s*[,:]\s*['\"]?true", codice))
    for m in re.finditer(r"(?i)['\"]Access-Control-Allow-Origin['\"]\s*[,:]\s*([^,)}\n]+)", codice):
        valore = m.group(1).strip()
        riflette = bool(re.search(r"(?i)req(?:uest)?\.(?:headers?\b[^,)]*origin|get\(\s*['\"]origin)", valore))
        stella = stringa_js(valore) == "*"
        _aggiungi(out, _cors(rel, riga(codice, m.start()), stella or riflette, riflette and cred,
                             M_("intestazione Access-Control-Allow-Origin")))
    for m in re.finditer(r"key\s*:\s*['\"]Access-Control-Allow-Origin['\"]\s*,\s*value\s*:\s*['\"]\*['\"]", codice):
        _aggiungi(out, _cors(rel, riga(codice, m.start()), True, False, M_("intestazioni di next.config")))


def _js_cors(rel, codice, out: list[Finding]) -> None:
    for n in _importa(codice, "cors"):
        for m in re.finditer(rf"(?<![\w$.]){re.escape(n)}\s*\(", codice):
            _aggiungi(out, _js_cors_chiamata(rel, codice, m))
    _js_cors_intestazioni(rel, codice, out)


def _set_non_di_cookie(chiamata: str) -> bool:
    """`.set(` di un oggetto che non e' dei cookie (res.set e response.set scrivono un'intestazione)."""
    return "ctx.cookies" not in chiamata and ".set" in chiamata and "cookie" not in chiamata \
        and "cookies()" not in chiamata


def _js_set_cookie(rel, codice: str, m: re.Match) -> Finding | None:
    """res.cookie, reply.setCookie, ctx.cookies.set (Koa), cookies().set (Next)."""
    args, _ = argomenti(codice, m.end() - 1)
    if len(args) < 2:
        return None
    nome = stringa_js(args[0])
    if nome is None or not _COOKIE_SENSIBILE.search(nome) or _set_non_di_cookie(m.group(0)):
        return None
    opz = _oggetto(_risolvi(args[2], codice)) if len(args) > 2 else {}
    if len(args) > 2 and not opz and not args[2].strip().startswith("{"):
        return None  # opzioni decise altrove
    httponly = opz.get("httpOnly") or ("true" if "ctx.cookies" in m.group(0) else None)  # Koa: HttpOnly di serie
    secure = opz.get("secure")
    return _cookie_finding(rel, riga(codice, m.start()), nome,
                           None if httponly is None else _vero_js(httponly) is not False,
                           None if secure is None else _vero_js(secure) is not False,
                           bool(re.search(r"(?i)['\"]none['\"]", opz.get("sameSite", ""))))


def _js_sessione(rel, codice: str, m: re.Match, pacchetto: str, out: list[Finding]) -> None:
    """express-session(...) e cookie-session(...): segreto nel codice, cookie senza httpOnly o secure."""
    args, _ = argomenti(codice, m.end() - 1)
    opz = _oggetto(_risolvi(args[0], codice)) if args else {}
    r = riga(codice, m.start())
    segreto = opz.get("secret") or opz.get("keys") or ""
    if stringa_js(segreto) or re.match(r"\[\s*['\"`]", segreto):
        out.append(_f(rel, "sessione-segreto", M_("il segreto di {pacchetto} e' scritto nel codice: chi lo "
                      "conosce firma cookie di sessione validi ed entra come qualsiasi utente. Leggerlo da "
                      "una variabile d'ambiente", pacchetto=pacchetto), Severity.MEDIUM, r, ["CWE-798"]))
    cookie = _oggetto(opz.get("cookie", "")) if opz.get("cookie", "").startswith("{") else {}
    cookie = cookie or opz
    if _vero_js(cookie.get("httpOnly")) is False:
        out.append(_f(rel, "sessione", M_("{pacchetto} con httpOnly: false: il cookie di sessione e' "
                      "leggibile dagli script della pagina (un XSS ruba la sessione)", pacchetto=pacchetto),
                      Severity.MEDIUM, r,
                      ["CWE-1004"]))
    if _vero_js(cookie.get("secure")) is False:
        out.append(_f(rel, "sessione", M_("{pacchetto} con secure: false: il cookie di sessione viaggia anche "
                      "su http", pacchetto=pacchetto), Severity.LOW, r, ["CWE-614"]))


def _js_cookie(rel, codice, out: list[Finding]) -> None:
    for m in re.finditer(r"\b(?:res|response|reply|ctx\.cookies|cookies\(\))\s*\.\s*(?:cookie|setCookie|set)\s*\(", codice):
        _aggiungi(out, _js_set_cookie(rel, codice, m))
    for pacchetto in ("express-session", "cookie-session"):
        for n in _importa(codice, pacchetto):
            for m in re.finditer(rf"(?<![\w$.]){re.escape(n)}\s*\(", codice):
                _js_sessione(rel, codice, m, pacchetto, out)


def _schema_jwt(nomi: list[str]) -> re.Pattern:
    """Le chiamate sign/verify/decode di jsonwebtoken: come metodi dell'oggetto importato o importate sciolte."""
    oggetti = [n for n in nomi if n not in ("sign", "verify", "decode")]
    sciolte = [n for n in ("sign", "verify", "decode") if n in nomi]
    schemi = []
    if oggetti:
        schemi.append(rf"(?<![\w$.])(?:{'|'.join(map(re.escape, oggetti))})\s*\.\s*(sign|verify|decode)\s*\(")
    if sciolte:
        schemi.append(rf"(?<![\w$.])({'|'.join(sciolte)})\s*\(")
    return re.compile("|".join(schemi))


def _js_jwt_chiamata(rel, codice: str, m: re.Match, verifica: bool, costanti: dict[str, str],
                     out: list[Finding]) -> None:
    fz = next(g for g in m.groups() if g)
    args, _ = argomenti(codice, m.end() - 1)
    r = riga(codice, m.start())
    if fz == "decode":
        if not verifica:
            out.append(_f(rel, "jwt-non-verificato", M_("jsonwebtoken.decode legge il token senza controllare la "
                          "firma e nel file non c'e' nessun verify: per decidere chi e' l'utente serve jwt.verify con "
                          "la chiave"), Severity.MEDIUM, r, ["CWE-347"]))
        return
    opz = _oggetto(_risolvi(args[2], codice)) if len(args) > 2 else {}
    alg = opz.get("algorithm", "") + " " + opz.get("algorithms", "")
    if re.search(r"(?i)['\"]none['\"]", alg):
        out.append(_f(rel, "jwt-none", M_("jwt.{funzione} con l'algoritmo none: un token senza firma passa per "
                      "buono", funzione=fz), Severity.HIGH, r, ["CWE-347", "CWE-327"]))
    if _vero_js(opz.get("ignoreExpiration")) is True:
        out.append(_f(rel, "jwt-scadenza", M_("jwt.verify con ignoreExpiration: true: un token rubato vale per "
                      "sempre"), Severity.LOW, r, ["CWE-613"]))
    if len(args) > 1:
        chiave = stringa_js(args[1])
        if chiave is None and re.fullmatch(r"[A-Za-z_$][\w$]*", args[1].strip()):
            chiave = costanti.get(args[1].strip())
        if chiave:
            out.append(_f(rel, "jwt-chiave", M_("chiave dei JWT scritta nel codice{debole}: chi la legge firma token "
                          "validi per qualsiasi utente. Leggerla da una variabile d'ambiente e cambiarla",
                          debole=_chiave_debole(chiave)), Severity.MEDIUM, r, ["CWE-798", "CWE-321"]))


def _js_jwt(rel, codice, out: list[Finding]) -> None:
    nomi = _importa(codice, "jsonwebtoken")
    if not nomi:
        return
    costanti = costanti_js(codice)
    schema = _schema_jwt(nomi)
    verifica = any(m.group(m.lastindex or 1) == "verify" for m in schema.finditer(codice))
    for m in schema.finditer(codice):
        _js_jwt_chiamata(rel, codice, m, verifica, costanti, out)


_DA_RICHIESTA = r"(?:req|request)\.(?:query|body|params)\b|searchParams\.get\(|URLSearchParams\([^)]*\)\.get\("


def _js_redirect(rel, codice, out: list[Finding]) -> None:
    variabili = {m.group(1) for m in re.finditer(
        rf"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*[^;\n]*(?:{_DA_RICHIESTA})", codice)}
    variabili |= {n.strip() for m in re.finditer(
        r"\b(?:const|let|var)\s*\{([^}]*)\}\s*=\s*(?:req|request)\.(?:query|body|params)\b", codice)
        for n in m.group(1).split(",") if n.strip()}
    variabili = {v.split(":")[-1].split("=")[0].strip() for v in variabili}
    destinazioni = [m for m in re.finditer(r"\b(?:res|reply|ctx|response)\s*\.\s*redirect\s*\(|\bNextResponse\.redirect\s*\("
                                           r"|(?<![\w$.])redirect\s*\(", codice)]
    for m in destinazioni:
        args, _ = argomenti(codice, m.end() - 1)
        if not args:
            continue
        dest = args[-1] if re.fullmatch(r"\d{3}", args[0].strip()) and len(args) > 1 else args[0]
        _redirect_se_esterno(rel, codice, m.start(), dest, variabili, out)
    for m in re.finditer(r"(?:window\.)?location(?:\.href)?\s*=(?!=)\s*([^;\n]+)|location\.(?:assign|replace)\s*\(([^)\n]+)",
                         codice):
        _redirect_se_esterno(rel, codice, m.start(), m.group(1) or m.group(2), variabili, out)


def _redirect_se_esterno(rel, codice, pos, dest: str, variabili: set[str], out: list[Finding]) -> None:
    usa = re.search(_DA_RICHIESTA, dest) or (variabili and re.search(
        rf"^\s*(?:new URL\(\s*)?(?:{'|'.join(map(re.escape, variabili))})\b", dest))
    if not usa:
        return
    # un controllo prima del redirect: una condizione sulla destinazione o una funzione che la verifica
    prima = codice[max(0, pos - 400):pos]
    condizioni = " ".join(l for l in prima.splitlines() if re.search(r"\bif\s*\(|\?|&&|\|\||\bwhile\s*\(", l))
    if re.search(r"startsWith\(\s*['\"`]/|\.(?:host|hostname|origin)\s*[!=]==?|allow|consentit|ammess|whitelist"
                 r"|safe|valid|includes\(|\.has\(|\.test\(", condizioni, re.I) \
            or re.search(r"\b(?:is)?(?:safe|valid|allowed|trusted)\w*\s*\(", prima, re.I):
        return
    out.append(_f(rel, "redirect-aperto", M_("la destinazione del redirect viene dalla richiesta: un link al tuo "
                  "sito porta le persone su una pagina di phishing (spesso per rubare la password). Accettare solo "
                  "percorsi interni (che iniziano con una sola /) o un elenco di indirizzi"), Severity.MEDIUM,
                  riga(codice, pos),
                  ["CWE-601"]))


_AUTH_JS = re.compile(r"(?i)^(?!passport\.(?:initialize|session)\b)(?:[\w$.]*(?:auth|login|logged|jwt|token|verify|protect"
                      r"|guard|require|ensure|admin|role|permission|passport\.authenticate|clerk|apiKey|api_key"
                      r"|checkUser|currentUser|utenteCorrente|verifica|richiedi(?:Utente|Accesso|Login)"
                      r"|controlla(?:Utente|Accesso)|protett|accesso)[\w$.]*(?:\([^)]*\))?)$")


@dataclass
class _RotteJs:
    """Cio' che serve per leggere le route Express di un file."""
    rel: str
    codice: str
    prog: _Progetto
    moduli: dict[str, str]
    oggetti: set[str]
    protezioni: list[tuple[str, str]] = field(default_factory=list)  # (oggetto, prefisso) dopo app.use(prefisso, auth)


def _js_oggetti_express(rel: str, codice: str, prog: _Progetto) -> set[str]:
    """Le app e i router creati nel file (le app vanno anche in prog.app); un file che esporta solo `router`
    ha quell'oggetto. Vuoto se il file non ne ha."""
    oggetti = set(re.findall(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:express\s*\(\s*\)|express\s*\.\s*Router"
                             r"\s*\(|Router\s*\(|require\(\s*['\"]express['\"]\s*\)\s*(?:\(\s*\)|\.\s*Router\s*\())",
                             codice))
    prog.app |= {("express", rel, n) for n in re.findall(
        r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:express|require\(\s*['\"]express['\"]\s*\))\s*\(\s*\)", codice)}
    if oggetti:
        return oggetti
    return {"router"} if re.search(r"module\.exports\s*=\s*router|export\s+default\s+router", codice) else set()


def _js_figlio(c: _RotteJs, a: str) -> tuple[str, str, str] | None:
    """Cio' che app.use monta: un router del file, uno importato da un altro file, un require(...) scritto li'."""
    r = re.match(r"require\(\s*['\"]([^'\"]+)['\"]\s*\)$", a)
    if a in c.oggetti:
        return "express", c.rel, a
    if a in c.moduli:
        return "express", c.moduli[a], "*"
    return ("express", _relativo(c.rel, r.group(1)), "*") if r else None


def _js_use(c: _RotteJs, ogg: str, percorso: str | None, resto: list[str]) -> None:
    """app.use([prefisso], ...): un controllo dell'utente protegge cio' che viene dopo con quel prefisso."""
    auth = [a for a in resto if _AUTH_JS.match(a.strip())]
    gia = any(o == ogg and (percorso or "").startswith(p) for o, p in c.protezioni)
    if auth and not gia:
        c.protezioni.append((ogg, percorso or ""))
    for a in resto:
        figlio = _js_figlio(c, a.strip())
        if figlio:
            c.prog.montati.append((("express", c.rel, ogg), figlio))
            if auth or gia:
                c.prog.protetti.add(figlio)


def _js_rotta(c: _RotteJs, pos: int, ogg: str, metodo: str, percorso: str, resto: list[str]) -> None:
    middleware, gestore = resto[:-1], (resto[-1] if resto else "")
    coperta = any(o == ogg and percorso.startswith(p) for o, p in c.protezioni)
    protetta = coperta or any(_AUTH_JS.match(a.strip()) for a in middleware) or bool(_CONTROLLO_JS.search(gestore))
    metodi = {"post", "put", "patch", "delete"} if metodo == "all" else {metodo}
    c.prog.rotte.append(Rotta("express", c.rel, riga(c.codice, pos), metodi, percorso,
                              gestore.split("(")[0][:40], protetta, ogg))


def _js_rotte(rel, codice, prog: _Progetto, moduli: dict[str, str]) -> None:
    oggetti = _js_oggetti_express(rel, codice, prog)
    if not oggetti:
        return
    c = _RotteJs(rel, codice, prog, moduli, oggetti)
    for m in re.finditer(rf"\b({'|'.join(map(re.escape, oggetti))})\s*\.\s*(use|get|post|put|patch|delete|all)\s*\(",
                         codice):
        ogg, metodo = m.group(1), m.group(2).lower()
        args, _ = argomenti(codice, m.end() - 1)
        if not args:
            continue
        percorso = stringa_js(args[0])
        resto = args[1:] if percorso is not None else args
        if metodo == "use":
            _js_use(c, ogg, percorso, resto)
        elif percorso is not None:
            _js_rotta(c, m.start(), ogg, metodo, percorso, resto)


def _relativo(rel: str, modulo: str) -> str:
    if not modulo.startswith("."):
        return modulo
    base = PurePosixPath(rel).parent
    parti: list[str] = []
    for p in (base / modulo).parts:
        if p == "..":
            if parti:
                parti.pop()
        elif p != ".":
            parti.append(p)
    return "/".join(parti)


def _moduli_js(rel: str, codice: str) -> dict[str, str]:
    out = {}
    for m in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\(\s*['\"](\.[^'\"]+)['\"]\s*\)", codice):
        out[m.group(1)] = _relativo(rel, m.group(2))
    for m in re.finditer(r"\bimport\s+([A-Za-z_$][\w$]*)\s+from\s*['\"](\.[^'\"]+)['\"]", codice):
        out[m.group(1)] = _relativo(rel, m.group(2))
    return out


def analizza_js(rel: str, testo: str, prog: _Progetto | None = None) -> list[Finding]:
    prog = prog if prog is not None else _Progetto()
    codice = js_senza_commenti(testo)
    out: list[Finding] = []
    _js_cors(rel, codice, out)
    _js_cookie(rel, codice, out)
    _js_jwt(rel, codice, out)
    _js_redirect(rel, codice, out)
    if re.search(r"\bexpress\b|\bRouter\s*\(", codice):
        _js_rotte(rel, codice, prog, _moduli_js(rel, codice))
    return out + accessi.analizza_js(rel, codice, prog.accessi)


def _senza_estensione(rel: str) -> str:
    p = PurePosixPath(rel)
    s = str(p.with_suffix(""))
    return s[:-len("/index")] if s.endswith("/index") else s


def _combacia(chiave: tuple[str, str, str], cercata: tuple[str, str, str]) -> bool:
    """L'oggetto (quadro, file, nome) e' quello indicato da `cercata`, scritta con il file, il modulo puntato
    (`app.routes.users`, `.routes.users`) o il percorso senza estensione (`routes/users`), e "*" per ogni nome."""
    quadro, rel, nome = chiave
    q, modulo, n = cercata
    if q != quadro or n not in (nome, "*"):
        return False
    senza = _senza_estensione(rel)
    puntato = senza.replace("/", ".")
    return modulo in (rel, senza, "*") or puntato == modulo or puntato.endswith("." + modulo.lstrip("."))


def _catena(prog: _Progetto, r: Rotta) -> list[tuple[str, str, str]]:
    """L'oggetto della route e quelli in cui e' montato, fino all'app."""
    catena = [(r.quadro, r.rel, r.oggetto)]
    for _ in range(6):
        if catena[-1] in prog.app:
            break
        padre = next((chi for chi, figlio in prog.montati if _combacia(catena[-1], figlio) and chi not in catena), None)
        if padre is None:
            break
        catena.append(padre)
    return catena


def _gruppo(prog: _Progetto, catena: list[tuple[str, str, str]]) -> tuple[str, str, str]:
    """L'app a cui appartiene la route; un router di cui non si trova l'app va con l'unica app del progetto, se ce
    n'e' una sola, altrimenti fa gruppo a se'."""
    if catena[-1] in prog.app:
        return catena[-1]
    app = [a for a in prog.app if a[0] == catena[0][0]]
    return app[0] if len(app) == 1 else catena[-1]


def _django_senza_secure(prog: _Progetto) -> list[Finding]:
    return [_f(rel, "sessione", M_("impostazioni di Django per la produzione (DEBUG = False) senza "
               "SESSION_COOKIE_SECURE = True: il cookie di sessione viaggia anche su http"), Severity.LOW, n,
               ["CWE-614"]) for rel, n in prog.django_produzione if not prog.secure_altrove]


def _gruppi_di_rotte(prog: _Progetto) -> dict[tuple[str, str, str], list[Rotta]]:
    """Le route per app; una route montata su un oggetto protetto diventa protetta."""
    gruppi: dict[tuple[str, str, str], list[Rotta]] = {}
    for r in prog.rotte:
        catena = _catena(prog, r)
        if any(_combacia(c, p) for c in catena for p in prog.protetti):
            r.protetta = True
        gruppi.setdefault(_gruppo(prog, catena), []).append(r)
    return gruppi


def _senza_autenticazione(r: Rotta, esempio: Rotta) -> Finding:
    metodo = "/".join(sorted(m.upper() for m in r.metodi & _METODI_SCRIVONO))
    return _f(r.rel, "senza-autenticazione", M_("la route {metodo} {route} modifica dati "
              "senza controllare chi chiama, mentre altre route della stessa app lo fanno (per esempio "
              "{esempio} in {file}:{riga}): chiunque "
              "raggiunga il server la puo' usare. Aggiungere lo stesso controllo, o scrivere perche' e' "
              "pubblica", metodo=metodo, route=r.percorso or r.funzione, esempio=esempio.percorso or esempio.funzione,
              file=esempio.rel, riga=esempio.riga), Severity.MEDIUM, r.riga, ["CWE-306", "CWE-862"], "medium")


def _nessun_controllo(quadro: str, scrivono: list[Rotta]) -> Finding:
    """Una sola nota per le route di app che non controllano mai chi chiama, sul file che ne ha di piu'."""
    per_file: dict[str, list[Rotta]] = {}
    for r in scrivono:
        per_file.setdefault(r.rel, []).append(r)
    rel, lista = max(per_file.items(), key=lambda kv: len(kv[1]))
    altri = sorted(set(per_file) - {rel})
    altrove = M_(", anche in {file}", file=", ".join(altri[:3])) if altri else ""
    msg = (M_("1 route che modificano dati ({quadro}{altrove}) e nessuna controlla chi chiama: va bene se il server "
              "ascolta solo sul computer (127.0.0.1) o sta dietro un altro controllo; se e' raggiungibile da altri, "
              "chiunque puo' usarle", quadro=quadro, altrove=altrove) if len(scrivono) == 1 else
           M_("{n} route che modificano dati ({quadro}{altrove}) e nessuna controlla chi chiama: va bene se il server "
              "ascolta solo sul computer (127.0.0.1) o sta dietro un altro controllo; se e' raggiungibile da altri, "
              "chiunque puo' usarle", n=len(scrivono), quadro=quadro, altrove=altrove))
    return _f(rel, "senza-autenticazione", msg, Severity.INFO, lista[0].riga,
              ["CWE-306"], "low")


def _conclusioni_quadro(quadro: str, gruppi: dict[tuple[str, str, str], list[Rotta]]) -> list[Finding]:
    out: list[Finding] = []
    senza_controlli: list[Rotta] = []  # route di app che non controllano mai chi chiama
    for gruppo, rotte in sorted(gruppi.items()):
        if gruppo[0] != quadro:
            continue
        scrivono = [r for r in rotte if r.metodi & _METODI_SCRIVONO and not r.protetta
                    and not _PUBBLICA.search(r.percorso + " " + r.funzione)]
        controllate = [r for r in rotte if r.protetta]
        if controllate:
            out += [_senza_autenticazione(r, controllate[0]) for r in scrivono]
        else:
            senza_controlli += scrivono
    if senza_controlli:
        out.append(_nessun_controllo(quadro, senza_controlli))
    return out


def conclusioni(prog: _Progetto) -> list[Finding]:
    """Cio' che si decide guardando tutto il progetto: route senza controllo, Django senza cookie sicuri."""
    out = _django_senza_secure(prog) + _numeri_conclusioni(prog) + _risposte_conclusioni(prog)
    gruppi = _gruppi_di_rotte(prog)
    for quadro in ("fastapi", "flask", "express"):
        out += _conclusioni_quadro(quadro, gruppi)
    return out


_INTERESSA_PY = re.compile(r"flask|fastapi|starlette|django|jwt|jose|set_cookie|SESSION_|CORS|Access-Control|pydantic"
                          r"|sqlmodel|rest_framework|" + accessi.INTERESSA_PY.pattern.replace("(?i)", "(?i:", 1) + ")")
_INTERESSA_JS = re.compile(r"express|cors|cookie|jsonwebtoken|redirect|Access-Control|session|Router|location|"
                           + accessi.INTERESSA_JS.pattern.replace("(?i)", "(?i:", 1) + ")")


class Web(Tool):
    name = "web"
    description = (N_("Interno: server web (Express, Flask, FastAPI, Django): CORS aperto con le credenziali, cookie e "
                   "sessioni insicuri, redirect aperti, JWT non verificati o con chiavi nel codice, route che "
                   "modificano dati senza il controllo dell'utente, numeri decimali della richiesta che accettano "
                   "nan e inf, password e hash restituiti nelle risposte, permessi che in caso di errore dicono si', "
                   "ambiente mostrato, accessi senza limite di tentativi"))
    builtin = True
    cacheable = True

    def applicable(self, ctx: ProjectContext):
        return bool(file_codice(ctx)), tr("niente codice Python o JavaScript")

    def relevant(self, ctx: ProjectContext) -> bool:
        return ctx.touches(file_codice(ctx))

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        out: list[Finding] = []
        prog = _Progetto()
        n = 0
        if ctx.changed is not None and not any(testo_che_interessa(ctx.root, rel, _INTERESSA_PY, _INTERESSA_JS)
                                               for rel in ctx.scan_files):
            # ogni avviso sta in un file che usa un server web, i cookie o i JWT: se nessuno dei file dati li usa,
            # leggere il resto del progetto non puo' trovare niente in loro
            return [], tr("nessuno dei file dati usa server web, cookie o JWT")
        # le route si confrontano su tutto il progetto anche con --changed: si leggono tutti i file
        for rel, testo, albero in sorgenti(ctx.root, ctx.files, _INTERESSA_PY, _INTERESSA_JS,
                                           lambda rel, riga: ctx.segna_sintassi(self.name, rel, riga)):
            n += 1
            out += analizza_py(rel, testo, albero, prog) if albero is not None else analizza_js(rel, testo, prog)
        out += conclusioni(prog) + accessi.conclusioni(ctx, prog.accessi, prog.rotte)
        if ctx.changed is not None:
            out = [f for f in out if f.path in ctx.changed]
        return out, tr("{n} file letti, {rotte} route", n=n, rotte=len(prog.rotte))
