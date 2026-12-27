"""Le regole dello strumento `web` che guardano chi puo' fare che cosa (Python e JavaScript/TypeScript).

- `web-permesso-in-errore`: una funzione di permesso (`is_admin`, `canEdit`, un middleware `requireAuth`) che quando il
  controllo si rompe risponde si': `except: return True`, `catch { next() }`;
- `web-elenco-vuoto`: un elenco di origini, indirizzi o utenti ammessi che da vuoto vuol dire «tutti»;
- `web-mostra-ambiente` e `web-rotta-debug`: route che rispondono con tutte le variabili d'ambiente o con la
  configurazione, e route di debug che chiunque puo' aprire;
- `web-graphql-aperto`: introspezione e interfaccia di prova di GraphQL accese sempre;
- `web-login-senza-limite`: l'accesso con password o codice senza un limite di tentativi in tutto il progetto;
- `web-login-rivela-utente`: risposte diverse se manca l'utente e se e' sbagliata la password;
- `web-sessione-non-rinnovata`: in Express, l'utente messo nella sessione senza `regenerate`;
- `web-limite-senza-massimo`: quante righe leggere lo decide la richiesta, senza un tetto.

Cio' che dipende da tutto il progetto (se c'e' un limitatore, se una route e' protetta dal router che la contiene, che
sessioni si usano) si mette da parte in `Accessi` e si decide alla fine, in `conclusioni`.
"""

from __future__ import annotations

import ast
import json
import re
from dataclasses import dataclass, field

from tcv.lingua import M_
from tcv.models import Category, Finding, Severity
from tcv.tools.sorgente import (JS_EXT, PY_EXT, SVILUPPO, CodiceJs, FunzioneJs, argomenti, leggi, parole, py_completo,
                                py_kw, py_nome, riga, stringa_js, tutti_i_nodi)

INTERESSA_PY = re.compile(r"(?i)admin|permi|authori|authenticat|access|allowed|whitelist|trusted|ammess|consentit"
                          r"|graphi?ql|puo_|can_")
INTERESSA_JS = re.compile(r"(?i)admin|permi|authori|authenticat|requireAuth|isAuth|allowed|whitelist|trusted|ammess"
                          r"|consentit|graphi?ql|apollo|playground|passw|log_?in|sign_?in|process\.env|req\.query|searchParams|(?-i:\bcan[A-Z])")

Fn = ast.FunctionDef | ast.AsyncFunctionDef
_FN = (ast.FunctionDef, ast.AsyncFunctionDef)


def _f(rel: str, regola: str, msg: str, sev: Severity, riga_: int, cwe: list[str]) -> Finding:
    return Finding(tool="web", rule_id=f"web-{regola}", message=msg, severity=sev, category=Category.SECURITY,
                   path=rel, line=riga_, cwe=cwe)


@dataclass
class _Vista:
    """Una route che mostra ambiente o configurazione: la gravita' si sa quando si sa se e' protetta."""
    rel: str
    riga: int          # dove risponde
    riga_rotta: int    # dove comincia la route (come in web.Rotta)
    cosa: str
    protetta: bool     # controllo visto nella funzione stessa


@dataclass
class Accessi:
    """Cio' che si raccoglie file per file e si giudica alla fine."""
    viste: list[_Vista] = field(default_factory=list)
    accessi: list[tuple[str, int, str]] = field(default_factory=list)        # (file, riga, route o funzione) dei login
    sessioni: list[tuple[str, int, str]] = field(default_factory=list)       # (file, riga, proprieta')
    limiti: list[tuple[str, int, str]] = field(default_factory=list)         # (file, riga, nome del parametro)
    solo_sviluppo: set[tuple[str, int]] = field(default_factory=set)         # route dentro un `if` per lo sviluppo
    sessione_nel_cookie: bool = False                                        # cookie-session, iron-session
    ascolta_qui: bool = False                                                # un server su 127.0.0.1
    ascolta_fuori: bool = False


# ================================================================= nomi
_VERBI = {"is", "has", "can", "may", "check", "verify", "validate", "require", "ensure", "assert", "enforce", "user",
          "controlla", "verifica", "puo", "ha", "richiedi"}
_SOGGETTI = {"admin", "administrator", "superuser", "owner", "staff", "moderator", "permission", "permissions", "perm",
             "perms", "access", "auth", "authorized", "authorised", "authenticated", "allowed", "permitted", "privilege",
             "privileges", "role", "roles", "logged", "login", "token", "jwt", "signature", "session", "credentials",
             "permesso", "permessi", "accesso", "ruolo", "proprietario", "autorizzato", "amministratore"}
_DA_SOLI = {"authorize", "authorise", "authorized", "authorised", "authenticate", "autorizza", "autentica", "autorizzato"}
_AZIONI = {"edit", "delete", "modify", "update", "access", "manage", "view", "see", "read", "write", "create", "publish",
           "approve", "moderate", "remove", "admin", "ban", "invite", "modificare", "cancellare", "vedere", "scrivere"}
# parole che capovolgono la domanda (is_expired: vero vuol dire «fermalo») o dicono che il controllo e' facoltativo
_CONTRARIE = {"expired", "revoked", "blocked", "banned", "blacklisted", "denied", "invalid", "locked", "missing",
              "disabled", "forbidden", "needs", "requires", "must", "required", "limited", "optional", "load", "attach",
              "refresh", "maybe", "soft", "guest", "anonymous", "public", "scaduto", "bloccato", "serve", "expires", "stale"}
_CHI = re.compile(r"(?i)user|utente|\breq\b|request|account|member|role|session|token|principal|identity|actor|\bctx\b")


def _di_permesso(nome: str, parametri: str) -> bool:
    """Il nome e' quello di un controllo di permesso: is_admin, canEdit(user), authorize, requireAuth, has_access."""
    p = parole(nome)
    if not p or set(p) & _CONTRARIE:
        return False
    if len(p) <= 2 and p[0] in _DA_SOLI:
        return True
    if p[0] in ("can", "may", "puo"):
        return len(p) > 1 and p[1] in _AZIONI and bool(_CHI.search(parametri))
    if len(p) == 2 and p[1] in ("middleware", "guard"):
        return p[0] in ("auth", "admin", "permission")
    return p[0] in _VERBI and bool(set(p[1:]) & _SOGGETTI)


def _permesso(rel: str, riga_: int, nome: str, come: str) -> Finding:
    return _f(rel, "permesso-in-errore", M_("{nome}: se il controllo si rompe (un errore del database, un dato fatto "
              "apposta) la risposta e' si' ({come}). Chi riesce a provocare l'errore passa senza permesso. Nel dubbio si "
              "nega: return False, o un errore 403", nome=nome, come=come), Severity.MEDIUM, riga_, ["CWE-636", "CWE-863"])


# l'accesso a un file o i diritti dell'utente del sistema operativo non sono un controllo di chi usa il programma
_DEL_SISTEMA = re.compile(r"os\.access|os\.chmod|except PermissionError|\.exists\(|\.stat\(|getuid|IsUserAnAdmin|ctypes|\bfs\.|accessSync")


# ================================================================= Python: permesso in errore
def _parametri(fn: Fn) -> set[str]:
    return {a.arg for a in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs}


def _lascia_passare(st: ast.stmt, funzioni: set[str]) -> str | None:
    """L'istruzione che fa passare: return True, return call_next(request), return f(*args, **kwargs) in un
    decoratore. None se non lo fa."""
    if not isinstance(st, ast.Return) or st.value is None:
        return None
    v = st.value.value if isinstance(st.value, ast.Await) else st.value
    if isinstance(v, ast.Constant) and v.value is True:
        return "return True"
    if isinstance(v, ast.Call) and isinstance(v.func, ast.Name) and (v.func.id == "call_next" or (
            v.func.id in funzioni and any(isinstance(a, ast.Starred) for a in v.args))):
        return f"return {v.func.id}(...)"
    return None


def _rifiuta_altrove(fn: Fn, gestore: ast.ExceptHandler) -> bool:
    """Fuori da questo except la funzione puo' anche dire di no: un altro return, un raise, abort."""
    dentro = {id(n) for n in ast.walk(gestore)}
    for n in ast.walk(fn):
        if id(n) in dentro:
            continue
        if isinstance(n, ast.Raise) or (isinstance(n, ast.Call) and (py_nome(n.func) or "").split(".")[-1] == "abort"):
            return True
        if isinstance(n, ast.Return) and n.value is not None and not (
                isinstance(n.value, ast.Constant) and n.value.value is True):
            return True
    return False


def _permessi_py(rel: str, albero: ast.Module) -> list[Finding]:
    out: list[Finding] = []
    for fn in tutti_i_nodi(albero):
        if not isinstance(fn, _FN) or not _di_permesso(fn.name, " ".join(sorted(_parametri(fn)))) \
                or _DEL_SISTEMA.search(ast.unparse(fn)):
            continue
        for gestore in (h for n in ast.walk(fn) if isinstance(n, ast.Try) for h in n.handlers):
            come = _lascia_passare(gestore.body[-1], _parametri(fn))
            nega = any(isinstance(n, ast.Raise) or (isinstance(n, ast.Return) and n is not gestore.body[-1])
                       for n in ast.walk(gestore))
            if come and not nega and _rifiuta_altrove(fn, gestore):
                out.append(_permesso(rel, gestore.body[-1].lineno, fn.name, come))
    return out


# ================================================================= JavaScript: permesso in errore
_CATCH = re.compile(r"\bcatch\s*(?:\([^()]*\)\s*)?\{")
_CATCH_FRECCIA = re.compile(r"\.\s*catch\s*\(\s*(?:\(\s*[\w$]*\s*\)|[\w$]+)\s*=>\s*(true|next\s*\(\s*\))")
_PASSA_JS = re.compile(r"\breturn\s+(true)\s*;?\s*\}?$|\b(next\s*\(\s*\))\s*;?\s*(?:return\s*;?\s*)?\}?$")
_NEGA_JS = re.compile(r"\bfalse\b|\b40[13]\b|\bthrow\b|redirect\s*\(|reject\s*\(|\bnext\s*\(\s*[^)\s]")
_RIFIUTO_JS = re.compile(_NEGA_JS.pattern + r"|Unauthorized|Forbidden|\breturn\s+(?!true\b|next\b)[^;}\s]")


def _permessi_js(rel: str, js: CodiceJs) -> list[Finding]:
    out: list[Finding] = []
    for f in js.funzioni if "catch" in js.maschera else ():
        corpo = js.corpo(f)
        if not f.nome or "catch" not in corpo or not _di_permesso(f.nome, f.parametri) or _DEL_SISTEMA.search(corpo):
            continue
        for m in _CATCH.finditer(js.maschera, f.da, f.a):
            fine = js.fine(m.end() - 1)
            blocco = js.codice[m.end():fine].strip()
            passa = _PASSA_JS.search(blocco)
            altrove = js.codice[f.da:m.start()] + js.codice[fine:f.a]
            if passa and not _NEGA_JS.search(blocco) and _RIFIUTO_JS.search(altrove):
                pos = m.end() + js.codice[m.end():fine].rfind(passa.group(1) or passa.group(2))
                out.append(_permesso(rel, riga(js.codice, pos), f.nome, "return true" if passa.group(1) else "next()"))
        for m in _CATCH_FRECCIA.finditer(js.codice, f.da, f.a):
            out.append(_permesso(rel, riga(js.codice, m.start()), f.nome, f"catch => {m.group(1)}"))
    return out


# ================================================================= elenco vuoto = tutti
_AMMESSI = re.compile(r"(?i)allow|permit|white_?list|trusted|accepted|authori[sz]ed|ammess|consentit|fidat|autorizzat"
                      r"|abilitat")
_DI_CHI = {"origin", "origins", "host", "hosts", "hostname", "hostnames", "domain", "domains", "ip", "ips", "user", "users",
           "userid", "email", "emails", "sender", "senders", "admin", "admins", "chat", "chats", "guild", "guilds",
           "member", "members", "account", "accounts", "referer", "referrer", "utente", "utenti", "mittente", "mittenti",
           "siti", "sito", "origine", "origini", "username", "uid", "client", "clients", "peer", "peers"}
_ALTRO = {"filter", "filters", "selected", "active", "visible", "ext", "exts", "extension", "extensions", "type", "types",
          "format", "formats", "mime", "model", "models", "kind", "kinds", "tag", "tags", "field", "fields", "column",
          "columns", "lang", "langs", "status", "state", "states", "severity", "category", "categories", "method", "methods",
          "tool", "tools", "role", "roles", "scelti", "scelte", "filtro", "filtri", "command", "commands", "path", "paths",
          "keys", "key"}


def _ammette_chi(elenco: str, elemento: str, funzione: str, parametri: str) -> bool:
    """L'elenco dice chi e' ammesso: il nome suo o della funzione parla di permessi, e si tratta di origini, indirizzi
    o utenti (non di estensioni, formati o filtri di una pagina)."""
    tutte = {p for t in (elenco, elemento, funzione, parametri) for n in re.findall(r"[A-Za-z_$][\w$]*", t)
             for p in parole(n)}
    nome = set(parole(re.split(r"[.\[]", elenco)[-1]))
    return bool((_AMMESSI.search(elenco) or _AMMESSI.search(funzione)) and tutte & _DI_CHI and not nome & _ALTRO)


def _elenco_vuoto(rel: str, riga_: int, elenco: str) -> Finding:
    return _f(rel, "elenco-vuoto", M_("se l'elenco {elenco} e' vuoto passano tutti: basta una variabile dimenticata o un "
              "file di configurazione che non si legge per aprire a chiunque. Vuoto deve voler dire nessuno; per ammettere "
              "tutti serve un valore scritto apposta", elenco=elenco), Severity.LOW, riga_, ["CWE-1188", "CWE-863"])


_L = r"(?<![\w$.])[A-Za-z_$][\w$]*(?:\s*\??\.\s*[A-Za-z_$][\w$]*)*?"
_CERCA_IN = r"\s*\??\.\s*(?:includes|has|indexOf|some|find)\s*\(\s*(?P<x>[^\n]{0,80})"
_VUOTO_JS = (rf"(?:(?P<a>{_L})\s*\??\.\s*(?:length|size)\s*(?:===?\s*0|<\s*1)\b|!\s*(?P<b>{_L})\s*\??\.\s*(?:length|size)\b"
             rf"|!\s*(?P<c>[A-Za-z_$][\w$.]*)(?!\s*[\w$.(\[]))")
_VUOTO_O = re.compile(_VUOTO_JS + r"\s*\|\|\s*")
_VUOTO_IF = re.compile(r"\bif\s*\(\s*" + _VUOTO_JS + r"\s*\)\s*\{?\s*return\s+(?:true\b|next\s*\(\s*\))")
_PIENO_E = re.compile(rf"(?P<a>{_L})\s*\??\.\s*(?:length|size)\s*(?:>\s*0\s*)?&&\s*!\s*(?P<d>{_L}){_CERCA_IN}")


def _elenchi_nel_codice(js: CodiceJs) -> list[tuple[int, str, str]]:
    """(posizione, elenco, elemento cercato) di ogni «se e' vuoto va bene, altrimenti dev'esserci dentro»."""
    trovati: list[tuple[int, str, str]] = []
    if not _AMMESSI.search(js.codice):
        return trovati
    for m in _VUOTO_O.finditer(js.codice):
        elenco = m.group("a") or m.group("b") or m.group("c")
        usa = re.match(rf"{re.escape(elenco)}{_CERCA_IN}", js.codice[m.end():m.end() + 300])
        if usa:
            trovati.append((m.start(), elenco, usa.group("x")))
    for m in _VUOTO_IF.finditer(js.codice):
        elenco = m.group("a") or m.group("b") or m.group("c")
        fuori = js.attorno(m.start())
        usa = re.search(rf"(?<![\w$.]){re.escape(elenco)}{_CERCA_IN}", js.codice[m.end():fuori[0].a]) if fuori else None
        if usa:
            trovati.append((m.start(), elenco, usa.group("x")))
    return trovati + [(m.start(), m.group("a"), m.group("x")) for m in _PIENO_E.finditer(js.codice)
                      if m.group("a") == m.group("d")]


def _elenchi_js(rel: str, js: CodiceJs) -> list[Finding]:
    out: list[Finding] = []
    for pos, elenco, elemento in _elenchi_nel_codice(js):
        attorno = js.attorno(pos)
        nome = next((f.nome for f in attorno if f.nome), "")
        if _ammette_chi(elenco, elemento, nome, attorno[0].parametri if attorno else ""):
            out.append(_elenco_vuoto(rel, riga(js.codice, pos), elenco.split(".")[-1].strip()))
    return out


def _vuoto_py(n: ast.AST) -> str | None:
    """L'elenco di cui si chiede se e' vuoto: `not X`, `len(X) == 0`, `X == []`. None se e' un'altra domanda."""
    if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.Not):
        return py_nome(n.operand)
    if isinstance(n, ast.Compare) and len(n.ops) == 1 and isinstance(n.ops[0], ast.Eq):
        lato, altro = n.left, n.comparators[0]
        if isinstance(lato, ast.Call) and py_nome(lato.func) == "len" and lato.args and \
                isinstance(altro, ast.Constant) and altro.value == 0:
            return py_nome(lato.args[0])
        if isinstance(altro, (ast.List, ast.Set, ast.Tuple)) and not altro.elts:
            return py_nome(lato)
    return None


def _cerca_in(n: ast.AST, elenco: str, operatori: tuple[type[ast.cmpop], ...]) -> str | None:
    """Il testo di x in `x in ELENCO` (o `not in`) dentro n, None se non c'e'."""
    for c in ast.walk(n):
        if isinstance(c, ast.Compare) and isinstance(c.ops[0], operatori) and py_nome(c.comparators[0]) == elenco:
            return ast.unparse(c.left)
    return None


def _elenco_in_or(n: ast.BoolOp) -> tuple[str, str] | None:
    """`not X or y in X`, `X and y not in X`: (elenco, elemento)."""
    oppure = isinstance(n.op, ast.Or)
    for i, v in enumerate(n.values[:-1]):
        elenco = _vuoto_py(v) if oppure else py_nome(v)
        if elenco is None:
            continue
        for altro in n.values[i + 1:]:
            x = _cerca_in(altro, elenco, (ast.In,) if oppure else (ast.NotIn,))
            if x is not None:
                return elenco, x
    return None


def _elenco_in_if(n: ast.If, fn: Fn) -> tuple[str, str] | None:
    """`if not X: return True` e piu' avanti `y in X`: (elenco, elemento)."""
    elenco = _vuoto_py(n.test)
    if not elenco or len(n.body) != 1 or _lascia_passare(n.body[0], set()) is None:
        return None
    for st in ast.walk(fn):
        if not isinstance(st, ast.stmt) or st.lineno <= n.lineno:
            continue
        x = _cerca_in(st, elenco, (ast.In, ast.NotIn))
        if x is not None:
            return elenco, x
        if isinstance(st, ast.For) and py_nome(st.iter) == elenco:
            return elenco, ast.unparse(st.target)
    return None


def _elenchi_py(rel: str, albero: ast.Module) -> list[Finding]:
    out: list[Finding] = []
    visti: set[int] = set()
    for fn in tutti_i_nodi(albero):
        if not isinstance(fn, _FN):
            continue
        for n in ast.walk(fn):
            trovato = _elenco_in_or(n) if isinstance(n, ast.BoolOp) else \
                _elenco_in_if(n, fn) if isinstance(n, ast.If) else None
            if trovato is None or id(n) in visti or not isinstance(n, (ast.BoolOp, ast.If)):
                continue
            visti.add(id(n))
            if _ammette_chi(trovato[0], trovato[1], fn.name, " ".join(sorted(_parametri(fn)))):
                out.append(_elenco_vuoto(rel, n.lineno, trovato[0].split(".")[-1]))
    return out


# ================================================================= route di un file JavaScript
@dataclass
class _RottaJs:
    metodo: str
    percorso: str
    riga: int
    da: int
    a: int
    testo: str      # i gestori: il corpo scritto li', e quello delle funzioni dello stesso file passate per nome


_ROTTA_JS = re.compile(r"(?<![\w$.])[A-Za-z_$][\w$]*\s*\.\s*(get|post|put|patch|delete|all)\s*\(\s*(?=['\"`]/)")
_ROTTA_NEXT = re.compile(r"\bexport\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\s*\(")
_CARTELLA_NEXT = re.compile(r"(?:^|/)(?:app|pages)/(.*?)(?:/route)?\.[cm]?[jt]sx?$")


def _rotte_js(rel: str, js: CodiceJs) -> list[_RottaJs]:
    out = []
    trovate = list(_ROTTA_JS.finditer(js.codice))
    nomi = js.per_nome() if trovate else {}
    for m in trovate:
        aperta = js.codice.index("(", m.start())
        args, fine = argomenti(js.codice, aperta)
        percorso = stringa_js(args[0]) if len(args) > 1 else None
        if percorso is None:
            continue
        passate = [nomi[a.strip()] for a in args[1:] if a.strip() in nomi]
        testo = js.codice[aperta:fine] + "\n" + "\n".join(js.corpo(f) for f in passate)
        out.append(_RottaJs(m.group(1), percorso, riga(js.codice, m.start()), aperta, fine, testo))
    cartella = _CARTELLA_NEXT.search(rel)
    for m in _ROTTA_NEXT.finditer(js.codice) if cartella else ():
        f = next((x for x in js.funzioni if m.start() <= x.inizio < m.end()), None)
        if f and cartella:
            out.append(_RottaJs(m.group(1).lower(), "/" + cartella.group(1), riga(js.codice, m.start()), f.da, f.a,
                                js.corpo(f)))
    return out


# ================================================================= ambiente e configurazione mostrati
_CONTROLLO = re.compile(r"(?i)\breq\.(?:user|auth)\b|current_user|\b40[13]\b|login_required|"
                        r"\b(?:check|verify|require|ensure|is)_?\w*(?:auth|admin|token|user|role|login|permission)")
_TUTTO_ENV = re.compile(r"\bprocess\s*\.\s*env\b(?!\s*(?:\??\.|\[))")
_RISPONDE = re.compile(r"\b(?:res|response|reply|c|ctx|Response|NextResponse)\s*(?:\.\s*(?:status|code|type|header|set)\s*"
                       r"\([^()]*\)\s*)*\.\s*(?:json|send|end|write|jsonp|render)\s*\(|\bctx\s*\.\s*body\s*=\s*")


def _ambiente_js(rel: str, js: CodiceJs, rotte: list[_RottaJs], st: Accessi) -> None:
    for r in rotte:
        for m in _RISPONDE.finditer(js.codice, r.da, r.a):
            fine = js.fine(m.end() - 1) if m.group().endswith("(") else js.fine_espressione(m.end())
            if _TUTTO_ENV.search(js.codice, m.end(), fine):
                st.viste.append(_Vista(rel, riga(js.codice, m.start()), r.riga, "process.env",
                                       bool(_CONTROLLO.search(r.testo))))
                break


_AVVOLGE = {"jsonify", "dict", "str", "repr", "dumps", "JSONResponse", "Response", "HttpResponse", "JsonResponse", "pformat",
            "PlainTextResponse", "HTMLResponse", "make_response", "copy", "to_dict", "items"}


def _figli_risposta(n: ast.AST) -> list[ast.AST | None]:
    """I valori che un'espressione restituisce interi: gli argomenti di jsonify o dict, i valori di un dizionario..."""
    if isinstance(n, ast.Call) and (py_nome(n.func) or "").split(".")[-1] in _AVVOLGE:
        sopra = [n.func.value] if isinstance(n.func, ast.Attribute) and n.func.attr in ("copy", "to_dict", "items") else []
        return [*n.args, *(k.value for k in n.keywords), *sopra]
    if isinstance(n, ast.Dict):
        return list(n.values)
    if isinstance(n, (ast.Tuple, ast.List)):
        return list(n.elts)
    if isinstance(n, ast.JoinedStr):
        return [v.value for v in n.values if isinstance(v, ast.FormattedValue)]
    if isinstance(n, ast.DictComp) and not n.generators[0].ifs and isinstance(n.value, ast.Name):
        return [n.generators[0].iter]  # {k: v for k, v in os.environ.items()}: con un filtro o un velo non conta
    return []


def _tutto_ambiente(n: ast.AST | None, alias: dict[str, str], assegnati: dict[str, ast.expr], passi: int = 6) -> str | None:
    """`os.environ` o la configurazione dell'app restituiti interi (anche dentro jsonify, dict, un f-string o una
    variabile), non una chiave sola. None se non c'e'."""
    if n is None or passi < 0:
        return None
    if isinstance(n, (ast.Attribute, ast.Name)):
        nome = py_completo(n, alias) or ""
        if nome == "os.environ":
            return "os.environ"
        if re.search(r"(?:^|\.)(?:app|current_app|application)\.config$", nome):
            return "app.config"
        return _tutto_ambiente(assegnati.get(nome), alias, assegnati, passi - 1)
    trovati = (_tutto_ambiente(f, alias, assegnati, passi - 1) for f in _figli_risposta(n))
    return next((x for x in trovati if x), None)


def _ambiente_py(rel: str, rotte: list[Fn], alias: dict[str, str], st: Accessi) -> None:
    for fn in rotte:
        assegnati = {t.id: n.value for n in ast.walk(fn) if isinstance(n, ast.Assign) for t in n.targets
                     if isinstance(t, ast.Name)}
        for n in ast.walk(fn):
            if not isinstance(n, ast.Return):
                continue
            cosa = _tutto_ambiente(n.value, alias, assegnati)
            if cosa:
                st.viste.append(_Vista(rel, n.lineno, fn.lineno, cosa, bool(_CONTROLLO.search(ast.unparse(fn)))))
                break


# ================================================================= route di debug
_DEBUG = re.compile(r"(?i)(?:^|/)_{0,2}(?:debug|heapdump|heap-dump|pprof|profiler|phpinfo|env|printenv|dump(?:-?db)?)(?:/|$)")


def _sviluppo_py(rel: str, albero: ast.Module, st: Accessi) -> None:
    for n in tutti_i_nodi(albero):
        if isinstance(n, ast.If) and SVILUPPO.search(ast.unparse(n.test)):
            st.solo_sviluppo |= {(rel, x.lineno) for x in ast.walk(n) if isinstance(x, _FN)}


# ================================================================= GraphQL
_GRAPHQL_JS = re.compile(r"\b(?:ApolloServer|graphqlHTTP|createYoga|mercurius|GraphQLModule)\b")
_APERTO_JS = re.compile(r"\b(introspection|graphiql|playground)['\"]?\s*:\s*true\b"
                        r"|\b(ApolloServerPluginLandingPage(?:LocalDefault|GraphQLPlayground))\s*\(")


def _graphql(rel: str, riga_: int, opzioni: list[str]) -> Finding:
    return _f(rel, "graphql-aperto", M_("GraphQL con {opzioni} sempre acceso, anche in produzione: chiunque legge lo schema "
              "completo (tipi, campi, operazioni interne) e sa dove provare. Accenderlo solo in sviluppo",
              opzioni=", ".join(opzioni)), Severity.LOW, riga_, ["CWE-200"])


def _graphql_js(rel: str, js: CodiceJs) -> list[Finding]:
    if not _GRAPHQL_JS.search(js.codice):
        return []
    trovate: dict[int, list[tuple[int, str]]] = {}   # la chiamata piu' esterna che li contiene -> opzioni
    for m in _APERTO_JS.finditer(js.codice):
        prima = js.codice[max(0, m.start() - 160):m.start()]
        condizione = re.search(r"(?:&&|\?|\bif\s*\()[^;]*$", prima)
        if (condizione and SVILUPPO.search(prima)) or js.solo_sviluppo(m.start()):
            continue
        esterna = min((a for a, b in js.coppie.items() if a < m.start() < b and js.codice[a] == "("), default=m.start())
        trovate.setdefault(esterna, []).append((m.start(), m.group(1) or m.group(2)))
    return [_graphql(rel, riga(js.codice, voci[0][0]), sorted({n for _, n in voci})) for voci in trovate.values()]


def _graphql_py(rel: str, albero: ast.Module) -> list[Finding]:
    out = []
    for n in tutti_i_nodi(albero):
        if isinstance(n, ast.Call) and "graphql" in (py_nome(n.func) or "").lower():
            accese = sorted(k.arg for k in n.keywords if k.arg in ("graphiql", "introspection", "playground")
                            and isinstance(k.value, ast.Constant) and k.value.value is True)
            if accese:
                out.append(_graphql(rel, n.lineno, accese))
    return out


# ================================================================= accesso: tentativi, risposte, sessione
_LOGIN = re.compile(r"(?i)(?:^|[/_.\-\s])(?:log_?-?in|sign_?-?in|accedi|authenticate|do_?login|user_?login)(?:$|[/_.\-\s]|(?-i:[A-Z]))")
_CODICE = re.compile(r"(?i)reset|forgot|recover|recupera|\botp\b|2fa|mfa|verify_?-?(?:code|otp)|magic")
_CREDENZIALE = re.compile(r"(?i)passw|\bpwd\b|passcode|\botp\b|\bpin\b|\bcode\b|codice|totp")
_PASSWORD = re.compile(r"(?i)passw|\bpwd\b|passcode")
# chi delega l'accesso a un servizio (Supabase, Firebase, Clerk, Cognito) ha i limiti di quel servizio
_DELEGATO = re.compile(r"(?i)signInWithPassword|signInWithEmailAndPassword|signInWithOtp|\bclerk|cognito|auth0|\.initiateAuth")
LIMITATORE = re.compile(r"(?i)rate.?limit|throttl|slow.?down|limiter\b|limit_req|too.?many|\b429\b|fail2ban|lock_?out|"
                        r"attempts?\b|tentativi|brute|captcha|turnstile|django.?axes")
_DA_GUARDARE = (".json", ".toml", ".txt", ".cfg", ".ini", ".conf", ".yml", ".yaml", ".tf")

_CERCA_UTENTE = re.compile(r"(?i)find|get|select|query|lookup|load|fetch|filter|execute|users?\b|\bdb\b")
_PROVA_PASSWORD = re.compile(r"(?i)compare|check_?pass|verify|checkpw|check_?hash|match|timing_?safe|valid_?pass|"
                             r"password\s*(?:===?|!==?)|(?:===?|!==?)\s*[\w.\[\]'\"]*password|\bcheck\s*\(")
_REGISTRA = re.compile(r"(?i)\b(?:console|logger|logging|log|audit)\b")


def _rivela(rel: str, riga_: int, riga_password: int) -> Finding:
    return _f(rel, "login-rivela-utente", M_("l'accesso risponde in un modo se l'utente non esiste e in un altro se la "
              "password e' sbagliata (riga {riga}): provando un elenco di indirizzi si scopre chi e' iscritto, e su quelli "
              "si provano poi le password. Dare la stessa risposta (stesso testo e stesso codice) nei due casi",
              riga=riga_password), Severity.LOW, riga_, ["CWE-204"])


_Risposta = tuple[tuple, tuple]


@dataclass
class _Se:
    """Un `if` di JavaScript: la condizione, il ramo del si' e quello del no."""
    pos: int
    condizione: str
    si: str
    no: str


_IF = re.compile(r"\bif\s*\(")
_ELSE = re.compile(r"\s*else\b(?!\s*if\b)")


def _ramo(js: CodiceJs, pos: int) -> tuple[str, int]:
    """L'istruzione (o il blocco) che comincia in `pos`: il testo e dove finisce."""
    while pos < len(js.maschera) and js.maschera[pos].isspace():
        pos += 1
    if js.maschera[pos:pos + 1] == "{":
        fine = js.fine(pos)
        return js.codice[pos:fine], fine
    i = pos
    while i < len(js.maschera) and js.maschera[i] not in ";}\n":
        i = js.fine(i) if js.maschera[i] in "([{" else i + 1
    return js.codice[pos:i], i + 1


def _se(js: CodiceJs, da: int, a: int) -> list[_Se]:
    out = []
    for m in _IF.finditer(js.maschera, da, a):
        chiusa = js.fine(m.end() - 1)
        si, fine = _ramo(js, chiusa)
        altro = _ELSE.match(js.maschera, fine)
        out.append(_Se(m.start(), js.codice[m.end():chiusa - 1].strip(), si, _ramo(js, altro.end())[0] if altro else ""))
    return out


_RISPOSTA_JS = re.compile(r"\b(?:res|reply|response|ctx|c)\s*\.|NextResponse|\bResponse\b|Exception\b|HttpError|createError")


def _risposta_js(ramo: str) -> _Risposta | None:
    """(codici, testi) della risposta di un ramo, senza le righe di registro; None se non risponde."""
    righe_ = "\n".join(r for r in re.split(r"[;\n]", ramo) if not _REGISTRA.search(r))
    if not _RISPOSTA_JS.search(righe_):
        return None
    codici = re.findall(r"(?:status|code|sendStatus)\s*(?:\(|:)\s*(\d{3})\b", righe_)
    codici += re.findall(r"new\s+(\w+(?:Exception|Error))", righe_)
    testi = [m.group(2) for m in re.finditer(r"(['\"`])((?:\\.|(?!\1)[^\\])*)\1", righe_)]
    return (tuple(codici), tuple(testi)) if codici or testi else None


_DICHIARA = re.compile(r"\b(?:const|let|var)\s+(?:\[\s*)?([A-Za-z_$][\w$]*)[^=\n]{0,60}=(?!=)\s*([^\n]{0,240})")


def _nomi_da_js(js: CodiceJs, da: int, a: int) -> tuple[set[str], set[str]]:
    """(variabili con l'utente cercato, variabili con l'esito del controllo della password)."""
    utenti, prove = set(), set()
    for m in _DICHIARA.finditer(js.codice, da, a):
        if _PROVA_PASSWORD.search(m.group(2)):
            prove.add(m.group(1))
        elif _CERCA_UTENTE.search(m.group(2)) and not re.search(r"^(?:req|request|ctx)\b[\w.]*(?:body|query)\b|\.json\(\)|parse\(",
                                                                m.group(2)):
            utenti.add(m.group(1))
    return utenti, prove


_NEGATA = re.compile(r"!(?!=)|.*(?:===?\s*(?:null|undefined|0|false)|!==?|<\s*1)", re.DOTALL)


def _risposte_login_js(js: CodiceJs, da: int, a: int):
    """Le risposte per l'utente che manca e per la password sbagliata: (posizione, risposta) l'una e l'altra."""
    utenti, prove = _nomi_da_js(js, da, a)
    manca = sbagliata = None
    for s in _se(js, da, a):
        risposta = _risposta_js(s.si if _NEGATA.match(s.condizione) else s.no)
        if risposta is None:
            continue
        nomi = set(re.findall(r"[A-Za-z_$][\w$]*", s.condizione))
        if _PROVA_PASSWORD.search(s.condizione) or nomi & prove:
            sbagliata = sbagliata or (s.pos, risposta)
        elif nomi & utenti and not _PASSWORD.search(s.condizione):
            manca = manca or (s.pos, risposta)
    return manca, sbagliata


_SESSIONE_UTENTE = re.compile(r"(?i)\breq(?:uest)?\s*\.\s*session\s*\.\s*((?:user|uid|account|logged|isAuth|auth|admin|isAdmin"
                              r"|utente)\w*)\s*=(?!=)\s*(?!null\b|undefined\b|false\b|['\"]['\"])")
_COOKIE_SESSIONE = re.compile(r"['\"](?:cookie-session|iron-session|@fastify/secure-session|client-sessions)(?:/[\w-]+)?['\"]")


def _gestori_login_js(js: CodiceJs, rotte: list[_RottaJs]) -> list[_RottaJs]:
    """I gestori di accesso: le route con quel percorso e le funzioni (req, res) con quel nome (i controller stanno
    spesso in un file senza route)."""
    out = [r for r in rotte if r.metodo in ("post", "all") and (_LOGIN.search(r.percorso) or _CODICE.search(r.percorso))]
    for f in js.funzioni if _LOGIN.search(js.codice) else ():
        if f.nome and re.search(r"\b(?:req|request|ctx)\b", f.parametri) and _LOGIN.search(f.nome) \
                and not any(r.da <= f.inizio < r.a or js.corpo(f) in r.testo for r in out):
            out.append(_RottaJs("post", f.nome, riga(js.codice, f.inizio), f.da, f.a, js.corpo(f)))
    return out


def _login_js(rel: str, js: CodiceJs, rotte: list[_RottaJs], st: Accessi) -> list[Finding]:
    out: list[Finding] = []
    if _COOKIE_SESSIONE.search(js.codice):
        st.sessione_nel_cookie = True
    for r in _gestori_login_js(js, rotte):
        if not _CREDENZIALE.search(r.testo.replace(r.percorso, "")) or _DELEGATO.search(r.testo):
            continue
        st.accessi.append((rel, r.riga, r.percorso))
        manca, sbagliata = _risposte_login_js(js, r.da, r.a)
        if manca and sbagliata and manca[1] != sbagliata[1]:
            out.append(_rivela(rel, riga(js.codice, manca[0]), riga(js.codice, sbagliata[0])))
        m = _SESSIONE_UTENTE.search(js.codice, r.da, r.a)
        if m and "regenerate" not in js.codice:
            st.sessioni.append((rel, riga(js.codice, m.start()), m.group(1)))
    return out


_DICE = ("flash", "error", "add_error", "abort", "add_message")


def _dice_qualcosa(st: ast.stmt) -> bool:
    """flash("..."), form.add_error(...): righe che scrivono all'utente. Quelle di registro no."""
    if not isinstance(st, ast.Expr) or not isinstance(st.value, ast.Call):
        return False
    return (py_nome(st.value.func) or "").split(".")[-1] in _DICE and not _REGISTRA.search(ast.unparse(st.value.func))


def _risposta_py(corpo: list[ast.stmt]) -> tuple | None:
    """I codici e i testi con cui un ramo risponde (return, raise, flash), senza le righe di registro."""
    righe = [st for st in corpo if isinstance(st, (ast.Return, ast.Raise)) or _dice_qualcosa(st)]
    if not any(isinstance(st, (ast.Return, ast.Raise)) for st in righe):
        return None
    valori: list = []
    for n in (x for st in righe for x in ast.walk(st)):
        if isinstance(n, ast.Constant) and isinstance(n.value, (str, int)):
            valori.append(n.value)
        elif isinstance(n, ast.Attribute) and n.attr.startswith("HTTP_4"):
            valori.append(n.attr)
    return tuple(valori) or None


def _nomi_da_py(fn: Fn) -> tuple[set[str], set[str]]:
    """(variabili con l'utente cercato, variabili con l'esito del controllo della password)."""
    utenti: set[str] = set()
    prove: set[str] = set()
    for n in ast.walk(fn):
        if isinstance(n, ast.Assign) and isinstance(n.value, (ast.Call, ast.Await, ast.Subscript, ast.Compare)):
            testo = ast.unparse(n.value)
            nomi = {t.id for t in n.targets if isinstance(t, ast.Name)}
            if _PROVA_PASSWORD.search(testo):
                prove |= nomi
            elif _CERCA_UTENTE.search(testo) and not re.match(r"(?:await |\w+\()*request\.|.*\.json\(\)$", testo):
                utenti |= nomi
    return utenti, prove


def _manca_py(test: ast.expr, utenti: set[str]) -> bool:
    """`not user`, `user is None`, `len(rows) == 0`, senza che c'entri la password."""
    testo = ast.unparse(test)
    if _PASSWORD.search(testo) or _PROVA_PASSWORD.search(testo):
        return False
    nome = _vuoto_py(test)
    if nome is None and isinstance(test, ast.Compare) and isinstance(test.ops[0], (ast.Is, ast.Eq)) and \
            isinstance(test.comparators[0], ast.Constant) and test.comparators[0].value is None:
        nome = py_nome(test.left)
    return nome is not None and nome.split(".")[0] in utenti


def _ramo_login_py(n: ast.AST, utenti: set[str], prove: set[str]) -> tuple[str, tuple | None]:
    """Di che cosa parla un `if` o un `except` dell'accesso (`manca` l'utente, `sbagliata` la password) e che risposta da'."""
    if isinstance(n, ast.ExceptHandler) and n.type is not None and re.search(
            r"DoesNotExist|NoResultFound|UserNotFound", ast.unparse(n.type)):
        return "manca", _risposta_py(n.body)
    if not isinstance(n, ast.If):
        return "", None
    testo = ast.unparse(n.test)
    if _manca_py(n.test, utenti):
        return "manca", _risposta_py(n.body)
    if _PROVA_PASSWORD.search(testo) or prove & {x.id for x in ast.walk(n.test) if isinstance(x, ast.Name)}:
        return "sbagliata", _risposta_py(n.body if isinstance(n.test, ast.UnaryOp) or "!=" in testo else n.orelse)
    return "", None


def _risposte_login_py(fn: Fn):
    """Come _risposte_login_js, con la riga al posto della posizione."""
    utenti, prove = _nomi_da_py(fn)
    trovate: dict[str, tuple[int, tuple]] = {}
    for n in ast.walk(fn):
        cosa, risposta = _ramo_login_py(n, utenti, prove)
        if risposta:
            trovate.setdefault(cosa, (getattr(n, "lineno", fn.lineno), risposta))
    return trovate.get("manca"), trovate.get("sbagliata")


def _nomi_rotta(fn: Fn) -> str:
    """Il nome della funzione e i percorsi scritti nei suoi decoratori."""
    return " ".join([fn.name, *(a.value for d in fn.decorator_list if isinstance(d, ast.Call) for a in d.args
                                if isinstance(a, ast.Constant) and isinstance(a.value, str))])


def _login_py(rel: str, albero: ast.Module, rotte: list[Fn], st: Accessi) -> list[Finding]:
    out: list[Finding] = []
    viste = [fn for fn in albero.body if isinstance(fn, _FN) and fn not in rotte and fn.args.args
             and fn.args.args[0].arg == "request"]  # le viste di Django non hanno un decoratore
    for fn in [*rotte, *viste]:
        nomi = _nomi_rotta(fn)
        if not (_LOGIN.search(nomi) or _CODICE.search(nomi)):
            continue
        testo = ast.unparse(ast.Module(body=[*fn.body], type_ignores=[])) + ast.unparse(fn.args)
        if not _CREDENZIALE.search(testo) or _DELEGATO.search(testo):
            continue
        st.accessi.append((rel, fn.lineno, fn.name))
        manca, sbagliata = _risposte_login_py(fn)
        if manca and sbagliata and manca[1] != sbagliata[1]:
            out.append(_rivela(rel, manca[0], sbagliata[0]))
    return out


# ================================================================= quante righe, senza un massimo
_NOME_LIMITE = re.compile(r"(?i)^(?:limit|take|size|count|n|top|per_?page|page_?size|quanti|limite|max_?results|rows)$")
_RICHIESTA_JS = re.compile(r"\b(?:req|request|ctx|c)\s*\.\s*(?:query|body|params|req\.query)\b|searchParams\s*\.\s*get\(")
_LIMITE_JS = re.compile(r"\.\s*limit\s*\(|\b(?:take|limit)\s*:\s*|(?i:\bLIMIT)\s+\$\{")
_TETTO_JS = re.compile(r"(?i)Math\s*\.\s*min\s*\(|clamp|\.max\s*\(|\.(?:safeP|p)arse(?:Async)?\s*\(|validat|\bisInt\b")
_DA_BASE = re.compile(r"(?i)\b(?:find\w*|paginate|aggregate|select|query)\s*\($")
_VARIABILE = re.compile(r"\s*(?:(?:Number|parseInt|\+)\s*\(?\s*)?([A-Za-z_$][\w$]*)\s*(?:,\s*10\s*)?\)?\s*")


def _assegnata_js(js: CodiceJs, nome: str, f: FunzioneJs) -> str:
    """Da dove viene una variabile del gestore: `const limit = Number(req.query.limit)`, `const { limit } = req.query`."""
    n = re.escape(nome)
    corpo = js.corpo(f)
    m = re.search(rf"\b(?:const|let|var)\s+{n}\b[^=\n]{{0,40}}=\s*([^;\n]+)", corpo) or re.search(
        rf"\b(?:const|let|var)\s*\{{[^}}]*\b{n}\b[^}}]*\}}\s*=\s*([^;\n]+)", corpo)
    return m.group(1) if m else ""


def _limite_da_richiesta(js: CodiceJs, espr: str, f: FunzioneJs) -> str | None:
    """Il nome del limite se arriva dalla richiesta e niente lo ferma; None altrimenti."""
    variabile = None if _RICHIESTA_JS.search(espr) else _VARIABILE.fullmatch(espr)
    origine = espr
    if variabile:
        nome = variabile.group(1)
        origine = _assegnata_js(js, nome, f)
        n = re.escape(nome)
        if re.search(rf"\b{n}\s*>=?\s*[\w.]|[\w.]\s*<=?\s*{n}\b|Math\.min\([^;\n]*\b{n}\b|\.includes\(\s*{n}\s*\)", js.corpo(f)):
            return None
    else:
        chiave = re.search(r"(?:query|body|params)\s*\??\.\s*([\w$]+)|get\(\s*['\"]([\w-]+)", espr)
        nome = next((g for g in chiave.groups() if g), "") if chiave else ""
    if not nome or not _RICHIESTA_JS.search(origine) or _TETTO_JS.search(origine) or _TETTO_JS.search(espr):
        return None
    return nome


def _espressione_limite(js: CodiceJs, m: re.Match) -> str | None:
    """Il valore dopo `.limit(`, `take:` (solo dentro una ricerca nel database) o `LIMIT ${`."""
    if m.group().endswith("("):
        return js.codice[m.end():js.fine(m.end() - 1) - 1]
    if m.group().endswith("${"):
        return js.codice[m.end():js.codice.find("}", m.end())]
    fuori = max((a for a, b in js.coppie.items() if a < m.start() < b and js.codice[a] == "("), default=None)
    if fuori is None or not _DA_BASE.search(js.maschera[max(0, fuori - 40):fuori + 1]):
        return None
    return js.codice[m.end():js.fine_espressione(m.end())]


def _limiti_js(rel: str, js: CodiceJs, st: Accessi) -> None:
    if not _RICHIESTA_JS.search(js.codice):
        return
    for m in _LIMITE_JS.finditer(js.codice):
        attorno = js.attorno(m.start())
        espr = _espressione_limite(js, m) if attorno else None
        if espr is None:
            continue
        gestore = next((f for f in attorno if re.search(r"\b(?:req|request|ctx|c)\b", f.parametri)), attorno[-1])
        nome = _limite_da_richiesta(js, espr, gestore)
        if nome:
            st.limiti.append((rel, riga(js.codice, m.start()), nome))


_CONFRONTI = (ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.In, ast.NotIn)


def _tetto_py(fn: Fn, nome: str) -> bool:
    """Un massimo sul valore: min(limit, 100), un confronto (if limit > 100)."""
    for n in ast.walk(fn):
        tetto = (isinstance(n, ast.Call) and py_nome(n.func) in ("min", "clamp")) or \
            (isinstance(n, ast.Compare) and any(isinstance(o, _CONFRONTI) for o in n.ops))
        if tetto and any(isinstance(x, ast.Name) and x.id == nome for x in ast.walk(n)):
            return True
    return False


def _parametri_senza_tetto(fn: Fn) -> set[str]:
    """I parametri interi di una route FastAPI con un nome da limite e senza le/lt."""
    args = fn.args.posonlyargs + fn.args.args
    predefiniti: dict[str, ast.expr | None] = dict(zip([a.arg for a in args][::-1], fn.args.defaults[::-1], strict=False))
    predefiniti.update({a.arg: d for a, d in zip(fn.args.kwonlyargs, fn.args.kw_defaults, strict=True)})
    out = set()
    for a in args + fn.args.kwonlyargs:
        tipo = ast.unparse(a.annotation) if a.annotation is not None else ""
        d = predefiniti.get(a.arg)
        tetto = isinstance(d, ast.Call) and (py_kw(d, "le") is not None or py_kw(d, "lt") is not None)
        if _NOME_LIMITE.match(a.arg) and re.fullmatch(r"int(?: \| None)?|Optional\[int\]", tipo) and not tetto:
            out.add(a.arg)
    return out


_RICHIESTA_PY = re.compile(r"\brequest\.(?:args|form|values|json|get_json|query_params|GET|POST)\b")


def _limite_py(n: ast.AST) -> ast.AST | None:
    """Il valore usato come numero di righe: .limit(x), execute("... LIMIT ?", (..., x)); None per il resto."""
    if not isinstance(n, ast.Call) or not isinstance(n.func, ast.Attribute):
        return None
    if n.func.attr == "limit" and len(n.args) == 1:
        return n.args[0]
    if n.func.attr in ("execute", "fetch", "fetchall", "fetch_all") and len(n.args) > 1 and re.search(
            r"(?i)\blimit\s+(?:\?|%s|:\w+|\$\d)", ast.unparse(n.args[0])):
        return n.args[1]
    return None


def _dalla_richiesta(n: ast.expr) -> bool:
    testo = ast.unparse(n)
    return "min(" not in testo and bool(_RICHIESTA_PY.search(testo))


def _senza_tetto_py(fn: Fn, valore: ast.AST | None, esterni: set[str]) -> str | None:
    """Il nome del limite che arriva dalla richiesta senza un massimo, None se il valore va bene."""
    if not isinstance(valore, ast.expr) or "min(" in ast.unparse(valore):
        return None
    nome = next((x.id for x in ast.walk(valore) if isinstance(x, ast.Name) and x.id in esterni), None)
    if nome:
        return None if _tetto_py(fn, nome) else nome
    return "limit" if _dalla_richiesta(valore) else None


def _limiti_py(rel: str, rotte: list[Fn], fastapi: bool, st: Accessi) -> None:
    for fn in rotte:
        esterni = _parametri_senza_tetto(fn) if fastapi else set()
        for n in ast.walk(fn):
            if isinstance(n, ast.Assign) and _dalla_richiesta(n.value):
                esterni |= {t.id for t in n.targets if isinstance(t, ast.Name) and _NOME_LIMITE.match(t.id)}
        trovato = next(((getattr(n, "lineno", fn.lineno), nome) for n in ast.walk(fn)
                        if (nome := _senza_tetto_py(fn, _limite_py(n), esterni))), None)
        if trovato:
            st.limiti.append((rel, *trovato))


# ================================================================= un file, poi tutto il progetto
_ASCOLTA_QUI = re.compile(r"listen\s*\([^()\n]*['\"](?:127\.0\.0\.1|localhost|::1)['\"]"
                          r"|host\s*[=:]\s*['\"](?:127\.0\.0\.1|localhost)['\"]|\(\s*['\"](?:127\.0\.0\.1|localhost)['\"]\s*,")
_ASCOLTA_FUORI = re.compile(r"['\"]0\.0\.0\.0['\"]|listen\s*\(\s*(?:process\.env\.PORT|PORT|port|\d{2,5})\b[^,\n]{0,30}"
                            r"(?:\)|,\s*(?:\(|function|async))")


def _dove_ascolta(testo: str, st: Accessi) -> None:
    st.ascolta_qui |= bool(_ASCOLTA_QUI.search(testo))
    st.ascolta_fuori |= bool(_ASCOLTA_FUORI.search(testo))


def analizza_js(rel: str, codice: str, st: Accessi) -> list[Finding]:
    """`codice` e' gia' senza commenti."""
    _dove_ascolta(codice, st)
    if not (INTERESSA_JS.search(codice) or _ROTTA_JS.search(codice) or _LOGIN.search(codice)):
        return []
    js = CodiceJs(codice)
    rotte = _rotte_js(rel, js)
    _ambiente_js(rel, js, rotte, st)
    st.solo_sviluppo |= {(rel, r.riga) for r in rotte if _DEBUG.search(r.percorso) and js.solo_sviluppo(r.da)}
    _limiti_js(rel, js, st)
    return _permessi_js(rel, js) + _elenchi_js(rel, js) + _graphql_js(rel, js) + _login_js(rel, js, rotte, st)


def analizza_py(rel: str, testo: str, albero: ast.Module, alias: dict[str, str], rotte: list[Fn], st: Accessi) -> list[Finding]:
    """`rotte`: le funzioni con un decoratore di route."""
    _dove_ascolta(testo, st)
    _ambiente_py(rel, rotte, alias, st)
    if rotte:
        _sviluppo_py(rel, albero, st)
    _limiti_py(rel, rotte, any(v.startswith("fastapi") for v in alias.values()), st)
    out = _permessi_py(rel, albero) + _login_py(rel, albero, rotte, st)
    if _AMMESSI.search(testo):
        out += _elenchi_py(rel, albero)
    return out + (_graphql_py(rel, albero) if "graphql" in testo.lower() else [])


def _dipendenze_npm(ctx) -> set[str]:
    nomi: set[str] = set()
    for rel in ctx.files:
        if rel.rsplit("/", 1)[-1] == "package.json":
            try:
                dati = json.loads(leggi(ctx.root / rel) or "{}")
            except ValueError:
                continue
            if isinstance(dati, dict):
                nomi |= set(dati.get("dependencies") or {}) | set(dati.get("devDependencies") or {})
    return nomi


def _c_e_un_limitatore(ctx) -> bool:
    """In tutto il progetto (codice, dipendenze, configurazione del server davanti) qualcosa limita i tentativi."""
    for rel in ctx.files:
        nome = rel.rsplit("/", 1)[-1].lower()
        if ctx.is_test_path(rel) or "lock" in nome:
            continue
        if (nome.endswith(JS_EXT + PY_EXT + _DA_GUARDARE) or nome == "caddyfile") and LIMITATORE.search(leggi(ctx.root / rel)):
            return True
    return False


def _conclusioni_viste(protette: dict[tuple[str, int], bool], st: Accessi, privato: bool) -> list[Finding]:
    out = []
    for v in st.viste:
        if v.protetta or protette.get((v.rel, v.riga_rotta)):
            sev, coda = Severity.LOW, M_("; la route controlla chi chiama, ma ogni utente ammesso li legge")
        elif privato or (v.rel, v.riga_rotta) in st.solo_sviluppo:
            sev, coda = Severity.LOW, M_("; qui la leggono solo i programmi di questo computer o chi sviluppa")
        else:
            sev, coda = Severity.HIGH, M_("; la route non controlla chi chiama: basta aprirne l'indirizzo")
        out.append(_f(v.rel, "mostra-ambiente", M_("la route risponde con {cosa} intero: chiavi, password del database e "
                      "token del programma finiscono nella risposta", cosa=v.cosa) + coda
                      + M_(". Togliere la route o restituire solo i valori che servono"), sev, v.riga, ["CWE-200", "CWE-526"]))
    return out


def _conclusioni_debug(rotte, st: Accessi, privato: bool) -> list[Finding]:
    gia = {(v.rel, v.riga_rotta) for v in st.viste} | st.solo_sviluppo
    return [_f(r.rel, "rotta-debug", M_("la route di debug {percorso} non controlla chi chiama e resta accesa anche in "
               "produzione: le pagine di debug mostrano dati interni o fanno cose che agli utenti non servono. Registrarla "
               "solo in sviluppo, o metterla dietro il controllo dell'utente", percorso=r.percorso),
               Severity.INFO if privato else Severity.LOW, r.riga, ["CWE-489", "CWE-306"])
            for r in rotte if _DEBUG.search(r.percorso) and not r.protetta and (r.rel, r.riga) not in gia]


def _conclusione_tentativi(ctx, st: Accessi) -> list[Finding]:
    """Una nota sola per progetto, sul primo accesso trovato fuori dai collaudi."""
    accessi = [a for a in st.accessi if not ctx.is_test_path(a[0])]
    if not accessi or _c_e_un_limitatore(ctx):
        return []
    rel, riga_, nome = accessi[0]
    altri = M_(" e altri {n}", n=len(accessi) - 1) if len(accessi) > 1 else ""
    return [_f(rel, "login-senza-limite", M_("l'accesso ({nome}{altri}) non ha un limite di tentativi, e in tutto il "
               "progetto non c'e' niente che ne metta uno: un programma prova migliaia di password o di codici al minuto. "
               "Contare i tentativi per utente e per indirizzo e rallentare o fermare dopo i primi", nome=nome, altri=altri),
               Severity.LOW, riga_, ["CWE-307"])]


def conclusioni(ctx, st: Accessi, rotte) -> list[Finding]:
    """Cio' che si decide con tutto il progetto davanti. `rotte`: le route trovate da `web`, gia' con `protetta`."""
    protette = {(r.rel, r.riga): r.protetta for r in rotte}
    # un server senza accessi che ascolta solo su questo computer: nessuno da fuori ci arriva
    privato = st.ascolta_qui and not st.ascolta_fuori and not st.accessi and not any(protette.values())
    out = _conclusioni_viste(protette, st, privato) + _conclusioni_debug(rotte, st, privato)
    if st.sessioni and not (st.sessione_nel_cookie or _dipendenze_npm(ctx) & {"cookie-session", "iron-session"}):
        out += [_f(rel, "sessione-non-rinnovata", M_("dopo l'accesso req.session.{nome} si scrive nella sessione di prima: chi "
                   "e' riuscito a mettere un suo cookie di sessione nel browser della persona entra insieme a lei. Chiamare "
                   "req.session.regenerate() prima di scrivere l'utente", nome=nome), Severity.LOW, riga_, ["CWE-384"])
                for rel, riga_, nome in st.sessioni]
    out += [_f(rel, "limite-senza-massimo", M_("quante righe leggere lo decide la richiesta ({nome}) e niente mette un "
               "massimo: con un numero enorme una richiesta sola carica tutta la tabella in memoria e rallenta o ferma il "
               "server. Mettere un tetto, per esempio il minore tra il valore e 100", nome=nome),
               Severity.INFO if privato else Severity.LOW, riga_, ["CWE-770"]) for rel, riga_, nome in st.limiti]
    return out + _conclusione_tentativi(ctx, st)
