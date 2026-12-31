"""Le operazioni pericolose di JavaScript: quali argomenti devono essere provati (le tabelle dei nomi sono di flow_js)."""

from __future__ import annotations

import ast
import re
from collections.abc import Callable, Iterator

from tcv.lingua import M_
from tcv.prove.dominio import Motivo
from tcv.prove.operazioni import INTERPRETI, Operazione
from tcv.prove.traduci_js import ANONIMA
from tcv.tools.flow_base import Module, _dotted
from tcv.tools.flow_js_operazioni import (
    CODE_CALLS,
    FS_METHODS,
    FS_TWO,
    HTTP_METHODS,
    NET_CALLS,
    SHELL_ALWAYS,
    SHELL_MAYBE,
    SHELLS,
    SQL_ALWAYS,
    SQL_GENERIC,
    SQL_NAMES,
    SQL_QUERY,
    TIMERS,
)

_ALTRI_FS = {"stat", "statSync", "lstat", "lstatSync", "access", "accessSync", "exists", "existsSync", "watch", "watchFile", "utimes",
             "utimesSync", "readlink", "readlinkSync", "openAsBlob"}
_CARTELLE = {"rm", "rmSync", "rmdir", "rmdirSync", "readdir", "readdirSync", "mkdir", "mkdirSync", "opendir", "opendirSync", "emptyDir",
             "emptyDirSync", "remove", "removeSync"}
_FS = re.compile(r"(?:^|\.)(?:fs|fsp|fse|promises|fsPromises)$")
_RISPOSTA = re.compile(r"^(?:res|response|reply|resp|ctx|context|c|h|r|_res|risposta)$")
_CLIENTE = re.compile(r"(?:^|\.)(?:axios|got|ky|http|https|client|api|request|superagent|needle|httpClient|cliente)$", re.IGNORECASE)
_APRONO = {"electron.shell.openExternal", "electron.shell.openPath", "open", "opn"}
SHELL = re.compile(rf"(?i)^(?:.*[\\/])?(?:{'|'.join(sorted(SHELLS))}|csh|ksh|fish)(?:\.exe)?$")
_TESTO_SEMPLICE = {"text", "txt", "text/plain", "json", "application/json"}


def _campo(d: ast.expr, *nomi: str) -> ast.expr | None:
    if not isinstance(d, ast.Dict):
        return None
    return next((v for k, v in zip(d.keys, d.values, strict=True) if isinstance(k, ast.Constant) and k.value in nomi), None)


def _primo(e: ast.Call, posto: int = 0) -> list[ast.expr]:
    """L'argomento che conta; se non si trova, la chiamata stessa (che nessuno prova)."""
    if len(e.args) > posto and not any(isinstance(a, ast.Starred) for a in e.args[:posto + 1]):
        return [e.args[posto]]
    return [e]


def _radice(e: ast.expr) -> str:
    """Il primo nome di `res.status(200).send`."""
    while isinstance(e, (ast.Attribute, ast.Call, ast.Subscript)):
        e = e.func if isinstance(e, ast.Call) else e.value
    return e.id if isinstance(e, ast.Name) else ""


def _shell(e: ast.AST, nome: str, metodo: str) -> Operazione | None:
    if not isinstance(e, ast.Call):
        return None
    if nome in _APRONO or metodo in ("openExternal", "openPath", "loadURL"):
        return Operazione(e, _primo(e), "external-sito" if metodo in ("openPath", "loadURL") else "external")
    if nome in SHELL_ALWAYS:
        return Operazione(e, _primo(e), "shell")
    return _processo(e) if nome in SHELL_MAYBE else None


def _processo(e: ast.Call) -> Operazione:
    """`spawn(comando, [argomenti], {opzioni})`: conta se passa da una shell, da bash -c o da un interprete."""
    comando, resto = _primo(e)[0], e.args[1:]
    if any(not _si_richiama(a) for a in resto[1:] if not isinstance(a, ast.Dict)) or any(isinstance(a, ast.Starred) for a in e.args):
        return Operazione(e, [e], "shell")
    senza = _senza_shell(next((a for a in resto if isinstance(a, ast.Dict)), None))
    fisso = str(comando.value) if isinstance(comando, ast.Constant) else None
    if senza and (fisso is None or not INTERPRETI.match(fisso) or SHELL.match(fisso)):
        return _programma(e, comando, fisso, resto)
    lista = next((a for a in resto if isinstance(a, ast.List)), None)
    if lista is None and resto and not isinstance(resto[0], ast.Dict):
        return Operazione(e, [e], "shell")
    return Operazione(e, [comando, *(lista.elts if lista is not None else [])], "code" if senza else "argomento")


def _programma(e: ast.Call, comando: ast.expr, fisso: str | None, resto: list[ast.expr]) -> Operazione:
    """Un programma avviato senza shell: gli argomenti in una lista non diventano comandi."""
    if SHELL.match(fisso or ""):   # bash -c "..."
        argomenti = resto[0].elts if resto and isinstance(resto[0], ast.List) else []
        return Operazione(e, list(argomenti) or [e], "argomento")
    if fisso is None or fisso.lower().endswith((".bat", ".cmd")):   # Windows li passa comunque a cmd.exe
        return Operazione(e, [comando], "shell")
    return Operazione(e, [], "shell", Motivo(M_("gli argomenti passano in una lista, senza shell"), "", 0),
                      [a for a in resto[:1] if isinstance(a, (ast.List, ast.Name))])


def _senza_shell(opzioni: ast.Dict | None) -> bool:
    """Nessuna opzione, o `shell` spenta; con `...altro` dentro non si sa."""
    if opzioni is None:
        return True
    if any(not isinstance(k, ast.Constant) or k.value is None for k in opzioni.keys):
        return False
    shell = _campo(opzioni, "shell")
    return shell is None or (isinstance(shell, ast.Constant) and not shell.value)


def _si_richiama(a: ast.expr) -> bool:
    """La funzione da chiamare alla fine. Un altro nome al suo posto possono essere opzioni, con dentro `shell: true`."""
    return isinstance(a, ast.Name) and bool(re.match(rf"{ANONIMA}|(?:(?i:cb|callback|done|next|resolve|reject|fine)|on[A-Z]\w*)$", a.id))


def _sql(e: ast.AST, nome: str, metodo: str) -> Operazione | None:
    if not isinstance(e, ast.Call) or not e.args:
        return None
    base = _dotted(e.func.value) if isinstance(e.func, ast.Attribute) else None
    if metodo in SQL_ALWAYS or metodo in SQL_QUERY or (metodo in SQL_GENERIC and SQL_NAMES.search(base or "")):
        primo = _primo(e)[0]
        return Operazione(e, [_campo(primo, "text", "sql", "query") or primo], "sql")
    return None


def _path(e: ast.AST, nome: str, metodo: str) -> Operazione | None:
    if not isinstance(e, ast.Call):
        return None
    base = _dotted(e.func.value) if isinstance(e.func, ast.Attribute) else None
    if nome.startswith("fs.") or _FS.search(base or ""):
        ultimo = nome.rsplit(".", 1)[-1] if nome.startswith("fs.") else metodo
        if ultimo in _CARTELLE:
            return Operazione(e, _primo(e), "cartella")
        if ultimo in FS_TWO:
            return Operazione(e, [*_primo(e), *_primo(e, 1)], "path")
        return Operazione(e, _primo(e), "path") if ultimo in FS_METHODS | _ALTRI_FS else None
    if metodo in ("sendFile", "sendfile", "download") and _RISPOSTA.match(_radice(e)):
        opzioni = next((a for a in e.args[1:] if isinstance(a, ast.Dict)), None)
        radice = _campo(opzioni, "root") if opzioni is not None else None
        if radice is not None:
            return Operazione(e, [radice], "path", Motivo(M_("{funzione} con root non esce dalla cartella indicata", funzione=metodo), "", 0), e.args[:1])
        variabile = next((a for a in e.args[1:2] if isinstance(a, ast.Name)), None) if opzioni is None else None
        detta = (variabile, "root", Motivo(M_("{funzione} con root non esce dalla cartella indicata", funzione=metodo), "", 0)) if variabile is not None else None
        return Operazione(e, _primo(e), "path", coperti=e.args[1:2] if detta else (), opzione=detta)
    return None


def _url(e: ast.AST, nome: str, metodo: str) -> Operazione | None:
    if not isinstance(e, ast.Call) or not e.args:
        return None
    base = _dotted(e.func.value) if isinstance(e.func, ast.Attribute) else None
    if nome not in NET_CALLS and nome not in ("WebSocket", "ws", "EventSource") and not (metodo in HTTP_METHODS and _CLIENTE.search(base or "")):
        return None
    primo = _primo(e)[0]
    if isinstance(primo, ast.Dict):
        intero, sito, davanti = _campo(primo, "url", "uri", "href"), _campo(primo, "hostname", "host"), _campo(primo, "baseURL", "prefixUrl")
        if sito is not None and intero is None and isinstance(sito, ast.Constant):
            return Operazione(e, [], "url", Motivo(M_("il sito da contattare e' scritto nel codice"), "", 0))
        return Operazione(e, [intero if intero is not None and davanti is None and sito is None else e], "url")
    return Operazione(e, [primo], "url")


# ------------------------------------------------------------------ una connessione che controlla dove arriva davvero
_RETI_INTERNE = {"0.0.0.0", "127.0.0.0", "10.0.0.0", "172.16.0.0", "192.168.0.0", "169.254.0.0"}
_RETI_INTERNE_6 = {"::", "::1", "fc00::", "fe80::"}
_SENZA_RINVII = {"http.request", "https.request", "http.get", "https.get"}   # gli altri client seguono i rinvii da soli
_Funzione = (ast.FunctionDef, ast.AsyncFunctionDef)


def si_collega_controllando(e: ast.Call, nome: str, mod: Module, pieno: Callable[[ast.expr], str]) -> Motivo | None:
    """`https.request(url, { lookup: risolvi })`: la funzione cerca l'indirizzo, rifiuta le reti interne con una
    BlockList e da' a Node lo stesso indirizzo che ha controllato. I siti gia' scritti come numero saltano quella
    funzione: li deve rifiutare, con net.isIP, chi prepara la richiesta."""
    if nome not in _SENZA_RINVII:
        return None
    attorno = _attorno(mod.tree, e)
    funzioni = [f for a in e.args[1:] if (o := _un_dizionario(a, attorno)) is not None
                and isinstance(chi := _campo(o, "lookup"), ast.Name) and not _parametro(chi.id, attorno)
                and (f := _una_funzione(chi.id, mod)) is not None]
    if len(funzioni) != 1 or not _rifiuta_le_reti_interne(funzioni[0], mod, pieno) \
            or not _numeri_guardati(attorno, funzioni[0], mod, pieno):
        return None
    return Motivo(M_("la funzione data a lookup rifiuta gli indirizzi interni mentre si collega"), "", 0)


def _attorno(albero: ast.Module, e: ast.AST) -> list[ast.AST]:
    """Il file e le funzioni che contengono la chiamata, dalla piu' vicina."""
    trovate: list[ast.AST] = [albero]
    while (dentro := next((n for n in _qui(trovate[0]) if isinstance(n, _Funzione) and any(x is e for x in ast.walk(n))), None)) is not None:
        trovate.insert(0, dentro)
    return trovate


def _qui(posto: ast.AST) -> Iterator[ast.AST]:
    """I nodi di una funzione (o del file), senza entrare in quelle scritte dentro."""
    da_fare = list(ast.iter_child_nodes(posto))
    while da_fare:
        n = da_fare.pop()
        yield n
        if not isinstance(n, _Funzione):
            da_fare += ast.iter_child_nodes(n)


def _parametro(nome: str, attorno: list[ast.AST]) -> bool:
    return any(isinstance(f, _Funzione) and nome in {x.arg for x in ast.walk(f.args) if isinstance(x, ast.arg)} for f in attorno)


def _un_dizionario(e: ast.expr, attorno: list[ast.AST]) -> ast.Dict | None:
    """Le opzioni scritte li', o in una variabile che la chiamata vede, assegnata una volta sola e mai cambiata."""
    if isinstance(e, ast.Name):
        if _parametro(e.id, attorno):
            return None
        dati = [n.value for n in ast.walk(attorno[-1]) if isinstance(n, ast.Assign)
                and any(isinstance(x, ast.Name) and x.id == e.id for t in n.targets for x in ast.walk(t))]   # anche `opzioni.lookup = ...`
        if len(dati) != 1 or not any(getattr(n, "value", None) is dati[0] for posto in attorno for n in _qui(posto)):
            return None
        e = dati[0]
    return e if isinstance(e, ast.Dict) and None not in e.keys else None   # `{ lookup, ...altro }`: altro puo' cambiarla


def _una_funzione(nome: str, mod: Module) -> ast.FunctionDef | None:
    tutte = [n for n in ast.walk(mod.tree) if isinstance(n, _Funzione) and n.name == nome]
    return tutte[0] if len(tutte) == 1 and isinstance(tutte[0], ast.FunctionDef) else None


def _numeri_guardati(attorno: list[ast.AST], risolve: ast.AST, mod: Module, pieno: Callable[[ast.expr], str]) -> bool:
    """net.isIP sta nella funzione che fa la richiesta, o in ognuna di quelle che la chiamano (o in cio' che chiamano)."""
    if len(attorno) < 2:
        return False
    esterne = [n for n in mod.tree.body if isinstance(n, _Funzione)]
    chi: ast.AST = attorno[-2]
    chiamate = {id(f): {_dotted(n.func) for n in ast.walk(f) if isinstance(n, ast.Call)} for f in esterne}

    def guarda(f: ast.AST) -> bool:
        insieme = [f, *(x for x in esterne if x.name in chiamate.get(id(f), ()) and x is not chi)]
        return any(isinstance(n, ast.Call) and pieno(n.func).endswith("isIP") for x in insieme if x is not risolve for n in ast.walk(x))
    if guarda(chi):
        return True
    chiamano = [f for f in esterne if f is not chi and getattr(chi, "name", None) in chiamate[id(f)]]
    return bool(chiamano) and all(guarda(f) for f in chiamano)


def _rifiuta_le_reti_interne(fn: ast.FunctionDef, mod: Module, pieno: Callable[[ast.expr], str]) -> bool:
    """`lookup(host, { family: 4 }, (errore, trovati) => { if (trovati.some((i) => elenco.check(i.address))) return fine(errore) })`"""
    cerca = [n for n in ast.walk(fn) if isinstance(n, ast.Call) and pieno(n.func) == "dns.lookup"]
    if len(cerca) != 1 or len(cerca[0].args) != 3 or not isinstance(cerca[0].args[2], ast.Name):
        return False
    risposta = _una_funzione(cerca[0].args[2].id, mod)
    if risposta is None or len(risposta.args.args) < 2:
        return False
    opzioni = cerca[0].args[1]
    if isinstance(opzioni, ast.Dict) and None in opzioni.keys:   # `{ family: 4, ...scelte }`: scelte puo' cambiarla
        return False
    famiglia = _campo(opzioni, "family") if isinstance(opzioni, ast.Dict) else opzioni
    solo_4 = isinstance(famiglia, ast.Constant) and famiglia.value == 4
    scritte = {n.value for n in ast.walk(mod.tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    if not (_RETI_INTERNE if solo_4 else _RETI_INTERNE | _RETI_INTERNE_6) <= scritte:
        return False
    elenchi = {t.id for n in ast.walk(mod.tree) if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call)
               and pieno(n.value.func).endswith("BlockList") for t in n.targets if isinstance(t, ast.Name)}
    trovati = risposta.args.args[1].arg
    for passo in risposta.body:
        if isinstance(passo, ast.If) and isinstance(passo.body[-1], (ast.Return, ast.Raise)) and any(
                _nell_elenco(t, trovati, elenchi, mod, solo_4) for t in _alternative(passo.test)):
            return not any(_usa(x, trovati) for x in passo.body)   # il ramo deve rifiutare, non consegnare l'indirizzo
        if not isinstance(passo, (ast.If, ast.FunctionDef)) or (isinstance(passo, ast.If) and _usa(passo, trovati)):
            return False   # l'indirizzo esce prima del controllo
    return False


def _alternative(test: ast.expr) -> list[ast.expr]:
    """I pezzi di `a || b || c`: basta che uno sia vero perche' il ramo si prenda."""
    return [x for v in test.values for x in _alternative(v)] if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or) else [test]


def _usa(passo: ast.stmt, nome: str) -> bool:
    return any(isinstance(n, ast.Name) and n.id == nome for n in ast.walk(passo))


def _nell_elenco(e: ast.expr, trovati: str, elenchi: set[str], mod: Module, solo_4: bool) -> bool:
    """`elenco.check(indirizzo)`, o `indirizzi.some((i) => elenco.check(i.address))`."""
    if not isinstance(e, ast.Call) or not isinstance(e.func, ast.Attribute) or not isinstance(e.func.value, ast.Name) or not e.args:
        return False
    di, primo = e.func.value.id, e.args[0]
    if e.func.attr == "check":
        return di in elenchi and _dotted(primo) == trovati and _della_famiglia(e, solo_4)
    if e.func.attr != "some" or di != trovati or not isinstance(primo, ast.Name):
        return False
    prova = _una_funzione(primo.id, mod)
    if prova is None or len(prova.args.args) != 1:
        return False
    fine = prova.body[-1]
    return isinstance(fine, ast.Return) and isinstance(fine.value, ast.Call) and isinstance(fine.value.func, ast.Attribute) \
        and fine.value.func.attr == "check" and _dotted(fine.value.func.value) in elenchi and bool(fine.value.args) \
        and (_dotted(fine.value.args[0]) or "").rpartition(".")[2].partition("·")[0] == "address" and _della_famiglia(fine.value, solo_4)


def _della_famiglia(controllo: ast.Call, solo_4: bool) -> bool:
    """`check(indirizzo, "ipv6")` su un indirizzo IPv4 dice sempre di no."""
    famiglia = controllo.args[1] if len(controllo.args) > 1 else ast.Constant("ipv4")
    return isinstance(famiglia, ast.Constant) == solo_4 and (not solo_4 or getattr(famiglia, "value", None) == "ipv4")


def _redirect(e: ast.AST, nome: str, metodo: str) -> Operazione | None:
    if not isinstance(e, ast.Call) or not e.args:
        return None
    if metodo in ("redirect", "location") and _RISPOSTA.match(_radice(e)):
        numero = [a for a in e.args if isinstance(a, ast.Constant) and isinstance(a.value, int)]
        dove = [a for a in e.args if a not in numero]
        return Operazione(e, dove if len(dove) == 1 else [e], "redirect")
    if metodo in ("redirect", "permanentRedirect") and nome.startswith(("next/server.", "next.server.", "Response.")):
        return Operazione(e, _primo(e), "redirect")
    if nome in ("next.navigation.redirect", "@vai", "location.assign", "location.replace") or (metodo in ("assign", "replace") and _radice(e) == "location"):
        return Operazione(e, _primo(e), "redirect")
    if metodo in ("setHeader", "header", "set") and len(e.args) == 2 and isinstance(e.args[0], ast.Constant) and str(e.args[0].value).lower() == "location":
        return Operazione(e, [e.args[1]], "redirect")
    if metodo == "writeHead" and isinstance(e.args[-1], ast.Dict) and (dove := _campo(e.args[-1], "Location", "location")) is not None:
        return Operazione(e, [dove], "redirect")
    return None


def _html(e: ast.AST, nome: str, metodo: str) -> Operazione | None:
    if isinstance(e, ast.Assign):   # Koa: ctx.body = ...
        dove = e.targets[0]
        koa = isinstance(dove, ast.Attribute) and dove.attr == "body" and _radice(dove) in ("ctx", "context")
        return Operazione(e, [e.value], "html") if koa else None
    if not isinstance(e, ast.Call) or not e.args:
        return None
    if metodo in ("send", "end", "write", "html") and _RISPOSTA.match(_radice(e)):
        if _testo_semplice(e.func):
            return Operazione(e, [], "html", Motivo(M_("la risposta e' testo semplice, non una pagina"), "", 0))
        return Operazione(e, _primo(e), "html")
    if nome == "@html" or nome in ("document.write", "document.writeln") or metodo in ("html", "append", "prepend", "createContextualFragment", "writeln"):
        return Operazione(e, _primo(e), "html")
    if metodo == "insertAdjacentHTML":
        return Operazione(e, _primo(e, 1), "html")
    return None


def _testo_semplice(e: ast.expr) -> bool:
    """`res.type("text").send(x)`: il browser non la legge come pagina."""
    while isinstance(e, (ast.Attribute, ast.Call)):
        if isinstance(e, ast.Call) and isinstance(e.func, ast.Attribute) and e.func.attr in ("type", "contentType") and len(e.args) == 1 \
                and isinstance(e.args[0], ast.Constant) and e.args[0].value in _TESTO_SEMPLICE:
            return True
        e = e.func if isinstance(e, ast.Call) else e.value
    return False


def _code(e: ast.AST, nome: str, metodo: str) -> Operazione | None:
    if not isinstance(e, ast.Call) or not e.args:
        return None
    if nome in CODE_CALLS:
        return Operazione(e, list(e.args) if nome == "Function" else _primo(e), "calcolo")
    if nome in ("require", "@importa", "require.resolve") or nome in TIMERS:
        return Operazione(e, _primo(e), "code")
    return None


def _regex(e: ast.AST, nome: str, metodo: str) -> Operazione | None:
    return Operazione(e, _primo(e), "regex") if isinstance(e, ast.Call) and nome == "RegExp" and e.args else None


TIPI = {"regex": _regex, "shell": _shell, "external": _shell, "sql": _sql, "path": _path, "url": _url, "redirect": _redirect, "html": _html, "code": _code}
