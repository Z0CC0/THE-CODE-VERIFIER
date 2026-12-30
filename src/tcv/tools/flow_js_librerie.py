"""Cosa fanno le librerie, per `flow-js`: cio' che danno alle funzioni passate come argomento e cio' che resta dei dati nel risultato."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import Any

from tcv.lingua import M_
from tcv.tools.flow_base import ONE_CHAR, _ancore
from tcv.tools.flow_deboli import (
    FORZATO,
    LETTO,
    RISOLTO,
    SENZA_PUNTI,
    SOLO_TESTO,
    UNITO,
    debole,
    decodificato,
    protezione,
    risolto,
    unite,
)
from tcv.tools.flow_js_base import (
    ELEM,
    GLOBAL_OBJECTS,
    HTML_HELPER,
    IPCEVENT,
    MAX_PARAMS,
    MSGEVENT,
    QUERY_SQL,
    REQUEST,
    RESPONSE,
    SOCKET,
    Env,
    Module,
    Node,
    Value,
    _dotted,
    _is_false,
    _left_by_replace,
    _root,
    _short,
    _text,
    join,
    safe_with,
)
from tcv.tools.flow_js_controlli import CERCANO_IP, RISOLVONO
from tcv.tools.flow_js_operazioni import (
    ARRAY_CALLBACKS,
    CLEAN_CALLS,
    CLEAN_METHODS,
    DATA_EVENTS,
    DECODIFICANO,
    DISCORD_API,
    DISCORD_PLUGIN,
    EVENT_METHODS,
    EXPOSE_METHODS,
    FS_LEGGONO,
    IPC_METHODS,
    MODELLI,
    MOTORI,
    NAVIGATION_EVENTS,
    NET_CALLS,
    NET_FACTORIES,
    PARTIAL_CALLS,
    PARTIAL_METHODS,
    REQ_METHODS,
    ROUTE_METHODS,
    SERVER_CALLS,
    SOLO_TESTI,
    WS_CLIENTS,
)
from tcv.tools.flow_testi import NIENTE, sostituito

# Metodi dei testi: su un oggetto si fermano con un errore, quindi il risultato e' un testo.
DEI_TESTI = {"trim", "trimStart", "trimEnd", "toLowerCase", "toUpperCase", "substring", "substr", "padStart", "padEnd", "split",
             "normalize", "replace", "replaceAll", "toString", "repeat", "charAt"}
# Cio' che in un modello scritto nel codice mette il dato nella pagina senza escape.
SENZA_ESCAPE = re.compile(r"<%-|\{\{\{|\{\{&|\|\s*safe\b|!\{|!=|autoescape\s+false")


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


class LibrerieJS:
    """La parte del Walker che conosce le librerie. Il resto (`an`, `mod`, `testo_di`...) lo mettono il Walker e i controlli."""

    an: Any
    mod: Module
    params: set[str]
    call_function: Callable[..., Value]
    componi: Callable[..., Value]
    inizio_di: Callable[..., str]
    modello_di: Callable[..., Any]
    testo_di: Callable[..., str | None]
    valore_di: Callable[..., tuple[Node, Module]]
    _src: Callable[..., Value]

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
        if method in DEI_TESTI:
            out = out.cleaned({"nosql"})
        return Value(out.prove(lambda c: c - {FORZATO}).labels, sql=out.sql, html=out.html)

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
            prove = frozenset({"nosql"}) if r.method in SOLO_TESTI else frozenset({FORZATO}) if r.method == "json" else NIENTE
            return self._src("web", M_("richiesta web ({codice})", codice=f"{_dotted(r.e[2]) or r.method}()"), r.line, prove)
        return None

    def _ris_regexp(self, r: _Risultato) -> Value | None:
        if r.short != "RegExp":
            return None
        nodi = r.e[3]
        pattern = self.testo_di(nodi[0]) if nodi else None
        flags = (self.testo_di(nodi[1]) or "") if len(nodi) > 1 else ""
        return Value(name=f"@regex:{pattern}/{flags}") if pattern is not None else Value()

    # risultati senza il testo degli argomenti, o ripuliti per alcune operazioni
    def _ris_puliti(self, r: _Risultato) -> Value | None:
        if r.short in CLEAN_CALLS or r.short.startswith("Math.") or r.method in CLEAN_METHODS:
            return Value()
        qui, nome = self.mod.path, (r.method or r.short).split(".")[-1]
        vale = PARTIAL_CALLS.get(r.short) or PARTIAL_METHODS.get(r.method or "")
        if vale is None and HTML_HELPER.match(nome):
            vale = {"html", SOLO_TESTO}
        if vale is not None:
            prove = protezione(nome + "()", vale, qui, r.line)
            return r.uniti().prove(lambda c: unite(c, prove))
        if r.short == "String" or r.short == "util.inspect":
            return r.uniti().cleaned({"nosql"})
        if r.short in DECODIFICANO or (r.short == "Buffer.from" and len(r.e[3]) > 1 and _text(r.e[3][1]) in ("base64", "base64url", "hex")):
            return r.uniti().prove(lambda c: decodificato(c, qui, r.line))
        return None

    def _ris_file(self, r: _Risultato) -> Value | None:
        """fs.readFileSync(x): il contenuto del file, non x."""
        return r.args[0].plain().cleaned({LETTO}) if r.args and FS_LEGGONO.fullmatch(r.full) else None

    def _ris_percorsi(self, r: _Risultato) -> Value | None:
        """path.resolve(BASE, x), path.join, path.normalize, fs.realpath: un percorso senza ".."."""
        if r.full not in RISOLVONO:
            return None
        nodi, unisce = r.e[3], r.full.endswith((".join", ".normalize"))
        testa = self.inizio_di(nodi[0]) if nodi else ""
        pezzi = []
        for i, a in enumerate(r.args):
            v = a.plain()
            if i and unisce:   # join(BASE, x): anche se x comincia con / resta dentro, basta che non ci sia ".."
                v = v.cleaned({UNITO})
            pezzi.append(v)
        out = join(pezzi).prove(lambda c: risolto(c))
        if testa in ("/", "\\"):      # path.join("/", x): i ".." in piu' si fermano alla radice, il risultato non ne ha
            out = out.cleaned({SENZA_PUNTI})
        return out

    def _ris_modelli(self, r: _Risultato) -> Value | None:
        """Il motore dei modelli e la pagina che ne esce: con l'escape automatico i dati ci entrano come testo."""
        nodi = r.e[3]
        if r.full in MOTORI:
            grezzo = any(_is_false(_opzione(self.valore_di(n)[0], "autoescape")) for n in nodi)
            return Value(name=MOTORI[r.full] + ("!grezzo" if grezzo else ""))
        if r.full.startswith("@modello"):
            return r.uniti() if r.full == "@modello-grezzo" else r.uniti().cleaned({"html"})
        full = r.full.replace("!grezzo", "")
        if full not in MODELLI:
            return None
        testo = self.testo_di(nodi[0]) if nodi else None
        grezzo = full != r.full or bool(testo and SENZA_ESCAPE.search(testo)) or bool(len(nodi) > 1 and "noEscape" in json.dumps(nodi[1:]))
        if full.endswith((".compile", ".template", ".Template")):
            return Value(name="@modello-grezzo" if grezzo or full.startswith(("lodash", "underscore")) else "@modello")
        out = r.uniti()
        return out if grezzo else out.cleaned({"html"})

    def _ris_passaggi(self, r: _Risultato) -> Value | None:
        """promisify(exec) e' ancora exec; createQueryBuilder() costruisce una query; dns.lookup non porta il testo."""
        if r.short in ("util.promisify", "util.callbackify", "promisify", "pify") and r.args:
            return r.args[0]
        if r.method == "createQueryBuilder" or (r.owner is not None and r.owner.name == QUERY_SQL):
            return Value(name=QUERY_SQL)
        if r.method == "get" and r.owner is not None and not r.owner.labels and not r.cb:   # MAPPA.get(chiave): il valore, non la chiave
            return Value()
        return Value() if r.full in CERCANO_IP else None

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
            out = join([owner, *(a.plain() for a in r.args if method == "concat")])
            if method == "slice" and out.name == "process.argv":   # slice(2): i primi due non sono piu' node e il programma
                return replace(out, name=None)
            return out
        if method == "forEach":
            return Value()
        if method in ("reduce", "reduceRight"):
            return join([cb, r.args[1] if len(r.args) > 1 else None])
        return None

    def _ris_copie(self, r: _Risultato) -> Value | None:
        if r.full in ("Promise.all", "Promise.allSettled", "Promise.race", "Promise.any", "Promise.resolve"):
            return r.args[0] if r.args else Value()
        if r.full == "JSON.parse":
            return r.uniti().prove(lambda c: (c | {FORZATO}) - {"nosql"})
        if r.full in ("Object.keys", "Object.values", "Object.entries", "Object.assign", "Object.freeze",
                      "structuredClone", "Object.fromEntries", "Array.from", "Array.of"):
            return r.uniti()
        return None

    def _ris_testo(self, r: _Risultato) -> Value | None:
        """replace() che toglie dei caratteri o raddoppia le virgolette; util.format("... %s", x)."""
        nodi = r.e[3]
        if r.method in ("replace", "replaceAll") and r.owner is not None and len(nodi) == 2:
            return self._sostituzione(r.owner.plain().cleaned({"nosql"}), r.method, nodi[0], nodi[1], r)
        if r.full == "util.format" and nodi:
            pezzi: list[str | Value] = []
            for i, q in enumerate(re.split(r"%[sdifjoO]", self.testo_di(nodi[0]) or "")):
                pezzi += [q, r.args[i + 1]] if i + 1 < len(r.args) else [q]
            return self.componi(pezzi)
        return None

    def _sostituzione(self, v: Value, metodo: str, vecchio: Node, nuovo: Node, r: _Risultato) -> Value:
        """Cosa prova x.replace(vecchio, nuovo): togliere tutti i segni di un tipo si', toglierne un pezzo no."""
        modello, opzioni = self.modello_di(vecchio, {}) if self.testo_di(vecchio) is None else (None, "")
        testo_nuovo = self.testo_di(nuovo)
        prove: frozenset
        if modello is None:
            via = self.testo_di(vecchio)
            prove = self._testo_tolto(via, testo_nuovo, metodo == "replaceAll", r.line)
        elif "g" not in opzioni and metodo == "replace":
            prove = self._una_volta(v, modello, testo_nuovo, r.line)
            if SENZA_PUNTI in prove:
                return v.prove(lambda c: unite(c, prove) if RISOLTO in c else c | {debole("togli-punti", self.mod.path, r.line)})
        else:
            prove = self._segni_tolti(["re", 0, modello, opzioni], modello, nuovo, testo_nuovo, r.line)
        return v.prove(lambda c: unite(c, prove)) if prove else v

    def _testo_tolto(self, via: str | None, nuovo: str | None, tutti: bool, riga: int) -> frozenset:
        qui = self.mod.path
        prove = sostituito(via, nuovo, qui, riga)
        if tutti or not via:
            return prove | {"shell"} if "sql" in prove else prove
        if prove & {"sql", "html", "path", SENZA_PUNTI} or via in tuple(";&|$`<>\"'"):   # senza g cambia solo il primo
            return frozenset({debole("solo-il-primo", qui, riga)})
        return prove

    def _una_volta(self, v: Value, modello: str, nuovo: str | None, riga: int) -> frozenset:
        """x.replace(/re/, "") senza g: conta solo se guarda l'inizio (togliere i "../" davanti a un percorso normalizzato)."""
        if modello.startswith("^") and "\\.\\." in modello and nuovo == "" and modello.rstrip(")").endswith(("+", "*")):
            return frozenset({SENZA_PUNTI})
        if "\\.\\." in modello:
            return frozenset({debole("togli-punti", self.mod.path, riga)})
        corpo, inizio, fine = _ancore(modello)      # ancorata toglie un inizio o una fine: non doveva cambiarli tutti
        if not (inizio or fine) and (ONE_CHAR.fullmatch(corpo) or re.search(r"[;&|$`<>\"']", corpo)):
            return frozenset({debole("solo-il-primo", self.mod.path, riga)})
        return NIENTE

    def _barra_davanti(self, classe: str, testo: str, riga: int) -> frozenset:
        """x.replace(/[.*+?^${}()|[\\]\\\\]/g, "\\\\$&"): il segno resta, con qualcosa davanti."""
        if not testo.startswith("\\"):
            return NIENTE
        if all(c in classe for c in "(+*"):      # escape di un'espressione regolare
            return frozenset({"regex"})
        return frozenset({debole("barra-davanti", self.mod.path, riga)}) if "\\\\" not in classe else NIENTE

    def _segni_tolti(self, regola: Node, modello: str, nuovo: Node, testo: str | None, riga: int) -> frozenset:
        """x.replace(/[&<>"']/g, f), x.replace(/[^a-z0-9]/g, "_"), x.replace(/'/g, "''"), x.replace(/\\.\\.\\//g, "")."""
        qui, uno = self.mod.path, bool(ONE_CHAR.fullmatch(modello))
        if testo is not None and "$&" in testo.replace("$1", "$&"):
            return self._barra_davanti(modello.strip("()"), testo, riga)
        if testo is None:       # una funzione o una tabella: l'escape dell'HTML scritto a mano
            toglie = re.compile(modello) if uno else None
            html = bool(toglie and toglie.search("<") and (toglie.search('"') or toglie.search("&")))
            return protezione("replace()", {"html", SOLO_TESTO}, qui, riga) if html and nuovo and nuovo[0] != "str" else NIENTE
        resta = _left_by_replace(regola, ["str", 0, testo])
        if resta is not None:
            return safe_with(resta) | ({SENZA_PUNTI} if "." not in resta else NIENTE)
        singolo = re.sub(r"\\(.)", r"\1", modello) if re.fullmatch(r"(?:[^\\\[\](){}.*+?^$|]|\\[^\w])+", modello) else None
        if singolo is not None:
            return self._testo_tolto(singolo, testo, True, riga)
        if testo and not testo.isspace():
            return NIENTE
        if "\\.\\." in modello or "\\.{2" in modello:
            return frozenset({debole("togli-punti", qui, riga)})
        return NIENTE if uno or modello.startswith("^") or re.fullmatch(r"\\s\+?|\s\+?", modello) else frozenset({debole("tolto-un-pezzo", qui, riga)})

    REGOLE_RISULTATO = (_ris_rete, _ris_next, _ris_richiesta, _ris_regexp, _ris_passaggi, _ris_modelli, _ris_percorsi, _ris_file, _ris_puliti,
                        _ris_promesse, _ris_liste, _ris_copie, _ris_testo)


def _opzione(nodo: Node, nome: str) -> Node:
    if nodo and nodo[0] == "obj":
        return next((p[3] for p in nodo[2] if p[0] == "p" and p[1] == nome), None)
    return None
