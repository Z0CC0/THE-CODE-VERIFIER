"""I controlli scritti nel codice JavaScript e TypeScript, visti da `flow-js`: cosa si sa di un dato dopo un if o una
funzione che controlla, e dove finisce un pezzo quando si compone un testo.

Un controllo che c'e' e non basta (`startsWith` senza il separatore, `endsWith` senza il punto davanti, un'espressione che
non copre tutto il testo) lascia una nota sul dato (vedi flow_deboli), e il messaggio dice perche'.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace

from tcv.tools.flow_base import SQL_TEXT, Param, Source, espressione
from tcv.tools.flow_controlli import HOST, INDIRIZZO, UN_SITO, VIETATI
from tcv.tools.flow_deboli import (
    CON_BARRA,
    NON_ASSOLUTO,
    PROTOCOLLO,
    RISOLTO,
    SENZA_PUNTI,
    SITO,
    Debole,
    comuni,
    debole,
    fine,
    resto,
    unite,
)
from tcv.tools.flow_js_base import (
    ALL,
    HTML_TEXT,
    MAX_PARAMS,
    VALIDATOR_CALLS,
    Env,
    Function,
    Module,
    Node,
    Summary,
    Value,
    _constant,
    _dotted,
    _empty,
    _has_function,
    _root,
    _text,
    join,
    safe_with,
)
from tcv.tools.flow_testi import NIENTE, dalla_parte, messo, prova_inizio, sito_fermo

# nome del posto -> (cosa si sa, il nodo che lo legge)
Prove = dict[str, tuple[frozenset, Node]]

# Metodi che non cambiano di cosa parla un controllo: x.trim().toLowerCase().startsWith(...)
NEUTRI = {"toLowerCase", "toUpperCase", "trim", "normalize", "toString", "trimStart", "trimEnd", "toLocaleLowerCase"}
RISOLVONO = {"path.resolve", "path.join", "path.normalize", "path.posix.resolve", "path.posix.join", "path.posix.normalize",
             "path.win32.resolve", "path.win32.join", "path.win32.normalize", "fs.realpathSync", "fs.promises.realpath",
             "fs.realpath", "fs.realpathSync.native"}
SEPARATORI = {"path.sep", "path.posix.sep", "path.win32.sep"}
PARTI = {"hostname": "host", "host": "host", "origin": "host", "protocol": "schema", "href": "indirizzo", "ip": "ip"}
CERCANO_IP = {"dns.lookup", "dns.promises.lookup", "dns.resolve", "dns.resolve4", "dns.promises.resolve", "dns.promises.resolve4",
              "dns.promises.resolve6", "dns.resolve6"}
DI_IP = re.compile(r"(?i)private|internal|reserved|loopback|public|local|range|block|allow|safe|check|unicast")
SI_NUMERO = {"isFinite", "Number.isFinite", "Number.isInteger", "Number.isSafeInteger", "isUUID", "isUuid", "uuidValidate",
             "validateUUID", "uuid.validate"}
MAI = {"===": True, "==": True, "!==": False, "!=": False}


@dataclass(frozen=True)
class Soggetto:
    """Di cosa parla un controllo: i posti (`url`, `req.query.url`), il pezzo di indirizzo e gli indirizzi interi da cui
    viene, e se il confronto e' fatto sul percorso gia' risolto (`path.resolve(p).startsWith(...)`)."""
    luoghi: tuple[tuple[str, Node], ...] = ()
    parte: str | None = None
    interi: tuple[str, ...] = ()
    risolto: bool = False
    da: int | None = None     # il controllo guarda solo il testo da qui in poi (`p.slice("temi/".length)`)


def insieme(prove: Prove, altre: Prove) -> Prove:
    """Valgono tutte e due."""
    out = dict(prove)
    for n, (p, nodo) in altre.items():
        out[n] = (unite(out[n][0], p), out[n][1] or nodo) if n in out else (p, nodo)
    return out


def una_delle(tante: list[Prove]) -> Prove:
    """Ne vale una, non si sa quale: resta cio' che provano tutte."""
    if not tante:
        return {}
    out = dict(tante[0])
    for altra in tante[1:]:
        out = {n: (comuni(p, altra[n][0]), nodo) for n, (p, nodo) in out.items() if n in altra}
    return out


def senza_involucro(node: Node) -> Node:
    """`await x`, `x as number`, `x ?? "..."`: x."""
    while node and (node[0] in ("await", "cast") or (node[0] == "log" and node[2] in ("??", "||"))):
        node = node[3] if node[0] == "log" else node[2]
    return node


def _anche(vecchie: dict | None, nuove: dict) -> dict:
    return nuove if vecchie is None else {n: comuni(p, nuove[n]) for n, p in vecchie.items() if n in nuove}


class ControlliJS:
    """La parte del Walker che legge i controlli. Il Walker mette `an`, `mod`, `fn`, `summary`, `eval`, `callee_name`."""

    mod: Module
    fn: Function | None
    summary: Summary

    def prepara(self, parent) -> None:
        self.riga = 0
        self.relative: dict[str, str] = dict(parent.relative) if parent else {}
        self.urls: dict[str, tuple[tuple[str, ...], str | None]] = dict(parent.urls) if parent else {}
        self.checks: dict[str, tuple[Prove, Prove]] = dict(parent.checks) if parent else {}
        self.costanti: dict[str, Node] = dict(parent.costanti) if parent else {}
        self.nodi: dict[str, Node] = dict(parent.nodi) if parent else {}
        self.fissi: dict[str, str] = dict(parent.fissi) if parent else {}
        self.usi: dict[object, list[tuple[str, int]]] = parent.usi if parent else {}

    # ------------------------------------------------------------- testi scritti nel codice
    def valore_di(self, node: Node, mod: Module | None = None, passi: int = 0) -> tuple[Node, Module]:
        """L'espressione che sta dietro a un `const`, anche di un altro file o dentro un oggetto (`CONFIG.cartella`)."""
        mod = mod or self.mod
        while node and node[0] in ("id", "mem", "cast") and passi < 6:
            passi += 1
            if node[0] == "cast":
                node = node[2]
                continue
            if node[0] == "id":
                trovato, dove = self._costante(node[2], mod)
            else:
                trovato, dove = self._campo_costante(node, mod, passi)
            if trovato is None:
                break
            node, mod = trovato, dove
        return node, mod

    def _costante(self, nome: str, mod: Module) -> tuple[Node, Module]:
        if mod is self.mod:
            if nome in self.fissi:
                return None, mod
            if nome in self.costanti:
                return self.costanti[nome], mod
            if nome in self.params:
                return None, mod
        for _ in range(4):
            if nome in mod.costanti:
                return mod.costanti[nome], mod
            imp = mod.imports.get(nome)
            altro = self.an.modules.get(imp[1]) if imp and imp[0] == "mod" else None
            if altro is None:
                break
            mod, nome = altro, imp[2]
        return None, mod

    def _campo_costante(self, node: Node, mod: Module, passi: int) -> tuple[Node, Module]:
        if node[3] is None:
            return None, mod
        oggetto, dove = self.valore_di(node[2], mod, passi)
        oggetto = self._congelato(oggetto)
        if oggetto and oggetto[0] == "obj":
            return next((p[3] for p in oggetto[2] if p[0] == "p" and p[1] == node[3]), None), dove
        return None, mod

    @staticmethod
    def _congelato(node: Node) -> Node:
        """Object.freeze(x), new Set(x), new Map(x): x."""
        while node and node[0] == "call" and node[3] and _dotted(node[2]) in ("Object.freeze", "Set", "Map", "Object.seal"):
            node = node[3][0]
        return node

    def testo_di(self, node: Node, mod: Module | None = None, passi: int = 0) -> str | None:
        """Il testo di un'espressione scritta tutta nel codice; None se non si conosce."""
        if not node or passi > 6:
            return None
        if node[0] == "id" and node[2] in self.fissi:
            return self.fissi[node[2]]
        node, mod = self.valore_di(node, mod, passi)
        if not node:
            return None
        if node[0] == "str":
            return node[2]
        if node[0] == "tpl":
            pezzi = [self.testo_di(x, mod, passi + 1) for x in node[3]]
            if None in pezzi:
                return None
            return "".join(q + (pezzi[i] or "" if i < len(pezzi) else "") for i, q in enumerate(node[2]))
        if node[0] == "bin" and node[2] == "+":
            a, b = self.testo_di(node[3], mod, passi + 1), self.testo_di(node[4], mod, passi + 1)
            return None if a is None or b is None else a + b
        return "/" if self._separatore(node) else None

    def _separatore(self, node: Node) -> bool:
        return bool(node) and node[0] in ("mem", "id") and (self.callee_name(node, {}) or "") in SEPARATORI

    def testi_di(self, node: Node) -> list[str] | None:
        """Un testo o un elenco di testi scritti nel codice; None se non si conoscono tutti."""
        testo = self.testo_di(node)
        if testo is not None:
            return [testo]
        node, mod = self.valore_di(node)
        if node and node[0] == "call" and _dotted(node[2]) == "Object.keys" and node[3]:
            node, mod = self.valore_di(node[3][0], mod)
        mappa = bool(node and node[0] == "call" and _dotted(node[2]) == "Map")
        node = self._congelato(node)
        if node and node[0] in ("id", "mem"):
            node, mod = self.valore_di(node, mod)
        if node and node[0] == "obj":
            chiavi = [p[1] for p in node[2] if p[0] == "p"]
            return chiavi if chiavi and None not in chiavi and len(chiavi) == len(node[2]) else None
        if not (node and node[0] == "arr"):
            return None
        voci = [(x[2][0] if mappa and x and x[0] == "arr" and x[2] else x) for x in node[2]]
        testi = [self.testo_di(x, mod) for x in voci]
        return [t for t in testi if t is not None] if testi and None not in testi else None

    def inizio_di(self, node: Node) -> str:
        """Il testo scritto nel codice con cui comincia un'espressione (`"." + dominio`, `.${d}`)."""
        testo = self.testo_di(node)
        if testo is not None:
            return testo
        if node and node[0] == "tpl":
            return node[2][0] or (self.inizio_di(node[3][0]) if node[3] else "")
        return self.inizio_di(node[3]) if node and node[0] == "bin" and node[2] == "+" else ""

    def con_separatore(self, node: Node, mod: Module | None = None, passi: int = 0) -> bool:
        """Il nome di una cartella finisce con il separatore (`BASE + path.sep`, `${BASE}/`, path.join(BASE, "/"))."""
        if not node or passi > 6:
            return False
        node, mod = self.valore_di(node, mod, passi)
        testo = self.testo_di(node, mod, passi)
        if testo is not None:
            return testo.endswith(("/", "\\"))
        if node and node[0] == "tpl":
            return node[2][-1].endswith(("/", "\\")) if node[2][-1] else self.con_separatore(node[3][-1], mod, passi + 1)
        if node and node[0] == "bin" and node[2] == "+":
            return self.con_separatore(node[4], mod, passi + 1)
        if node and node[0] == "call" and node[3] and (self.callee_name(node[2], {}) or "").endswith((".join", "path.normalize")):
            return self.con_separatore(node[3][-1], mod, passi + 1)
        if node and node[0] == "cond":   # BASE.endsWith(sep) ? BASE : BASE + sep
            return self.con_separatore(node[4], mod, passi + 1) or self.con_separatore(node[3], mod, passi + 1)
        return False

    # ------------------------------------------------------------- di cosa parla un controllo
    def soggetto(self, node: Node, env: Env) -> Soggetto:
        risolto = False
        for _ in range(8):
            node = senza_involucro(node)
            if not (node and node[0] == "call"):
                break
            if (da := self._da_dove(node)) is not None:
                return Soggetto(self.soggetto(node[2][2], env).luoghi, None, (), risolto, da)
            dentro, risolve = self._dentro_chiamata(node, env)
            if dentro is None:
                break
            risolto = risolto or risolve
            if len(dentro) != 1:
                luoghi = tuple(l for x in dentro for l in self.soggetto(x, env).luoghi)
                return Soggetto(luoghi, None, (), risolto)
            node = dentro[0]
        if not node or _constant(node):
            return Soggetto()
        parte, interi = self._parte_di(node, env)
        nome = _dotted(node)
        if nome is not None:
            self.nodi.setdefault(nome, node)
        return Soggetto(((nome, node),) if nome else (), parte, interi, risolto)

    def _da_dove(self, node: Node) -> int | None:
        """Quante lettere salta almeno `p.slice(CARTELLA.length + 1)`: i numeri scritti nel codice qui non si leggono."""
        callee, args = node[2], node[3]
        if not (callee and callee[0] == "mem" and callee[3] in ("slice", "substring") and len(args) == 1 and args[0]):
            return None
        da = args[0][3] if args[0][0] == "bin" and args[0][2] == "+" and args[0][4] and args[0][4][0] == "lit" else args[0]
        testo = self.testo_di(da[2]) if da and da[0] == "mem" and da[3] == "length" else None
        return None if testo is None else len(testo)

    def _dentro_chiamata(self, node: Node, env: Env) -> tuple[list | None, bool]:
        """L'espressione controllata dentro `String(x)`, `x.trim()`, `path.resolve(BASE, x)`; e se il percorso si risolve."""
        callee, args = node[2], node[3]
        if callee and callee[0] == "mem" and callee[3] in NEUTRI \
                and (callee[3] != "normalize" or not args or _root(callee) != "path") and self.callee_name(callee, env) not in RISOLVONO:
            return [callee[2]], False
        nome = self.callee_name(callee, env) or ""
        if nome in ("String", "decodeURIComponent", "decodeURI") and args:
            return [args[0]], False
        if nome in RISOLVONO and args:
            return list(args), True
        return None, False

    def _parte_di(self, node: Node, env: Env) -> tuple[str | None, tuple[str, ...]]:
        """Di quale pezzo di indirizzo parla l'espressione, e i posti dove sta l'indirizzo intero."""
        nome = _dotted(node)
        if nome in self.urls:
            interi, campo = self.urls[nome]
            return (PARTI.get(campo) if campo else "indirizzo"), interi
        if node[0] != "mem" or node[3] not in PARTI:
            return None, ()
        campo, padrone = PARTI[node[3]], senza_involucro(node[2])
        base = _dotted(padrone)
        if base in self.urls and self.urls[base][1] is None:
            return campo, self.urls[base][0]
        if padrone and padrone[0] == "call" and padrone[3] and self._apre_indirizzo(padrone, env):
            dentro = _dotted(senza_involucro(padrone[3][0]))
            return campo, (dentro,) if dentro else ()
        if base and "." not in base and base in env and env[base].labels and not env[base].cls:
            return campo, (base,)
        return None, ()

    def _apre_indirizzo(self, node: Node, env: Env) -> bool:
        """new URL(x), URL.parse(x), url.parse(x)."""
        return (self.callee_name(node[2], env) or "") in ("URL", "URL.parse", "url.URL", "url.parse")

    def su(self, node: Node, prove: frozenset, env: Env) -> Prove:
        """Le prove messe sui posti di cui parla l'espressione, e sull'indirizzo intero se lei ne e' un pezzo."""
        return self._su_soggetto(self.soggetto(node, env), prove)

    def _su_soggetto(self, s: Soggetto, prove: frozenset) -> Prove:
        if not prove:
            return {}
        if s.risolto:
            prove = unite(frozenset({RISOLTO}), prove) - {RISOLTO}
        if s.da is not None:
            prove = resto(prove, s.da)
            return {nome: (prove, nodo) for nome, nodo in s.luoghi} if prove else {}
        out: Prove = {nome: (prove, nodo) for nome, nodo in s.luoghi}
        if s.parte is None:
            return out
        intero = dalla_parte(s.parte, prove, self.mod.path)
        if s.parte == "schema" and "url" in prove:
            intero = frozenset({"external", PROTOCOLLO, self.nota("solo-protocollo")})
        elif s.parte == "indirizzo" and s.interi:
            intero = prove
        for dove in s.interi if intero else ():
            if dove not in out:
                out[dove] = (intero, self.nodi.get(dove))
        return out

    def _apply(self, env: Env, valid: Prove) -> Env:
        if not valid:
            return env
        out = dict(env)
        self.applica_qui(out, valid)
        return out

    def applica_qui(self, env: Env, valid: Prove) -> None:
        for nome, (prove, nodo) in valid.items():
            v = env.get(nome)
            if v is None and nodo is not None and nodo[0] == "mem":
                v = self.eval(nodo, env)
            if v is None or not v.labels:
                continue
            self._dopo_l_uso(v, prove)
            env[nome] = v.cleaned(prove)

    def _dopo_l_uso(self, v: Value, prove: frozenset) -> None:
        """Il dato era gia' arrivato a un'operazione: questo controllo viene dopo."""
        for origine in v.labels:
            for tipo, riga in self.usi.get(origine, ()):
                if tipo in prove and self.riga > riga:
                    self.an.dopo.setdefault((tipo, self.mod.path, riga), debole("dopo", self.mod.path, self.riga))

    # ------------------------------------------------------------- cio' che si ricorda per dopo
    def _track(self, pat: Node, init: Node, env: Env, costante: bool = False) -> None:
        """Remember `rel = path.relative(a, b)`, the parts of `new URL(x)` and `ok = <check>` for the checks
        that follow."""
        if not pat or not init:
            return
        if pat[0] == "id":
            nome = pat[2]
            for tabella in (self.checks, self.urls, self.relative, self.costanti, self.fissi):
                tabella.pop(nome, None)
            if costante:
                self.costanti[nome] = init
            init = senza_involucro(init)
            if not init:
                return
            if init[0] in ("bin", "log", "un", "call"):
                self.riga = init[1]
                found = self.guards(init, env)
                if found[0] or found[1]:
                    self.checks[nome] = found
            if init[0] == "call":
                self._track_call(nome, init, env)
            elif init[0] == "mem":
                parte, interi = self._parte_di(init, env)
                if parte is not None and interi:
                    self.urls[nome] = (interi, init[3])
        elif pat[0] == "opat":
            self._track_url_fields(pat, senza_involucro(init), env)

    def _track_call(self, name: str, init: Node, env: Env) -> None:
        """rel = path.relative(base, x); u = new URL(x); host = u.hostname.toLowerCase()."""
        callee = self.callee_name(init[2], env) or ""
        if callee.endswith("path.relative") and len(init[3]) > 1:
            target = self.checked(init[3][1], env)
            if target:
                self.relative[name] = target
        elif self._apre_indirizzo(init, env) and init[3]:
            src = self.checked(init[3][0], env)
            self.urls[name] = ((src, name) if src else (name,), None)
        elif callee in CERCANO_IP and init[3]:
            s = self.soggetto(init[3][0], env)
            if s.interi:
                self.urls[name] = (s.interi, "ip")
        else:
            s = self.soggetto(init, env)
            if s.parte is not None and s.interi and s.luoghi:
                campo = s.luoghi[0][0].rpartition(".")[2]
                self.urls[name] = (s.interi, campo if campo in PARTI else "href")

    def _track_url_fields(self, pat: Node, init: Node, env: Env) -> None:
        """const { hostname, protocol } = new URL(x), = u; const { address } = await dns.promises.lookup(host)."""
        if not init:
            return
        interi: tuple[str, ...] = ()
        ip = init[0] == "call" and (self.callee_name(init[2], env) or "") in CERCANO_IP
        if ip:
            interi = self.soggetto(init[3][0], env).interi if init[3] else ()
        elif init[0] == "call" and init[3] and self._apre_indirizzo(init, env):
            src = self.checked(init[3][0], env)
            interi = (src,) if src else ()
        elif _dotted(init) in self.urls:
            interi = self.urls[_dotted(init) or ""][0]
        for prop in pat[2] if interi else ():
            if prop[0] == "pp" and prop[1] and prop[3] and prop[3][0] == "id":
                self.urls[prop[3][2]] = (interi, "ip" if ip else prop[1])

    # ------------------------------------------------------------- i test
    def nota(self, nome: str, se_risolto: bool = False) -> Debole:
        return debole(nome, self.mod.path, self.riga, se_risolto)

    def prove_di(self, test: Node, env: Env) -> tuple[Prove, Prove]:
        """Cio' che si sa quando il test e' vero e quando e' falso."""
        self.riga = test[1] if test else 0
        return self.guards(test, env)

    def guards(self, test: Node, env: Env) -> tuple[Prove, Prove]:
        test = senza_involucro(test) if test and test[0] in ("await", "cast") else test
        if not test:
            return {}, {}
        k = test[0]
        if k == "id" and test[2] in self.checks:
            return self.checks[test[2]]
        if k == "un" and test[2] == "!":
            yes, no = self.guards(test[3], env)
            return no, yes
        if k == "log":
            return self._guards_log(test, env)
        if k == "bin":
            return self._guards_compare(test, env)
        return self._guards_call(test, env) if k == "call" else ({}, {})

    def _guards_log(self, test: Node, env: Env) -> tuple[Prove, Prove]:
        first, second = self.guards(test[3], env), self.guards(test[4], env)
        if test[2] == "??":
            return first
        conj = test[2] == "&&"
        i = 0 if conj else 1  # the side where both parts hold
        both, either = insieme(first[i], second[i]), una_delle([first[1 - i], second[1 - i]])
        return (both, either) if conj else (either, both)

    # ------------------------------------------------------------- confronti
    def _guards_compare(self, test: Node, env: Env) -> tuple[Prove, Prove]:
        op, left, right = test[2], test[3], test[4]
        if op == "in":
            return self._guards_elenco(right, left, env)
        if _constant(left) and not _constant(right):
            left, right = right, left
            op = {"<": ">", ">": "<", "<=": ">=", ">=": "<="}.get(op, op)
        posizione = self._guards_posizione(op, left, right, env)
        if posizione is not None:
            return posizione
        if left and left[0] == "mem" and left[3] == "length" and op not in MAI:   # x.length > 200: la lunghezza non basta
            found = self.su(left[2], frozenset({self.nota("lunghezza")}), env)
            return found, found
        if op not in MAI:
            return {}, {}
        vero, falso = self._guards_uguale(left, right, env)
        return (vero, falso) if MAI[op] else (falso, vero)

    def _guards_posizione(self, op: str, left: Node, right: Node, env: Env) -> tuple[Prove, Prove] | None:
        """ELENCO.indexOf(x) !== -1, x.indexOf("..") === -1, x.indexOf(BASE) === 0, x.search(/re/) < 0."""
        if not (left and left[0] == "call" and left[2] and left[2][0] == "mem" and left[2][3] in ("indexOf", "search") and left[3]):
            return None
        chi, cosa = left[2][2], left[3][0]
        meno_uno = bool(right and right[0] == "un" and right[2] == "-")
        if left[2][3] == "search":
            trovato = self._guards_espressione(cosa, chi, env)
        elif op in MAI and not meno_uno:
            trovato = self._guards_inizio(chi, cosa, env)
        else:
            trovato = self._guards_includes(chi, cosa, env)
        presente = (op in ("!==", "!=", ">", ">=")) if meno_uno or op not in MAI else MAI[op]
        return trovato if presente else (trovato[1], trovato[0])

    def _guards_uguale(self, left: Node, right: Node, env: Env) -> tuple[Prove, Prove]:
        """left === right."""
        if not left or not right or _empty(right):
            return {}, {}
        if left[0] == "un" and left[2] == "typeof":
            tipo = _text(right)
            prove = ALL if tipo in ("number", "boolean", "bigint", "undefined") else frozenset({"nosql"}) if tipo == "string" else NIENTE
            return self.su(left[3], prove, env), {}
        if left[0] == "call" and left[2][0] == "mem" and self._e_ip(left, env):   # ipaddr.parse(address).range() !== "unicast"
            return self._guards_ip(left, env)
        nome = self._solo_il_nome(left, right, env) or self._solo_il_nome(right, left, env)
        if nome is not None:
            return nome, {}
        s = self.soggetto(left, env)
        if not s.luoghi and not s.interi:
            return {}, {}
        testo = self.testo_di(right)
        if testo is not None or _constant(right):
            if testo == "":
                return {}, {}
            di_sito = testo is not None and (s.parte in ("host", "ip") or self._nome_di_sito(s))
            return self._su_soggetto(s, ALL), self._su_soggetto(s, frozenset({self.nota("siti-vietati")})) if di_sito else {}
        if right[0] not in ("id", "mem", "call", "tpl", "bin") or _has_function(right):
            return {}, {}
        # equal to a value computed by the program from its own data
        other = self.eval(right, env)
        if (other.name and other.name.startswith("@")) or any(isinstance(o, Source) for o in other.labels):
            return {}, {}
        return self._su_soggetto(s, ALL), {}

    def _solo_il_nome(self, left: Node, right: Node, env: Env) -> Prove | None:
        """path.basename(x) === x: x e' solo un nome; path.dirname(p) === CARTELLA: dopo la cartella c'e' solo un nome."""
        if not (left and left[0] == "call" and left[3]):
            return None
        nome = (self.callee_name(left[2], env) or "").replace(".posix", "").replace(".win32", "")
        if nome == "path.basename" and self.checked(left[3][0], env) == self.checked(right, env) is not None:
            return self.su(right, frozenset({"path"}), env)
        if nome == "path.dirname" and not any(isinstance(o, Source) for o in self.eval(right, env).labels):
            return self.su(left[3][0], frozenset({"path"}), env)
        return None

    def _nome_di_sito(self, s: Soggetto) -> bool:
        return any(HOST.search(nome.rpartition(".")[2]) for nome, _ in s.luoghi)

    # ------------------------------------------------------------- chiamate
    def _guards_call(self, test: Node, env: Env) -> tuple[Prove, Prove]:
        callee, args = test[2], test[3]
        di_progetto = self._guards_progetto(callee, args, env)
        if di_progetto is not None:
            return di_progetto
        if not args or args[0] is None:
            return {}, {}
        nome = self.callee_name(callee, env) or _dotted(callee) or ""
        if callee[0] == "mem":
            trovato = self._guards_metodo(callee[3], callee[2], args, nome, env)
            if trovato is not None:
                return trovato
        if nome in SI_NUMERO:
            return self.su(args[0], ALL, env), {}
        if nome in ("isNaN", "Number.isNaN"):
            return {}, self.su(args[0], ALL, env)
        if self._e_ip(test, env) and DI_IP.search(nome):
            return self._guards_ip(test, env)
        return {}, {}

    def _guards_metodo(self, metodo: str | None, chi: Node, args: list, nome: str, env: Env) -> tuple[Prove, Prove] | None:
        """x.includes(...), re.test(x), x.match(re), x.startsWith(...), validator.isInt(x); None se non e' un controllo."""
        first = args[0]
        if metodo in ("includes", "has"):
            return self._guards_includes(chi, first, env)
        if metodo in ("test", "exec"):
            return self._guards_espressione(chi, first, env)
        if metodo == "match":
            return self._guards_espressione(first, chi, env)
        if metodo == "startsWith":
            return self._guards_inizio(chi, first, env)
        if metodo == "endsWith":
            return self._guards_fine(chi, first, env), {}
        if metodo in ("some", "every") and first[0] == "fn":
            return self._guards_ogni(chi, first, metodo == "every", env)
        if metodo == "hasOwnProperty" or nome in ("Object.hasOwn", "Object.prototype.hasOwnProperty.call"):
            return self._guards_elenco(chi if metodo == "hasOwnProperty" else first, args[-1], env)
        if nome.endswith("path.isAbsolute"):
            return {}, self.su(first, frozenset({NON_ASSOLUTO}), env)
        return self._guards_validatore(metodo, chi, first, env)

    def _guards_validatore(self, metodo: str | None, chi: Node, first: Node, env: Env) -> tuple[Prove, Prove] | None:
        """validator.isInt(x), uuid.validate(x), validator.isURL(x)."""
        if metodo == "isIP":
            return self.su(first, ALL - {"url"}, env), {}
        if metodo in VALIDATOR_CALLS or (metodo == "validate" and _root(chi) in ("uuid", "uuidValidate")):
            return self.su(first, ALL, env), {}
        if metodo == "isEmail":
            return self.su(first, frozenset({"path", "nosql"}), env), {}
        if metodo == "isURL":
            return self.su(first, frozenset({"external", "nosql", PROTOCOLLO, self.nota("solo-protocollo")}), env), {}
        return None

    def _e_ip(self, node: Node, env: Env) -> bool:
        """L'espressione parla dell'indirizzo IP trovato cercando il nome del sito."""
        if isinstance(node, list):
            if len(node) > 2 and node[0] == "id":
                return self.urls.get(node[2], ((), None))[1] == "ip"
            return any(self._e_ip(x, env) for x in node)
        return False

    def _guards_ip(self, node: Node, env: Env) -> tuple[Prove, Prove]:
        """Il nome e' stato cercato e l'IP controllato: ma la richiesta lo cerca di nuovo."""
        nomi = {n for n, (_, campo) in self.urls.items() if campo == "ip"}
        prove: Prove = {}
        for n in sorted(nomi):
            for dove in self.urls[n][0]:
                prove[dove] = (frozenset({self.nota("indirizzo-ricontattato")}), self.nodi.get(dove))
        return prove, prove

    # ------------------------------------------------------------- elenchi
    def _guards_elenco(self, elenco: Node, chi: Node, env: Env) -> tuple[Prove, Prove]:
        """ELENCO.includes(x), x in TABELLA: x e' uno di quelli scritti nel codice; o, se l'elenco vieta, non lo e'."""
        s = self.soggetto(chi, env)
        if not s.luoghi and not s.interi:
            return {}, {}
        testi = self.testi_di(elenco) or []
        if VIETATI.search((_dotted(elenco) or "").rpartition(".")[2]) or "__proto__" in testi:
            if "__proto__" in testi:
                return {}, self._su_soggetto(s, frozenset({"prototype"}))
            di_sito = s.parte in ("host", "ip") or self._nome_di_sito(s)
            return {}, self._su_soggetto(s, frozenset({self.nota("siti-vietati" if di_sito else "elenco-vietati")}))
        return self._su_soggetto(s, ALL), {}

    def _guards_includes(self, chi: Node, cosa: Node, env: Env) -> tuple[Prove, Prove]:
        testo = self.testo_di(cosa)
        if testo is not None:
            return self._guards_contiene(testo, chi, env)
        if self.testi_di(chi) is None and self.eval(chi, env).labels:
            return {}, {}
        return self._guards_elenco(chi, cosa, env)  # a list written in the program: an allowlist

    def _guards_contiene(self, testo: str, dentro: Node, env: Env) -> tuple[Prove, Prove]:
        """nome.includes(".."), url.includes("sito.it")."""
        if UN_SITO.match(testo) and not testo.startswith(".."):
            return self.su(dentro, frozenset({self.nota("contiene-sito")}), env), {}
        if testo == "..":
            return {}, self.su(dentro, frozenset({SENZA_PUNTI, self.nota("solo-punti")}), env)
        if testo == "/":
            return {}, self.su(dentro, frozenset({"path"}), env)
        if testo in ("../", "..\\"):
            return {}, self.su(dentro, frozenset({self.nota("solo-punti")}), env)
        if re.search(r"[^\w\s.@\\=?#%-]|--$|__|\s\S|\w\(", testo) or (self.fissi and testo.isalpha() and len(testo) > 1):
            return {}, self.su(dentro, frozenset({self.nota("elenco-vietati"), self.nota("testo-del-codice")}), env)
        return {}, {}

    def _guards_ogni(self, elenco: Node, funzione: Node, tutti: bool, env: Env) -> tuple[Prove, Prove]:
        """VIETATI.some((s) => nome.includes(s)), SITI.some((d) => host.endsWith(d)), pezzi.every((p) => OK.test(p))."""
        fn = self.an.functions[f"{self.mod.path}#{funzione[2]}"]
        corpo = fn.body[0] if len(fn.body) == 1 and fn.body[0][0] == "ret" else None
        nome = fn.params[0][2] if fn.params and fn.params[0] and fn.params[0][0] == "id" else None
        if corpo is None or corpo[2] is None or nome is None:
            return {}, {}
        voci = self.testi_di(elenco)
        prima, casi = self.fissi, []
        dentro = dict(env)
        try:
            if voci:
                dentro[nome] = Value()
                for v in voci[:40]:
                    self.fissi = {**prima, nome: v}
                    casi.append(self.guards(corpo[2], dentro))
            else:
                dentro[nome] = self.eval(elenco, env).iterated()
                casi.append(self.guards(corpo[2], dentro))
        finally:
            self.fissi = prima
        veri, falsi = [c[0] for c in casi], [c[1] for c in casi]
        tutte: Prove = {}
        for p in (veri if tutti else falsi):   # valgono per ogni elemento
            tutte = insieme(tutte, p)
        una = una_delle(falsi if tutti else veri)
        for p in (tutte, una):
            p.pop(nome, None)
        return (tutte, una) if tutti else (una, tutte)

    # ------------------------------------------------------------- espressioni regolari, inizio, fine
    def modello_di(self, node: Node, env: Env) -> tuple[str | None, str]:
        """Il testo e le opzioni di un'espressione regolare: /re/g, un `const` che la contiene, new RegExp("...")."""
        node, _ = self.valore_di(node)
        if node and node[0] == "re":
            return node[2], node[3]
        if node and node[0] == "call" and _dotted(node[2]) == "RegExp" and node[3]:
            opzioni = (self.testo_di(node[3][1]) or "") if len(node[3]) > 1 else ""
            return (node[3][0][2], node[3][0][3]) if node[3][0] and node[3][0][0] == "re" else (self.testo_di(node[3][0]), opzioni)
        v = self.eval(node, env) if node else Value()
        if v.name and v.name.startswith("@regex:"):
            modello, _, opzioni = v.name[7:].rpartition("/")
            return modello, opzioni
        return None, ""

    def _guards_espressione(self, regola: Node, chi: Node, env: Env) -> tuple[Prove, Prove]:
        modello, opzioni = self.modello_di(regola, env)
        if modello is None:
            return {}, {}
        s = self.soggetto(chi, env)
        vero, falso = espressione(modello, "pezzo", "m" in opzioni, self.mod.path, self.riga, safe_with)
        if s.parte in ("host", "ip") or self._nome_di_sito(s):
            chiuso = re.search(r"(?P<prima>.*?)(?:[\w-]+\\\.)+[a-z]{2,}\)*\$$", modello, re.DOTALL)
            if chiuso:   # /(^|\.)sito\.it$/: un nome che finisce con quel sito
                davanti = chiuso.group("prima").lstrip("(?:")
                fermo = davanti.endswith(("^", "^(", "^(?:", "\\.", "\\.)", "\\.)?", "\\.)*", "$)")) or "|\\.)" in davanti or "^|" in davanti
                vero = frozenset({"url", "redirect", "external"}) if fermo else frozenset({self.nota("fine-sito")})
        return self._su_soggetto(s, vero), self._su_soggetto(s, falso)

    def _guards_inizio(self, chi: Node, arg: Node, env: Env) -> tuple[Prove, Prove]:
        testi = self.testi_di(arg)
        rel = self._relativo(chi, env)
        if rel is not None and testi and testi[0].startswith(".."):
            fuori: Prove = {n: (frozenset({"path"}), self.nodi.get(n)) for n in rel}
            return {}, fuori
        s = self.soggetto(chi, env)
        if testi:
            singole = [prova_inizio(t, s.parte in ("host", "ip"), self.mod.path, self.riga) for t in testi]
            vero = singole[0][0]
            for altra, _ in singole[1:]:
                vero = comuni(vero, altra)
            return self._su_soggetto(s, vero), self._su_soggetto(s, frozenset().union(*(f for _, f in singole)))
        chiuso = self.con_separatore(arg)
        parla = " ".join((*(n for n, _ in s.luoghi), *self._nomi(arg)))
        if s.parte is not None or (INDIRIZZO.search(parla) and not re.search(r"(?i)path|dir|root|folder|cartella|base$|file", parla)):
            forte = frozenset({"url", "redirect", "external", PROTOCOLLO})
            return self._su_soggetto(s, forte if chiuso else frozenset({PROTOCOLLO, self.nota("prefisso-sito")})), {}
        nota = self.nota("non-risolto", se_risolto=True) if chiuso else self.nota("prefisso-cartella")
        return self._su_soggetto(s, frozenset({nota, "url"})), {}

    def _relativo(self, chi: Node, env: Env) -> tuple[str, ...] | None:
        """path.relative(BASE, x) o la variabile che lo contiene: i posti che ne dipendono."""
        chi = senza_involucro(chi)
        nome = _dotted(chi)
        if nome in self.relative:
            return nome or "", self.relative[nome or ""]
        if chi and chi[0] == "call" and len(chi[3]) > 1 and (self.callee_name(chi[2], env) or "").endswith("path.relative"):
            dentro = self.checked(chi[3][1], env)
            return (dentro,) if dentro else None
        return None

    def _nomi(self, node: Node) -> list[str]:
        if not isinstance(node, list) or not node:
            return []
        if node[0] in ("id", "mem") and (nome := _dotted(node)):
            return [nome]
        return [n for x in node[2:] for n in self._nomi(x)]

    def _guards_fine(self, chi: Node, arg: Node, env: Env) -> Prove:
        s = self.soggetto(chi, env)
        testi = self.testi_di(arg)
        sito = s.parte == "host" or self._nome_di_sito(s)
        if testi and not sito and not all(UN_SITO.match(t) and t.strip(".").count(".") for t in testi):
            if all(re.fullmatch(r"\.\w{1,12}(?:\.\w{1,8})?", t) for t in testi):
                return self._su_soggetto(s, frozenset({self.nota("estensione")}))
            return {}
        if not testi:
            if not sito:
                return {}
            testi = [self.inizio_di(arg) or "?"]
        if not sito and any(INDIRIZZO.search(n) for n, _ in s.luoghi):   # url.endsWith("sito.it"): la fine e' il percorso
            return self._su_soggetto(s, frozenset({self.nota("contiene-sito")}))
        prove = fine(testi[0], self.mod.path, self.riga)
        for t in testi[1:]:
            prove = comuni(prove, fine(t, self.mod.path, self.riga))
        return self._su_soggetto(s, prove)

    # ------------------------------------------------------------- funzioni del progetto
    def _guards_progetto(self, callee: Node, args: list, env: Env) -> tuple[Prove, Prove] | None:
        """Una funzione del progetto che controlla i suoi parametri (vedi verita)."""
        funzioni = self._funzioni_di(callee, env)
        if not funzioni:
            return None
        veri: list[Prove] = []
        falsi: list[Prove] = []
        for fn in funzioni:
            for prove, dove in ((fn.summary.vero, veri), (fn.summary.falso, falsi)):
                mie: Prove = {}
                for k, p in (prove or {}).items():
                    if int(k) < len(args) and args[int(k)] is not None:
                        mie = insieme(mie, self.su(args[int(k)], p, env))
                dove.append(mie)
        return una_delle(veri), una_delle(falsi)

    def _funzioni_di(self, callee: Node, env: Env) -> list[Function]:
        if not callee or not (_dotted(callee) or callee[0] == "mem"):
            return []
        if callee[0] == "mem" and callee[3] in ("includes", "test", "startsWith", "endsWith", "match", "has", "some", "every"):
            return []
        funzioni = [self.an.functions[f] for f in sorted(self.eval(callee, env).funcs)]
        self.reads.update(("function", f.fid) for f in funzioni)
        return funzioni

    def verita(self, e: Node, env: Env) -> None:
        """`return <test>`: cosa si sa dei parametri quando la funzione risponde di si' e quando risponde di no."""
        if self.fn is None or self.parent is not None:
            return
        costante = bool(e) and e[0] in ("lit", "str")
        nega = costante and len(e) > 2 and not e[2]      # return false, null, ""
        if not costante and e:
            vere, false = self.prove_di(e, env)
            si, no = self._dei_parametri(self._apply(env, vere)), self._dei_parametri(self._apply(env, false))
        else:
            si = no = self._dei_parametri(env)
        if e and not nega:
            self.summary.vero = _anche(self.summary.vero, si)
        if not e or nega or not costante:
            self.summary.falso = _anche(self.summary.falso, no)
        self.summary.passa = _anche(self.summary.passa, self._dei_parametri(env))

    def _dei_parametri(self, env: Env) -> dict[str, frozenset]:
        out = {}
        for i, p in enumerate((self.fn.params if self.fn else [])[:MAX_PARAMS]):
            while p and p[0] in ("def", "tsprop"):
                p = p[2]
            v = env.get(p[2]) if p and p[0] == "id" else None
            if v is None:
                continue
            etichetta = v.labels.get(Param(str(i)))
            prove = etichetta[0] if etichetta else ALL
            if prove:
                out[str(i)] = prove
        return out

    def dopo_chiamata(self, e: Node, env: Env, ignorata: bool = False) -> None:
        """`controlla(url);`: se la funzione solleva un errore quando non va bene, da qui in poi si sa qualcosa. Se
        invece risponde si' o no e nessuno guarda la risposta (`ignorata`), si mette una nota."""
        e = senza_involucro(e)
        if not (e and e[0] == "call") or e[4]:
            return
        self.riga = e[1]
        funzioni = self._funzioni_di(e[2], env)
        if len(funzioni) != 1:
            return
        s = funzioni[0].summary
        for k, a in enumerate(e[3]):
            passa, vero = (s.passa or {}).get(str(k), NIENTE), (s.vero or {}).get(str(k), NIENTE)
            if ignorata and vero != ALL and (vero & ALL) - passa and s.falso is not None:
                passa |= {self.nota("risposta-ignorata")}
            if passa and passa != ALL:
                self.applica_qui(env, self.su(a, passa, env))

    def _solo_un_ramo(self, prove: Prove, riga: int, env: Env) -> None:
        """Il controllo c'e', ma chi non lo passa va avanti lo stesso: il dato dopo l'if e' quello di prima."""
        for nome, (p, _) in prove.items():
            forti = p & ALL
            v = env.get(nome)
            if forti and not ALL <= forti and v is not None and any(not forti <= c for c, _ in v.labels.values()):
                nota = replace(debole("solo-un-ramo", self.mod.path, riga), tipi=forti)
                env[nome] = v.prove(lambda c, forti=forti, nota=nota: c if forti <= c else c | {nota})

    def checked(self, node: Node, env: Env) -> str | None:
        """The variable (or chain of members) a test talks about: x, x.trim(), req.query.mode."""
        s = self.soggetto(node, env)
        return s.luoghi[0][0] if len(s.luoghi) == 1 else None

    # ------------------------------------------------------------- testi composti
    def componi(self, pezzi: list[str | Value]) -> Value:
        """Un testo fatto di pezzi in fila: ogni dato vale per il punto in cui finisce."""
        prima = ""
        dati: list[Value] = []
        fermo: bool | str | None = None   # il sito dell'indirizzo non viene da fuori
        for p in pezzi:
            if isinstance(p, str):
                prima += p
                continue
            p = p.plain()
            if fermo is None:
                fermo = sito_fermo(prima, bool(p.labels))
            elif fermo == "forse":
                fermo = prima.split(" x ")[-1][:1] in tuple("/?#:") or all(CON_BARRA in c for c, _ in p.labels.values())
            dati.append(p.prove(lambda c, prima=prima: messo(c, prima, self.mod.path, self.riga) | {"nosql"}) if p.labels else p)
            prima += " x "
        if fermo in (None, "forse") and re.match(r"(?i)https?://[^/\s]+[/?#]", prima) and " x " not in prima.split("/")[2]:
            fermo = True
        v = join(dati)
        if fermo is True:
            assoluto = re.match(r"(?i)(?:https?|wss?):", prima)
            v = v.cleaned({*SITO, "external", PROTOCOLLO} if assoluto else {*SITO, CON_BARRA})
        elif re.match(r"(?i)(?:https?|wss?|mailto|tel):", prima.lstrip()):
            v = v.cleaned({"external", PROTOCOLLO})
        return Value(dict(v.labels), sql=v.sql or bool(SQL_TEXT.search(prima)), html=v.html or bool(HTML_TEXT.search(prima)))
