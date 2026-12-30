"""Cosa succede a una richiesta prima di arrivare alla funzione di una rotta: middleware, schemi, funzioni che avvolgono.

`app.get("/x", valida(schema), asincrona(async (req, res) => ...))`: si risale dal punto in cui la funzione viene usata
fino alla registrazione della rotta, e si percorrono nell'ordine i middleware che la precedono. Conta solo cio' che e'
provato quando chiamano `next()`. Se la funzione viene registrata piu' volte vale solo cio' che e' provato ogni volta;
se compare in un punto che non si capisce, niente."""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from tcv.context import ProjectContext
from tcv.lingua import M_
from tcv.prove import schemi_js
from tcv.prove.cammino import TroppoLungo
from tcv.prove.dominio import (
    Elenco,
    Motivo,
    Oggetto,
    Stato,
    prova_da_modello,
    scritto,
    testi,
    unisci_stati,
)
from tcv.prove.libreria_js import PARTI, RICHIESTA
from tcv.tools.flow_base import Function, Module, _dotted
from tcv.tools.flow_js_operazioni import ROUTE_METHODS, SERVER_CALLS

if TYPE_CHECKING:
    from tcv.prove.cammino_js import CamminoJs
    from tcv.prove.javascript import ProveJavascript

MAX_GIRI = 6
_LEGGE_IL_CORPO = re.compile(r"(?:^|\.)(?:json|urlencoded|raw|text|multer|formidable|bodyParser|koaBody|single|array|fields|any|none)$|"
                             r"^(?:body-parser|multer|koa-body|express-fileupload)", re.IGNORECASE)
_PRIMA_FASTIFY = ("onRequest", "preParsing", "preValidation", "preHandler", "beforeHandler")
_CON_SCHEMI = {"celebrate.celebrate", "celebrate", "zod-express-middleware.validateRequest", "express-zod-api", "express-validation.validate"}
_NOMI_CTX = {"ctx", "context", "c"}
_NOMI_RICHIESTA = {"req", "request", "_req", "richiesta", "@richiesta"}
_NOMI_RISPOSTA = {"res", "response", "reply", "_res", "risposta"}


@dataclass
class Registrata:
    """Una volta in cui la funzione viene data a una rotta."""
    mod: Module
    chiamata: ast.Call | None = None
    nodo: ast.AST | None = None                                        # l'argomento che porta la funzione
    opzioni: ast.Dict | None = None                                    # fastify.route({ ... })
    avvolta_da: list[tuple[Module, ast.Call, ast.expr]] = field(default_factory=list)   # dalla piu' interna


def _sotto(davanti: str, percorso: str) -> bool:
    """`app.use("/api", f)` vale per la rotta `percorso`; un modello (`/:x`, `/a*`) non si prova a leggere."""
    if davanti in ("/", "*"):
        return True
    return not re.search(r"[:*(]", davanti) and (percorso == davanti or percorso.startswith(davanti.rstrip("/") + "/"))


class Rotte:
    def __init__(self, p: ProveJavascript):
        self.p = p
        self._genitori: dict[str, dict[int, ast.AST]] = {}
        self._indice: dict[str, list[tuple[Module, ast.expr]]] | None = None
        self._scritti: dict[str, list[tuple[Module, ast.expr]]] = {}   # il nome com'e' scritto -> i punti
        self._noti: dict[str, tuple[Stato, dict[int, Oggetto]]] = {}
        self._passati: dict[tuple, Stato] = {}

    # -------------------------------------------------------------- dove viene usata una funzione
    def genitore(self, mod: Module, n: ast.AST) -> ast.AST | None:
        if mod.path not in self._genitori:
            self._genitori[mod.path] = {id(f): x for x in ast.walk(mod.tree) for f in ast.iter_child_nodes(x)}
        return self._genitori[mod.path].get(id(n))

    def funzione_attorno(self, mod: Module, n: ast.AST) -> ast.AST | None:
        x = self.genitore(mod, n)
        while x is not None and not isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef)):
            x = self.genitore(mod, x)
        return x

    def indice(self) -> dict[str, list[tuple[Module, ast.expr]]]:
        """Nome completo -> i punti del progetto in cui compare."""
        if self._indice is None:
            self._indice = {}
            for mod in self.p.an.modules.values():
                if ProjectContext.is_test_path(mod.path) or ProjectContext.is_example_path(mod.path):
                    continue
                for n in ast.walk(mod.tree):
                    if not isinstance(n, (ast.Name, ast.Attribute)):
                        continue
                    self._scritti.setdefault(n.id if isinstance(n, ast.Name) else n.attr, []).append((mod, n))
                    if isinstance(n.ctx, ast.Load) and (pieno := self._pieno(mod, n)):
                        self._indice.setdefault(pieno, []).append((mod, n))
        return self._indice

    def _pieno(self, mod: Module, n: ast.expr) -> str | None:
        nome = _dotted(n)
        if nome is None or nome.startswith("@") and "@modulo" not in nome:
            return None
        testa, _, resto = nome.partition(".")
        dentro = self.funzione_attorno(mod, n)
        while dentro is not None:
            if self.p.legami_di(dentro).get(testa):
                q = self._qual(mod, dentro)
                return f"{q}.{nome}" if q else None
            dentro = self.funzione_attorno(mod, dentro)
        return self.p.nome_di_modulo(mod, testa, resto)

    def _qual(self, mod: Module, nodo: ast.AST) -> str | None:
        return self.p.qual_di_nodo.get(id(nodo))

    def _citazioni(self, fn: Function) -> list[tuple[Module, ast.expr]] | None:
        """Tutti i punti in cui la funzione e' nominata; None se il suo nome compare anche dove non si sa se e' lei."""
        nomi = self.p.nomi_fuori(fn)
        voci = [fn.qual]
        if fn.cls:
            voci += [f"{v}.{fn.node.name}" for v in self.p.istanze().get(fn.cls, [])]
            nomi = nomi | {fn.node.name}
        trovate = [x for v in voci for x in self.indice().get(v, [])]
        note = {id(n) for _, n in trovate}
        for nome in {*nomi, fn.node.name}:
            for mod, n in self._scritti.get(nome, []):
                if id(n) in note:
                    continue
                if isinstance(n, ast.Attribute) and nome in nomi:
                    return None
                if isinstance(n, ast.Name) and mod is fn.module and nome == fn.node.name and isinstance(n.ctx, ast.Load):
                    return None
        return trovate

    def registrazioni(self, fn: Function) -> list[Registrata] | None:
        citata = self._citazioni(fn)
        if not citata:
            return None
        out: list[Registrata] = []
        for mod, n in citata:
            trovate = self._risali(mod, n, 0)
            if trovate is None:
                return None
            out += trovate
        return out

    def _risali(self, mod: Module, n: ast.expr, giro: int) -> list[Registrata] | None:
        """Dalla funzione alla rotta: attraverso le funzioni che la avvolgono, le variabili, gli oggetti di funzioni."""
        su = self.genitore(mod, n)
        if giro > MAX_GIRI or su is None:
            return None
        if isinstance(su, ast.Attribute) and su.attr == "bind" and isinstance(ch := self.genitore(mod, su), ast.Call):
            return self._risali(mod, ch, giro + 1)
        if isinstance(su, ast.List) and isinstance(ch := self.genitore(mod, su), ast.Call) and _e_rotta(ch):
            return [Registrata(mod, ch, n)]
        if isinstance(su, ast.Dict):
            return self._in_oggetto(mod, su, n, giro)
        if isinstance(su, ast.Call) and any(a is n for a in su.args):
            if _e_rotta(su):
                return [Registrata(mod, su, n)]
            if (self._pieno(mod, su.func) or "") in SERVER_CALLS:
                return [Registrata(mod)]
            sopra = self._risali(mod, su, giro + 1)
            for r in sopra or []:
                r.avvolta_da.insert(0, (mod, su, n))
            return sopra
        if isinstance(su, ast.Assign) and su.value is n and isinstance(su.targets[0], ast.Name):
            return self._da_variabile(mod, su, su.targets[0].id, giro)
        if isinstance(su, ast.Return):
            return self._da_chi_la_restituisce(mod, su, giro)
        return None

    def _in_oggetto(self, mod: Module, d: ast.Dict, n: ast.expr, giro: int) -> list[Registrata] | None:
        su = self.genitore(mod, d)
        chiave = next((k.value for k, v in zip(d.keys, d.values, strict=True) if v is n and isinstance(k, ast.Constant)), None)
        if isinstance(su, ast.Call) and isinstance(su.func, ast.Attribute) and su.func.attr == "route" and chiave == "handler":
            return [Registrata(mod, su, n, opzioni=d)]
        if isinstance(su, ast.Assign) and isinstance(su.targets[0], ast.Name) and isinstance(self.genitore(mod, su), ast.Module) and chiave:
            return self._tutte(self.indice().get(f"{mod.name}.{su.targets[0].id}.{chiave}", []), giro)
        return None

    def _da_variabile(self, mod: Module, s: ast.Assign, nome: str, giro: int) -> list[Registrata] | None:
        """`const lista = asincrona(async (req, res) => ...)`."""
        fuori = self.funzione_attorno(mod, s)
        if self.p.legami_di(fuori or mod.tree).get(nome) != 1:
            return None
        base = self._qual(mod, fuori) if fuori is not None else mod.name
        usi = self.indice().get(f"{base}.{nome}", [])
        if not usi and fuori is None and nome in self.p.an.tradotti[mod.path].esporta.values():
            return [Registrata(mod)]   # offerta a chi carica il file (Next.js e simili): passa comunque da chi la avvolge
        return self._tutte(usi, giro)

    def _da_chi_la_restituisce(self, mod: Module, s: ast.Return, giro: int) -> list[Registrata] | None:
        """`const crea = (db) => async (req, res) => ...`: contano i punti in cui `crea` viene chiamata."""
        fn = self.p.an.functions.get(self._qual(mod, self.funzione_attorno(mod, s)) or "")
        chi = self._citazioni(fn) if fn is not None else None
        if not chi:
            return None
        chiamate = []
        for m, n in chi:
            ch = self.genitore(m, n)
            if not isinstance(ch, ast.Call) or ch.func is not n:
                return None
            chiamate.append((m, ch))
        return self._tutte(chiamate, giro)

    def _tutte(self, usi: list, giro: int) -> list[Registrata] | None:
        out: list[Registrata] = []
        for m, n in usi:
            trovate = self._risali(m, n, giro + 1)
            if trovate is None:
                return None
            out += trovate
        return out or None

    # -------------------------------------------------------------- cosa e' provato quando la funzione comincia
    def prima_di(self, fn: Function) -> tuple[Stato, dict[int, Oggetto]]:
        """(cio' che si sa della richiesta, il ruolo dei parametri per posizione)."""
        if fn.qual not in self._noti:
            self._noti[fn.qual] = (Stato(), {})   # una rotta che passa da se stessa
            passi, self.p._passi = self.p._passi, 0
            try:
                registrate = self.registrazioni(fn)
                if registrate:
                    fini = [self._effetti(r, 0) for r in registrate]
                    self._noti[fn.qual] = (_solo_richiesta(unisci_stati(fini)), _ruoli(fn))
            except TroppoLungo:
                pass
            finally:
                self.p._passi = passi
        return self._noti[fn.qual]

    def _effetti(self, r: Registrata, giro: int) -> Stato:
        stato = Stato()
        if r.chiamata is not None:
            stato = self._fino_a(r.mod, r.chiamata, r.nodo, stato, giro)
            if r.opzioni is not None:
                stato = self._opzioni(self._da(r.mod, r.opzioni), r.opzioni, stato)
        for mod, chiamata, nodo in reversed(r.avvolta_da):
            stato = self._avvolta(mod, chiamata, nodo, stato)
        return stato

    def _da(self, mod: Module, n: ast.AST) -> CamminoJs:
        fuori = self.funzione_attorno(mod, n)
        fn = self.p.an.functions.get(self._qual(mod, fuori) or "") if fuori is not None else None
        return self.p.PERCORSO(self.p, mod, fn, registra=False, livello=1)

    def _fino_a(self, mod: Module, ch: ast.Call, nodo: ast.AST | None, stato: Stato, giro: int) -> Stato:
        """La richiesta attraverso tutto cio' che viene prima di `nodo` in quella registrazione."""
        base, percorso, prima = _scomponi(ch, nodo)
        if giro < 3 and base is not None:
            stato = self._montato(mod, base, stato, giro)
        for x in self._istruzioni_prima(mod, ch):
            for u in _usi_di(x, base):
                stato = self._uso(mod, u, percorso, stato)
        for m in re.finditer(r":(\w+)\(((?:[^()]|\((?:\?:)?[^()]*\))+)\)", percorso or ""):
            qui = Motivo(M_("la rotta accetta per {nome} solo il modello {modello}", nome=m.group(1), modello=m.group(2)[:60]), mod.path, ch.lineno)
            p = prova_da_modello(f"^(?:{m.group(2)})$", True, False, qui)
            if p is not None:
                self.p.aggiungi_fatto(stato, (("dato", (RICHIESTA, "params", m.group(1))),), p)
        da = self._da(mod, ch)
        for m in prima:
            stato = self._opzioni(da, m, stato) if isinstance(m, ast.Dict) else self._passa(da, m, stato)
        return stato

    def _istruzioni_prima(self, mod: Module, n: ast.AST) -> Iterator[ast.stmt]:
        """Le istruzioni che di certo sono gia' state eseguite: quelle prima, nello stesso blocco o in quelli attorno."""
        livelli = []
        s: ast.AST | None = n
        while s is not None and not (s is not n and isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef))):
            su = self.genitore(mod, s)
            for nome in ("body", "orelse", "finalbody"):
                corpo = getattr(su, nome, None)
                if isinstance(corpo, list) and any(x is s for x in corpo):
                    livelli.append(corpo[:next(i for i, x in enumerate(corpo) if x is s)])
            s = su
        for corpo in reversed(livelli):
            yield from corpo

    def _montato(self, mod: Module, base: str, stato: Stato, giro: int) -> Stato:
        """`app.use("/api", controlla, rotte)`: cio' che viene prima delle rotte di un altro file."""
        if "." in base or self.p.legami_di(mod.tree).get(base) != 1:
            return stato
        montaggi = []
        for m, n in self.indice().get(f"{mod.name}.{base}", []):
            su = self.genitore(m, n)
            if isinstance(su, ast.Attribute):
                continue
            if not (isinstance(su, ast.Call) and isinstance(su.func, ast.Attribute) and su.func.attr in ("use", "register") and su.func.value is not n):
                return stato
            if m is mod and _dotted(su.func.value) == base:
                return stato
            montaggi.append((m, su, n))
        fini = [self._fino_a(m, ch, n, stato.copia(), giro + 1) for m, ch, n in montaggi]
        return unisci_stati(fini) or stato

    def _uso(self, mod: Module, ch: ast.Call, percorso: str | None, stato: Stato) -> Stato:
        """`app.use(controlla)`, `app.use("/api", controlla)`, `router.param("id", controlla)`, `addHook("preHandler", f)`."""
        if not isinstance(ch.func, ast.Attribute):
            return stato
        da, args = self._da(mod, ch), list(ch.args)
        primo = args[0].value if args and isinstance(args[0], ast.Constant) and isinstance(args[0].value, str) else None
        if ch.func.attr == "param":
            riguarda = len(args) == 2 and re.search(rf":{re.escape(primo or '')}\b", percorso or "")
            return self._passa(da, args[1], stato, parametro=primo or "") if riguarda else stato
        if ch.func.attr == "addHook":
            return self._passa(da, args[1], stato) if len(args) == 2 and primo in _PRIMA_FASTIFY else stato
        if primo is not None:
            args.pop(0)
            if percorso is None or not _sotto(primo, percorso):
                return stato
        elif args and isinstance(args[0], ast.List) and any(isinstance(x, ast.Constant) for x in args[0].elts):
            return stato
        for m in args:
            stato = self._passa(da, m, stato)
        return stato

    # -------------------------------------------------------------- un middleware
    def _passa(self, da: CamminoJs, m: ast.expr, stato: Stato, parametro: str | None = None) -> Stato:
        """Lo stato della richiesta quando il middleware la lascia proseguire."""
        if isinstance(m, ast.List):
            for x in m.elts:
                stato = self._passa(da, x, stato)
            return stato
        lontano = self._assegnato_a(da, m)
        if lontano is not None:
            return self._passa(self.p.PERCORSO(self.p, lontano[0], None, registra=False, livello=1), lontano[1], stato, parametro)
        trovata = self.p.funzione_da(da, m)
        if trovata is not None:
            return self._percorri_middleware(*trovata, stato, parametro)
        for a in sorted(da.val(m, Stato()), key=lambda x: isinstance(x, Oggetto) and x.tipo == "funzione"):
            stato = self._oggetto_middleware(da, m, a, stato)
        return stato

    def _oggetto_middleware(self, da: CamminoJs, m: ast.expr, a, stato: Stato) -> Stato:
        if isinstance(a, Elenco):   # una funzione che restituisce [regola, regola, controllo]
            for x in sorted(a.elementi, key=lambda y: isinstance(y, Oggetto) and y.tipo == "funzione"):
                stato = self._oggetto_middleware(da, m, x, stato)
            return stato
        if isinstance(a, Oggetto) and a.tipo == "catena":
            stato = stato.copia()
            schemi_js.in_attesa(stato, schemi_js.fatti_della_catena(a))
            return stato
        if isinstance(a, Oggetto) and a.tipo == "funzione" and (fn := self.p.funzione(str(a.dati))) is not None:
            return self._percorri_middleware(fn, self.p.definite_di(da, fn), stato, None)
        nome = da.nome_pieno(m.func if isinstance(m, ast.Call) else m, Stato()) or ""
        if nome in _CON_SCHEMI and isinstance(m, ast.Call) and m.args:
            return self._con_schemi(da, m, stato)
        if _LEGGE_IL_CORPO.search(nome):   # il corpo arriva adesso: i controlli di prima guardavano il vuoto
            stato = stato.copia()
            stato.fatti = {k: v for k, v in stato.fatti.items() if "body" not in _parti_di(k)}
        return stato

    def _con_schemi(self, da: CamminoJs, m: ast.Call, stato: Stato) -> Stato:
        """celebrate({ query: Joi.object({...}) }), validateRequest({ params: z.object({...}) })."""
        stato = stato.copia()
        for a in da.val(m.args[0], Stato()):
            for nome, v in a.campi if isinstance(a, Elenco) else ():
                parte = schemi_js.PARTI_FASTIFY.get(nome.lower())
                if parte is not None and len(v) == 1:
                    for k, p in schemi_js.fatti_di_parte(parte, next(iter(v))):
                        self.p.aggiungi_fatto(stato, k, p)
        return stato

    def _opzioni(self, da: CamminoJs, d: ast.Dict, stato: Stato) -> Stato:
        """Le opzioni di una rotta Fastify: lo schema e le funzioni da eseguire prima."""
        campi = {k.value: v for k, v in zip(d.keys, d.values, strict=True) if isinstance(k, ast.Constant)}
        if "attachValidation" in campi or None in d.keys:
            return stato
        stato = stato.copia()
        for quale in _PRIMA_FASTIFY:
            if quale == "preHandler":
                for k, p in schemi_js.fatti_di_fastify(da, d, da.val(d, Stato())):
                    self.p.aggiungi_fatto(stato, k, p)
            if quale in campi:
                stato = self._passa(da, campi[quale], stato)
        return stato

    def _assegnato_a(self, da: CamminoJs, m: ast.expr) -> tuple[Module, ast.expr] | None:
        """`const regole = [body("x").isInt(), controlla]`: la lista, o la chiamata, scritta altrove."""
        if not isinstance(m, (ast.Name, ast.Attribute)):
            return None
        pieno = da.nome_pieno(m, Stato()) or ""
        testa, _, nome = pieno.rpartition(".")
        mod = self.p.an.modules.get(testa)
        if mod is None or pieno in self.p.an.functions or self.p.legami_di(mod.tree).get(nome) != 1:
            return None
        e = self.p._assegnato(mod.tree.body, nome)
        return (mod, e) if isinstance(e, (ast.List, ast.Call)) else None

    def _percorri_middleware(self, fn: Function, inizio: Stato, stato: Stato, parametro: str | None) -> Stato:
        params = [x for x in fn.params if x != "this"]
        if len(params) == 4 and parametro is None:
            return stato   # (err, req, res, next): solo quando c'e' un errore
        chiave = (fn.qual, parametro, frozenset(inizio.nomi.items()), frozenset(stato.fatti.items()), frozenset(stato.nomi.items()))
        if chiave in self._passati:
            return self._passati[chiave]
        if self.p.in_corso(fn):
            return stato
        qui = Stato({**inizio.nomi, **dict.fromkeys(fn.params, scritto("None")), **stato.nomi}, dict(stato.fatti))
        ruoli = _ruoli(fn)
        for i, n in enumerate(params):
            if i in ruoli:
                qui.nomi[n] = frozenset({ruoli[i]})
        if parametro is not None and len(params) > 3:
            from tcv.prove.libreria_js import della_richiesta
            qui.nomi[params[3]] = della_richiesta("params", parametro)
        avanti: list[Stato | None] = []
        self.p.raccolte.append(avanti)
        try:
            c = self.p.percorri_con(self.p.PERCORSO(self.p, fn.module, None, registra=False, livello=1), fn, qui, registra=False)
        finally:
            self.p.raccolte.pop()
        self._passati[chiave] = fatto = self._quando_prosegue(c, avanti, stato, any(r.tipo == "prossimo" for i, r in ruoli.items() if i < len(params)))
        return fatto

    def _quando_prosegue(self, c: CamminoJs, avanti: list[Stato | None], stato: Stato, con_next: bool) -> Stato:
        fini = [st for _, _, st in c.ritorni] + ([c.finita] if c.finita is not None else [])
        if not con_next:   # Fastify: prosegue se la funzione finisce senza restituire una risposta
            avanti = [st for _, v, st in c.ritorni if testi(v) == ["None"]] + ([c.finita] if c.finita is not None else [])
            if len(avanti) != len(fini) and any(testi(v) is None and not _da_risposta(e) for e, v, _ in c.ritorni):
                avanti = []
        if avanti and None not in avanti:
            return _solo_richiesta(unisci_stati(avanti))
        out = stato.copia()   # non si sa quando prosegue: valgono solo i controlli di prima
        for n in {n for st in (*fini, *(x for x in avanti if x is not None)) for n, v in st.nomi.items()
                  if n.startswith("@") and stato.nomi.get(n) != v and n[1:].split(".")[0] in {"", *PARTI}}:
            out.nomi[n] = frozenset({next(iter(self.p.PERCORSO(self.p, c.modulo, None, registra=False).nuovo()))})
        return out

    # -------------------------------------------------------------- una funzione che ne avvolge un'altra
    def _avvolta(self, mod: Module, ch: ast.Call, nodo: ast.expr, stato: Stato) -> Stato:
        """`protetta(async (req, res) => ...)`: cosa e' provato quando la funzione che avvolge chiama quella dentro."""
        da = self._da(mod, ch)
        v = da.val(nodo, Stato())
        a = next(iter(v)) if len(v) == 1 else None
        if not (isinstance(a, Oggetto) and a.tipo == "funzione"):
            return stato
        prese: list = []
        da.cattura = {str(a.dati): prese}
        trovata = self.p.funzione_da(da, ch)
        if trovata is None:
            return stato
        fn, inizio = trovata
        qui = Stato({**inizio.nomi, **stato.nomi}, dict(stato.fatti))
        ruoli = _ruoli(fn)
        for i, n in enumerate(x for x in fn.params if x != "this"):
            qui.nomi[n] = frozenset({ruoli[i]}) if i in ruoli else scritto("None")
        if fn.node.args.vararg is not None:
            qui.nomi[fn.node.args.vararg.arg] = frozenset({Oggetto("argomenti")})
        self.p.percorri_con(da, fn, qui, registra=False)
        return _solo_richiesta(unisci_stati([s for _, _, s in prese])) if prese else stato


def _ruoli(fn: Function) -> dict[int, Oggetto]:
    """(req, res, next), (ctx, next), (err, req, res, next): cosa ricevono i parametri di una funzione di rotta."""
    params = [x for x in fn.params if x != "this"]
    if not params:
        return {}
    if len(params) == 4 and params[0].startswith("e"):
        return {1: Oggetto(RICHIESTA, ""), 2: Oggetto("risposta"), 3: Oggetto("prossimo")}
    if params[0] in _NOMI_CTX:
        return {0: Oggetto(RICHIESTA, "ctx"), 1: Oggetto("prossimo")}
    if len(params) == 2 and params[1] in ("next", "_next"):
        return {0: Oggetto(RICHIESTA, "ctx"), 1: Oggetto("prossimo")}
    return {0: Oggetto(RICHIESTA, ""), 1: Oggetto("risposta"), 2: Oggetto("prossimo")}


def ruolo_dal_nome(nome: str) -> Oggetto | None:
    if nome in _NOMI_RICHIESTA:
        return Oggetto(RICHIESTA, "")
    if nome in ("ctx", "context"):
        return Oggetto(RICHIESTA, "ctx")
    return Oggetto("risposta") if nome in _NOMI_RISPOSTA else None


def _parti_di(k) -> set[str]:
    return {p[1][1] for p in k if isinstance(p, tuple) and isinstance(p[1], tuple) and p[1][:1] == (RICHIESTA,)}


def _solo_richiesta(s: Stato | None) -> Stato:
    """Dello stato resta cio' che parla della richiesta: il resto sono variabili di un'altra funzione."""
    if s is None:
        return Stato()
    fatti = {k: v for k, v in s.fatti.items() if all(isinstance(p, str) or (isinstance(p[1], tuple) and p[1][:1] == (RICHIESTA,)) for p in k)}
    return Stato({n: s.visto(v) for n, v in s.nomi.items() if n == "@validati" or (n.startswith("@") and n[1:].split(".")[0] in {"", *PARTI})}, fatti)


def _e_percorso(e: ast.expr) -> bool:
    if isinstance(e, ast.Constant):
        return isinstance(e.value, str) and (e.value[:1] in ("/", "*", ":") or e.value == "")
    return isinstance(e, ast.JoinedStr) or (isinstance(e, ast.Call) and _dotted(e.func) == "@regex") or (
        isinstance(e, ast.List) and bool(e.elts) and all(_e_percorso(x) for x in e.elts))


def _catena_di_route(ch: ast.Call) -> ast.Call | None:
    """`router.route("/x").all(controlla).get(funzione)`: la chiamata a route."""
    x = ch.func.value if isinstance(ch.func, ast.Attribute) else None
    while isinstance(x, ast.Call) and isinstance(x.func, ast.Attribute):
        if x.func.attr == "route" and len(x.args) == 1 and _e_percorso(x.args[0]):
            return x
        x = x.func.value
    return None


def _e_rotta(ch: ast.Call) -> bool:
    if not isinstance(ch.func, ast.Attribute) or ch.func.attr not in {*ROUTE_METHODS, "use"}:
        return False
    if ch.func.attr == "use":
        return True
    return (len(ch.args) >= 2 and _e_percorso(ch.args[0])) or _catena_di_route(ch) is not None


def _scomponi(ch: ast.Call, nodo: ast.AST | None) -> tuple[str | None, str | None, list[ast.expr]]:
    """(il router, il percorso, cio' che viene prima della funzione)."""
    if not isinstance(ch.func, ast.Attribute):
        return None, None, []
    args = []
    for a in ch.args:
        if a is nodo:
            break
        if isinstance(a, ast.List) and any(x is nodo for x in a.elts):
            args += a.elts[:next(i for i, x in enumerate(a.elts) if x is nodo)]
            break
        args.append(a)
    route = _catena_di_route(ch)
    if route is not None:
        prima: list[ast.expr] = []
        x = ch.func.value
        while x is not route and isinstance(x, ast.Call) and isinstance(x.func, ast.Attribute):
            if x.func.attr in ("all", ch.func.attr):
                prima = [*x.args, *prima]
            x = x.func.value
        percorso = route.args[0]
        return _dotted(route.func.value) if isinstance(route.func, ast.Attribute) else None, _testo_del_percorso(percorso), [*prima, *args]
    primo = args.pop(0) if args and _e_percorso(args[0]) else None
    base = ch.func.value
    while isinstance(base, ast.Call) and isinstance(base.func, ast.Attribute):
        base = base.func.value
    return _dotted(base), _testo_del_percorso(primo), args


def _testo_del_percorso(e: ast.expr | None) -> str | None:
    return e.value if isinstance(e, ast.Constant) and isinstance(e.value, str) else None


def _usi_di(s: ast.stmt, base: str | None) -> list[ast.Call]:
    """Le chiamate use, param e addHook su quel router, anche in fila: `app.use(a).use(b)`."""
    out: list[ast.Call] = []
    e = s.value if isinstance(s, ast.Expr) else None
    e = e.value if isinstance(e, ast.Await) else e
    while isinstance(e, ast.Call) and isinstance(e.func, ast.Attribute):
        if e.func.attr in ("use", "param", "addHook"):
            out.insert(0, e)
        e = e.func.value
    return out if base is not None and isinstance(e, (ast.Name, ast.Attribute)) and _dotted(e) == base else []


def _da_risposta(e: ast.expr | None) -> bool:
    """`return reply.code(400).send()`: la risposta e' gia' partita."""
    while isinstance(e, (ast.Call, ast.Attribute, ast.Await)):
        e = e.func if isinstance(e, ast.Call) else e.value
    return isinstance(e, ast.Name) and e.id in _NOMI_RISPOSTA
