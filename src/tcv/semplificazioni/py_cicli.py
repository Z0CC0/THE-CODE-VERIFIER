"""I cicli Python che una funzione della libreria o una comprensione dicono in una riga.

Per ognuno ci si chiede che cosa vede chi legge dopo: la variabile del ciclo, la lista riempita a meta' da un errore,
un generatore letto fino in fondo. Dove la risposta dipende da una condizione, il livello e' `check` e il rischio dice
quale; dove il risultato cambierebbe, la proposta non esce.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass

from tcv.lingua import M_, Testo
from tcv.semplificazioni.base import CHECK, SAFE
from tcv.semplificazioni.py_forma import Cambio, Involucro, Scelta, impagina
from tcv.semplificazioni.py_giro import Giro, leggi_giro
from tcv.semplificazioni.py_modulo import FUNZIONI, Modulo
from tcv.semplificazioni.py_testo import (E, NonSiPuo, Scrittore, con_forza, leggibile, negata, nome, rilegge,
                                          semplice, senza_effetti)

RIGHE_IN_MEZZO = 8  # fra `out = []` e il ciclo: oltre, chi legge non le vede piu' insieme


@dataclass
class Punto:
    """Un ciclo nel suo posto: il blocco che lo contiene, cio' che c'e' prima e dopo."""

    mod: Modulo
    ambito: ast.AST
    blocco: list[ast.stmt]
    i: int

    @property
    def ciclo(self) -> ast.For:
        return self.blocco[self.i]

    @property
    def dopo(self) -> ast.stmt | None:
        return self.blocco[self.i + 1] if self.i + 1 < len(self.blocco) else None

    @property
    def rientro(self) -> str:
        r = self.mod.rientro(self.ciclo)
        if r is None:
            raise NonSiPuo
        return r

    def iniziale(self, variabile: str) -> tuple[int, ast.expr, str] | None:
        """`variabile = valore` appena prima del ciclo (o poche righe piu' su, se in mezzo nessuno la nomina):
        (posto nel blocco, valore, testo fino all'uguale compreso)."""
        for j in range(self.i - 1, -1, -1):
            s = self.blocco[j]
            letto = _assegnamento(s, variabile)
            if letto is not None:
                lontano = self.ciclo.lineno - s.end_lineno - 1
                if lontano > RIGHE_IN_MEZZO:
                    return None
                scr = Scrittore(self.mod)
                testa = f"{variabile} = "
                if isinstance(s, ast.AnnAssign):
                    testa = f"{variabile}: {scr.di(s.annotation).testo} = "
                return j, letto, testa
            if any(isinstance(n, ast.Name) and n.id == variabile for n in ast.walk(s)):
                return None
        return None


def _assegnamento(s: ast.stmt, variabile: str) -> ast.expr | None:
    """Il valore di `variabile = valore` (anche con l'annotazione)."""
    if isinstance(s, ast.Assign) and len(s.targets) == 1 and isinstance(s.targets[0], ast.Name):
        return s.value if s.targets[0].id == variabile else None
    if isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name) and s.target.id == variabile:
        return s.value
    return None


def _costante(nodo: ast.AST | None, *valori) -> bool:
    return isinstance(nodo, ast.Constant) and any(nodo.value is v or (type(nodo.value) is type(v) and nodo.value == v)
                                                  for v in valori)


def _di_riserva(nodo: ast.expr | None) -> bool:
    """Un valore che si puo' calcolare sempre, anche quando non serve: fisso, un nome, una lista vuota."""
    if nodo is None or isinstance(nodo, (ast.Constant, ast.Name)):
        return True
    if isinstance(nodo, ast.UnaryOp):
        return isinstance(nodo.operand, ast.Constant)
    if isinstance(nodo, (ast.List, ast.Tuple)):
        return all(_di_riserva(e) for e in nodo.elts)
    return isinstance(nodo, ast.Dict) and not nodo.keys


def _nome_letto(s: ast.stmt) -> str:
    """Il nome assegnato da `x = ...` con un solo bersaglio, o «»."""
    ok = isinstance(s, ast.Assign) and len(s.targets) == 1 and isinstance(s.targets[0], ast.Name)
    return s.targets[0].id if ok else ""


# ---------------------------------------------------------------- frasi dette in piu' punti
def _si_ferma(funzione: str, sorgente: E) -> Testo:
    return M_("`{funzione}` si ferma al primo elemento che decide, il ciclo di oggi legge `{sorgente}` fino in fondo: e' "
              "uguale se finire di leggerlo non serve ad altro (un generatore usato anche dopo, una condizione che "
              "cambia qualcosa)", funzione=funzione, sorgente=sorgente.testo)


def _a_meta(variabile: str) -> Testo:
    return M_("se il ciclo si interrompe per un errore, il `try` intorno oggi trova in `{nome}` cio' che c'era gia'; "
              "dopo ci trova il valore di prima del ciclo", nome=variabile)


# ---------------------------------------------------------------- any, all, in
def _riletto_uguale(p: Punto, sorgente: ast.expr) -> bool:
    """Fermarsi prima non si nota: la sorgente e' una lista, una tupla, un dizionario... che si rilegge da capo."""
    if isinstance(sorgente, (ast.List, ast.Tuple, ast.Set, ast.Dict, ast.ListComp, ast.SetComp, ast.DictComp)):
        return True
    if isinstance(sorgente, ast.Call):
        f = sorgente.func
        if isinstance(f, ast.Name):
            return f.id in ("range", "sorted", "list", "tuple", "set", "dict", "frozenset")
        return isinstance(f, ast.Attribute) and f.attr in ("split", "splitlines", "values", "keys", "items", "rsplit")
    if isinstance(sorgente, ast.Name):
        valori = p.mod.valori_di(sorgente.id, p.ambito)
        if valori is not None:
            return all(not isinstance(v, ast.Name) and _riletto_uguale(p, v) for v in valori)
        return p.mod.annotazione(sorgente.id, p.ambito).split("[")[0] in ("list", "tuple", "set", "dict", "frozenset",
                                                                           "str")
    return False


def _in_lista(p: Punto, giro: Giro, cond: E) -> str | None:
    """`any(x == "a" for x in voci)` -> `"a" in voci`, solo se `voci` e' di sicuro una lista e il valore e' fisso."""
    n, bersaglio = cond.nodo, giro.ciclo.target
    if not (isinstance(n, ast.Compare) and len(n.ops) == 1 and isinstance(n.ops[0], ast.Eq)
            and isinstance(bersaglio, ast.Name)):
        return None
    lati = [n.left, n.comparators[0]]
    fisso = next((x for x in lati if isinstance(x, ast.Constant) and isinstance(x.value, (str, int))), None)
    if fisso is None or not any(isinstance(x, ast.Name) and x.id == bersaglio.id for x in lati):
        return None
    s = giro.ciclo.iter
    e_lista = (isinstance(s, (ast.List, ast.Tuple, ast.ListComp))
               or isinstance(s, ast.Call) and isinstance(s.func, ast.Attribute) and s.func.attr in ("split",
                                                                                                    "splitlines")
               or isinstance(s, ast.Name) and all(isinstance(v, (ast.List, ast.Tuple, ast.ListComp))
                                                  for v in p.mod.valori_di(s.id, p.ambito) or [s]))
    return f"{giro.scrittore.di(fisso).testo} in {con_forza(giro.sorgente, 7)}" if e_lista else None


def _vero_falso(p: Punto, giro: Giro, testa: str, vero: bool, tolti: list[ast.stmt], ferma: bool,
                in_mezzo: list[ast.stmt], variabile: str = "") -> Cambio:
    """`testa` + any/all: con `vero` il ciclo da' True appena trova, altrimenti da' False appena trova."""
    if giro.cond is None:
        raise NonSiPuo
    cond, funzione = giro.cond, "any"
    if not vero:
        girata = negata(cond)
        if girata.testo.startswith("not ("):
            testa += "not "
        else:
            cond, funzione = girata, "all"
    diretto = _in_lista(p, giro, giro.cond) if vero else None
    if diretto:
        dopo = f"{p.rientro}{testa}{diretto}"
        if len(dopo) > p.mod.limite:
            raise NonSiPuo
        funzione = "in"
    else:
        scelta = Scelta(cond, giro.bersaglio, giro.sorgente, None)
        dopo = impagina(testa, scelta, Involucro(f"{funzione}(", ")"), p.rientro, p.mod.limite)
    rischio = None
    if not ferma and not (senza_effetti(cond.nodo) and _riletto_uguale(p, giro.ciclo.iter)):
        rischio = _si_ferma(funzione, giro.sorgente)
    elif variabile and p.mod.visto_a_meta(variabile, p.ambito, p.ciclo):
        rischio = _a_meta(variabile)
    return Cambio("any-all", tolti, dopo,
                  M_("il ciclo chiede solo se un elemento va bene: `{funzione}` lo dice in un'espressione",
                     funzione=funzione), rischio=rischio, unite=giro.scrittore.unite, in_mezzo=in_mezzo)


# ---------------------------------------------------------------- il ciclo che finisce con return
def con_return(p: Punto, giro: Giro) -> Cambio | None:
    """`for x in y: if ...: return ...` e poi `return ...`."""
    if len(giro.finale) != 1 or not isinstance(giro.finale[0], ast.Return) or not isinstance(p.ambito, FUNZIONI):
        return None
    valore, dopo = giro.finale[0].value, p.dopo
    if isinstance(dopo, ast.Return):
        riserva, tolti = dopo.value, [p.ciclo, dopo]
    elif dopo is None and p.blocco is p.ambito.body and not isinstance(p.ambito.body[0], ast.Pass):
        riserva, tolti = None, [p.ciclo]
    else:
        return None
    _niente_yield(p.ambito)
    if _costante(valore, True, False) and _costante(riserva, True, False) and valore.value is not riserva.value:
        return _vero_falso(p, giro, "return ", valore.value, tolti, True, [])
    if valore is None or not giro.dipende(valore) or not _di_riserva(riserva):
        return None
    return _primo(giro, p, "return ", valore, riserva, tolti, [])


def _niente_yield(funzione: ast.AST) -> None:
    """In un generatore `return valore` e' un'altra cosa: non si tocca."""
    pila = list(funzione.body)
    while pila:
        n = pila.pop()
        if isinstance(n, (ast.Yield, ast.YieldFrom)):
            raise NonSiPuo
        if not isinstance(n, (*FUNZIONI, ast.Lambda, ast.ClassDef)):
            pila.extend(ast.iter_child_nodes(n))


def _primo(giro: Giro, p: Punto, testa: str, valore: ast.expr, riserva: ast.expr | None, tolti: list[ast.stmt],
           in_mezzo: list[ast.stmt], variabile: str = "") -> Cambio:
    elemento = giro.espr(valore)
    if giro.cond is None or not leggibile(elemento.nodo, giro.cond.nodo):
        raise NonSiPuo
    altro = giro.scrittore.di(riserva).testo if riserva is not None else "None"
    scelta = Scelta(elemento, giro.bersaglio, giro.sorgente, giro.cond)
    dopo = impagina(testa, scelta, Involucro("next(", ")", [altro]), p.rientro, p.mod.limite)
    rischio = _a_meta(variabile) if variabile and p.mod.visto_a_meta(variabile, p.ambito, p.ciclo) else None
    return Cambio("first-match", tolti, dopo,
                  M_("il ciclo cerca il primo elemento che va bene: `next(..., {riserva})` lo prende in un'espressione",
                     riserva=altro), rischio=rischio, unite=giro.scrittore.unite, in_mezzo=in_mezzo)


# ---------------------------------------------------------------- il ciclo che mette un segnale
def con_segnale(p: Punto, giro: Giro) -> Cambio | None:
    """`trovato = False`, poi `if ...: trovato = True` (con o senza break)."""
    f = giro.finale
    ferma = len(f) == 2 and isinstance(f[1], ast.Break)
    variabile = _nome_letto(f[0]) if len(f) == 1 or ferma else ""
    if not variabile or giro.cond is None:
        return None
    valore = f[0].value
    trovato = p.iniziale(variabile)
    if trovato is None or _letta_nel_ciclo(giro, variabile, 1):
        return None
    j, prima, testa = trovato
    tolti, in_mezzo = [p.blocco[j], p.ciclo], p.blocco[j + 1:p.i]
    if _costante(valore, True, False) and _costante(prima, True, False) and valore.value is not prima.value:
        return _vero_falso(p, giro, testa, valore.value, tolti, ferma, in_mezzo, variabile)
    if ferma and giro.dipende(valore) and _di_riserva(prima):
        return _primo(giro, p, testa, valore, prima, tolti, in_mezzo, variabile)
    return None


def _letta_nel_ciclo(giro: Giro, variabile: str, previste: int) -> bool:
    """Il ciclo nomina `variabile` piu' volte di quelle previste: il risultato parziale gli serve."""
    return sum(isinstance(n, ast.Name) and n.id == variabile for n in ast.walk(giro.ciclo)) != previste


# ---------------------------------------------------------------- riempire una lista, un insieme, un dizionario
@dataclass
class _Messo:
    """Cio' che il ciclo aggiunge: a quale variabile, con che modo, che cosa."""

    variabile: str
    modo: str               # append, add, setitem
    valori: list[ast.expr]


_VUOTI = {"append": "list", "add": "set", "setitem": "dict"}


def _messo(s: ast.stmt) -> _Messo | None:
    if isinstance(s, ast.Expr) and isinstance(s.value, ast.Call):
        c = s.value
        if (isinstance(c.func, ast.Attribute) and c.func.attr in ("append", "add") and len(c.args) == 1
                and not c.keywords and isinstance(c.func.value, ast.Name) and not isinstance(c.args[0], ast.Starred)):
            return _Messo(c.func.value.id, c.func.attr, c.args)
    if isinstance(s, ast.Assign) and len(s.targets) == 1 and isinstance(s.targets[0], ast.Subscript) \
            and isinstance(s.targets[0].value, ast.Name) and not isinstance(s.targets[0].slice, ast.Slice):
        return _Messo(s.targets[0].value.id, "setitem", [s.targets[0].slice, s.value])
    return None


def _vuoto(nodo: ast.expr | None) -> str:
    """Il tipo di `[]`, `list()`, `{}`, `dict()`, `set()`; «» per tutto il resto."""
    if isinstance(nodo, ast.List) and not nodo.elts:
        return "list"
    if isinstance(nodo, ast.Dict) and not nodo.keys:
        return "dict"
    if isinstance(nodo, ast.Call) and isinstance(nodo.func, ast.Name) and not nodo.args and not nodo.keywords:
        return nodo.func.id if nodo.func.id in ("list", "dict", "set") else ""
    return ""


def con_raccolta(p: Punto, giro: Giro) -> Cambio | None:
    """`out = []`, poi `out.append(...)` a ogni giro; o `return out` subito dopo."""
    messo = _messo(giro.finale[0]) if len(giro.finale) == 1 else None
    if messo is None or _letta_nel_ciclo(giro, messo.variabile, 1):
        return None
    valori = [giro.espr(v) for v in messo.valori]
    if not leggibile(*(v.nodo for v in valori), *([giro.cond.nodo] if giro.cond else [])):
        raise NonSiPuo
    elemento = valori[0]
    if messo.modo == "setitem":
        elemento = E(f"{valori[0].testo}: {valori[1].testo}", valori[1].nodo)
    scelta = Scelta(elemento, giro.bersaglio, giro.sorgente, giro.cond)
    trovato = p.iniziale(messo.variabile)
    if trovato is None or _vuoto(trovato[1]) != _VUOTI[messo.modo]:
        return _aggiunge(p, giro, messo, scelta)
    j, _prima, testa = trovato
    tolti, in_mezzo, rischio = [p.blocco[j], p.ciclo], p.blocco[j + 1:p.i], None
    dopo = p.dopo
    if isinstance(dopo, ast.Return) and isinstance(dopo.value, ast.Name) and dopo.value.id == messo.variabile \
            and not in_mezzo and not p.mod.serve_fuori(messo.variabile, p.ambito, p.blocco,
                                                       [p.blocco[j], p.ciclo, dopo]):
        tolti, testa = [p.blocco[j], p.ciclo, dopo], "return "
    elif p.mod.visto_a_meta(messo.variabile, p.ambito, p.ciclo):
        rischio = _a_meta(messo.variabile)
    apri, chiudi = ("[", "]") if messo.modo == "append" else ("{", "}")
    if messo.modo == "append" and giro.cond is None and _identico(elemento, giro):
        apri, chiudi, scelta = "list(", ")", None
    if scelta is None:
        testo = f"{p.rientro}{testa}{apri}{giro.sorgente.testo}{chiudi}"
        if len(testo) > p.mod.limite:
            raise NonSiPuo
    else:
        testo = impagina(testa, scelta, Involucro(apri, chiudi), p.rientro, p.mod.limite)
    return Cambio("comprehension", tolti, testo, _messaggio_raccolta(messo.modo),
                  rischio=rischio or _ordine_chiave(messo, valori), unite=giro.scrittore.unite, in_mezzo=in_mezzo)


def _identico(elemento: E, giro: Giro) -> bool:
    return isinstance(giro.ciclo.target, ast.Name) and isinstance(elemento.nodo, ast.Name) \
        and elemento.nodo.id == giro.ciclo.target.id


def _messaggio_raccolta(modo: str) -> Testo:
    if modo == "append":
        return M_("il ciclo serve solo a riempire una lista: una comprensione la scrive in un'espressione")
    if modo == "add":
        return M_("il ciclo serve solo a riempire un insieme: una comprensione lo scrive in un'espressione")
    return M_("il ciclo serve solo a riempire un dizionario: una comprensione lo scrive in un'espressione")


def _ordine_chiave(messo: _Messo, valori: list[E]) -> Testo | None:
    """In `d[chiave] = valore` si calcola prima il valore, in `{chiave: valore}` prima la chiave."""
    if messo.modo != "setitem" or any(semplice(v.nodo) or senza_effetti(v.nodo) for v in valori):
        return None
    return M_("la comprensione calcola prima la chiave e poi il valore, oggi e' il contrario: e' uguale se le due "
              "chiamate non si influenzano")


def _aggiunge(p: Punto, giro: Giro, messo: _Messo, scelta: Scelta) -> Cambio | None:
    """La raccolta esiste gia': `out.extend(...)`, `visti.update(...)`."""
    v = messo.variabile
    apri, chiudi = {"append": (f"{v}.extend(", ")"), "add": (f"{v}.update(", ")"),
                    "setitem": (f"{v}.update({{", "})")}[messo.modo]
    valori = p.mod.valori_di(v, p.ambito)
    tipo = _VUOTI[messo.modo]
    sicuro = valori is not None and all(_tipo(x) == tipo for x in valori)
    if not sicuro and messo.modo != "append":
        return None  # .add e x[...] = ... ce li hanno anche oggetti che non sono insiemi o dizionari
    rischio = None if sicuro else M_("vale se `{nome}` e' una lista (o un altro oggetto che ha `extend`)", nome=v)
    if messo.modo == "setitem" and p.mod.visto_a_meta(v, p.ambito, p.ciclo):
        rischio = _a_meta(v)
    testo = impagina("", scelta, Involucro(apri, chiudi), p.rientro, p.mod.limite)
    return Cambio("comprehension", [p.ciclo], testo,
                  M_("il ciclo aggiunge a `{nome}` un elemento alla volta: `{metodo}` li aggiunge tutti insieme",
                     nome=v, metodo="extend" if messo.modo == "append" else "update"),
                  rischio=rischio or _ordine_chiave(messo, [scelta.elemento] if len(messo.valori) == 1 else
                                                    [E("", x) for x in messo.valori]),
                  unite=giro.scrittore.unite)


def _tipo(nodo: ast.expr) -> str:
    """list, set, dict o «» per il valore di un assegnamento."""
    if isinstance(nodo, (ast.List, ast.ListComp)):
        return "list"
    if isinstance(nodo, (ast.Dict, ast.DictComp)):
        return "dict"
    if isinstance(nodo, (ast.Set, ast.SetComp)):
        return "set"
    if isinstance(nodo, ast.Call) and isinstance(nodo.func, ast.Name) and nodo.func.id in ("list", "dict", "set"):
        return nodo.func.id
    return "list" if isinstance(nodo, ast.Call) and nodo.func and isinstance(nodo.func, ast.Name) \
        and nodo.func.id == "sorted" else ""


# ---------------------------------------------------------------- sommare, contare, unire testi
def con_somma(p: Punto, giro: Giro) -> Cambio | None:
    """`n = 0` e `n += ...`; `testo = ""` e `testo += ...`."""
    s = giro.finale[0]
    if len(giro.finale) != 1 or not (isinstance(s, ast.AugAssign) and isinstance(s.op, ast.Add)
                                     and isinstance(s.target, ast.Name)):
        return None
    variabile = s.target.id
    trovato = p.iniziale(variabile)
    if trovato is None or _letta_nel_ciclo(giro, variabile, 1):
        return None
    j, prima, testa = trovato
    elemento = giro.espr(s.value)
    if not leggibile(elemento.nodo, *([giro.cond.nodo] if giro.cond else [])):
        raise NonSiPuo
    scelta = Scelta(elemento, giro.bersaglio, giro.sorgente, giro.cond)
    tolti, in_mezzo = [p.blocco[j], p.ciclo], p.blocco[j + 1:p.i]
    rischio = _a_meta(variabile) if p.mod.visto_a_meta(variabile, p.ambito, p.ciclo) else None
    dopo = p.dopo
    if isinstance(dopo, ast.Return) and isinstance(dopo.value, ast.Name) and dopo.value.id == variabile \
            and not in_mezzo and not p.mod.serve_fuori(variabile, p.ambito, p.blocco, [p.blocco[j], p.ciclo, dopo]):
        tolti, testa, rischio = [p.blocco[j], p.ciclo, dopo], "return ", None
    if _costante(prima, ""):
        if not _e_testo(elemento.nodo):
            return None
        involucro = Involucro('"".join(', ")")
        messaggio = M_("il ciclo attacca un pezzo di testo alla volta: `\"\".join(...)` li unisce in un'espressione")
    elif _costante(prima, 0, 0.0):
        intero = _e_intero(elemento.nodo)
        involucro = Involucro("sum(", ")", [] if isinstance(prima.value, int) else ["0.0"])
        messaggio = M_("il ciclo fa solo una somma: `sum(...)` la scrive in un'espressione")
        if not intero:
            rischio = M_("se si sommano numeri con la virgola, da Python 3.12 `sum` arrotonda meglio del ciclo e "
                         "l'ultima cifra puo' cambiare")
    else:
        return None
    return Cambio("sum-count", tolti, impagina(testa, scelta, involucro, p.rientro, p.mod.limite), messaggio,
                  rischio=rischio, unite=giro.scrittore.unite, in_mezzo=in_mezzo)


def _e_testo(n: ast.expr) -> bool:
    if isinstance(n, ast.JoinedStr) or isinstance(n, ast.Constant) and isinstance(n.value, str):
        return True
    if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
        return _e_testo(n.left) or _e_testo(n.right)
    if isinstance(n, ast.Call):
        f = n.func
        return isinstance(f, ast.Name) and f.id in ("str", "chr", "repr") or \
            isinstance(f, ast.Attribute) and isinstance(f.value, ast.Constant) and isinstance(f.value.value, str) \
            and f.attr in ("join", "format")
    return False


def _e_intero(n: ast.expr) -> bool:
    if isinstance(n, ast.Constant):
        return isinstance(n.value, int)
    if isinstance(n, ast.Call) and isinstance(n.func, ast.Name):
        return n.func.id in ("len", "int", "ord")
    if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute):
        return n.func.attr == "count" and len(n.args) == 1
    if isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Add, ast.Sub, ast.Mult)):
        return _e_intero(n.left) and _e_intero(n.right)
    return isinstance(n, ast.IfExp) and _e_intero(n.body) and _e_intero(n.orelse)


# ---------------------------------------------------------------- il piu' grande, il piu' piccolo
def con_massimo(p: Punto, giro: Giro) -> Cambio | None:
    """`if migliore is None or x.voto > migliore.voto: migliore = x`."""
    s = giro.finale[0]
    if len(giro.finale) != 1 or giro.cond is not None or not isinstance(s, ast.If) or s.orelse or len(s.body) != 1:
        return None
    variabile, x = _nome_letto(s.body[0]), giro.ciclo.target
    if not variabile or not isinstance(x, ast.Name) or not isinstance(s.body[0].value, ast.Name) \
            or s.body[0].value.id != x.id:
        return None
    confronto = _senza_primo(s.test, variabile)
    trovato = p.iniziale(variabile)
    if confronto is None or trovato is None or not _costante(trovato[1], None):
        return None
    chiave = _stessa_chiave(confronto, x.id, variabile)
    if chiave is None or not leggibile(chiave) or not senza_effetti(chiave):
        return None
    j, _prima, testa = trovato
    funzione = "max" if isinstance(confronto.ops[0], ast.Gt) else "min"
    e = giro.scrittore.di(chiave)
    nuda = isinstance(chiave, ast.Name)
    dopo = f"{p.rientro}{testa}{funzione}({giro.scrittore.di(giro.ciclo.iter).testo}, " \
           f"{'' if nuda else f'key=lambda {x.id}: {e.testo}, '}default=None)"
    if len(dopo) > p.mod.limite:
        raise NonSiPuo
    rischio = M_("vale se nessun elemento e' None: `{funzione}` li confronta tutti, il ciclo ricomincia da capo dopo un "
                 "None", funzione=funzione) if nuda else None
    if p.mod.visto_a_meta(variabile, p.ambito, p.ciclo):
        rischio = _a_meta(variabile)
    return Cambio("sum-count", [p.blocco[j], p.ciclo], dopo,
                  M_("il ciclo cerca l'elemento piu' alto o piu' basso: `{funzione}(...)` lo trova in un'espressione",
                     funzione=funzione), rischio=rischio, unite=giro.scrittore.unite, in_mezzo=p.blocco[j + 1:p.i])


def _senza_primo(test: ast.expr, variabile: str) -> ast.Compare | None:
    """Da `best is None or a > b` il confronto `a > b`."""
    if not (isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or) and len(test.values) == 2):
        return None
    primo, c = test.values
    vuoto = (isinstance(primo, ast.Compare) and isinstance(primo.left, ast.Name) and primo.left.id == variabile
             and isinstance(primo.ops[0], ast.Is) and _costante(primo.comparators[0], None))
    return c if vuoto and isinstance(c, ast.Compare) and len(c.ops) == 1 and isinstance(c.ops[0], (ast.Gt, ast.Lt)) \
        else None


def _stessa_chiave(c: ast.Compare, x: str, migliore: str) -> ast.expr | None:
    """`x.voto > migliore.voto`: la stessa espressione, prima sull'elemento e poi sul migliore."""
    sinistra, destra = ast.unparse(c.left), ast.unparse(c.comparators[0])
    usa_x = any(isinstance(n, ast.Name) and n.id == x for n in ast.walk(c.left))
    usa_altro = any(isinstance(n, ast.Name) and n.id == migliore for n in ast.walk(c.left))
    if not usa_x or usa_altro:
        return None
    girata = _Rinomina(x, migliore).visit(ast.parse(sinistra, mode="eval").body)
    return c.left if ast.unparse(girata) == destra else None


class _Rinomina(ast.NodeTransformer):
    def __init__(self, da: str, a: str):
        self.da, self.a = da, a

    def visit_Name(self, n: ast.Name):
        return ast.Name(self.a, n.ctx) if n.id == self.da else n


# ---------------------------------------------------------------- togliere i doppioni
def con_doppioni(p: Punto, giro: Giro) -> Cambio | None:
    """`if x not in visti: visti.add(x); out.append(x)`: e' `list(dict.fromkeys(...))`."""
    if giro.cond is None or not 1 <= len(giro.finale) <= 2:
        return None
    messi = [_messo(s) for s in giro.finale]
    if any(m is None or m.modo == "setitem" for m in messi):
        return None
    lista = next((m for m in messi if m.modo == "append"), None)
    segno = next((m for m in messi if m.modo == "add"), lista)
    if lista is None or len(messi) == 2 and segno is lista:
        return None
    elemento, visto = giro.espr(lista.valori[0]), giro.espr(segno.valori[0])
    n = giro.cond.nodo
    if not (isinstance(n, ast.Compare) and len(n.ops) == 1 and isinstance(n.ops[0], ast.NotIn)
            and rilegge(segno.variabile, n.comparators[0]) and rilegge(elemento.testo, n.left)
            and rilegge(visto.testo, n.left) and senza_effetti(n.left)):
        return None
    return _senza_doppioni(p, giro, lista.variabile, segno.variabile, elemento)


def _senza_doppioni(p: Punto, giro: Giro, lista: str, segno: str, elemento: E) -> Cambio | None:
    trovato, altro = p.iniziale(lista), p.iniziale(segno)
    if trovato is None or altro is None or _vuoto(trovato[1]) != "list" \
            or _vuoto(altro[1]) != ("list" if segno == lista else "set"):
        return None
    primo = min(trovato[0], altro[0])
    if p.i - primo != (1 if segno == lista else 2):  # le due righe vuote subito prima, senza altro in mezzo
        return None
    tolti, testa = [*p.blocco[primo:p.i], p.ciclo], trovato[2]
    if segno != lista and p.mod.serve_fuori(segno, p.ambito, p.blocco, tolti):
        return None
    dopo, rischio = p.dopo, None
    if isinstance(dopo, ast.Return) and isinstance(dopo.value, ast.Name) and dopo.value.id == lista \
            and not p.mod.serve_fuori(lista, p.ambito, p.blocco, [*tolti, dopo]):
        tolti, testa = [*tolti, dopo], "return "
    elif p.mod.visto_a_meta(lista, p.ambito, p.ciclo):
        rischio = _a_meta(lista)
    if segno == lista:
        rischio = M_("vale se gli elementi si possono mettere in un insieme (testi, numeri, tuple): con liste o "
                     "dizionari `dict.fromkeys` solleva TypeError")
    if _identico(elemento, giro):
        testo = f"{p.rientro}{testa}list(dict.fromkeys({giro.scrittore.di(giro.ciclo.iter).testo}))"
        if len(testo) > p.mod.limite:
            raise NonSiPuo
    else:
        testo = impagina(testa, Scelta(elemento, giro.bersaglio, giro.sorgente, None),
                         Involucro("list(dict.fromkeys(", "))"), p.rientro, p.mod.limite)
    return Cambio("stdlib", tolti, testo,
                  M_("il ciclo toglie i doppioni a mano: `dict.fromkeys` li toglie e tiene l'ordine"),
                  rischio=rischio, unite=giro.scrittore.unite)


# ---------------------------------------------------------------- contare e raggruppare in un dizionario
_FUNZIONI_ELENCO = {"list", "tuple", "set", "frozenset", "sorted", "reversed", "map", "filter", "zip", "enumerate",
                    "range", "str"}
_METODI_ELENCO = {"split", "rsplit", "splitlines", "strip", "lower", "upper", "keys", "values", "items", "findall",
                  "finditer", "readlines", "read_text"}
_ANNOTAZIONI_ELENCO = {"list", "tuple", "set", "frozenset", "str", "List", "Tuple", "Set", "FrozenSet", "Sequence"}


def _solo_elenco(p: Punto, sorgente: ast.expr) -> bool:
    """La sorgente e' di sicuro un elenco. `Counter(x)` con un dizionario ne prende i numeri invece di contare le
    chiavi, e con None non si lamenta: se non si sa, si conta un elemento alla volta."""
    if isinstance(sorgente, ast.Name):
        nota = p.mod.annotazione(sorgente.id, p.ambito)
        if nota:
            return nota.split("[")[0].split(".")[-1] in _ANNOTAZIONI_ELENCO and "|" not in nota.split("]")[-1]
        valori = p.mod.valori_di(sorgente.id, p.ambito)
        return valori is not None and all(not isinstance(v, ast.Name) and _solo_elenco(p, v) for v in valori)
    if isinstance(sorgente, ast.Call):
        f = sorgente.func
        return isinstance(f, ast.Name) and f.id in _FUNZIONI_ELENCO or \
            isinstance(f, ast.Attribute) and f.attr in _METODI_ELENCO
    return isinstance(sorgente, (ast.List, ast.Tuple, ast.Set, ast.ListComp, ast.SetComp, ast.GeneratorExp))


def con_gruppi(p: Punto, giro: Giro) -> Cambio | None:
    """`if k not in d: d[k] = []` e poi `d[k].append(v)`; o `d[k] = 0` e poi `d[k] += 1`."""
    if giro.cond is not None or not 1 <= len(giro.finale) <= 2 or not isinstance(giro.finale[0], ast.If):
        return None
    letto = _gruppo(giro.finale)
    if letto is None:
        return None
    diz, chiave, valore, conta = letto
    trovato = p.iniziale(diz.id)
    if trovato is None or _vuoto(trovato[1]) != "dict" or not senza_effetti(chiave):
        return None
    j, _prima, testa = trovato
    if any(isinstance(n, ast.Name) and n.id == diz.id for v in (chiave, valore) if v is not None for n in ast.walk(v)):
        return None
    rischio = _a_meta(diz.id) if p.mod.visto_a_meta(diz.id, p.ambito, p.ciclo) else None
    tolti, in_mezzo = [p.blocco[j], p.ciclo], p.blocco[j + 1:p.i]
    k = giro.espr(chiave)
    if conta:
        counter = p.mod.importato("collections", "Counter")
        testo = f"{p.rientro}{testa}dict({counter or 'Counter'}({giro.scrittore.di(giro.ciclo.iter).testo}))"
        if k.testo != giro.bersaglio.testo or len(testo) > p.mod.limite or not _solo_elenco(p, giro.ciclo.iter):
            testo = impagina(testa, Scelta(k, giro.bersaglio, giro.sorgente, None),
                             Involucro(f"dict({counter or 'Counter'}(", "))"), p.rientro, p.mod.limite)
        return Cambio("group-by", tolti, testo, M_("il ciclo conta quante volte compare ogni valore: e' `Counter`"),
                      rischio=rischio, unite=giro.scrittore.unite, in_mezzo=in_mezzo,
                      importa=[] if counter else ["from collections import Counter"])
    su = p.rientro + "    "
    testo = "\n".join([f"{p.rientro}{testa}{{}}",
                       f"{p.rientro}for {giro.bersaglio.testo} in {giro.scrittore.di(giro.ciclo.iter).testo}:",
                       f"{su}{diz.id}.setdefault({k.testo}, []).append({giro.espr(valore).testo})"])
    if any(len(r) > p.mod.limite for r in testo.split("\n")):
        raise NonSiPuo
    return Cambio("group-by", tolti, testo,
                  M_("il ciclo raggruppa a mano: `setdefault` crea il gruppo la prima volta e ci aggiunge l'elemento"),
                  rischio=rischio, unite=giro.scrittore.unite, in_mezzo=in_mezzo)


def _voce(n: ast.expr) -> tuple[ast.Name, ast.expr] | None:
    """`d[k]` -> (d, k)."""
    return (n.value, n.slice) if isinstance(n, ast.Subscript) and isinstance(n.value, ast.Name) else None


def _gruppo(finale: list[ast.stmt]) -> tuple[ast.Name, ast.expr, ast.expr | None, bool] | None:
    """(dizionario, chiave, valore aggiunto, si conta) nei modi in cui si scrive: con `not in` e poi, o con l'else."""
    se = finale[0]
    if len(finale) == 1 and not se.orelse or len(se.body) != 1:
        return None
    test, rovescio = se.test, False
    if not (isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], (ast.In, ast.NotIn))
            and isinstance(test.comparators[0], ast.Name)):
        return None
    if len(finale) == 1:
        if len(se.orelse) != 1:
            return None
        rovescio = isinstance(test.ops[0], ast.In)
        nasce, cresce = (se.orelse[0], se.body[0]) if rovescio else (se.body[0], se.orelse[0])
    elif se.orelse or not isinstance(test.ops[0], ast.NotIn):
        return None
    else:
        nasce, cresce = se.body[0], finale[1]
    diz, chiave = test.comparators[0], test.left
    stessa = f"{diz.id}[{ast.unparse(chiave)}]"
    if not (isinstance(nasce, ast.Assign) and len(nasce.targets) == 1 and ast.unparse(nasce.targets[0]) == stessa):
        return None
    return _cresce(diz, chiave, nasce.value, cresce, stessa, len(finale) == 1)


def _cresce(diz: ast.Name, chiave: ast.expr, primo: ast.expr, s: ast.stmt, stessa: str,
            con_altrimenti: bool) -> tuple[ast.Name, ast.expr, ast.expr | None, bool] | None:
    if isinstance(s, ast.AugAssign) and isinstance(s.op, ast.Add) and _costante(s.value, 1):
        return (diz, chiave, None, True) if ast.unparse(s.target) == stessa and _costante(
            primo, 1 if con_altrimenti else 0) else None
    if isinstance(s, ast.Expr) and isinstance(s.value, ast.Call) and len(s.value.args) == 1 and not s.value.keywords \
            and ast.unparse(s.value.func) == f"{stessa}.append":
        v = s.value.args[0]
        atteso = f"[{ast.unparse(v)}]" if con_altrimenti else "[]"
        return (diz, chiave, v, False) if ast.unparse(primo) == atteso else None
    return None


_CONTROLLI = (con_return, con_segnale, con_doppioni, con_raccolta, con_somma, con_massimo, con_gruppi)


def guarda_ciclo(p: Punto) -> Cambio | None:
    """La riscrittura del ciclo, se ce n'e' una che non cambia cio' che il resto del programma vede."""
    try:
        giro = leggi_giro(p.mod, p.ciclo)
        for controllo in _CONTROLLI:
            c = controllo(p, giro)
            if c is not None:
                if any(p.mod.serve_fuori(n, p.ambito, p.blocco, [p.ciclo]) for n in giro.tolti
                       if not _resta(c, n)):
                    return None
                return c
    except NonSiPuo:
        pass
    return None


def _resta(c: Cambio, variabile: str) -> bool:
    """Il «dopo» ha ancora il ciclo: la sua variabile resta come prima."""
    return c.regola == "group-by" and f"for {variabile} in" in c.dopo


__all__ = ["CHECK", "SAFE", "Punto", "guarda_ciclo", "nome"]
