"""I cicli Python che una funzione della libreria o una comprensione dicono in una riga.

Per ognuno ci si chiede che cosa vede chi legge dopo: la variabile del ciclo, la lista riempita a meta' da un errore,
un generatore letto fino in fondo. Dove la risposta dipende da una condizione, il livello e' `check` e il rischio dice
quale; dove il risultato cambierebbe, la proposta non esce.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from typing import TypeGuard

from tcv.lingua import M_, Testo
from tcv.semplificazioni.base import CHECK, SAFE, tutti_insieme
from tcv.semplificazioni.py_forma import Cambio, Involucro, Scelta, impagina
from tcv.semplificazioni.py_giro import Giro, leggi_giro
from tcv.semplificazioni.py_modulo import FUNZIONI, Modulo, confronto, fine_di, nomina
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
    ciclo: ast.For      # blocco[i]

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
                lontano = self.ciclo.lineno - fine_di(s) - 1
                if lontano > RIGHE_IN_MEZZO:
                    return None
                scr = Scrittore(self.mod)
                testa = f"{variabile} = "
                if isinstance(s, ast.AnnAssign):
                    testa = f"{variabile}: {scr.di(s.annotation).testo} = "
                return j, letto, testa
            if nomina(s, variabile):
                return None
        return None


def _ridato(p: Punto, variabile: str, tolti: list[ast.stmt], in_mezzo: list[ast.stmt], testa: str) -> tuple:
    """(istruzioni tolte, testa, rischio): se subito dopo c'e' `return variabile` e nessun altro la usa, il valore si
    restituisce direttamente; se no un `try` intorno puo' vedere la variabile riempita a meta'."""
    dopo = p.dopo
    altri = _riletta(p, variabile)
    if isinstance(dopo, ast.Return) and isinstance(dopo.value, ast.Name) and dopo.value.id == variabile \
            and not in_mezzo and altri is None \
            and not p.mod.serve_fuori(variabile, p.ambito, p.blocco, [*tolti, dopo]):
        return [*tolti, dopo], "return ", None
    meta = _a_meta(variabile) if p.mod.visto_a_meta(variabile, p.ambito, p.ciclo) else None
    return tolti, testa, tutti_insieme([meta, altri])


def _riletta(p: Punto, variabile: str) -> Testo | None:
    """Il rischio che un'altra funzione legga `variabile` mentre il ciclo la riempie: il ciclo chiama qualcosa che puo'
    arrivare a quella funzione, o la variabile e' global o nonlocal e resta a meta' se il ciclo si ferma."""
    if not p.mod.letta_da_altre(variabile, p.ambito):
        return None
    if not p.mod.dichiarata_fuori(variabile, p.ambito) and not _chiama_altro(p.ciclo, variabile):
        return None
    return M_("vale se nessun'altra funzione legge `{nome}` mentre il ciclo gira: oggi la trova riempita fino a li', dopo "
              "trova il valore di prima del ciclo", nome=variabile)


def _chiama_altro(ciclo: ast.stmt, variabile: str) -> bool:
    """Il ciclo chiama una funzione che puo' fare qualsiasi cosa (`variabile.append(...)` non conta)."""
    return any(isinstance(n, ast.Call) and not senza_effetti(ast.Call(n.func, [], [])) and not (
        isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name) and n.func.value.id == variabile)
        for n in ast.walk(ciclo))


def _nel_limite(p: Punto, riga: str) -> str:
    """La riga al suo rientro, se ci sta."""
    if len(p.rientro + riga) > p.mod.limite:
        raise NonSiPuo
    return p.rientro + riga


def _assegnamento(s: ast.stmt, variabile: str) -> ast.expr | None:
    """Il valore di `variabile = valore` (anche con l'annotazione)."""
    if isinstance(s, ast.Assign) and len(s.targets) == 1 and isinstance(s.targets[0], ast.Name):
        return s.value if s.targets[0].id == variabile else None
    if isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name) and s.target.id == variabile:
        return s.value
    return None


def _costante(nodo: ast.AST | None, *valori) -> TypeGuard[ast.Constant]:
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


def _assegna(s: ast.stmt) -> tuple[str, ast.expr] | None:
    """`x = valore` -> (x, valore)."""
    if isinstance(s, ast.Assign) and len(s.targets) == 1 and isinstance(s.targets[0], ast.Name):
        return s.targets[0].id, s.value
    return None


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
    if not confronto(n, ast.Eq) or not isinstance(bersaglio, ast.Name) or not _e_lista(p, giro.ciclo.iter):
        return None
    lati = [n.left, n.comparators[0]]
    fisso = next((x for x in lati if isinstance(x, ast.Constant) and isinstance(x.value, (str, int))), None)
    if fisso is None or not any(isinstance(x, ast.Name) and x.id == bersaglio.id for x in lati):
        return None
    return f"{giro.scrittore.di(fisso).testo} in {con_forza(giro.sorgente, 7)}"


def _e_lista(p: Punto, s: ast.expr) -> bool:
    liste = (ast.List, ast.Tuple, ast.ListComp)
    if isinstance(s, ast.Name):
        return all(isinstance(v, liste) for v in p.mod.valori_di(s.id, p.ambito) or [s])
    return isinstance(s, liste) or isinstance(s, ast.Call) and isinstance(s.func, ast.Attribute) \
        and s.func.attr in ("split", "splitlines")


def _vero_falso(p: Punto, giro: Giro, testa: str, vero: bool, tolti: list[ast.stmt], ferma: bool,
                in_mezzo: list[ast.stmt], rischio: Testo | None = None) -> Cambio:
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
        dopo, funzione = _nel_limite(p, f"{testa}{diretto}"), "in"
    else:
        scelta = Scelta(cond, giro.bersaglio, giro.sorgente, None)
        dopo = impagina(testa, scelta, Involucro(f"{funzione}(", ")"), p.rientro, p.mod.limite)
    if not ferma and not (senza_effetti(cond.nodo) and _riletto_uguale(p, giro.ciclo.iter)):
        rischio = tutti_insieme([_si_ferma(funzione, giro.sorgente), rischio])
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
    elif dopo is None and isinstance(p.ambito, FUNZIONI) and p.blocco is p.ambito.body:
        riserva, tolti = None, [p.ciclo]
    else:
        return None
    _niente_yield(p.ambito)
    if _costante(valore, True, False) and _costante(riserva, True, False) and valore.value is not riserva.value:
        return _vero_falso(p, giro, "return ", valore.value is True, tolti, True, [])
    if valore is None or not giro.dipende(valore) or not _di_riserva(riserva):
        return None
    return _primo(giro, p, "return ", valore, riserva, tolti, [])


def _niente_yield(funzione: ast.AST) -> None:
    """In un generatore `return valore` e' un'altra cosa: non si tocca."""
    pila: list[ast.AST] = list(getattr(funzione, "body", []))
    while pila:
        n = pila.pop()
        if isinstance(n, (ast.Yield, ast.YieldFrom)):
            raise NonSiPuo
        if not isinstance(n, (*FUNZIONI, ast.Lambda, ast.ClassDef)):
            pila.extend(ast.iter_child_nodes(n))


def _primo(giro: Giro, p: Punto, testa: str, valore: ast.expr, riserva: ast.expr | None, tolti: list[ast.stmt],
           in_mezzo: list[ast.stmt], rischio: Testo | None = None) -> Cambio:
    elemento = giro.espr(valore)
    if giro.cond is None or not leggibile(elemento.nodo, giro.cond.nodo):
        raise NonSiPuo
    altro = giro.scrittore.di(riserva).testo if riserva is not None else "None"
    scelta = Scelta(elemento, giro.bersaglio, giro.sorgente, giro.cond)
    dopo = impagina(testa, scelta, Involucro("next(", ")", [altro]), p.rientro, p.mod.limite)
    return Cambio("first-match", tolti, dopo,
                  M_("il ciclo cerca il primo elemento che va bene: `next(..., {riserva})` lo prende in un'espressione",
                     riserva=altro), rischio=rischio, unite=giro.scrittore.unite, in_mezzo=in_mezzo)


# ---------------------------------------------------------------- il ciclo che mette un segnale
def con_segnale(p: Punto, giro: Giro) -> Cambio | None:
    """`trovato = False`, poi `if ...: trovato = True` (con o senza break)."""
    f = giro.finale
    ferma = len(f) == 2 and isinstance(f[1], ast.Break)
    letto = _assegna(f[0]) if len(f) == 1 or ferma else None
    if letto is None or giro.cond is None:
        return None
    variabile, valore = letto
    trovato = p.iniziale(variabile)
    if trovato is None or _letta_nel_ciclo(giro, variabile, 1):
        return None
    j, prima, testa = trovato
    in_mezzo = p.blocco[j + 1:p.i]
    tolti, testa, rischio = _ridato(p, variabile, [p.blocco[j], p.ciclo], in_mezzo, testa)
    if _costante(valore, True, False) and _costante(prima, True, False) and valore.value is not prima.value:
        return _vero_falso(p, giro, testa, valore.value is True, tolti, ferma, in_mezzo, rischio)
    if ferma and giro.dipende(valore) and _di_riserva(prima):
        return _primo(giro, p, testa, valore, prima, tolti, in_mezzo, rischio)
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
    elemento = E(": ".join(v.testo for v in valori), valori[-1].nodo)  # `valore`, o `chiave: valore`
    scelta = Scelta(elemento, giro.bersaglio, giro.sorgente, giro.cond)
    trovato = p.iniziale(messo.variabile)
    if trovato is None or _vuoto(trovato[1]) != _VUOTI[messo.modo]:
        return _aggiunge(p, giro, messo, scelta)
    j, _prima, testa = trovato
    in_mezzo = p.blocco[j + 1:p.i]
    tolti, testa, rischio = _ridato(p, messo.variabile, [p.blocco[j], p.ciclo], in_mezzo, testa)
    return Cambio("comprehension", tolti, _raccolta(p, giro, messo.modo, scelta, testa), _messaggio_raccolta(messo.modo),
                  rischio=tutti_insieme([rischio, _ordine_chiave(messo, valori)]), unite=giro.scrittore.unite,
                  in_mezzo=in_mezzo)


def _raccolta(p: Punto, giro: Giro, modo: str, scelta: Scelta, testa: str) -> str:
    if modo == "append" and giro.cond is None and _identico(scelta.elemento, giro):
        return _nel_limite(p, f"{testa}list({giro.sorgente.testo})")
    return impagina(testa, scelta, Involucro(*("[]" if modo == "append" else "{}")), p.rientro, p.mod.limite)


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
    coppia = [E("", x) for x in messo.valori] if len(messo.valori) == 2 else [scelta.elemento]
    rischi = [None if sicuro else M_("vale se `{nome}` e' una lista (o un altro oggetto che ha `extend`)", nome=v),
              _a_meta(v) if messo.modo == "setitem" and p.mod.visto_a_meta(v, p.ambito, p.ciclo) else None,
              _riletta(p, v) if messo.modo == "setitem" else None,
              _ordine_chiave(messo, coppia)]
    testo = impagina("", scelta, Involucro(apri, chiudi), p.rientro, p.mod.limite)
    return Cambio("comprehension", [p.ciclo], testo,
                  M_("il ciclo aggiunge a `{nome}` un elemento alla volta: `{metodo}` li aggiunge tutti insieme",
                     nome=v, metodo="extend" if messo.modo == "append" else "update"),
                  rischio=tutti_insieme(rischi), unite=giro.scrittore.unite)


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
    in_mezzo = p.blocco[j + 1:p.i]
    tolti, testa, rischio = _ridato(p, variabile, [p.blocco[j], p.ciclo], in_mezzo, testa)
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
            rischio = tutti_insieme([M_("se si sommano numeri con la virgola, da Python 3.12 `sum` arrotonda meglio "
                                        "del ciclo e l'ultima cifra puo' cambiare"), rischio])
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
    letto = _piu_grande(giro)
    if letto is None:
        return None
    variabile, funzione, chiave, x = letto
    trovato = p.iniziale(variabile)
    if trovato is None or not _costante(trovato[1], None):
        return None
    j, _prima, testa = trovato
    in_mezzo = p.blocco[j + 1:p.i]
    tolti, testa, meta = _ridato(p, variabile, [p.blocco[j], p.ciclo], in_mezzo, testa)
    nuda = isinstance(chiave, ast.Name)
    come = "" if nuda else f"key=lambda {x}: {giro.scrittore.di(chiave).testo}, "
    dopo = _nel_limite(p, f"{testa}{funzione}({giro.scrittore.di(giro.ciclo.iter).testo}, {come}default=None)")
    vuoti = M_("vale se nessun elemento e' None: `{funzione}` li confronta tutti, il ciclo ricomincia da capo dopo un "
               "None", funzione=funzione) if nuda else None
    return Cambio("sum-count", tolti, dopo,
                  M_("il ciclo cerca l'elemento piu' alto o piu' basso: `{funzione}(...)` lo trova in un'espressione",
                     funzione=funzione), rischio=tutti_insieme([vuoti, meta]), unite=giro.scrittore.unite,
                  in_mezzo=in_mezzo)


def _piu_grande(giro: Giro) -> tuple[str, str, ast.expr, str] | None:
    """(variabile, max o min, cio' che si confronta, nome dell'elemento) di `if v is None or x.voto > v.voto: v = x`."""
    s, x = giro.finale[0], giro.ciclo.target
    if len(giro.finale) != 1 or giro.cond is not None or not isinstance(s, ast.If) or s.orelse or len(s.body) != 1:
        return None
    letto = _assegna(s.body[0])
    if letto is None or not isinstance(x, ast.Name) or not rilegge(x.id, letto[1]):
        return None
    c = _senza_primo(s.test, letto[0])
    chiave = _stessa_chiave(c, x.id, letto[0]) if c else None
    if c is None or chiave is None or not leggibile(chiave) or not senza_effetti(chiave):
        return None
    return letto[0], "max" if isinstance(c.ops[0], ast.Gt) else "min", chiave, x.id


def _senza_primo(test: ast.expr, variabile: str) -> ast.Compare | None:
    """Da `best is None or a > b` il confronto `a > b`."""
    if not (isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or) and len(test.values) == 2):
        return None
    primo, c = test.values
    if not confronto(primo, ast.Is) or not rilegge(variabile, primo.left) or not _costante(primo.comparators[0], None):
        return None
    return c if confronto(c, ast.Gt, ast.Lt) else None


def _stessa_chiave(c: ast.Compare, x: str, migliore: str) -> ast.expr | None:
    """`x.voto > migliore.voto`: la stessa espressione, prima sull'elemento e poi sul migliore."""
    sinistra, destra = ast.unparse(c.left), ast.unparse(c.comparators[0])
    if not nomina(c.left, x) or nomina(c.left, migliore):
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
    messi = {m.modo: m for s in giro.finale if (m := _messo(s))}
    lista = messi.get("append")
    segno = messi.get("add", lista)
    if lista is None or segno is None or "setitem" in messi or len(messi) != len(giro.finale):
        return None
    elemento, visto = giro.espr(lista.valori[0]), giro.espr(segno.valori[0])
    n = giro.cond.nodo
    if not confronto(n, ast.NotIn) or not rilegge(segno.variabile, n.comparators[0]) or not senza_effetti(n.left) \
            or not (rilegge(elemento.testo, n.left) and rilegge(visto.testo, n.left)):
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
    tolti, testa, rischio = _ridato(p, lista, tolti, [], testa)
    if segno == lista:
        rischio = tutti_insieme([M_("vale se gli elementi si possono mettere in un insieme (testi, numeri, tuple): con "
                                    "liste o dizionari `dict.fromkeys` solleva TypeError"), rischio])
    if _identico(elemento, giro):
        testo = _nel_limite(p, f"{testa}list(dict.fromkeys({giro.scrittore.di(giro.ciclo.iter).testo}))")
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
    letto = _gruppo(giro.finale) if giro.cond is None else None
    if letto is None:
        return None
    diz, chiave, valore = letto
    trovato = p.iniziale(diz)
    if trovato is None or _vuoto(trovato[1]) != "dict":
        return None
    if not senza_effetti(chiave) or nomina(chiave, diz) or valore is not None and nomina(valore, diz):
        return None
    j, _prima, testa = trovato
    tolti, in_mezzo = [p.blocco[j], p.ciclo], p.blocco[j + 1:p.i]
    if valore is None:
        c = _contati(p, giro, _ridato(p, diz, tolti, in_mezzo, testa), chiave)
    else:
        testo = [_nel_limite(p, r) for r in (
            f"{testa}{{}}", f"for {giro.bersaglio.testo} in {giro.scrittore.di(giro.ciclo.iter).testo}:",
            f"    {diz}.setdefault({giro.espr(chiave).testo}, []).append({giro.espr(valore).testo})")]
        c = Cambio("group-by", tolti, "\n".join(testo),
                   M_("il ciclo raggruppa a mano: `setdefault` crea il gruppo la prima volta e ci aggiunge l'elemento"),
                   rischio=_a_meta(diz) if p.mod.visto_a_meta(diz, p.ambito, p.ciclo) else None)
    c.unite, c.in_mezzo = giro.scrittore.unite, in_mezzo
    return c


def _contati(p: Punto, giro: Giro, ridato: tuple, chiave: ast.expr) -> Cambio:
    """`dict(Counter(...))`: resta un dizionario, `Counter` da solo risponde 0 dove oggi c'e' un KeyError."""
    tolti, testa, rischio = ridato
    counter, k = p.mod.importato("collections", "Counter"), giro.espr(chiave)
    apri = f"dict({counter or 'Counter'}("
    testo = f"{p.rientro}{testa}{apri}{giro.scrittore.di(giro.ciclo.iter).testo}))"
    if k.testo != giro.bersaglio.testo or len(testo) > p.mod.limite or not _solo_elenco(p, giro.ciclo.iter):
        testo = impagina(testa, Scelta(k, giro.bersaglio, giro.sorgente, None), Involucro(apri, "))"), p.rientro,
                         p.mod.limite)
    return Cambio("group-by", tolti, testo, M_("il ciclo conta quante volte compare ogni valore: e' `Counter`"),
                  rischio=rischio, importa=[] if counter else ["from collections import Counter"])


def _gruppo(finale: list[ast.stmt]) -> tuple[str, ast.expr, ast.expr | None] | None:
    """(dizionario, chiave, valore aggiunto o None se si conta) nei modi in cui si scrive: con `not in` e poi, o con
    l'else."""
    se = finale[0]
    if len(finale) > 2 or not isinstance(se, ast.If) or len(se.body) != 1 or len(se.orelse) != 2 - len(finale):
        return None
    test, nasce, cresce = se.test, se.body[0], [*se.orelse, *finale[1:]][0]
    if not confronto(test, ast.In, ast.NotIn) or not isinstance(test.comparators[0], ast.Name):
        return None
    if isinstance(test.ops[0], ast.In):
        if len(finale) == 2:
            return None
        nasce, cresce = cresce, nasce
    diz, chiave = test.comparators[0].id, test.left
    stessa = f"{diz}[{ast.unparse(chiave)}]"
    if not isinstance(nasce, ast.Assign) or [ast.unparse(t) for t in nasce.targets] != [stessa]:
        return None
    if _conta(nasce.value, cresce, stessa, len(finale) == 1):
        return diz, chiave, None
    valore = _aggiunto(nasce.value, cresce, stessa, len(finale) == 1)
    return (diz, chiave, valore) if valore is not None else None


def _conta(primo: ast.expr, s: ast.stmt, stessa: str, con_altrimenti: bool) -> bool:
    """`d[k] += 1`, partendo da 1 con l'else e da 0 senza."""
    return isinstance(s, ast.AugAssign) and isinstance(s.op, ast.Add) and _costante(s.value, 1) \
        and ast.unparse(s.target) == stessa and _costante(primo, 1 if con_altrimenti else 0)


def _aggiunto(primo: ast.expr, s: ast.stmt, stessa: str, con_altrimenti: bool) -> ast.expr | None:
    """`d[k].append(v)`, partendo da `[v]` con l'else e da `[]` senza: il valore v."""
    c = s.value if isinstance(s, ast.Expr) else None
    if not isinstance(c, ast.Call) or len(c.args) != 1 or c.keywords or ast.unparse(c.func) != f"{stessa}.append":
        return None
    atteso = f"[{ast.unparse(c.args[0])}]" if con_altrimenti else "[]"
    return c.args[0] if ast.unparse(primo) == atteso else None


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
