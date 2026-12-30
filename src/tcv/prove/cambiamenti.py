"""Un elenco scritto nel codice vale come controllo solo se nessuno ci aggiunge niente.

Si guarda ogni uso del suo nome, in tutti i file che lo vedono: `if x in COLONNE` legge, `COLONNE[k] = v` cambia,
`registra(COLONNE)` dipende da cosa fa quella funzione. Un uso che non si riconosce conta come un cambiamento.

Di ogni espressione si tiene il fondo: quanti contenitori modificabili ci sono ancora sotto. -1: niente da cambiare (un
testo, una tupla di testi); 0: un elenco di testi; 1: un elenco di elenchi, e cosi' via."""

from __future__ import annotations

import ast
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from tcv.tools.flow_base import Function, Module, _dotted

if TYPE_CHECKING:
    from tcv.prove.python import ProvePython

MAX_GIRI = 4   # quante funzioni e quanti altri nomi si seguono, uno dentro l'altro
_IGNOTO = 1    # il fondo di un contenitore di cui non si vede com'e' fatto

_FUNZIONI = (ast.FunctionDef, ast.AsyncFunctionDef)
# metodi che aggiungono qualcosa (toglierne non fa passare niente di nuovo)
_AGGIUNGONO = {"append", "add", "update", "extend", "insert", "setdefault", "appendleft", "extendleft", "symmetric_difference_update",
               "push", "unshift", "splice", "set", "fill", "copyWithin", "__setitem__", "__ior__", "__iadd__", "__ixor__", "__setattr__"}
# metodi che mettono da parte cio' che ricevono
_TENGONO = {"append", "add", "insert", "setdefault", "appendleft", "push", "unshift", "splice", "set", "fill", "put", "put_nowait"}
# metodi che danno un contenitore nuovo con dentro le stesse cose
_COPIANO = {"copy", "values", "items", "keys", "entries", "union", "intersection", "difference", "symmetric_difference", "slice",
            "concat", "filter", "flat", "toSorted", "toReversed", "toSpliced", "with", "__iter__"}
_CON_FUNZIONE = {"forEach", "map", "filter", "find", "findLast", "some", "every", "reduce", "reduceRight", "flatMap", "sort", "toSorted"}
# funzioni che cambiano cio' che ricevono, che lo tengono o che lo passano piu' tardi a un'altra
_CAMBIANO = {"heappush", "heappushpop", "heapreplace", "insort", "insort_left", "insort_right", "setitem", "iadd", "ior", "iconcat", "ixor",
             "setattr", "assign", "merge", "mergeWith", "defaults", "defaultsDeep", "defineProperty", "defineProperties", "setPrototypeOf",
             "partial", "partialmethod", "Thread", "Process", "Timer", "submit", "apply_async", "run_in_executor", "start_new_thread",
             "bind"}
_NUOVI = {"list", "set", "dict", "sorted", "tuple", "frozenset", "enumerate", "zip", "reversed", "iter", "filter", "map", "OrderedDict", "deque",
          "Counter", "defaultdict", "ChainMap", "Set", "Map", "Array", "from", "of", "fromEntries", "entries", "values", "keys", "MappingProxyType",
          "freeze", "chain", "from_iterable", "extend", "update", *_COPIANO}
_FERMI = {"frozenset", "tuple", "MappingProxyType", "freeze"}   # il contenitore di fuori non si puo' cambiare
_CONTENITORI = (_NUOVI | {"split", "rsplit", "splitlines", "findall", "fromkeys"}) - {"extend", "update"} - _FERMI
_SOLO_LETTURA = (ast.Compare, ast.UnaryOp, ast.JoinedStr, ast.FormattedValue, ast.Expr, ast.If, ast.While, ast.Assert, ast.Match, ast.Delete,
                 ast.Raise, ast.Slice, ast.arg, *_FUNZIONI, ast.ClassDef)


@dataclass
class _Indice:
    """Un file: chi contiene ogni pezzo, e dove compare ogni nome."""
    modulo: Module
    sopra: dict[int, ast.AST] = field(default_factory=dict)
    nomi: dict[str, list[ast.expr]] = field(default_factory=lambda: defaultdict(list))
    campi: dict[str, list[ast.expr]] = field(default_factory=lambda: defaultdict(list))

    def __post_init__(self) -> None:
        for n in ast.walk(self.modulo.tree):
            for x in ast.iter_child_nodes(n):
                self.sopra[id(x)] = n
            if isinstance(n, ast.Name):
                self.nomi[n.id].append(n)
            elif isinstance(n, ast.Attribute):
                self.campi[n.attr].append(n)

    def attorno(self, n: ast.AST) -> Iterator[ast.AST]:
        """Le funzioni e le classi che contengono quel pezzo, dalla piu' vicina, e il modulo."""
        x: ast.AST | None = self.sopra.get(id(n))
        while x is not None:
            if isinstance(x, (*_FUNZIONI, ast.ClassDef, ast.Module)):
                yield x
            x = self.sopra.get(id(x))


class Cambiamenti:
    def __init__(self, prove: ProvePython):
        self.p = prove
        self._indici: dict[str, _Indice] = {}
        self._per_nome: dict[str, list[Function]] | None = None
        self._in_corso: set[tuple[str, str]] = set()
        self._locali: dict[tuple[int, str], bool] = {}
        self._riempiti: dict[str, bool] = {}

    # -------------------------------------------------------------- le domande
    def costante(self, mod: Module, nome: str, e: ast.expr | None) -> bool:
        """Qualcuno cambia l'elenco `nome = e` di quel modulo (o di una sua classe)?"""
        fondo = self.fondo(mod, e) if e is not None else _IGNOTO
        return self._riempito(mod) or (fondo >= 0 and not all(self._legge(i, n, fondo, 0) for i, n in self._usi(mod, nome)))

    def _riempito(self, mod: Module) -> bool:
        """`config[k] = v`, `Object.assign(config, dati)`: qualcuno scrive nel modulo senza dire quale nome cambia."""
        if mod.path not in self._riempiti:
            self._riempiti[mod.path] = False
            for m in (self.p.per_file[r] for r in sorted(self.p.vicini(mod)) if r in self.p.per_file):
                noti = {qui for qui, pieno in m.imports.items() if pieno.rstrip("!") in (mod.name, f"{mod.name}!.default")}
                if noti and any(self._scrive_nel_modulo(i, n) for i in (self._indice(m),) for x in sorted(noti) for n in i.nomi.get(x, ())):
                    self._riempiti[mod.path] = True
        return self._riempiti[mod.path]

    @staticmethod
    def _scrive_nel_modulo(i: _Indice, n: ast.expr) -> bool:
        s = i.sopra.get(id(n))
        if isinstance(s, ast.Subscript):
            return s.value is n and isinstance(s.ctx, ast.Store) and not isinstance(s.slice, ast.Constant)
        return isinstance(s, ast.Call) and _ultimo(s.func) in _CAMBIANO and s.args[:1] == [n]

    def campo(self, mod: Module, nome: str, e: ast.expr) -> bool:
        """Qualcuno cambia l'elenco messo una volta sola in `self.nome`?"""
        fondo = max(self.fondo(mod, e), 0)
        return not all(self._legge(i, n, fondo, 0) for i in self._file(mod, nome) or () for n in i.campi.get(nome, ())
                       if isinstance(n.ctx, ast.Load)) or self._file(mod, nome) is None  # type: ignore[attr-defined]

    def locale(self, mod: Module, ambito: ast.AST, nome: str, e: ast.expr) -> bool:
        """Una funzione cambia il suo elenco `nome = e` in un modo che percorrendola non si vede (con un altro nome, dentro
        una lambda, dandolo a qualcuno)?"""
        chiave = (id(ambito), nome)
        if chiave not in self._locali:
            fondo = self.fondo(mod, e)
            if not isinstance(e, (ast.Tuple, ast.Name, ast.Attribute)) and not (isinstance(e, ast.Call) and _ultimo(e.func) in _FERMI):
                fondo = max(fondo, 0)
            i = self._indice(mod)
            self._locali[chiave] = fondo >= 0 and not all(
                self._gia_visto(i, x, ambito) or self._legge(i, x, fondo, 0)
                for x in ast.walk(ambito) if isinstance(x, ast.Name) and x.id == nome)
        return self._locali[chiave]

    def _gia_visto(self, i: _Indice, x: ast.AST, ambito: ast.AST) -> bool:
        """`lecite.append(v)`, `lecite[k] = v`, `return lecite`: percorrendo la funzione se ne tiene gia' conto."""
        s = i.sopra.get(id(x))
        if isinstance(s, ast.Return):
            return True
        su = i.sopra.get(id(s))
        cambia = isinstance(s, ast.Attribute) and s.attr in self.p.lib.MUTANO and not s.attr.startswith("__") \
            and isinstance(su, ast.Call) and su.func is s
        if not (cambia or isinstance(s, (ast.Subscript, ast.Attribute)) and not isinstance(s.ctx, ast.Load) and s.value is x):
            return isinstance(s, ast.AugAssign) and s.target is x
        while su is not None and su is not ambito:
            if isinstance(su, (*_FUNZIONI, ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                return False
            su = i.sopra.get(id(su))
        return True

    # -------------------------------------------------------------- dove si usa
    def _indice(self, m: Module) -> _Indice:
        if m.path not in self._indici:
            self._indici[m.path] = _Indice(m)
        return self._indici[m.path]

    def _file(self, mod: Module, nome: str) -> list[_Indice] | None:
        """I file che vedono il modulo e contengono quel nome; None se uno non si e' potuto leggere."""
        rel = [r for r in sorted(self.p.vicini(mod)) if nome.split("·")[0] in self.p.sorgenti.get(r, "")]
        return [self._indice(self.p.per_file[r]) for r in rel] if all(r in self.p.per_file for r in rel) else None

    def _usi(self, mod: Module, nome: str) -> Iterator[tuple[_Indice, ast.expr]]:
        file = self._file(mod, nome)
        if file is None:   # un file illeggibile lo nomina: come un uso che non si riconosce
            yield self._indice(mod), ast.Name(nome, ast.Load())
        for i in file or ():
            m = i.modulo
            suo = m is mod or not (self.p.legami_di(m.tree).get(nome) or nome in m.imports)
            noti = {nome} if suo else set()
            noti |= {qui for qui, pieno in m.imports.items() if pieno.rpartition(".")[2] == nome}
            for n in (n for x in sorted(noti) for n in i.nomi.get(x, ())):
                if not self._coperto(i, n):
                    yield i, n
            for n in i.campi.get(nome, ()):
                yield i, n

    def _coperto(self, i: _Indice, n: ast.expr) -> bool:
        """Dentro quella funzione il nome e' un'altra variabile."""
        nome = n.id  # type: ignore[attr-defined]
        return any(isinstance(f, _FUNZIONI) and self.p.legami_di(f).get(nome)
                   and not any(isinstance(g, (ast.Global, ast.Nonlocal)) and nome in g.names for g in ast.walk(f)) for f in i.attorno(n))

    # -------------------------------------------------------------- quanto si puo' cambiare
    def fondo(self, mod: Module, e: ast.expr, giro: int = 0) -> int:
        if isinstance(e, ast.Tuple):
            dentro = max((self.fondo(mod, x, giro) for x in e.elts), default=-1)
            return dentro + 1 if dentro >= 0 else -1
        if isinstance(e, (ast.List, ast.Set)):
            return 1 + max((self.fondo(mod, x, giro) for x in e.elts), default=-1)
        if isinstance(e, ast.Dict):
            return 1 + max((self.fondo(mod, x, giro) for x in e.values), default=-1)
        if isinstance(e, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            return 1 + self.fondo(mod, e.elt, giro)
        if isinstance(e, ast.DictComp):
            return 1 + self.fondo(mod, e.value, giro)
        if isinstance(e, ast.Starred):
            return max(self.fondo(mod, e.value, giro) - 1, -1)
        if isinstance(e, ast.Subscript):
            return max(self.fondo(mod, e.value, giro) - (not isinstance(e.slice, ast.Slice)), -1)
        parti = _parti(e)
        if parti:
            return max(self.fondo(mod, x, giro) for x in parti)
        if isinstance(e, ast.Call):
            return self._fondo_chiamata(mod, e, giro)
        return self._fondo_nome(mod, e, giro) if isinstance(e, (ast.Name, ast.Attribute)) else -1

    def _fondo_chiamata(self, mod: Module, e: ast.Call, giro: int) -> int:
        ultimo = _ultimo(e.func)
        fn = self._del_progetto(mod, e.func)
        if fn is not None:
            return self._fondo_risposta(fn, giro)
        dati = [*(self.fondo(mod, x, giro) for x in e.args), *(1 + self.fondo(mod, k.value, giro) for k in e.keywords)]
        if isinstance(e.func, ast.Attribute) and ultimo in _COPIANO:
            dati.append(self.fondo(mod, e.func.value, giro))
        if ultimo in _FERMI:
            return dati[0] if dati and dati[0] > 0 else -1
        return max([0, *dati]) if ultimo in _CONTENITORI else -1

    def _fondo_risposta(self, fn: Function, giro: int) -> int:
        """Cio' che la funzione restituisce: un testo, o un contenitore che qualcuno potrebbe poi cambiare."""
        if giro > MAX_GIRI or self.p.produce(fn):
            return _IGNOTO
        out = -1
        for r in (n for n in ast.walk(fn.node) if isinstance(n, ast.Return) and n.value is not None):
            valori: list[ast.expr] = [r.value]  # type: ignore[list-item]
            if isinstance(r.value, ast.Name) and self.p.legami_di(fn.node).get(r.value.id):
                valori = [s.value for s in ast.walk(fn.node) if isinstance(s, ast.Assign)
                          and any(isinstance(t, ast.Name) and t.id == r.value.id for t in s.targets)]  # type: ignore[union-attr]
                if len(valori) < self.p.legami_di(fn.node)[r.value.id]:   # un parametro, una variabile di un ciclo
                    return _IGNOTO
            out = max(out, *(self.fondo(fn.module, x, giro + 1) for x in valori))
        return out

    def _fondo_nome(self, mod: Module, e: ast.expr, giro: int) -> int:
        """Un altro nome del codice: come e' fatto cio' che indica."""
        testa, _, resto = (_dotted(e) or "").partition(".")
        dove, _, nome = (self.p.nome_di_modulo(mod, testa, resto) or "").rpartition(".")
        altro = self.p.an.modules.get(dove)
        if altro is None or giro > MAX_GIRI:
            return -1 if altro is None else _IGNOTO
        scritto = self.p._assegnato(altro.tree.body, nome)
        return self.fondo(altro, scritto, giro + 1) if scritto is not None else -1

    # -------------------------------------------------------------- un uso alla volta
    def _legge(self, i: _Indice, n: ast.AST, fondo: int, giro: int) -> bool:
        """L'espressione `n` e' il contenitore (o sta dentro di lui): da qui in su qualcuno lo cambia?"""
        if fondo < 0:
            return True
        s = i.sopra.get(id(n))
        ctx = getattr(n, "ctx", None)
        if isinstance(s, ast.AugAssign):
            return isinstance(s.op, (ast.Sub, ast.BitAnd)) if s.target is n else fondo == 0
        if isinstance(ctx, (ast.Store, ast.Del)):
            return isinstance(n, ast.Name) or isinstance(ctx, ast.Del)   # `COLONNE = ...`: le assegnazioni si contano altrove
        fa = _CASI.get(type(s))
        return fa(self, i, n, s, fondo, giro) if fa is not None else isinstance(s, _SOLO_LETTURA)

    def _di_un_nuovo(self, i: _Indice, n: ast.AST, fondo: int, giro: int) -> bool:
        """`n` e' un contenitore nuovo con dentro le stesse cose: se sono testi non c'e' piu' niente da cambiare."""
        return fondo == 0 or self._legge(i, n, fondo, giro)

    def _u_campo(self, i: _Indice, n: ast.AST, s: ast.Attribute, fondo: int, giro: int) -> bool:
        if s.attr in _AGGIUNGONO or not isinstance(s.ctx, ast.Load):
            return isinstance(s.ctx, ast.Del)
        su = i.sopra.get(id(s))
        if not (isinstance(su, ast.Call) and su.func is s):   # `MAPPA.voce` in JavaScript, `MAPPA.get` data a qualcuno
            return self._legge(i, s, fondo - 1, giro)
        if fondo > 0 and s.attr in _CON_FUNZIONE and not self._funzione_del_giro(i, su, s.attr, fondo, giro):
            return False
        return self._di_un_nuovo(i, su, fondo, giro) if s.attr in _COPIANO else self._legge(i, su, fondo - 1, giro)

    def _funzione_del_giro(self, i: _Indice, chiamata: ast.Call, metodo: str, fondo: int, giro: int) -> bool:
        """`LIBRI.filter((b) => ...)`: cosa fa la funzione di ogni elemento, e dell'elenco intero (l'ultimo parametro)."""
        if not chiamata.args:
            return metodo in ("sort", "toSorted")
        funzioni = self._quali(i.modulo, chiamata.args[0], i, chiamata)
        if not funzioni or giro >= MAX_GIRI:
            return False
        return all(self._variabile(self._indice(fn.module), fn.node, x, fondo, giro + 1) for fn in funzioni for x in fn.params)

    def _u_elemento(self, i: _Indice, n: ast.AST, s: ast.Subscript, fondo: int, giro: int) -> bool:
        if s.value is not n:
            return True
        if not isinstance(s.ctx, ast.Load):
            return isinstance(s.ctx, ast.Del)
        return self._di_un_nuovo(i, s, fondo, giro) if isinstance(s.slice, ast.Slice) else self._legge(i, s, fondo - 1, giro)

    def _u_valore(self, i: _Indice, n: ast.AST, s: ast.AST, fondo: int, giro: int) -> bool:
        """`a or b`, `a if c else b`, `a + b`, `await a`: il valore passa a chi sta sopra."""
        if isinstance(s, ast.IfExp) and s.test is n:
            return True
        if isinstance(s, ast.BinOp):
            return isinstance(s.op, ast.Mod) or self._di_un_nuovo(i, s, fondo, giro)
        return self._legge(i, s, fondo, giro)

    def _u_dentro(self, i: _Indice, n: ast.AST, s: ast.AST, fondo: int, giro: int) -> bool:
        """`(COLONNE, 1)`, `{"c": COLONNE}`, `[COLONNE for ...]`: sta dentro un altro contenitore."""
        if isinstance(s, ast.Dict):
            chiave = next((k for k, v in zip(s.keys, s.values, strict=True) if v is n), n)
            if chiave is n or chiave is None:   # fa da chiave; `{**MAPPA}` ne copia le voci
                return chiave is n or self._di_un_nuovo(i, s, fondo, giro)
        return self._legge(i, s, fondo + 1, giro)

    def _u_sparso(self, i: _Indice, n: ast.AST, s: ast.AST, fondo: int, giro: int) -> bool:
        return fondo == 0

    def _u_giro(self, i: _Indice, n: ast.AST, s: ast.AST, fondo: int, giro: int) -> bool:
        """`for v in MAPPA.values()`: se dentro ci sono altri elenchi si segue la variabile del giro."""
        return s.iter is not n or fondo == 0 or self._segue(i, s, s.target, fondo - 1, giro)  # type: ignore[attr-defined]

    def _u_assegna(self, i: _Indice, n: ast.AST, s: ast.AST, fondo: int, giro: int) -> bool:
        if isinstance(s, ast.AnnAssign) and s.annotation is n:
            return True
        dove = s.targets if isinstance(s, ast.Assign) else [s.target]  # type: ignore[attr-defined]
        return all(self._segue(i, s, t, fondo, giro) for t in dove)

    def _segue(self, i: _Indice, s: ast.AST, dove: ast.AST, fondo: int, giro: int) -> bool:
        """Un altro nome per la stessa cosa: si guardano i suoi usi, se e' una variabile di una funzione."""
        if fondo < 0:
            return True
        ambito = next(i.attorno(s), None)
        if giro >= MAX_GIRI or not isinstance(ambito, _FUNZIONI):
            return False
        nomi = [x for x in ast.walk(dove) if isinstance(x, (ast.Name, ast.Attribute, ast.Subscript))]
        if not all(isinstance(x, ast.Name) for x in nomi) or any(isinstance(g, (ast.Global, ast.Nonlocal)) and x.id in g.names  # type: ignore[union-attr]
                                                                 for g in ast.walk(ambito) for x in nomi):
            return False
        return all(self._variabile(i, ambito, x.id, fondo, giro + 1) for x in nomi)  # type: ignore[union-attr]

    def _variabile(self, i: _Indice, ambito: ast.AST, nome: str, fondo: int, giro: int) -> bool:
        chiave = (f"{i.modulo.path}:{id(ambito)}", nome)
        if chiave in self._in_corso:
            return True
        self._in_corso.add(chiave)
        try:
            return all(self._legge(i, x, fondo, giro) for x in ast.walk(ambito) if isinstance(x, ast.Name) and x.id == nome)
        finally:
            self._in_corso.discard(chiave)

    def _u_risposta(self, i: _Indice, n: ast.AST, s: ast.AST, fondo: int, giro: int) -> bool:
        """`return COLONNE`: si guarda cosa ne fa chi chiama la funzione."""
        fn = next(i.attorno(s), None)
        if giro >= MAX_GIRI or not isinstance(fn, _FUNZIONI) or not isinstance(s, ast.Return):
            return False
        usi = list(self._usi(i.modulo, fn.name))
        if any(_ultimo(d) in ("property", "cached_property") for d in fn.decorator_list):
            return all(self._legge(j, x, fondo, giro + 1) for j, x in usi)
        chiamate = [(j, j.sopra.get(id(x)), x) for j, x in usi]
        return all(isinstance(c, ast.Call) and c.func is x and self._legge(j, c, fondo, giro + 1) for j, c, x in chiamate)

    def _u_predefinito(self, i: _Indice, n: ast.AST, s: ast.arguments, fondo: int, giro: int) -> bool:
        """`def cerca(q, colonne=COLONNE)`."""
        fn = i.sopra.get(id(s))
        posti = [*s.posonlyargs, *s.args]
        coppie = [*zip(posti[len(posti) - len(s.defaults):], s.defaults, strict=True), *zip(s.kwonlyargs, s.kw_defaults, strict=True)]
        nome = next((a.arg for a, d in coppie if d is n), None)
        return nome is not None and giro < MAX_GIRI and self._variabile(i, fn or s, nome, fondo, giro + 1)

    # -------------------------------------------------------------- dato a una funzione
    def _u_argomento(self, i: _Indice, n: ast.AST, s: ast.AST, fondo: int, giro: int) -> bool:
        chiamata = s if isinstance(s, ast.Call) else i.sopra.get(id(s))
        if not isinstance(chiamata, ast.Call):   # class X(metaclass=...)
            return False
        if chiamata.func is n:
            return True
        ultimo = _ultimo(chiamata.func)
        if ultimo.startswith("@"):   # un pezzo di JavaScript che in Python non c'e': `a ?? COLONNE`
            return self._legge(i, chiamata, fondo, giro)
        if ultimo in _CAMBIANO or self._lo_cambia_il_metodo(i, chiamata, ultimo, n):
            return False
        funzioni = self._quali(i.modulo, chiamata.func, i, chiamata)
        if funzioni is None:
            return False
        if funzioni:
            return giro < MAX_GIRI and all(self._parametro(fn, chiamata, s, n, fondo, giro) for fn in funzioni)
        return ultimo not in _NUOVI or self._di_un_nuovo(i, chiamata, fondo, giro)

    def _lo_cambia_il_metodo(self, i: _Indice, chiamata: ast.Call, ultimo: str, n: ast.AST) -> bool:
        posto = next((k for k, x in enumerate(chiamata.args) if x is n), 0)
        if ultimo in ("reduce", "accumulate") and posto > 1:
            return True
        if not isinstance(chiamata.func, ast.Attribute):
            return False
        if ultimo in _CON_FUNZIONE and posto > 0:   # `voci.reduce(f, MAPPA)`, `voci.forEach(f, COLONNE)`: arriva alla funzione
            return True
        if ultimo in ("call", "apply"):   # `Object.prototype.hasOwnProperty.call(MAPPA, x)`, `push.apply(COLONNE, y)`
            vera = _ultimo(chiamata.func.value)
            return vera in _AGGIUNGONO | _CAMBIANO | {"Reflect"} or bool(self._chiamate_cosi(vera, i.modulo))
        return ultimo in _TENGONO or (ultimo in _AGGIUNGONO and _tipo_di_base(chiamata.func))

    def _del_progetto(self, mod: Module, f: ast.expr) -> Function | None:
        testa, _, resto = (_dotted(f) or "").partition(".")
        return self.p.an.functions.get(self.p.nome_di_modulo(mod, testa, resto) or "")

    def _quali(self, mod: Module, f: ast.expr, i: _Indice, chiamata: ast.Call) -> list[Function] | None:
        """Le funzioni del progetto che quella chiamata puo' eseguire; [] se e' di una libreria, None se non si sa."""
        punti = _dotted(f)
        testa, _, resto = (punti or "").partition(".")
        pieno = self.p.nome_di_modulo(mod, testa, resto) or ""
        cls = self.p.an.classes.get(self.p.an.canonical(pieno)) if pieno else None
        if cls is not None:   # senza un costruttore scritto i valori finiscono nei campi dell'oggetto
            init = self.p.an.method(cls.qual, "__init__")
            return [init] if init is not None else None
        if pieno in self.p.an.functions:   # tutte quelle con quel nome: puo' essere scritta due volte
            return self._chiamate_cosi(self.p.an.functions[pieno].node.name, mod)
        if not isinstance(f, (ast.Name, ast.Attribute)):
            return None
        if isinstance(f, ast.Name) and any(self.p.legami_di(x).get(f.id) for x in i.attorno(chiamata) if isinstance(x, _FUNZIONI)):
            return self._chiamate_cosi(f.id, mod) or None   # una variabile: una funzione qualunque
        if testa in mod.imports and mod.imports[testa].split(".")[0] not in {m.split(".")[0] for m in self.p.an.modules}:
            return []
        return self._chiamate_cosi(_ultimo(f), mod) if isinstance(f, ast.Attribute) else []

    def _chiamate_cosi(self, nome: str, mod: Module) -> list[Function]:
        """Le funzioni con quel nome nei file che quel modulo vede: altrove lo stesso nome e' un'altra funzione."""
        if self._per_nome is None:
            self._per_nome = defaultdict(list)
            for fn in self.p.an.functions.values():
                self._per_nome[fn.node.name].append(fn)
        trovate = self._per_nome.get(nome, [])
        return [fn for fn in trovate if fn.module.path in self.p.vicini(mod)] if trovate else []

    def _parametro(self, fn: Function, chiamata: ast.Call, s: ast.AST, n: ast.AST, fondo: int, giro: int) -> bool:
        """Cosa fa la funzione del parametro che riceve `n`."""
        a = fn.node.args
        nomi = [x.arg for x in (*a.posonlyargs, *a.args)]
        if fn.cls and nomi and (nomi[0] in ("self", "cls", "this")) or nomi[:1] == ["this"]:
            nomi.pop(0)
        nome: str | None
        if isinstance(s, ast.keyword):
            nome = s.arg if s.arg in {*nomi, *(x.arg for x in a.kwonlyargs)} else None
            resto = a.kwarg
        else:
            posto = next((k for k, x in enumerate(chiamata.args) if x is n), 0)
            if any(isinstance(x, ast.Starred) for x in chiamata.args[:posto]):
                return False
            nome = nomi[posto] if posto < len(nomi) else None
            resto = a.vararg
        if nome is None and resto is None:   # non torna con i parametri: un'altra funzione con lo stesso nome
            return True
        i = self._indice(fn.module)
        return self._variabile(i, fn.node, nome or resto.arg, fondo if nome else fondo + 1, giro + 1)  # type: ignore[union-attr]


def _parti(e: ast.expr) -> Iterable[ast.expr]:
    """I pezzi fra cui sta il valore di un'espressione composta."""
    if isinstance(e, ast.BinOp):
        return (e.left, e.right)
    if isinstance(e, ast.IfExp):
        return (e.body, e.orelse)
    if isinstance(e, ast.BoolOp):
        return e.values
    return (e.value,) if isinstance(e, ast.NamedExpr) else ()


def _ultimo(f: ast.AST) -> str:
    """`heapq.heappush` -> heappush; `list(x).append` -> append."""
    if isinstance(f, ast.Call):
        return _ultimo(f.func)
    return f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""


def _tipo_di_base(f: ast.AST) -> bool:
    """`dict.update(MAPPA, ...)`, `set.add(COLONNE, x)`: il metodo chiamato dal tipo cambia il primo argomento."""
    return isinstance(f, ast.Attribute) and _ultimo(f.value) in ("dict", "list", "set", "deque", "OrderedDict", "defaultdict", "prototype")


_CASI: dict[type | None, Callable[..., bool]] = {
    ast.Attribute: Cambiamenti._u_campo, ast.Subscript: Cambiamenti._u_elemento, ast.Call: Cambiamenti._u_argomento,
    ast.keyword: Cambiamenti._u_argomento, ast.Starred: Cambiamenti._u_sparso, ast.YieldFrom: Cambiamenti._u_sparso,
    ast.For: Cambiamenti._u_giro, ast.AsyncFor: Cambiamenti._u_giro, ast.comprehension: Cambiamenti._u_giro,
    ast.Assign: Cambiamenti._u_assegna, ast.AnnAssign: Cambiamenti._u_assegna, ast.NamedExpr: Cambiamenti._u_assegna,
    ast.Return: Cambiamenti._u_risposta, ast.arguments: Cambiamenti._u_predefinito,
    ast.BoolOp: Cambiamenti._u_valore, ast.IfExp: Cambiamenti._u_valore, ast.BinOp: Cambiamenti._u_valore, ast.Await: Cambiamenti._u_valore,
    ast.Tuple: Cambiamenti._u_dentro, ast.List: Cambiamenti._u_dentro, ast.Set: Cambiamenti._u_dentro, ast.Dict: Cambiamenti._u_dentro,
    ast.ListComp: Cambiamenti._u_dentro, ast.SetComp: Cambiamenti._u_dentro, ast.GeneratorExp: Cambiamenti._u_dentro,
    ast.DictComp: Cambiamenti._u_dentro,
}
