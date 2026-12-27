"""Un file Python visto da chi lo riscrive: le righe, i commenti, chi contiene chi, dove si usa ogni nome.

Le domande a cui risponde sono quelle da farsi prima di togliere un blocco: il valore di questa variabile serve ancora
dopo? c'e' un `try` intorno che la vedrebbe a meta'? la lista e' davvero una lista?
"""

from __future__ import annotations

import ast
import io
import tokenize
from collections.abc import Iterator
from dataclasses import dataclass
from functools import cached_property
from typing import TypeGuard

from tcv.letture import righe
from tcv.semplificazioni.base import COMMENTI_COMANDO

FUNZIONI = (ast.FunctionDef, ast.AsyncFunctionDef)
AMBITI = (*FUNZIONI, ast.Lambda, ast.ClassDef)
COMPRENSIONI = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
CICLI = (ast.For, ast.AsyncFor, ast.While)
# Chi legge le variabili per nome vede anche quelle che la riscrittura toglie.
_SPIANO = {"locals", "eval", "exec", "vars", "globals"}
# Compilano la funzione e accettano solo una parte del linguaggio: li' un ciclo e' scritto cosi' apposta.
_COMPILATORI = {"njit", "jit", "vectorize", "guvectorize", "stencil", "cfunc"}


def nomi_legati(bersaglio: ast.AST) -> list[str]:
    """I nomi che un bersaglio di assegnamento lega: `a`, `(a, b)`, `*resto`. Attributi e indici non sono nomi."""
    return [n.id for n in ast.walk(bersaglio) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)]


def nomina(nodo: ast.AST, nome: str) -> bool:
    """`nome` si legge o si scrive da qualche parte dentro `nodo`."""
    return any(isinstance(n, ast.Name) and n.id == nome for n in ast.walk(nodo))


def fine_di(nodo: ast.stmt | ast.expr) -> int:
    """L'ultima riga di un nodo letto da un file (li' c'e' sempre)."""
    return nodo.end_lineno or nodo.lineno


def confronto(nodo: ast.AST, *segni: type) -> TypeGuard[ast.Compare]:
    """Un confronto solo (`a > b`, non `a > b > c`) con uno di quei segni."""
    return isinstance(nodo, ast.Compare) and len(nodo.ops) == 1 and isinstance(nodo.ops[0], segni)


def nome_chiamato(nodo: ast.AST) -> str:
    """L'ultima parte del nome di cio' che si chiama: `np.array` -> array."""
    f = nodo.func if isinstance(nodo, ast.Call) else nodo
    return f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else ""


@dataclass
class Uso:
    """Un punto del codice in cui si legge, si scrive o si cancella un nome."""

    nodo: ast.Name
    ambito: ast.AST       # la funzione, la lambda, la classe o il modulo in cui sta scritto
    legge: bool


class Modulo:
    """L'albero di un file con cio' che serve per riscriverne un pezzo."""

    def __init__(self, rel: str, testo: str, albero: ast.Module, limite: int = 120):
        self.rel, self.testo, self.albero, self.limite = rel, testo, albero, limite
        self.righe = righe(testo)
        self.padre: dict[int, ast.AST] = {}
        self.usi: dict[str, list[Uso]] = {}
        self.nodi_ambito: list[ast.AST] = [albero]
        self._leggi()

    def _leggi(self) -> None:
        pila: list[tuple[ast.AST, ast.AST]] = [(self.albero, self.albero)]
        while pila:
            nodo, ambito = pila.pop()
            dentro = nodo if isinstance(nodo, AMBITI) else ambito
            if isinstance(nodo, FUNZIONI):
                self.nodi_ambito.append(nodo)
            for figlio in ast.iter_child_nodes(nodo):
                self.padre[id(figlio)] = nodo
                if isinstance(figlio, ast.Name):
                    self.usi.setdefault(figlio.id, []).append(Uso(figlio, dentro, isinstance(figlio.ctx, ast.Load)))
                pila.append((figlio, dentro))

    # ------------------------------------------------------------ righe e commenti
    @cached_property
    def commenti(self) -> dict[int, tuple[str, bool]]:
        """riga -> (testo del commento, sta da solo sulla riga)."""
        out = {}
        try:
            for t in tokenize.generate_tokens(io.StringIO("\n".join(self.righe) + "\n").readline):
                if t.type == tokenize.COMMENT:
                    out[t.start[0]] = (t.string, not t.line[:t.start[1]].strip())
        except (tokenize.TokenError, SyntaxError, ValueError):
            pass
        return out

    def testo_righe(self, inizio: int, fine: int) -> str:
        return "\n".join(self.righe[inizio - 1:fine])

    def commenti_fra(self, inizio: int, fine: int) -> list[str] | None:
        """I commenti di quelle righe, in ordine; None se uno parla a uno strumento (noqa, type:, pragma...)."""
        trovati = [self.commenti[n][0] for n in range(inizio, fine + 1) if n in self.commenti]
        return None if any(COMMENTI_COMANDO.search(c) for c in trovati) else trovati

    def rientro(self, nodo: ast.stmt) -> str | None:
        """Gli spazi davanti all'istruzione, o None se sulla riga c'e' altro prima di lei (`if x: y`, `a; b`)."""
        riga = self.righe[nodo.lineno - 1]
        spazi = riga[:len(riga) - len(riga.lstrip())]
        return spazi if len(spazi.encode()) == nodo.col_offset else None

    def finisce_la_riga(self, nodo: ast.stmt) -> bool:
        """Dopo l'istruzione sulla sua ultima riga c'e' al massimo un commento (niente `; altro`)."""
        coda = self.righe[fine_di(nodo) - 1].encode()[nodo.end_col_offset:].decode(errors="replace").strip()
        return not coda or coda.startswith("#")

    # ------------------------------------------------------------ dove si usa un nome
    def ambito_di(self, nodo: ast.AST) -> ast.AST:
        """La funzione (o lambda, classe, modulo) che contiene il nodo."""
        n = self.padre.get(id(nodo), self.albero)
        while not isinstance(n, (*AMBITI, ast.Module)):
            n = self.padre[id(n)]
        return n

    def antenati(self, nodo: ast.AST):
        n = self.padre.get(id(nodo))
        while n is not None:
            yield n
            n = self.padre.get(id(n))

    def vietato(self, ambito: ast.AST) -> bool:
        """In questa funzione non si tocca niente: legge le variabili per nome o viene compilata a parte."""
        n: ast.AST | None = ambito
        while isinstance(n, AMBITI):
            if any(nome_chiamato(d) in _COMPILATORI for d in getattr(n, "decorator_list", [])):
                return True
            n = self.ambito_di(n)
        return any(id(u.ambito) == id(ambito) for nome in _SPIANO for u in self.usi.get(nome, ()))

    @cached_property
    def _dichiarati(self) -> dict[int, set[str]]:
        """ambito -> nomi dichiarati global o nonlocal li' dentro."""
        out: dict[int, set[str]] = {}
        for n in ast.walk(self.albero):
            if isinstance(n, (ast.Global, ast.Nonlocal)):
                out.setdefault(id(self.ambito_di(n)), set()).update(n.names)
        return out

    def locale(self, nome: str, ambito: ast.AST) -> bool:
        """Il nome e' una variabile di questo ambito e di nessun altro (non global, non nonlocal)."""
        return nome not in self._dichiarati.get(id(ambito), ()) and not any(
            nome in altri for altri in self._dichiarati.values())

    def _altro_nome(self, uso: Uso, ambito: ast.AST) -> bool:
        """Lo stesso nome ma un'altra variabile: di una comprensione o di una funzione che la lega per conto suo."""
        nome = uso.nodo.id
        sotto: ast.AST = uso.nodo
        for n in self.antenati(uso.nodo):
            if n is ambito:
                return False
            if isinstance(n, COMPRENSIONI):
                primo = n.generators[0]
                if sotto is not primo and any(nome in nomi_legati(g.target) for g in n.generators):
                    return True
                if sotto is primo and nome in nomi_legati(primo.target) and not self._sotto(uso.nodo, primo.iter):
                    return True
            if isinstance(n, (*FUNZIONI, ast.Lambda)) and self._lega(n, nome):
                return True
            sotto = n
        return True  # sta in un altro ambito

    def _sotto(self, nodo: ast.AST, sopra: ast.AST) -> bool:
        return nodo is sopra or any(n is sopra for n in self.antenati(nodo))

    def _lega(self, funzione: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda, nome: str) -> bool:
        a = funzione.args
        parametri = [*a.posonlyargs, *a.args, *a.kwonlyargs, *([a.vararg] if a.vararg else []),
                     *([a.kwarg] if a.kwarg else [])]
        if any(p.arg == nome for p in parametri):
            return True
        if nome in self._dichiarati.get(id(funzione), ()):
            return False
        return any(not u.legge and u.ambito is funzione for u in self.usi.get(nome, ()))

    def usi_in(self, nome: str, ambito: ast.AST) -> list[Uso]:
        """Gli usi di quella variabile, funzioni annidate comprese."""
        return [u for u in self.usi.get(nome, ()) if not self._altro_nome(u, ambito)]

    def serve_fuori(self, nome: str, ambito: ast.AST, blocco: list[ast.stmt], tolti: list[ast.stmt]) -> bool:
        """Il valore che `tolti` (istruzioni di fila di `blocco`) da' a `nome` puo' essere letto altrove?"""
        if not self.locale(nome, ambito):
            return True
        interni = {id(n) for t in tolti for n in ast.walk(t)}
        cicli: list[ast.AST] = [n for n in self.antenati(tolti[0])
                                if isinstance(n, CICLI) and self.ambito_di(n) is ambito]
        for u in self.usi_in(nome, ambito):
            if id(u.nodo) in interni or isinstance(u.nodo.ctx, ast.Store):
                continue
            if u.ambito is not ambito and not isinstance(u.ambito, ast.Lambda):
                return True  # una funzione annidata la legge quando vuole
            if self._vede(u.nodo, nome, tolti, cicli):
                return True
        return False

    def _vede(self, nodo: ast.AST, nome: str, tolti: list[ast.stmt], cicli: list[ast.AST]) -> bool:
        """La lettura in `nodo` puo' vedere il valore dato dalle istruzioni tolte: viene dopo, o sta nello stesso
        ciclo, e nessuna istruzione fatta sempre prima di lei ridà un valore al nome."""
        sotto, dopo = nodo, False
        for n in self.antenati(nodo):
            for lista in _liste(n):
                qui = next((x for x in lista if x is sotto), None)
                if qui is not None:
                    dopo = dopo or qui.lineno > fine_di(tolti[-1])
                    if self._ridato(lista, qui, nome, tolti):
                        return False
            if isinstance(n, (ast.For, ast.AsyncFor)) and nome in nomi_legati(n.target) and sotto in n.body \
                    and not self._sotto(tolti[0], n):
                return False
            sotto = n
        return dopo or any(self._sotto(nodo, c) for c in cicli)

    @staticmethod
    def _ridato(lista: list[ast.stmt], fino: ast.stmt, nome: str, tolti: list[ast.stmt]) -> bool:
        prima_dei_tolti = fino.lineno <= tolti[0].lineno
        for s in lista:
            if s is fino:
                return False
            if (s.lineno > fine_di(tolti[-1]) or prima_dei_tolti) and _da_un_valore(s, nome):
                return True
        return False

    def prove_intorno(self, nodo: ast.stmt, ambito: ast.AST) -> list[ast.Try]:
        """I `try` della stessa funzione che hanno il nodo nel corpo."""
        out, sotto = [], nodo
        for n in self.antenati(nodo):
            if n is ambito:
                break
            if isinstance(n, ast.Try) and any(x is sotto for x in n.body):
                out.append(n)
            sotto = n
        return out

    def visto_a_meta(self, nome: str, ambito: ast.AST, nodo: ast.stmt) -> bool:
        """Un `try` intorno al nodo legge `nome` fuori dal suo corpo: se il ciclo si ferma per un errore, li' si vede
        cio' che il ciclo aveva gia' messo da parte."""
        for prova in self.prove_intorno(nodo, ambito):
            dentro = {id(n) for s in prova.body for n in ast.walk(s)}
            if any(id(u.nodo) not in dentro and not isinstance(u.nodo.ctx, ast.Store)
                   for u in self.usi_in(nome, ambito)):
                return True
        return False

    def dichiarata_fuori(self, nome: str, ambito: ast.AST) -> bool:
        """In questa funzione il nome e' global o nonlocal: la variabile resta anche dopo, a chi l'ha dichiarata."""
        return nome in self._dichiarati.get(id(ambito), ())

    def letta_da_altre(self, nome: str, ambito: ast.AST) -> bool:
        """Un'altra funzione (anche una lambda) legge la stessa variabile."""
        if self.dichiarata_fuori(nome, ambito) or isinstance(ambito, ast.Module):
            usi = [u for u in self.usi.get(nome, ()) if not (
                isinstance(u.ambito, (*FUNZIONI, ast.Lambda)) and self._lega(u.ambito, nome))]
        else:
            usi = self.usi_in(nome, ambito)
        return any(u.legge and u.ambito is not ambito for u in usi)

    # ------------------------------------------------------------ che cosa e' un valore
    def valori_di(self, nome: str, ambito: ast.AST) -> list[ast.expr] | None:
        """Tutti i valori assegnati al nome in quell'ambito, o None se uno non si conosce (parametro, ciclo...)."""
        out = []
        for u in self.usi_in(nome, ambito):
            if u.legge:
                continue
            p = self.padre.get(id(u.nodo))
            if isinstance(p, ast.Assign) and u.nodo in p.targets:
                out.append(p.value)
            elif isinstance(p, ast.AnnAssign) and p.value is not None:
                out.append(p.value)
            elif not isinstance(p, (ast.AnnAssign, ast.AugAssign)):
                return None
        if not isinstance(ambito, FUNZIONI):
            return out or None
        return None if any(p.arg == nome for p in ast.walk(ambito.args) if isinstance(p, ast.arg)) else (out or None)

    def annotazione(self, nome: str, ambito: ast.AST) -> str:
        """L'annotazione del parametro `nome`, senza spazi, o «» se non c'e' o se il parametro cambia valore."""
        if not isinstance(ambito, FUNZIONI) or any(not u.legge for u in self.usi_in(nome, ambito)):
            return ""
        for p in ast.walk(ambito.args):
            if isinstance(p, ast.arg) and p.arg == nome and p.annotation is not None:
                nota = p.annotation
                testo = nota.value if isinstance(nota, ast.Constant) else ast.unparse(nota)
                return str(testo).replace(" ", "")
        return ""

    def importato(self, modulo: str, nome: str) -> str | None:
        """Come si chiama qui `modulo.nome` (`from modulo import nome` o `import modulo` in cima al file), o None."""
        for s in self.albero.body:
            if isinstance(s, ast.ImportFrom) and s.module == modulo and not s.level:
                for a in s.names:
                    if a.name == nome:
                        return a.asname or a.name
            elif isinstance(s, ast.Import):
                for a in s.names:
                    if a.name == modulo:
                        return f"{a.asname or a.name}.{nome}"
        return None


def _liste(nodo: ast.AST) -> Iterator[list[ast.stmt]]:
    """Le liste di istruzioni di un nodo: corpo, else, finally, gestori, rami di un match."""
    for campo in ("body", "orelse", "finalbody"):
        lista = getattr(nodo, campo, None)
        if isinstance(lista, list):
            yield lista


def _da_un_valore(s: ast.stmt, nome: str) -> bool:
    """L'istruzione da' sempre un valore nuovo al nome (non dentro un ramo o un ciclo che puo' non girare)."""
    if isinstance(s, ast.Assign):
        return any(nome in nomi_legati(t) for t in s.targets)
    if isinstance(s, ast.AnnAssign):
        return s.value is not None and nome in nomi_legati(s.target)
    if isinstance(s, (ast.With, ast.AsyncWith)):
        return any(i.optional_vars is not None and nome in nomi_legati(i.optional_vars) for i in s.items)
    if isinstance(s, (ast.Import, ast.ImportFrom)):
        return any((a.asname or a.name.split(".")[0]) == nome for a in s.names)
    return isinstance(s, (*FUNZIONI, ast.ClassDef)) and s.name == nome


def blocchi(ambito: ast.AST):
    """Le liste di istruzioni di una funzione (o del modulo), senza entrare in funzioni e classi annidate."""
    pila = [ambito]
    while pila:
        n = pila.pop()
        for lista in _liste(n):
            if lista:
                yield lista
        for figlio in ast.iter_child_nodes(n):
            if isinstance(figlio, (ast.stmt, ast.ExceptHandler, ast.match_case)) and not isinstance(figlio, AMBITI):
                pila.append(figlio)
