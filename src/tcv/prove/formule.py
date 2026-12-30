"""Le formule scritte da chi usa il programma e controllate nodo per nodo prima di eseguirle, in Python.

`albero = ast.parse(formula)` e un giro su `ast.walk(albero)` che si ferma al primo nodo fuori da un elenco scritto nel
codice: se l'elenco tiene solo conti, confronti e nomi, eval() non puo' chiamare funzioni ne' leggere attributi. Un
elenco con le chiamate o gli attributi non prova niente, e nemmeno un controllo che dice solo cosa e' vietato."""

from __future__ import annotations

import ast
from dataclasses import replace
from typing import TYPE_CHECKING

from tcv.lingua import M_
from tcv.prove.dominio import (
    Dato,
    Elenco,
    Prova,
    Stato,
    Valore,
    chiave_di,
    conserva,
    scritto,
    testi,
)

if TYPE_CHECKING:
    from tcv.prove.cammino import Cammino

# I nodi con cui si puo' solo fare un conto o un confronto fra valori che ci sono gia'.
_FAMIGLIE = (ast.operator, ast.unaryop, ast.boolop, ast.cmpop, ast.expr_context)
_INNOCUI = (ast.Expression, ast.BinOp, ast.UnaryOp, ast.BoolOp, ast.Compare, ast.IfExp, ast.Constant, ast.Name, ast.Tuple, ast.List)
_VECCHI = {"Num", "Str", "NameConstant"}   # i nomi di prima di Constant


def tipo_di_nodo(pieno: str) -> Valore | None:
    """`ast.BinOp` nel codice: qui basta il suo nome."""
    tipo = getattr(ast, pieno[4:], None) if pieno.startswith("ast.") else None
    return scritto(pieno) if pieno[4:] in _VECCHI or (isinstance(tipo, type) and issubclass(tipo, ast.AST)) else None


def _innocuo(nome: str) -> bool:
    if not nome.startswith("ast.") or nome[4:] in _VECCHI:
        return nome.startswith("ast.")
    tipo = getattr(ast, nome[4:], None)
    return isinstance(tipo, type) and issubclass(tipo, (*_FAMIGLIE, *_INNOCUI))


def nodo_ammesso(c: Cammino, nodo: ast.expr, ammessi: Valore, dove: ast.AST, stato: Stato) -> None:
    """`isinstance(nodo, AMMESSI)`, `type(nodo) in AMMESSI`: il nodo e' uno di quelli innocui."""
    nomi: list[str] = []
    for a in ammessi:
        suoi = testi(a.elementi) if isinstance(a, Elenco) else testi(frozenset({a}))
        if not suoi:
            return
        nomi += suoi
    if nomi and all(map(_innocuo, nomi)):
        m = c.perche(dove, M_("la formula e' controllata pezzo per pezzo: passano solo conti, confronti e nomi, nessuna chiamata"))
        c.prova_su(nodo, Prova("nodo", (m,)), stato)


def albero(c: Cammino, testo: Valore) -> Valore:
    """`ast.parse(formula)`: ricorda da quale testo viene."""
    d = next(iter(c.nuovo()))[0]
    return frozenset({(replace(d, da=chiave_di(next(iter(testo))) if len(testo) == 1 else None),)})


def compilato(c: Cammino, v: Valore) -> Valore:
    """`compile(albero, "<formula>", "eval")`: cio' che si sa della formula vale anche per il risultato."""
    provato = all(isinstance(a, tuple) and all(isinstance(p, str) or any(q.come == "calcolo" for q in p.prove) for p in a) for a in v)
    return conserva(v, ("calcolo",)) if provato else c.nuovo()


def dopo_il_giro(c: Cammino, s: ast.stmt, giri: list[Stato], stato: Stato | None) -> None:
    """Finito `for nodo in ast.walk(albero)`: ogni giro e' arrivato in fondo solo con un nodo ammesso."""
    if stato is None or not giri or not isinstance(s, ast.For) or not isinstance(s.target, ast.Name):
        return
    trovate = [_del_nodo(x.visto(x.nomi.get(s.target.id, frozenset()))) for x in giri]
    if all(trovate):
        tutti_ammessi(c, s.iter, [p for x in trovate for p in x], stato)


def _del_nodo(v: Valore) -> list[Prova]:
    prove = [[p for p in a[0].prove if p.come == "nodo"] if isinstance(a, tuple) and len(a) == 1 and isinstance(a[0], Dato) else [] for a in v]
    return [p for x in prove for p in x] if all(prove) else []


def tutti_ammessi(c: Cammino, giro: ast.expr, prove: list[Prova], stato: Stato) -> None:
    """Ogni nodo di `ast.walk(albero)` e' innocuo: lo e' l'albero, e il testo da cui viene."""
    motivi = tuple(dict.fromkeys(m for p in prove if p.come == "nodo" for m in p.motivi))
    if not motivi or not isinstance(giro, ast.Call) or len(giro.args) != 1 or c.nome_pieno(giro.func, stato) != "ast.walk":
        return
    v = c.val(giro.args[0], stato)
    a = next(iter(v)) if len(v) == 1 else None
    if not (isinstance(a, tuple) and len(a) == 1 and isinstance(a[0], Dato)):
        return
    prova = Prova("calcolo", motivi)
    stato.prova(a, prova)
    if a[0].da is not None and prova not in stato.fatti.get(a[0].da, ()):
        stato.fatti[a[0].da] = (*stato.fatti.get(a[0].da, ()), prova)
