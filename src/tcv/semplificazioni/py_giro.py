"""Leggere un ciclo `for`: che cosa scorre, che cosa salta, che cosa fa alla fine di ogni giro.

    for riga in testo:
        campi = riga.split()          # passa nel punto in cui si usa, o con := nella condizione
        if len(campi) != 2:           # «salta»: diventa la condizione girata
            continue
        out.append(campi[0])          # «finale»: cio' che il ciclo fa davvero

Se una variabile di comodo si usa una volta sola e subito, il suo valore va scritto li'; se si usa di piu' e la prima
volta e' la condizione, diventa `(campi := riga.split())`. In ogni altro caso il ciclo resta com'e'.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field

from tcv.semplificazioni.py_modulo import Modulo, nomi_legati
from tcv.semplificazioni.py_testo import (E, NonSiPuo, Scrittore, con_forza, letta_una_volta_subito, leggibile, negata,
                                          primo_letto, rilegge, semplice, spostabile, unite)

_TERNARIO_E_SU = 3  # la sorgente di un `for` dentro una comprensione: almeno forte come `a or b`


@dataclass
class Giro:
    """Un ciclo letto: `for bersaglio in sorgente: [se cond:] finale`."""

    ciclo: ast.For
    scrittore: Scrittore
    bersaglio: E
    sorgente: E
    cond: E | None = None
    finale: list[ast.stmt] = field(default_factory=list)
    cambi: dict[int, E] = field(default_factory=dict)   # nome letto -> espressione da mettere al suo posto
    tolti: list[str] = field(default_factory=list)      # variabili che dopo la riscrittura non esistono piu'

    def espr(self, nodo: ast.expr) -> E:
        """Un'espressione del ciclo com'e' nel «dopo», con le variabili di comodo gia' sciolte."""
        if not spostabile(nodo):
            raise NonSiPuo
        return self.scrittore.di(nodo, self.cambi)

    def dipende(self, nodo: ast.AST) -> bool:
        """L'espressione cambia da un giro all'altro (usa la variabile del ciclo o una di comodo)."""
        nomi = {*nomi_legati(self.ciclo.target), *self.tolti}
        nomi |= {v.nodo.target.id for v in self.cambi.values() if isinstance(v.nodo, ast.NamedExpr)}
        return any(isinstance(n, ast.Name) and n.id in nomi for n in ast.walk(nodo))


def leggi_giro(mod: Modulo, ciclo: ast.For) -> Giro:
    """Il ciclo letto, o NonSiPuo se fa qualcosa che una sola espressione non puo' dire."""
    if ciclo.orelse or ciclo.type_comment or not _bersaglio_semplice(ciclo.target) or not spostabile(ciclo.iter):
        raise NonSiPuo
    scr = Scrittore(mod)
    bersaglio = scr.di(ciclo.target)
    if isinstance(ciclo.target, ast.Tuple):  # for a, b in ...: senza parentesi si legge meglio
        bersaglio = E(bersaglio.testo.removeprefix("(").removesuffix(")"), ciclo.target)
    sorgente = scr.di(ciclo.iter)
    giro = Giro(ciclo, scr, bersaglio, E(con_forza(sorgente, _TERNARIO_E_SU), sorgente.nodo),
                tolti=nomi_legati(ciclo.target))
    condizioni: list[E] = []
    _passi(giro, ciclo.body, condizioni)
    if condizioni:
        giro.cond = unite(ast.And, condizioni)
        if not leggibile(giro.cond.nodo):
            raise NonSiPuo
    return giro


def _bersaglio_semplice(b: ast.expr) -> bool:
    return isinstance(b, ast.Name) or isinstance(b, ast.Tuple) and all(_bersaglio_semplice(e) for e in b.elts)


def _passi(giro: Giro, corpo: list[ast.stmt], condizioni: list[E]) -> None:
    for i, s in enumerate(corpo):
        resto = corpo[i + 1:]
        if isinstance(s, ast.If) and not s.orelse:
            salta = len(s.body) == 1 and isinstance(s.body[0], ast.Continue)
            if salta and resto:
                condizioni.append(negata(giro.espr(s.test)))
                continue
            if not resto and not _tocca_se_stesso(s):
                condizioni.append(giro.espr(s.test))
                _passi(giro, s.body, condizioni)
                return
        if resto and _di_comodo(s) and not isinstance(resto[0], (ast.Break, ast.Continue)):
            _sciogli(giro, s, resto)
            continue
        giro.finale = corpo[i:]
        return
    raise NonSiPuo


def _tocca_se_stesso(s: ast.If) -> bool:
    """`if x > massimo: massimo = x`: la condizione legge cio' che il ramo cambia, va guardata tutta insieme."""
    assegnati = {n for t in s.body if isinstance(t, ast.Assign) for b in t.targets for n in nomi_legati(b)}
    return any(isinstance(n, ast.Name) and n.id in assegnati for n in ast.walk(s.test))


def _di_comodo(s: ast.stmt) -> bool:
    return (isinstance(s, ast.Assign) and len(s.targets) == 1 and isinstance(s.targets[0], ast.Name)
            and not isinstance(s.value, ast.Constant))


def _sciogli(giro: Giro, s: ast.Assign, resto: list[ast.stmt]) -> None:
    """Toglie `x = valore` mettendo il valore dove si usa."""
    nome = s.targets[0].id
    nel_ciclo = [n for n in ast.walk(giro.ciclo) if isinstance(n, ast.Name) and n.id == nome]
    letture = [n for r in resto for n in ast.walk(r) if isinstance(n, ast.Name) and n.id == nome]
    # legato una volta sola, letto solo dopo
    if not letture or len(nel_ciclo) != len(letture) + 1 or any(isinstance(n.ctx, ast.Store) for n in letture):
        raise NonSiPuo
    valore = giro.espr(s.value)
    if not leggibile(valore.nodo):
        raise NonSiPuo
    if len(letture) == 1 and (semplice(s.value) or _subito(resto[0], letture[0])):
        giro.cambi[id(letture[0])] = valore
        giro.tolti.append(nome)
        return
    prossima = resto[0].test if isinstance(resto[0], ast.If) else None
    if prossima is None or any(isinstance(v.nodo, ast.NamedExpr) for v in giro.cambi.values()):
        raise NonSiPuo
    primo = primo_letto(prossima)
    if not any(primo is n for n in letture):
        raise NonSiPuo
    testo = f"({nome} := {valore.testo})"
    nodo = ast.NamedExpr(ast.Name(nome, ast.Store()), valore.nodo)
    if not rilegge(testo, nodo):
        raise NonSiPuo
    giro.cambi[id(primo)] = E(testo, nodo)


def _subito(s: ast.stmt, lettura: ast.Name) -> bool:
    """La prossima istruzione legge quella variabile prima di fare altro."""
    for e in _in_ordine_di_esecuzione(s):
        if any(n is lettura for n in ast.walk(e)):
            return letta_una_volta_subito(e, lettura)
        if not semplice(e):
            return False
    return False


def _in_ordine_di_esecuzione(s: ast.stmt) -> list[ast.expr]:
    if isinstance(s, ast.If):
        return [s.test]
    if isinstance(s, ast.Assign):
        return [s.value, *s.targets]
    if isinstance(s, (ast.Return, ast.Expr, ast.AugAssign)):
        return [s.value] if s.value is not None else []
    return []
