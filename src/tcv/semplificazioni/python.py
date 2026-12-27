"""Le riscritture piu' corte di un file Python, su tutte le sue funzioni e sul codice in cima al file."""

from __future__ import annotations

import ast

from tcv.semplificazioni.base import LIMITE, RISPARMIO, Proposta, senza_sovrapposte
from tcv.semplificazioni.py_blocchi import chiusura, limiti, ripetute, tabella
from tcv.semplificazioni.py_cicli import Punto, guarda_ciclo
from tcv.semplificazioni.py_forma import Cambio, proposta
from tcv.semplificazioni.py_modulo import Modulo, blocchi
from tcv.semplificazioni.py_testo import NonSiPuo

_BLOCCHI = (tabella, chiusura, limiti, ripetute)


def _guarda(mod: Modulo, ambito: ast.AST, blocco: list[ast.stmt], i: int) -> list[Cambio]:
    if isinstance(blocco[i], ast.For):
        c = guarda_ciclo(Punto(mod, ambito, blocco, i))
        return [c] if c else []
    out = []
    for controllo in _BLOCCHI:
        try:
            c = controllo(mod, ambito, blocco, i)
        except NonSiPuo:
            continue
        if c:
            out.append(c)
    return out


def proposte(rel: str, testo: str, albero: ast.Module, limite: int = LIMITE,
             minimo: int = RISPARMIO) -> list[Proposta]:
    """Tutte le proposte per un file, senza sovrapposizioni, in ordine di riga."""
    mod = Modulo(rel, testo, albero, limite)
    out = []
    for ambito in mod.nodi_ambito:
        if mod.vietato(ambito):
            continue
        for blocco in blocchi(ambito):
            for i in range(len(blocco)):
                for c in _guarda(mod, ambito, blocco, i):
                    p = proposta(mod, c, minimo)
                    if p:
                        out.append(p)
    return senza_sovrapposte(out)
