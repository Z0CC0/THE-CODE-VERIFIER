"""Impaginare il «dopo»: su una riga se ci sta, se no come farebbe un formattatore, e contare le righe tolte."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field

from tcv.lingua import Testo
from tcv.semplificazioni.base import CHECK, IDEA, RISPARMIO, SAFE, Proposta, numero_righe
from tcv.semplificazioni.py_modulo import Modulo
from tcv.semplificazioni.py_testo import E, NonSiPuo, Scrittore, con_forza

UNITA = "    "


@dataclass
class Scelta:
    """`elemento for bersaglio in sorgente if cond`, dentro qualunque cosa lo contenga."""

    elemento: E
    bersaglio: E
    sorgente: E
    cond: E | None

    def generatore(self) -> ast.comprehension:
        bersaglio = self.bersaglio.nodo
        return ast.comprehension(bersaglio, self.sorgente.nodo, [self.cond.nodo] if self.cond else [], 0)

    def righe(self) -> list[str]:
        out = [self.elemento.testo if not isinstance(self.elemento.nodo, ast.IfExp)
               else self.elemento.testo, f"for {self.bersaglio.testo} in {self.sorgente.testo}"]
        # una condizione dentro `if` vuole almeno un `or`: un ternario va fra parentesi
        return [*out, f"if {con_forza(self.cond, 3)}"] if self.cond else out


@dataclass
class Involucro:
    """Cio' che sta intorno alla scelta: `return any(` ... `)`, `x = next((` ... `), None)`."""

    apri: str                       # subito prima della scelta: `any(`, `[`, `"".join(`
    chiudi: str
    extra: list[str] = field(default_factory=list)   # altri argomenti dopo il generatore


def impagina(testa: str, scelta: Scelta, involucro: Involucro, rientro: str, limite: int) -> str:
    """Il modo piu' corto di scrivere `testa` + involucro + scelta che sta nel limite."""
    parti = scelta.righe()
    una = " ".join(parti)
    tonda = bool(involucro.extra)
    dentro = f"({una})" if tonda else una
    coda = "".join(f", {x}" for x in involucro.extra) + involucro.chiudi
    prova = f"{rientro}{testa}{involucro.apri}{dentro}{coda}"
    if len(prova) <= limite:
        return prova
    su = rientro + UNITA
    apertura = f"{rientro}{testa}{involucro.apri}"
    if len(su + dentro) + tonda <= limite:
        medie = [su + dentro + ("," if tonda else ""), *(f"{su}{x}," for x in involucro.extra)]
        return "\n".join([apertura, *medie, rientro + involucro.chiudi])
    if tonda or max(len(su + p) for p in parti) > limite:
        raise NonSiPuo
    return "\n".join([apertura, *(su + p for p in parti), rientro + involucro.chiudi])


@dataclass
class Cambio:
    """Cio' che un controllo ha trovato, prima di contare le righe."""

    regola: str
    tolti: list[ast.stmt]           # istruzioni sostituite, di fila nello stesso blocco
    dopo: str                       # gia' rientrato, senza i commenti
    messaggio: Testo
    livello: str = SAFE
    rischio: Testo | None = None
    importa: list[str] = field(default_factory=list)
    unite: int = 0                  # righe che spariscono solo perche' un'espressione lunga finisce su una riga
    in_mezzo: list[ast.stmt] = field(default_factory=list)  # istruzioni fra le prime e le ultime tolte: restano


def proposta(mod: Modulo, c: Cambio, minimo: int = RISPARMIO) -> Proposta | None:
    """Il cambio come proposta, o None se non toglie abbastanza righe o se perderebbe qualcosa."""
    primo, ultimo = c.tolti[0], c.tolti[-1]
    rientro = mod.rientro(primo)
    if rientro is None or not mod.finisce_la_riga(ultimo) or not rilegge_istruzioni(c.dopo, rientro):
        return None
    inizio, fine = primo.lineno, ultimo.end_lineno
    if c.in_mezzo:
        a, b = c.in_mezzo[0], c.in_mezzo[-1]
        if mod.rientro(a) is None or not mod.finisce_la_riga(b):
            return None
        prima_di = mod.commenti_fra(inizio, primo.end_lineno)
        dopo_di = mod.commenti_fra(b.end_lineno + 1, fine)
        if prima_di is None or dopo_di is None:
            return None
        tenute = mod.testo_righe(primo.end_lineno + 1, b.end_lineno).split("\n")
        righe = [*(rientro + x for x in prima_di), *tenute, *(rientro + x for x in dopo_di), c.dopo]
    else:
        commenti = mod.commenti_fra(inizio, fine)
        if commenti is None:
            return None
        righe = [*(rientro + x for x in commenti), c.dopo]
    dopo = "\n".join(righe)
    risparmio = fine - inizio + 1 - numero_righe(dopo) - len(c.importa)
    if risparmio - max(c.unite, 0) < minimo:
        return None
    livello = c.livello
    if c.rischio is not None and livello == SAFE:
        livello = CHECK
    return Proposta(c.regola, inizio, fine, mod.testo_righe(inizio, fine), dopo if livello != IDEA else c.dopo,
                    risparmio, c.messaggio, livello, c.rischio, c.importa)


def rilegge_istruzioni(testo: str, rientro: str) -> bool:
    """Il «dopo» si legge come codice Python, al rientro in cui andra'."""
    prova = f"def _():\n{UNITA}for _ in _:\n{UNITA * 2}pass\n"
    righe = testo.split("\n")
    if any(r.strip() and not r.startswith(rientro) for r in righe):
        return False
    try:
        ast.parse(prova + "\n".join(UNITA + r[len(rientro):] for r in righe) + "\n")
    except (SyntaxError, ValueError):
        return False
    return True


def testo_di(scrittore: Scrittore, nodo: ast.expr) -> str:
    return scrittore.di(nodo).testo
